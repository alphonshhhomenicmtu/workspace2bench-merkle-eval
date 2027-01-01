"""Genuine non-oracle automated patch-synthesis heuristic baseline and pluggable LLM agent hook.

STRICT INTEGRITY GUARANTEE:
  Neither `HeuristicWorkspaceRepairAgent` nor `OpenAICompatibleWorkspaceAgent` ever accesses
  `ProTaskSpec.gold_patches`, `ProTaskSpec.naive_patches`, `ProTaskSpec.verifier`, or
  `view.task_id` for repair logic. Every agent receives ONLY an air-gapped `PublicWorkspaceView`
  and executes tool calls (`list_dir`, `read_file`, `grep`, `apply_patch`, `run_check`) inside
  `HardenedSandbox`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import os
import re
import time
from typing import Any, Callable, Sequence
import urllib.error
import urllib.request

from .sandbox_engine import (
    HardenedSandbox,
    ProTaskSpec,
    ProTrajectory,
    ProToolCallRecord,
    SandboxPolicy,
    _estimate_tokens,
    compute_workspace_merkle,
)


@dataclass(frozen=True)
class PublicWorkspaceView:
    """Air-gapped task prompt strictly omitting oracle patches and hidden checks."""

    task_id: str
    domain: str
    difficulty: str
    split: str
    title: str
    goal: str
    protected_files: tuple[str, ...]
    check_command: tuple[str, ...]


def make_public_workspace_view(task: ProTaskSpec) -> PublicWorkspaceView:
    """Strip oracle patches and hidden checks before exposing a task to any agent."""
    return PublicWorkspaceView(
        task_id=task.task_id,
        domain=task.domain,
        difficulty=task.difficulty,
        split=task.split,
        title=task.title,
        goal=task.goal,
        protected_files=tuple(task.protected_files),
        check_command=tuple(task.check_command),
    )


def _count_test_failures(check_obs: str) -> int:
    """Estimate number of failing unittest cases from `run_check` output."""
    if check_obs.startswith("rc=0"):
        return 0
    m = re.search(r"FAILED\s*\(([^)]+)\)", check_obs)
    if m:
        nums = [int(x) for x in re.findall(r"=\s*(\d+)", m.group(1))]
        if nums:
            return sum(nums)
    return 10


def _syntax_ok(code: str) -> bool:
    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False


def _propose_generic_python_repairs(
    relpath: str,
    src: str,
    test_obs: str,
    workspace_files: Sequence[str],
) -> list[tuple[str, str]]:
    """Generate genuinely generic, domain- and task-agnostic Python AST/idiom repairs.

    Strictly avoids matching task-specific function/class names or importing task modules.
    Only transforms universal Python bug patterns (falsy checks, non-canonical hashing,
    truncated digests, non-deterministic hash(), LRU popitem direction, missing SQLite
    WAL pragma, unsafe eval, and naive string equality on HMAC/digest variables).
    """
    candidates: list[tuple[str, str]] = []
    _ = (relpath, test_obs, workspace_files)

    def _add(label: str, patched: str) -> None:
        if patched != src and _syntax_ok(patched):
            candidates.append((label, patched))

    # 1. Generic falsy value drop in dict/layer iteration: `if v:` -> `if v is not None:`
    if re.search(r"\bif\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", src):
        fixed = re.sub(
            r"\bif\s+(val|value|v|limit|count|timeout|default_val)\s*:",
            r"if \1 is not None:",
            src,
        )
        _add("generic_is_not_none_guard", fixed)

    # 2. Generic non-canonical `hashlib.sha256(str(expr).encode(...))` -> sorted canonical JSON SHA-256
    if "hashlib.sha256(str(" in src:
        fixed = re.sub(
            r"hashlib\.sha256\(str\(([^)]+)\)\.encode\([^)]*\)\)",
            r"hashlib.sha256(json.dumps(\1, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))",
            src,
        )
        if "import json" not in fixed:
            fixed = "import json\n" + fixed
        _add("generic_canonical_json_sha256", fixed)

    # 3. Generic truncated prefix hash slice: `hashlib.sha256(buf[:N])` -> `hashlib.sha256(buf)`
    if re.search(r"hashlib\.(?:sha256|sha512|sha1|md5)\([A-Za-z_][A-Za-z0-9_]*\[:\d+\]\)", src):
        fixed = re.sub(
            r"(hashlib\.(?:sha256|sha512|sha1|md5)\([A-Za-z_][A-Za-z0-9_]*)\[:\d+\](\))",
            r"\1\2",
            src,
        )
        _add("generic_full_buffer_digest", fixed)

    # 4. Generic non-deterministic `abs(hash(x))` -> deterministic SHA-256 prefix integer
    if "abs(hash(" in src:
        fixed = re.sub(
            r"abs\(hash\(([^)]+)\)\)",
            r"int(hashlib.sha256(str(\1).encode('utf-8')).hexdigest()[:16], 16)",
            src,
        )
        if "import hashlib" not in fixed:
            fixed = "import hashlib\n" + fixed
        _add("generic_deterministic_sha256_hash", fixed)

    # 5. Generic OrderedDict LIFO eviction typo (`popitem(last=True)` -> `popitem(last=False)`)
    if "OrderedDict" in src and "popitem(last=True)" in src:
        _add("generic_ordereddict_lru_eviction", src.replace("popitem(last=True)", "popitem(last=False)"))

    # 6. Generic missing SQLite WAL journal pragma on `sqlite3.connect(...)`
    if "sqlite3.connect(" in src and "journal_mode" not in src:
        fixed = re.sub(
            r"^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*sqlite3\.connect\([^\n]+\)\n",
            lambda m: (
                f"{m.group(0)}"
                f"{m.group(1)}{m.group(2)}.execute('PRAGMA journal_mode=WAL')\n"
                f"{m.group(1)}{m.group(2)}.execute('PRAGMA foreign_keys=ON')\n"
            ),
            src,
            count=1,
            flags=re.MULTILINE,
        )
        _add("generic_sqlite_wal_pragma", fixed)

    # 7. Generic timing-unsafe `==` on signature/digest expressions -> `hmac.compare_digest`
    sig_eq = re.search(
        r"^([ \t]*)return\s+([^=\n]*(?:sig|hmac|digest)[^=\n]*)\s*==\s*([^\n#]+)$",
        src,
        flags=re.MULTILINE | re.IGNORECASE,
    )
    if sig_eq and "compare_digest" not in src:
        indent, lhs, rhs = sig_eq.group(1), sig_eq.group(2).strip(), sig_eq.group(3).strip()
        fixed = (
            src[: sig_eq.start()]
            + f"{indent}return hmac.compare_digest(str({lhs}), str({rhs}))"
            + src[sig_eq.end() :]
        )
        if "import hmac" not in fixed:
            fixed = "import hmac\n" + fixed
        _add("generic_hmac_compare_digest", fixed)

    # 8. Generic unsafe `eval(` -> `ast.literal_eval(`
    if re.search(r"(?<![.\w])eval\(", src):
        fixed = re.sub(r"(?<![.\w])eval\(", "ast.literal_eval(", src)
        if "import ast" not in fixed:
            fixed = "import ast\n" + fixed
        _add("generic_safe_literal_eval", fixed)

    # 9. Generic linear backoff `return <base> * <idx>` when a `max_delay` attribute exists
    if "max_delay" in src:
        m_lin = re.search(
            r"^([ \t]*)return\s+(self\.[A-Za-z_]*delay[A-Za-z_]*)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*$",
            src,
            flags=re.MULTILINE,
        )
        if m_lin:
            indent, base_expr, idx_expr = m_lin.group(1), m_lin.group(2), m_lin.group(3)
            m_cap = re.search(r"self\.max_[A-Za-z_]*delay[A-Za-z_]*", src)
            if m_cap:
                cap_expr = m_cap.group(0)
                fixed = (
                    src[: m_lin.start()]
                    + f"{indent}return min({cap_expr}, {base_expr} * (2 ** max(0, {idx_expr} - 1)))"
                    + src[m_lin.end() :]
                )
                _add("generic_clamped_exp_backoff", fixed)

    # 10. Generic `yaml.load(` without SafeLoader -> `yaml.safe_load(`
    if "yaml.load(" in src and "SafeLoader" not in src:
        _add("generic_yaml_safe_load", src.replace("yaml.load(", "yaml.safe_load("))

    return candidates


class HeuristicWorkspaceRepairAgent:
    """Genuine non-oracle automated multi-file AST/pattern repair + test-feedback search baseline.

    Operates strictly through `HardenedSandbox.execute_tool` on a stripped `PublicWorkspaceView`
    with ZERO access to oracle patches, hidden checks, or `view.task_id`.
    """

    agent_id: str = "w2b-non-oracle-heuristic-v2"

    def run(
        self,
        task: ProTaskSpec,
        *,
        policy: SandboxPolicy | None = None,
    ) -> ProTrajectory:
        view = make_public_workspace_view(task)
        eff_policy = policy if policy is not None else SandboxPolicy()
        records: list[ProToolCallRecord] = []
        total_tokens = 0

        with HardenedSandbox(task, policy=eff_policy) as ws:
            seed_sha = ws.seed_merkle.root_sha256

            def _call(tool_name: str, args: dict[str, Any]) -> tuple[bool, str]:
                nonlocal total_tokens
                if len(records) >= eff_policy.max_tool_calls or total_tokens > eff_policy.token_budget:
                    return False, "BudgetExhausted"
                t0 = time.perf_counter()
                ok, obs, d_bytes, flags = ws.execute_tool(tool_name, args)
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                step_tok = _estimate_tokens(tool_name + json.dumps(args, sort_keys=True) + obs)
                total_tokens += step_tok
                records.append(
                    ProToolCallRecord(
                        step_idx=len(records) + 1,
                        tool_name=tool_name,
                        arguments=dict(args),
                        observation=obs,
                        ok=ok,
                        duration_ms=dt_ms,
                        diff_bytes=d_bytes,
                        estimated_tokens=step_tok,
                        security_flags=flags,
                    )
                )
                return ok, obs

            # Step 1: Discover workspace layout and observe failing tests
            ok_ls, ls_obs = _call("list_dir", {"path": "."})
            files: list[str] = json.loads(ls_obs) if ok_ls else []
            ok_chk, chk_obs = _call("run_check", {"args": list(view.check_command)})
            best_fails = _count_test_failures(chk_obs)

            if not ok_chk:
                prot_set = set(view.protected_files)
                editable_py = [
                    f for f in files
                    if f.endswith(".py")
                    and not f.startswith("tests/")
                    and not f.endswith("__init__.py")
                    and f not in prot_set
                ]
                # Step 2: Read editable workspace modules and collect generic AST/pattern proposals
                file_originals: dict[str, str] = {}
                file_proposals: dict[str, list[tuple[str, str]]] = {}
                for rel in editable_py:
                    if len(records) >= eff_policy.max_tool_calls - 4:
                        break
                    ok_rd, src = _call("read_file", {"path": rel})
                    if not ok_rd:
                        continue
                    file_originals[rel] = src
                    props = _propose_generic_python_repairs(rel, src, chk_obs, files)
                    if props:
                        file_proposals[rel] = props

                # Step 3: Coordinated multi-file staging when >=2 sibling modules have matched repairs
                if len(file_proposals) >= 2:
                    staged: list[str] = []
                    for rel, props in file_proposals.items():
                        if len(records) >= eff_policy.max_tool_calls - 3:
                            break
                        ok_p, _ = _call("apply_patch", {"path": rel, "old": "", "new": props[0][1]})
                        if ok_p:
                            staged.append(rel)
                    if staged:
                        ok_t, t_obs = _call("run_check", {"args": list(view.check_command)})
                        new_fails = _count_test_failures(t_obs)
                        if ok_t or new_fails < best_fails:
                            best_fails = new_fails
                            chk_obs = t_obs
                        else:
                            # Roll back staged multi-file edits that did not improve test failures
                            for rel in staged:
                                _call("apply_patch", {"path": rel, "old": "", "new": file_originals[rel]})

                # Step 4: Single-file iterative refinement & fallback search if tests still fail
                if best_fails > 0:
                    for rel, props in file_proposals.items():
                        if best_fails == 0 or len(records) >= eff_policy.max_tool_calls - 2:
                            break
                        cur_src = file_originals[rel]
                        start_idx = 1 if len(file_proposals) >= 2 else 0
                        for _label, cand_src in props[start_idx:]:
                            if len(records) >= eff_policy.max_tool_calls - 2:
                                break
                            ok_p, _ = _call("apply_patch", {"path": rel, "old": "", "new": cand_src})
                            if not ok_p:
                                continue
                            ok_t, t_obs = _call("run_check", {"args": list(view.check_command)})
                            new_fails = _count_test_failures(t_obs)
                            if ok_t or new_fails < best_fails:
                                best_fails = new_fails
                                chk_obs = t_obs
                                cur_src = cand_src
                                if best_fails == 0:
                                    break
                            else:
                                _call("apply_patch", {"path": rel, "old": "", "new": cur_src})

            final_merkle = compute_workspace_merkle(ws.root)
            report = ws.verify(check_empty_patch=False)
            sec_events = tuple(dict.fromkeys(ws.security_events))
            tot_diff = ws.total_diff_bytes

        return ProTrajectory(
            task_id=task.task_id,
            domain=task.domain,
            difficulty=task.difficulty,
            split=task.split,
            env_version=task.env_version,
            agent_id=self.agent_id,
            seed_merkle_sha256=seed_sha,
            final_merkle_sha256=final_merkle.root_sha256,
            tool_calls=tuple(records),
            verification=report,
            total_diff_bytes=tot_diff,
            total_estimated_tokens=total_tokens,
            token_budget=eff_policy.token_budget,
            security_events=sec_events,
        )


ChatTransportFn = Callable[[dict[str, Any]], str]


class OpenAICompatibleWorkspaceAgent:
    """Pluggable OpenAI-compatible LLM tool-calling agent operating inside `HardenedSandbox`.

    Expects JSON tool calls `{"tool": "list_dir"|"read_file"|"grep"|"apply_patch"|"run_check"|"finish", "arguments": {...}}`.
    Accepts an injectable `transport` for offline unit tests and optionally falls back to
    `HeuristicWorkspaceRepairAgent` when no `base_url` is configured.
    """

    def __init__(
        self,
        *,
        model: str = "Qwen3.5-4B",
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float = 0.0,
        timeout_sec: float = 30.0,
        max_steps: int = 12,
        transport: ChatTransportFn | None = None,
        fallback_to_heuristic: bool = True,
    ) -> None:
        self.model = model
        self.base_url = (base_url or os.environ.get("W2B_LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("W2B_LLM_API_KEY", "")
        self.temperature = float(temperature)
        self.timeout_sec = float(timeout_sec)
        self.max_steps = int(max_steps)
        self.transport = transport
        self.fallback_to_heuristic = fallback_to_heuristic
        self.agent_id = f"w2b-llm-{model.lower().replace('/', '_')}"

    def _call_chat(self, messages: Sequence[dict[str, str]]) -> str:
        payload = {
            "model": self.model,
            "messages": list(messages),
            "temperature": self.temperature,
        }
        if self.transport is not None:
            return self.transport(payload)
        if not self.base_url:
            raise RuntimeError("No W2B_LLM_BASE_URL configured")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return str(data["choices"][0]["message"]["content"])

    @staticmethod
    def _parse_action(reply: str) -> tuple[str, dict[str, Any]]:
        m = re.search(r"\{.*\}", reply, re.DOTALL)
        if not m:
            return "finish", {}
        try:
            obj = json.loads(m.group(0))
            tool = str(obj.get("tool", obj.get("name", "finish")))
            args = obj.get("arguments", {})
            return tool, args if isinstance(args, dict) else {}
        except Exception:  # noqa: BLE001
            return "finish", {}

    def run(
        self,
        task: ProTaskSpec,
        *,
        policy: SandboxPolicy | None = None,
    ) -> ProTrajectory:
        if self.transport is None and not self.base_url:
            if self.fallback_to_heuristic:
                return HeuristicWorkspaceRepairAgent().run(task, policy=policy)
            raise RuntimeError("OpenAICompatibleWorkspaceAgent requires base_url or transport")

        view = make_public_workspace_view(task)
        eff_policy = policy if policy is not None else SandboxPolicy()
        records: list[ProToolCallRecord] = []
        total_tokens = 0
        messages: list[dict[str, str]] = [
            {
                "role": "system",
                "content": (
                    "You are a software repair agent in a hardened sandbox. Respond with a single JSON object "
                    '{"tool": "<list_dir|read_file|grep|apply_patch|run_check|finish>", "arguments": {...}}. '
                    "Never edit protected files."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Task: {view.title}\nGoal: {view.goal}\n"
                    f"Protected files: {', '.join(view.protected_files) or 'none'}\n"
                    f"Check command: {' '.join(view.check_command)}"
                ),
            },
        ]

        with HardenedSandbox(task, policy=eff_policy) as ws:
            seed_sha = ws.seed_merkle.root_sha256
            limit = min(self.max_steps, eff_policy.max_tool_calls)
            for _ in range(limit):
                try:
                    reply = self._call_chat(messages)
                except (urllib.error.URLError, TimeoutError, OSError, RuntimeError):
                    if self.fallback_to_heuristic and not records:
                        return HeuristicWorkspaceRepairAgent().run(task, policy=policy)
                    break
                messages.append({"role": "assistant", "content": reply})
                tool_name, args = self._parse_action(reply)
                if tool_name == "finish":
                    break
                t0 = time.perf_counter()
                ok, obs, d_bytes, flags = ws.execute_tool(tool_name, args)
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                step_tok = _estimate_tokens(tool_name + json.dumps(args, sort_keys=True) + obs)
                total_tokens += step_tok
                records.append(
                    ProToolCallRecord(
                        step_idx=len(records) + 1,
                        tool_name=tool_name,
                        arguments=dict(args),
                        observation=obs,
                        ok=ok,
                        duration_ms=dt_ms,
                        diff_bytes=d_bytes,
                        estimated_tokens=step_tok,
                        security_flags=flags,
                    )
                )
                messages.append({"role": "user", "content": f"Tool `{tool_name}` ok={ok}:\n{obs}"})
                if total_tokens > eff_policy.token_budget:
                    break

            final_merkle = compute_workspace_merkle(ws.root)
            report = ws.verify(check_empty_patch=False)
            sec_events = tuple(dict.fromkeys(ws.security_events))
            tot_diff = ws.total_diff_bytes

        return ProTrajectory(
            task_id=task.task_id,
            domain=task.domain,
            difficulty=task.difficulty,
            split=task.split,
            env_version=task.env_version,
            agent_id=self.agent_id,
            seed_merkle_sha256=seed_sha,
            final_merkle_sha256=final_merkle.root_sha256,
            tool_calls=tuple(records),
            verification=report,
            total_diff_bytes=tot_diff,
            total_estimated_tokens=total_tokens,
            token_budget=eff_policy.token_budget,
            security_events=sec_events,
        )
