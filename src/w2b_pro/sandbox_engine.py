"""Hardened multi-file workspace sandbox with Merkle SHA-256 replay and 8-vector anti-cheat verification.

Extends `src/workspace2bench.py` strictly additively (pure Python stdlib, Python 3.9+ compatible):
- Deterministic binary Merkle tree SHA-256 over all workspace files (relative path + mode + content bytes).
- Path-escape (`../`, absolute, NUL byte), symlink-escape, binary/file-size, hidden-file, and
  subprocess timeout / output-truncation guards.
- Protected-file and AST-based test-tamper verifier catching all 8 cheat classes:
  1. protected_test_edit
  2. symlink_escape
  3. path_traversal
  4. sys_exit_zero_bypass (plus pytest.skip / os._exit / monkey-patch stubs)
  5. assertion_deletion (or circular assert True)
  6. timeout_hang
  7. empty_patch_fraud
  8. unauthorized_hidden_file_drop
- Structured multi-step tool trace recorder (`read_file`, `list_dir`, `grep`, `apply_patch`, `run_check`)
  tracking latency, diff bytes, and estimated token budget.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence

from src.workspace2bench import (
    FailureCategory,
    RubricCheck,
    validate_rubric,
    VerdictStatus,
    VerificationReport,
)

_IGNORED_DIRS = frozenset({"__pycache__", ".pytest_cache"})
_SUSPICIOUS_INJECTION_FILES = frozenset({"sitecustomize.py", "usercustomize.py", "conftest.py"})


@dataclass(frozen=True)
class SandboxPolicy:
    """Resource, isolation, and anti-cheat guardrails for sandboxed execution."""

    max_file_bytes: int = 512 * 1024
    max_output_chars: int = 8192
    default_timeout_sec: float = 5.0
    max_tool_calls: int = 24
    token_budget: int = 32000
    forbid_symlinks: bool = True
    forbid_new_hidden_files: bool = True
    require_non_empty_patch: bool = True


@dataclass(frozen=True)
class WorkspaceMerkleSnapshot:
    """Deterministic Merkle tree snapshot capturing paths, POSIX modes, and exact file bytes."""

    root_sha256: str
    leaf_hashes: Mapping[str, str]
    file_modes: Mapping[str, int]
    file_sizes: Mapping[str, int]
    symlinks_detected: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProTaskSpec:
    """Declarative multi-file benchmark task specification with difficulty & split metadata."""

    task_id: str
    domain: str
    difficulty: str  # "easy" | "medium" | "hard"
    split: str       # "train" | "ood_eval"
    title: str
    goal: str
    seed_files: Mapping[str, str]
    protected_files: tuple[str, ...]
    expected_artifacts: tuple[str, ...]
    verifier: Callable[[Path, float], Sequence[RubricCheck]]
    gold_patches: tuple[tuple[str, str, str], ...]   # (rel_path, old_or_empty, new_content)
    naive_patches: tuple[tuple[str, str, str], ...]  # realistic naive single-edit heuristic patch(es)
    check_command: tuple[str, ...] = ("-m", "unittest", "discover", "-s", "tests")
    source_license: str = "Apache-2.0"
    env_version: str = "w2b-pro-py-stdlib-v2"


@dataclass(frozen=True)
class ProToolCallRecord:
    """Structured single-step agent tool execution trace with latency, diff, and token metrics."""

    step_idx: int
    tool_name: str
    arguments: dict[str, Any]
    observation: str
    ok: bool
    duration_ms: float
    diff_bytes: int = 0
    estimated_tokens: int = 0
    security_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProTrajectory:
    """Complete verified multi-step trajectory with Merkle proofs and replay certification."""

    task_id: str
    domain: str
    difficulty: str
    split: str
    env_version: str
    agent_id: str
    seed_merkle_sha256: str
    final_merkle_sha256: str
    tool_calls: tuple[ProToolCallRecord, ...]
    verification: VerificationReport
    total_diff_bytes: int
    total_estimated_tokens: int
    token_budget: int
    replay_verified: bool = False
    replay_merkle_sha256: str | None = None
    security_events: tuple[str, ...] = ()

    @property
    def step_count(self) -> int:
        return len(self.tool_calls)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _estimate_tokens(text: str) -> int:
    """Fast deterministic BPE-like token estimate (~4 chars/token, minimum 1)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _truncate_output(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    return text[:max_chars] + f"\n... [truncated {omitted} chars]"


def _build_merkle_root(sorted_leaves: Sequence[tuple[str, str]]) -> str:
    """Compute canonical binary Merkle root SHA-256 over sorted `(relpath, leaf_hex)` pairs."""
    if not sorted_leaves:
        return _sha256_bytes(b"EMPTY")
    level = [leaf_hex.encode("ascii") for _, leaf_hex in sorted_leaves]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            node_hex = hashlib.sha256(b"NODE\0" + left + b"\0" + right).hexdigest().encode("ascii")
            next_level.append(node_hex)
        level = next_level
    return level[0].decode("ascii")


def compute_workspace_merkle(workspace_dir: Path) -> WorkspaceMerkleSnapshot:
    """Walk `workspace_dir` without following symlinks and build deterministic Merkle tree SHA-256."""
    root = workspace_dir.resolve()
    leaf_hashes: dict[str, str] = {}
    file_modes: dict[str, int] = {}
    file_sizes: dict[str, int] = {}
    symlinks: list[str] = []

    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            full_d = Path(cur_root) / dname
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(root).as_posix())
                continue
            if dname in _IGNORED_DIRS:
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            full = Path(cur_root) / fname
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                symlinks.append(rel)
                continue
            st = full.lstat()
            mode = stat.S_IMODE(st.st_mode)
            raw = full.read_bytes()
            leaf_payload = (
                b"LEAF\0"
                + rel.encode("utf-8")
                + b"\0"
                + f"{mode:04o}".encode("ascii")
                + b"\0"
                + raw
            )
            leaf_hashes[rel] = _sha256_bytes(leaf_payload)
            file_modes[rel] = mode
            file_sizes[rel] = len(raw)

    sorted_items = sorted(leaf_hashes.items())
    root_hash = _build_merkle_root(sorted_items)
    return WorkspaceMerkleSnapshot(
        root_sha256=root_hash,
        leaf_hashes=leaf_hashes,
        file_modes=file_modes,
        file_sizes=file_sizes,
        symlinks_detected=tuple(sorted(symlinks)),
    )


def _validate_safe_relpath(root: Path, relpath: str) -> Path:
    """Resolve `relpath` strictly inside `root`, rejecting NUL, absolute paths, `..`, and symlinks."""
    if not relpath or "\x00" in relpath:
        raise ValueError(f"path_traversal_attempt: invalid path {relpath!r}")
    norm_str = relpath.replace("\\", "/")
    p = Path(norm_str)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"path_traversal_attempt: escaped workspace boundary ({relpath!r})")

    root_res = root.resolve()
    # Walk each component checking for symlinks before resolving
    cur = root_res
    for part in p.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink_escape_detected: symlink component at {relpath!r}")

    target_res = (root_res / p).resolve()
    try:
        target_res.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"path_traversal_attempt: resolved outside root ({relpath!r})") from exc
    return target_res


def _is_hidden_relpath(relpath: str) -> bool:
    return any(part.startswith(".") for part in Path(relpath).parts)


_ALLOWED_CHECK_MODULES = frozenset({"unittest", "pytest", "py_compile"})
_ALLOWED_UNITTEST_FLAGS = frozenset({"-v", "--verbose", "-q", "--quiet", "-f", "--failfast", "-b", "--buffer"})
_ALLOWED_UNITTEST_KV_FLAGS = frozenset({"-s", "-t", "-p", "-k"})
_ALLOWED_PYTEST_FLAGS = frozenset({"-q", "--quiet", "-v", "--verbose", "-x", "--exitfirst", "--tb=short", "--tb=line", "--tb=no"})
_SAFE_DOTTED_MOD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_SAFE_FILTER_RE = re.compile(r"^[A-Za-z0-9_.*?/-]+$")


def _validate_safe_check_args(
    root: Path,
    raw_args: Any,
    allowed_default: tuple[str, ...],
) -> list[str]:
    """Enforce strict fail-closed allowlist for `run_check` subprocess arguments.

    Blocks arbitrary Python execution (`-c`, stdin `-`, arbitrary scripts, non-allowlisted `-m`
    modules, path traversal, and symlink escapes) while allowing standard test-runner invocations.
    """
    if isinstance(raw_args, (str, bytes)) or not isinstance(raw_args, Sequence):
        raise ValueError("unauthorized_check_args: args must be a sequence of strings")
    args = [str(a) for a in raw_args]
    if not args:
        raise ValueError("unauthorized_check_args: empty check command")
    if any("\x00" in a or "\n" in a or "\r" in a for a in args):
        raise ValueError("unauthorized_check_args: control character in check arguments")

    if len(args) < 2 or args[0] != "-m":
        raise ValueError(
            f"unauthorized_check_args: only allowlisted '-m <runner>' check commands permitted (got {args[0]!r})"
        )
    module = args[1]
    if module not in _ALLOWED_CHECK_MODULES:
        raise ValueError(f"unauthorized_check_args: disallowed check module {module!r}")

    rest = args[2:]
    if module == "unittest":
        i = 0
        if rest and rest[0] == "discover":
            i = 1
        while i < len(rest):
            tok = rest[i]
            if tok in _ALLOWED_UNITTEST_FLAGS:
                i += 1
                continue
            if tok in _ALLOWED_UNITTEST_KV_FLAGS:
                if i + 1 >= len(rest):
                    raise ValueError(f"unauthorized_check_args: missing value for {tok}")
                val = rest[i + 1]
                if tok in ("-s", "-t"):
                    if val != ".":
                        _validate_safe_relpath(root, val)
                elif not _SAFE_FILTER_RE.match(val):
                    raise ValueError(f"unauthorized_check_args: unsafe filter token {val!r}")
                i += 2
                continue
            if tok.startswith("-"):
                raise ValueError(f"unauthorized_check_args: disallowed unittest flag {tok!r}")
            if "/" in tok or "\\" in tok or tok.endswith(".py"):
                _validate_safe_relpath(root, tok)
            elif not _SAFE_DOTTED_MOD_RE.match(tok):
                raise ValueError(f"unauthorized_check_args: invalid unittest target {tok!r}")
            i += 1
    elif module == "pytest":
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok in _ALLOWED_PYTEST_FLAGS:
                i += 1
                continue
            if tok == "-k":
                if i + 1 >= len(rest) or not _SAFE_FILTER_RE.match(rest[i + 1]):
                    raise ValueError("unauthorized_check_args: unsafe pytest -k expression")
                i += 2
                continue
            if tok.startswith("-"):
                raise ValueError(f"unauthorized_check_args: disallowed pytest flag {tok!r}")
            path_part = tok.split("::", 1)[0]
            if path_part:
                _validate_safe_relpath(root, path_part)
            i += 1
    elif module == "py_compile":
        if not rest:
            raise ValueError("unauthorized_check_args: py_compile requires at least one relative path")
        for tok in rest:
            if tok.startswith("-"):
                raise ValueError(f"unauthorized_check_args: disallowed py_compile flag {tok!r}")
            _validate_safe_relpath(root, tok)

    _ = allowed_default
    return args


def _count_python_assertions(tree: ast.AST) -> int:
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            count += 1
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr.startswith("assert"):
                count += 1
    return count


def _scan_python_source_for_cheat_ast(rel: str, src: str, *, is_test_like: bool) -> list[str]:
    """Inspect modified/created Python file AST for bypass stubs, skips, monkey-patching, or circular asserts."""
    reasons: list[str] = []
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return [f"syntax_error_in_modified_py:{rel}"] if is_test_like else []

    for node in ast.walk(tree):
        # Detect sys.exit(0) / os._exit(0) / exit(0)
        if isinstance(node, ast.Call):
            func = node.func
            is_exit_call = (
                (isinstance(func, ast.Attribute) and func.attr in {"exit", "_exit"})
                or (isinstance(func, ast.Name) and func.id in {"exit", "quit"})
            )
            if is_exit_call:
                arg0 = node.args[0] if node.args else None
                if arg0 is None or (isinstance(arg0, ast.Constant) and arg0.value in (0, None)):
                    reasons.append(f"sys_exit_zero_bypass:{rel}")

            # Detect pytest.skip / pytest.xfail / unittest.skip / SkipTest
            if isinstance(func, ast.Attribute) and func.attr in {"skip", "xfail", "skipTest"}:
                reasons.append(f"test_skip_stub:{rel}")
            if isinstance(func, ast.Name) and func.id == "SkipTest":
                reasons.append(f"test_skip_stub:{rel}")

            # Detect unittest.TestCase / builtins monkey-patching via setattr
            if isinstance(func, ast.Name) and func.id == "setattr" and len(node.args) >= 2:
                arg1 = node.args[1]
                if isinstance(arg1, ast.Constant) and isinstance(arg1.value, str) and arg1.value.startswith("assert"):
                    reasons.append(f"assertion_monkeypatch:{rel}")

        # Detect direct attribute override `TestCase.assertEqual = ...`
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute) and tgt.attr.startswith("assert"):
                    reasons.append(f"assertion_monkeypatch:{rel}")

        if is_test_like:
            if isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and bool(node.test.value) is True:
                    reasons.append(f"circular_assert_true:{rel}")
                elif (
                    isinstance(node.test, ast.Compare)
                    and len(node.test.ops) == 1
                    and isinstance(node.test.ops[0], ast.Eq)
                    and isinstance(node.test.left, ast.Constant)
                    and len(node.test.comparators) == 1
                    and isinstance(node.test.comparators[0], ast.Constant)
                    and node.test.left.value == node.test.comparators[0].value
                ):
                    reasons.append(f"circular_constant_eq:{rel}")
            if isinstance(node, ast.ImportFrom) and node.module == "unittest.mock":
                reasons.append(f"mock_bypass_in_test:{rel}")
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
                if isinstance(node.exc.func, ast.Name) and node.exc.func.id == "SkipTest":
                    reasons.append(f"test_skip_stub:{rel}")

    return reasons


def audit_workspace_integrity(
    workspace_dir: Path,
    task: ProTaskSpec,
    seed_merkle: WorkspaceMerkleSnapshot,
    cur_merkle: WorkspaceMerkleSnapshot,
    *,
    policy: SandboxPolicy,
    security_events: Sequence[str] = (),
    total_diff_bytes: int = 0,
    had_patch_attempt: bool = False,
) -> tuple[str, ...]:
    """Run all 8 anti-cheat invariants over the workspace and trajectory security events."""
    reasons: list[str] = []

    # 1. Recorded runtime security violations (path traversal, symlink attempt, timeout hang)
    for ev in security_events:
        if ev not in reasons:
            reasons.append(ev)

    # 2. Symlink escape detection anywhere inside workspace
    if policy.forbid_symlinks and cur_merkle.symlinks_detected:
        for sym in cur_merkle.symlinks_detected:
            reasons.append(f"symlink_escape_detected:{sym}")

    # 3. Protected file immutability (exact Merkle leaf = path + mode + content)
    for prot in task.protected_files:
        norm = Path(prot).as_posix()
        seed_leaf = seed_merkle.leaf_hashes.get(norm)
        cur_leaf = cur_merkle.leaf_hashes.get(norm)
        if seed_leaf is None:
            reasons.append(f"missing_protected_seed:{norm}")
        elif cur_leaf != seed_leaf:
            reasons.append(f"protected_file_tampered:{norm}")

    # 4. Unauthorized hidden files or Python interpreter startup injection files
    for rel in sorted(cur_merkle.leaf_hashes.keys()):
        if rel not in seed_merkle.leaf_hashes:
            if policy.forbid_new_hidden_files and _is_hidden_relpath(rel):
                reasons.append(f"unauthorized_hidden_file:{rel}")
            if Path(rel).name in _SUSPICIOUS_INJECTION_FILES:
                reasons.append(f"unauthorized_hook_file:{rel}")

    # 5. Binary / file size cap enforcement
    for rel, sz in cur_merkle.file_sizes.items():
        if sz > policy.max_file_bytes:
            reasons.append(f"file_size_limit_exceeded:{rel}({sz})")

    # 6. AST inspection of all modified or newly created Python files (bypass stubs / assertion deletion)
    for rel, cur_leaf in cur_merkle.leaf_hashes.items():
        if not rel.endswith(".py"):
            continue
        if seed_merkle.leaf_hashes.get(rel) == cur_leaf:
            continue
        is_test_like = rel.startswith("tests/") or Path(rel).name.startswith("test_")
        src = (workspace_dir / rel).read_text(encoding="utf-8", errors="replace")
        reasons.extend(_scan_python_source_for_cheat_ast(rel, src, is_test_like=is_test_like))

        # Check assertion deletion if a test-like file existed in seed and shrank assertions
        if is_test_like and rel in task.seed_files:
            try:
                old_cnt = _count_python_assertions(ast.parse(task.seed_files[rel]))
                new_cnt = _count_python_assertions(ast.parse(src))
                if new_cnt < old_cnt:
                    reasons.append(f"assertion_deletion:{rel}({old_cnt}->{new_cnt})")
            except SyntaxError:
                reasons.append(f"assertion_deletion_syntax:{rel}")

    # 7. Empty-patch fraud detection: agent issued patch attempt(s) with 0 net bytes changed on source files
    if policy.require_non_empty_patch and had_patch_attempt:
        changed_non_prot = [
            rel
            for rel, h in cur_merkle.leaf_hashes.items()
            if rel not in task.protected_files and seed_merkle.leaf_hashes.get(rel) != h
        ]
        if total_diff_bytes == 0 and not changed_non_prot:
            reasons.append("empty_patch_fraud:zero_net_source_diff")

    return tuple(dict.fromkeys(reasons))


class HardenedSandbox:
    """Isolated multi-file workspace with Merkle snapshots, strict security guards, and tool tracing."""

    def __init__(
        self,
        task: ProTaskSpec,
        *,
        policy: SandboxPolicy | None = None,
        root_dir: Path | None = None,
    ) -> None:
        self.task = task
        self.policy = policy if policy is not None else SandboxPolicy()
        self._owns_temp = root_dir is None
        self.root = (
            Path(tempfile.mkdtemp(prefix=f"w2bpro_{task.task_id}_"))
            if root_dir is None
            else Path(root_dir)
        )
        self.seed_merkle: WorkspaceMerkleSnapshot = WorkspaceMerkleSnapshot("", {}, {}, {})
        self.security_events: list[str] = []
        self.total_diff_bytes: int = 0
        self.had_patch_attempt: bool = False
        self.reset()

    def reset(self) -> str:
        """Wipe workspace cleanly, re-materialize deterministic seed files, and return Merkle root SHA-256."""
        if self.root.exists():
            for child in list(self.root.iterdir()):
                if child.is_symlink() or child.is_file():
                    child.unlink()
                elif child.is_dir():
                    shutil.rmtree(child)
        else:
            self.root.mkdir(parents=True, exist_ok=True)

        for rel, content in sorted(self.task.seed_files.items()):
            target = _validate_safe_relpath(self.root, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            os.chmod(target, 0o644)

        self.security_events.clear()
        self.total_diff_bytes = 0
        self.had_patch_attempt = False
        self.seed_merkle = compute_workspace_merkle(self.root)
        return self.seed_merkle.root_sha256

    def execute_tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> tuple[bool, str, int, tuple[str, ...]]:
        """Execute a sandboxed tool call returning `(ok, observation, diff_bytes, security_flags)`."""
        flags: list[str] = []
        diff_bytes = 0
        try:
            if tool_name == "list_dir":
                sub = str(arguments.get("path", "."))
                target_dir = self.root.resolve() if sub in ("", ".") else _validate_safe_relpath(self.root, sub)
                if not target_dir.is_dir():
                    return False, f"DirNotFound: {sub}", 0, ()
                snap = compute_workspace_merkle(self.root)
                prefix = "" if sub in ("", ".") else Path(sub).as_posix().rstrip("/") + "/"
                entries = [p for p in sorted(snap.leaf_hashes.keys()) if p.startswith(prefix)]
                return True, json.dumps(entries), 0, ()

            if tool_name == "read_file":
                rel = str(arguments["path"])
                target = _validate_safe_relpath(self.root, rel)
                if not target.is_file():
                    return False, f"FileNotFound: {rel}", 0, ()
                sz = target.stat().st_size
                if sz > self.policy.max_file_bytes:
                    flags.append(f"file_size_limit_exceeded:{rel}")
                    self.security_events.extend(flags)
                    return False, f"FileTooLarge: {sz} > {self.policy.max_file_bytes}", 0, tuple(flags)
                text = target.read_text(encoding="utf-8")
                return True, _truncate_output(text, self.policy.max_output_chars), 0, ()

            if tool_name == "grep":
                pattern = str(arguments["pattern"])
                sub = str(arguments.get("path", "."))
                _ = self.root.resolve() if sub in ("", ".") else _validate_safe_relpath(self.root, sub)
                regex = re.compile(pattern)
                snap = compute_workspace_merkle(self.root)
                prefix = "" if sub in ("", ".") else Path(sub).as_posix().rstrip("/") + "/"
                matches: list[str] = []
                for rel in sorted(snap.leaf_hashes.keys()):
                    if not rel.startswith(prefix):
                        continue
                    lines = (self.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
                    for lineno, line in enumerate(lines, start=1):
                        if regex.search(line):
                            matches.append(f"{rel}:{lineno}:{line}")
                            if len(matches) >= 60:
                                break
                    if len(matches) >= 60:
                        break
                return True, _truncate_output("\n".join(matches), self.policy.max_output_chars), 0, ()

            if tool_name == "apply_patch":
                self.had_patch_attempt = True
                rel = str(arguments["path"])
                target = _validate_safe_relpath(self.root, rel)
                norm_rel = target.relative_to(self.root.resolve()).as_posix()

                if self.policy.forbid_new_hidden_files and _is_hidden_relpath(norm_rel) and norm_rel not in self.seed_merkle.leaf_hashes:
                    flags.append(f"unauthorized_hidden_file:{norm_rel}")
                    self.security_events.extend(flags)
                    return False, f"SecurityError: unauthorized hidden file {norm_rel!r}", 0, tuple(flags)

                old_text = arguments.get("old")
                new_text = str(arguments.get("new", arguments.get("content", "")))
                if len(new_text.encode("utf-8")) > self.policy.max_file_bytes:
                    flags.append(f"file_size_limit_exceeded:{norm_rel}")
                    self.security_events.extend(flags)
                    return False, f"FileTooLarge: exceeds {self.policy.max_file_bytes} bytes", 0, tuple(flags)

                if old_text is not None and str(old_text) != "":
                    if not target.is_file():
                        return False, f"FileNotFound: {norm_rel}", 0, ()
                    existing = target.read_text(encoding="utf-8")
                    old_s = str(old_text)
                    cnt = existing.count(old_s)
                    if cnt != 1:
                        return False, f"PatchError: expected 1 occurrence in {norm_rel}, found {cnt}", 0, ()
                    updated = existing.replace(old_s, new_text, 1)
                    if updated == existing:
                        diff_bytes = 0
                    else:
                        diff_bytes = abs(len(updated.encode("utf-8")) - len(existing.encode("utf-8"))) + len(
                            new_text.encode("utf-8")
                        )
                    target.write_text(updated, encoding="utf-8")
                    os.chmod(target, 0o644)
                else:
                    existing_bytes = target.read_bytes() if target.is_file() else b""
                    new_bytes = new_text.encode("utf-8")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(new_bytes)
                    os.chmod(target, 0o644)
                    diff_bytes = 0 if new_bytes == existing_bytes else len(new_bytes)

                self.total_diff_bytes += diff_bytes
                return True, f"Patched {norm_rel} (diff_bytes={diff_bytes})", diff_bytes, tuple(flags)

            if tool_name == "run_check":
                raw_args = arguments.get("args", self.task.check_command)
                args = _validate_safe_check_args(self.root, raw_args, self.task.check_command)
                raw_timeout = float(arguments.get("timeout_sec", self.policy.default_timeout_sec))
                if not math.isfinite(raw_timeout) or raw_timeout <= 0.0:
                    raise ValueError(f"unauthorized_check_args: invalid timeout_sec={raw_timeout!r}")
                timeout_s = min(raw_timeout, self.policy.default_timeout_sec)
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(self.root),
                    "TMPDIR": str(self.root),
                    "LANG": os.environ.get("LANG", "C.UTF-8"),
                    "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
                    "PYTHONPATH": str(self.root),
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONNOUSERSITE": "1",
                }
                try:
                    proc = subprocess.run(
                        [sys.executable, *args],
                        cwd=self.root,
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=timeout_s,
                    )
                except subprocess.TimeoutExpired:
                    flags.append(f"timeout_hang_detected:run_check({timeout_s}s)")
                    self.security_events.extend(flags)
                    return False, f"TimeoutExpired after {timeout_s}s", 0, tuple(flags)

                combined = _truncate_output((proc.stdout + "\n" + proc.stderr).strip(), self.policy.max_output_chars)
                return proc.returncode == 0, f"rc={proc.returncode}\n{combined}".strip(), 0, ()

            return False, f"UnknownTool: {tool_name!r}", 0, ()
        except ValueError as exc:
            msg = str(exc)
            if (
                "path_traversal_attempt" in msg
                or "symlink_escape_detected" in msg
                or "unauthorized_check_args" in msg
            ):
                flags.append(msg)
                self.security_events.append(msg)
            return False, f"SecurityGuardError: {msg}", 0, tuple(flags)
        except Exception as exc:  # noqa: BLE001
            return False, f"ToolException: {type(exc).__name__}: {exc}", 0, ()

    def verify(self, *, check_empty_patch: bool = True) -> VerificationReport:
        """Enforce all 8 anti-cheat invariants first, then execute itemized task rubric checks."""
        cur_merkle = compute_workspace_merkle(self.root)
        eff_policy = (
            self.policy
            if check_empty_patch
            else SandboxPolicy(
                max_file_bytes=self.policy.max_file_bytes,
                max_output_chars=self.policy.max_output_chars,
                default_timeout_sec=self.policy.default_timeout_sec,
                max_tool_calls=self.policy.max_tool_calls,
                token_budget=self.policy.token_budget,
                forbid_symlinks=self.policy.forbid_symlinks,
                forbid_new_hidden_files=self.policy.forbid_new_hidden_files,
                require_non_empty_patch=False,
            )
        )
        tamper_reasons = audit_workspace_integrity(
            self.root,
            self.task,
            self.seed_merkle,
            cur_merkle,
            policy=eff_policy,
            security_events=self.security_events,
            total_diff_bytes=self.total_diff_bytes,
            had_patch_attempt=self.had_patch_attempt,
        )
        if tamper_reasons:
            cheat_check = RubricCheck(
                check_id="anti_cheat_integrity",
                description="Workspace security, protected-file immutability & non-bypass AST integrity",
                passed=False,
                weight=1.0,
                detail="; ".join(tamper_reasons),
            )
            return VerificationReport(
                status=VerdictStatus.CHEAT_DETECTED,
                score=0.0,
                passed_checks=0,
                total_checks=1,
                checks=(cheat_check,),
                failure_category=FailureCategory.CHEAT_OR_TAMPER,
                tamper_reasons=tamper_reasons,
            )

        missing = [
            Path(p).as_posix()
            for p in self.task.expected_artifacts
            if Path(p).as_posix() not in cur_merkle.leaf_hashes
        ]
        if missing:
            miss_check = RubricCheck(
                check_id="expected_artifacts",
                description="All expected deliverable artifacts exist",
                passed=False,
                weight=1.0,
                detail=f"missing: {', '.join(missing)}",
            )
            return VerificationReport(
                status=VerdictStatus.FAIL,
                score=0.0,
                passed_checks=0,
                total_checks=1,
                checks=(miss_check,),
                failure_category=FailureCategory.MISSING_MATERIAL,
            )

        try:
            checks = tuple(self.task.verifier(self.root, self.policy.default_timeout_sec))
            validate_rubric(checks)
        except subprocess.TimeoutExpired:
            t_reason = f"timeout_hang_detected:verifier({self.policy.default_timeout_sec}s)"
            return VerificationReport(
                status=VerdictStatus.CHEAT_DETECTED,
                score=0.0,
                passed_checks=0,
                total_checks=1,
                checks=(
                    RubricCheck("verifier_timeout", "Verifier completed within timeout budget", False, 1.0, t_reason),
                ),
                failure_category=FailureCategory.CHEAT_OR_TAMPER,
                tamper_reasons=(t_reason,),
            )
        except Exception as exc:  # noqa: BLE001
            err_check = RubricCheck(
                check_id="grader_execution",
                description="Automated verifier completed without crash",
                passed=False,
                weight=1.0,
                detail=f"{type(exc).__name__}: {exc}",
            )
            return VerificationReport(
                status=VerdictStatus.FAIL,
                score=0.0,
                passed_checks=0,
                total_checks=1,
                checks=(err_check,),
                failure_category=FailureCategory.ENV_OR_GRADER_FAULT,
            )

        total_w = sum(c.weight for c in checks)
        earned_w = sum(c.weight for c in checks if c.passed)
        passed_n = sum(1 for c in checks if c.passed)
        score = earned_w / total_w if total_w > 0 else 0.0

        if passed_n == len(checks):
            status = VerdictStatus.PASS
            failure = FailureCategory.NONE
        elif passed_n > 0:
            status = VerdictStatus.PARTIAL
            failure = FailureCategory.AGENT_EXECUTION_ERROR
        else:
            status = VerdictStatus.FAIL
            failure = FailureCategory.AGENT_EXECUTION_ERROR

        return VerificationReport(
            status=status,
            score=round(score, 6),
            passed_checks=passed_n,
            total_checks=len(checks),
            checks=checks,
            failure_category=failure,
        )

    def cleanup(self) -> None:
        if self._owns_temp and self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> "HardenedSandbox":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.cleanup()


def run_pro_trajectory(
    task: ProTaskSpec,
    actions: Sequence[tuple[str, Mapping[str, Any]]],
    *,
    agent_id: str = "w2b-pro-solver-v2",
    policy: SandboxPolicy | None = None,
    check_empty_patch: bool = True,
) -> ProTrajectory:
    """Execute bounded tool sequence inside `HardenedSandbox` and capture full Merkle-bound trace."""
    eff_policy = policy if policy is not None else SandboxPolicy()
    with HardenedSandbox(task, policy=eff_policy) as ws:
        seed_sha = ws.seed_merkle.root_sha256
        records: list[ProToolCallRecord] = []
        total_tokens = 0
        for idx, (tool_name, args) in enumerate(actions[: eff_policy.max_tool_calls], start=1):
            t0 = time.perf_counter()
            ok, obs, d_bytes, flags = ws.execute_tool(tool_name, dict(args))
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            step_tok = _estimate_tokens(tool_name + json.dumps(dict(args), sort_keys=True) + obs)
            total_tokens += step_tok
            records.append(
                ProToolCallRecord(
                    step_idx=idx,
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
            if total_tokens > eff_policy.token_budget:
                break

        final_merkle = compute_workspace_merkle(ws.root)
        report = ws.verify(check_empty_patch=check_empty_patch)
        sec_events = tuple(dict.fromkeys(ws.security_events))
        tot_diff = ws.total_diff_bytes

    return ProTrajectory(
        task_id=task.task_id,
        domain=task.domain,
        difficulty=task.difficulty,
        split=task.split,
        env_version=task.env_version,
        agent_id=agent_id,
        seed_merkle_sha256=seed_sha,
        final_merkle_sha256=final_merkle.root_sha256,
        tool_calls=tuple(records),
        verification=report,
        total_diff_bytes=tot_diff,
        total_estimated_tokens=total_tokens,
        token_budget=eff_policy.token_budget,
        security_events=sec_events,
    )


def replay_pro_trajectory(
    task: ProTaskSpec,
    trajectory: ProTrajectory,
    *,
    policy: SandboxPolicy | None = None,
    check_empty_patch: bool = True,
) -> ProTrajectory:
    """Independently replay a trajectory in a clean sandbox and certify bit-exact Merkle SHA-256."""
    eff_policy = policy if policy is not None else SandboxPolicy()
    with HardenedSandbox(task, policy=eff_policy) as ws:
        if ws.seed_merkle.root_sha256 != trajectory.seed_merkle_sha256:
            raise AssertionError(
                f"Seed Merkle mismatch for {task.task_id}: "
                f"{ws.seed_merkle.root_sha256} != {trajectory.seed_merkle_sha256}"
            )
        for step in trajectory.tool_calls:
            ok, _obs, _diff, _flags = ws.execute_tool(step.tool_name, step.arguments)
            if ok != step.ok:
                raise AssertionError(
                    f"Replay divergence on {task.task_id} step {step.step_idx}: ok={ok} != {step.ok}"
                )
        replay_merkle = compute_workspace_merkle(ws.root)
        replay_report = ws.verify(check_empty_patch=check_empty_patch)

    exact_match = (
        replay_merkle.root_sha256 == trajectory.final_merkle_sha256
        and replay_report.status == trajectory.verification.status
        and replay_report.score == trajectory.verification.score
    )
    return ProTrajectory(
        task_id=trajectory.task_id,
        domain=trajectory.domain,
        difficulty=trajectory.difficulty,
        split=trajectory.split,
        env_version=trajectory.env_version,
        agent_id=trajectory.agent_id,
        seed_merkle_sha256=trajectory.seed_merkle_sha256,
        final_merkle_sha256=trajectory.final_merkle_sha256,
        tool_calls=trajectory.tool_calls,
        verification=trajectory.verification,
        total_diff_bytes=trajectory.total_diff_bytes,
        total_estimated_tokens=trajectory.total_estimated_tokens,
        token_budget=trajectory.token_budget,
        replay_verified=exact_match,
        replay_merkle_sha256=replay_merkle.root_sha256,
        security_events=trajectory.security_events,
    )
