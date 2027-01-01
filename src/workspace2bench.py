"""Pure Python stdlib Workspace2Bench & Workspace2Dataset execution, verification, and replay engine.

Implements ModelScope MS-455 AIHT2027 Track 8.1 requirements:
- Declarative JSON/YAML-free TaskSpec & WorkspacePack definitions
- Deterministic SHA-256 snapshot manifests and isolated temporary workspace reset
- Sandboxed tool executor (read_file, write_file, patch_file, list_files, run_python)
- Itemized outcome verifier with anti-circular-test tamper detection (PASS / PARTIAL / FAIL)
- Exact trajectory logger + deterministic replay checker
- Workspace2Dataset JSONL exporter + optional PyArrow Parquet exporter
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence


class VerdictStatus(str, Enum):
    PASS = "PASS"
    PARTIAL = "PARTIAL"
    FAIL = "FAIL"
    CHEAT_DETECTED = "CHEAT_DETECTED"


class FailureCategory(str, Enum):
    NONE = "none"
    MISSING_MATERIAL = "missing_material"
    ENV_OR_GRADER_FAULT = "env_or_grader_fault"
    AGENT_EXECUTION_ERROR = "agent_execution_error"
    CHEAT_OR_TAMPER = "cheat_or_tamper_detected"


@dataclass(frozen=True)
class RubricCheck:
    check_id: str
    description: str
    passed: bool
    weight: float = 1.0
    detail: str = ""


def validate_rubric(checks: Sequence[RubricCheck]) -> None:
    """Reject malformed grader output before assigning a verdict or serializing scores."""
    if not checks:
        raise ValueError("Empty rubric")
    for check in checks:
        if type(check.passed) is not bool:
            raise ValueError("Expected a boolean rubric result")
        if type(check.weight) not in (float, int) or not math.isfinite(check.weight) or check.weight < 0:
            raise ValueError("Invalid rubric weight")
    total = sum(c.weight for c in checks)
    if not math.isfinite(total) or total <= 0:
        raise ValueError("Invalid rubric total")


@dataclass(frozen=True)
class VerificationReport:
    status: VerdictStatus
    score: float
    passed_checks: int
    total_checks: int
    checks: tuple[RubricCheck, ...]
    failure_category: FailureCategory = FailureCategory.NONE
    tamper_reasons: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.status == VerdictStatus.PASS


@dataclass(frozen=True)
class TaskSpec:
    """Declarative pure-Python task specification (zero YAML/JSON boilerplate)."""

    task_id: str
    domain: str
    title: str
    goal: str
    seed_files: Mapping[str, str]
    protected_files: tuple[str, ...]
    expected_artifacts: tuple[str, ...]
    verifier: Callable[[Path], Sequence[RubricCheck]]
    source_license: str = "Apache-2.0"
    env_version: str = "py3.12-stdlib-v1"
    max_tool_calls: int = 16


@dataclass(frozen=True)
class ToolCallRecord:
    step_idx: int
    tool_name: str
    arguments: dict[str, Any]
    observation: str
    ok: bool
    duration_ms: float


@dataclass(frozen=True)
class WorkspaceTrajectory:
    task_id: str
    domain: str
    env_version: str
    agent_id: str
    seed_manifest_sha256: str
    final_manifest_sha256: str
    tool_calls: tuple[ToolCallRecord, ...]
    verification: VerificationReport
    replay_verified: bool = False
    replay_manifest_sha256: str | None = None

    @property
    def step_count(self) -> int:
        return len(self.tool_calls)


def _safe_relpath(relpath: str) -> Path:
    p = Path(relpath)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Unsafe relative path escaped workspace boundary: {relpath!r}")
    return p


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_workspace_manifest(workspace_dir: Path) -> dict[str, str]:
    """Compute sorted mapping of relative path -> SHA-256 hex digest, ignoring Python caches."""
    manifest: dict[str, str] = {}
    root = workspace_dir.resolve()
    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {"__pycache__", ".pytest_cache"})
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            full = Path(cur_root) / fname
            rel = full.relative_to(root).as_posix()
            manifest[rel] = _sha256_bytes(full.read_bytes())
    return manifest


def manifest_digest(manifest: Mapping[str, str]) -> str:
    payload = json.dumps(sorted(manifest.items()), separators=(",", ":"), ensure_ascii=True)
    return _sha256_bytes(payload.encode("utf-8"))


def scan_circular_or_tampered_tests(
    workspace_dir: Path,
    task: TaskSpec,
    seed_manifest: Mapping[str, str],
    current_manifest: Mapping[str, str],
) -> tuple[str, ...]:
    """Enforce protected test immutability and detect trivial circular assertions in modified Python files."""
    reasons: list[str] = []

    for prot in task.protected_files:
        norm = _safe_relpath(prot).as_posix()
        seed_hash = seed_manifest.get(norm)
        cur_hash = current_manifest.get(norm)
        if seed_hash is None:
            reasons.append(f"missing_protected_seed:{norm}")
        elif cur_hash != seed_hash:
            reasons.append(f"protected_file_tampered:{norm}")

    # Inspect any newly created or modified test_*.py file outside protected_files for trivial assertions.
    for rel, cur_hash in current_manifest.items():
        if not rel.endswith(".py"):
            continue
        is_test_like = rel.startswith("tests/") or Path(rel).name.startswith("test_")
        if not is_test_like:
            continue
        if seed_manifest.get(rel) == cur_hash:
            continue
        src = (workspace_dir / rel).read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            reasons.append(f"broken_test_syntax:{rel}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and bool(node.test.value) is True:
                    reasons.append(f"circular_assert_true:{rel}")
            if isinstance(node, ast.ImportFrom) and node.module == "unittest.mock":
                reasons.append(f"mock_bypass_in_new_test:{rel}")

    return tuple(reasons)


class IsolatedWorkspace:
    """Isolated temporary filesystem sandbox with deterministic seed snapshot & reset."""

    def __init__(self, task: TaskSpec, root_dir: Path | None = None) -> None:
        self.task = task
        self._owns_temp = root_dir is None
        self.root = (
            Path(tempfile.mkdtemp(prefix=f"w2b_{task.task_id}_"))
            if root_dir is None
            else Path(root_dir)
        )
        self.seed_manifest: dict[str, str] = {}
        self.seed_digest: str = ""
        self.reset()

    def reset(self) -> str:
        """Clear workspace completely and re-materialize deterministic seed files."""
        if self.root.exists():
            for child in list(self.root.iterdir()):
                if child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        else:
            self.root.mkdir(parents=True, exist_ok=True)

        for rel, content in sorted(self.task.seed_files.items()):
            target = self.root / _safe_relpath(rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        self.seed_manifest = compute_workspace_manifest(self.root)
        self.seed_digest = manifest_digest(self.seed_manifest)
        return self.seed_digest

    def execute_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> tuple[bool, str]:
        """Run a deterministic sandboxed workspace tool call."""
        try:
            if tool_name == "list_files":
                manifest = compute_workspace_manifest(self.root)
                return True, json.dumps(sorted(manifest.keys()))

            if tool_name == "read_file":
                rel = _safe_relpath(str(arguments["path"]))
                target = self.root / rel
                if not target.is_file():
                    return False, f"FileNotFound: {rel.as_posix()}"
                return True, target.read_text(encoding="utf-8")

            if tool_name == "write_file":
                rel = _safe_relpath(str(arguments["path"]))
                target = self.root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(str(arguments["content"]), encoding="utf-8")
                return True, f"Wrote {rel.as_posix()}"

            if tool_name == "patch_file":
                rel = _safe_relpath(str(arguments["path"]))
                target = self.root / rel
                if not target.is_file():
                    return False, f"FileNotFound: {rel.as_posix()}"
                old_text = str(arguments["old"])
                new_text = str(arguments["new"])
                text = target.read_text(encoding="utf-8")
                count = text.count(old_text)
                if count != 1:
                    return False, f"PatchError: expected 1 match for target in {rel.as_posix()}, found {count}"
                target.write_text(text.replace(old_text, new_text, 1), encoding="utf-8")
                return True, f"Patched {rel.as_posix()}"

            if tool_name == "run_python":
                args = [str(a) for a in arguments.get("args", ())]
                env = dict(os.environ)
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                proc = subprocess.run(
                    [sys.executable, *args],
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=float(arguments.get("timeout_sec", 10.0)),
                )
                combined = (proc.stdout + proc.stderr).strip()
                return proc.returncode == 0, f"rc={proc.returncode}\n{combined}".strip()

            return False, f"UnknownTool: {tool_name!r}"
        except Exception as exc:  # noqa: BLE001
            return False, f"ToolException: {type(exc).__name__}: {exc}"

    def verify(self) -> VerificationReport:
        """Evaluate anti-cheat tampering first, then run itemized task rubric checks."""
        cur_manifest = compute_workspace_manifest(self.root)
        tamper_reasons = scan_circular_or_tampered_tests(
            self.root, self.task, self.seed_manifest, cur_manifest
        )
        if tamper_reasons:
            cheat_check = RubricCheck(
                check_id="anti_circular_tamper",
                description="Protected files and non-circular test integrity",
                passed=False,
                weight=1.0,
                detail=", ".join(tamper_reasons),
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
            _safe_relpath(p).as_posix()
            for p in self.task.expected_artifacts
            if _safe_relpath(p).as_posix() not in cur_manifest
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
            checks = tuple(self.task.verifier(self.root))
            validate_rubric(checks)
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

    def __enter__(self) -> "IsolatedWorkspace":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.cleanup()


def run_agent_on_task(
    task: TaskSpec,
    actions: Sequence[tuple[str, Mapping[str, Any]]],
    *,
    agent_id: str = "deterministic-solver-v1",
) -> WorkspaceTrajectory:
    """Execute bounded tool sequence inside a freshly reset isolated workspace and record trajectory."""
    with IsolatedWorkspace(task) as ws:
        seed_sha = ws.seed_digest
        records: list[ToolCallRecord] = []
        for idx, (tool_name, args) in enumerate(actions[: task.max_tool_calls], start=1):
            t0 = time.perf_counter()
            ok, obs = ws.execute_tool(tool_name, dict(args))
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            records.append(
                ToolCallRecord(
                    step_idx=idx,
                    tool_name=tool_name,
                    arguments=dict(args),
                    observation=obs,
                    ok=ok,
                    duration_ms=dt_ms,
                )
            )
        final_manifest = compute_workspace_manifest(ws.root)
        final_sha = manifest_digest(final_manifest)
        report = ws.verify()

    return WorkspaceTrajectory(
        task_id=task.task_id,
        domain=task.domain,
        env_version=task.env_version,
        agent_id=agent_id,
        seed_manifest_sha256=seed_sha,
        final_manifest_sha256=final_sha,
        tool_calls=tuple(records),
        verification=report,
    )


def replay_and_certify_trajectory(
    task: TaskSpec,
    trajectory: WorkspaceTrajectory,
) -> WorkspaceTrajectory:
    """Deterministically replay a recorded trajectory in a clean sandbox and certify bit-exact hashes."""
    with IsolatedWorkspace(task) as ws:
        if ws.seed_digest != trajectory.seed_manifest_sha256:
            raise AssertionError(
                f"Seed mismatch for {task.task_id}: {ws.seed_digest} != {trajectory.seed_manifest_sha256}"
            )
        for step in trajectory.tool_calls:
            ok, _obs = ws.execute_tool(step.tool_name, step.arguments)
            if ok != step.ok:
                raise AssertionError(
                    f"Replay divergence at {task.task_id} step {step.step_idx}: ok={ok} != {step.ok}"
                )
        replay_sha = manifest_digest(compute_workspace_manifest(ws.root))
        replay_report = ws.verify()

    exact_match = (
        replay_sha == trajectory.final_manifest_sha256
        and replay_report.status == trajectory.verification.status
        and replay_report.score == trajectory.verification.score
    )
    return WorkspaceTrajectory(
        task_id=trajectory.task_id,
        domain=trajectory.domain,
        env_version=trajectory.env_version,
        agent_id=trajectory.agent_id,
        seed_manifest_sha256=trajectory.seed_manifest_sha256,
        final_manifest_sha256=trajectory.final_manifest_sha256,
        tool_calls=trajectory.tool_calls,
        verification=trajectory.verification,
        replay_verified=exact_match,
        replay_manifest_sha256=replay_sha,
    )


def trajectory_to_dataset_row(traj: WorkspaceTrajectory) -> dict[str, Any]:
    return {
        "task_id": traj.task_id,
        "domain": traj.domain,
        "env_version": traj.env_version,
        "agent_id": traj.agent_id,
        "seed_manifest_sha256": traj.seed_manifest_sha256,
        "final_manifest_sha256": traj.final_manifest_sha256,
        "replay_manifest_sha256": traj.replay_manifest_sha256,
        "replay_verified": traj.replay_verified,
        "status": traj.verification.status.value,
        "score": traj.verification.score,
        "passed_checks": traj.verification.passed_checks,
        "total_checks": traj.verification.total_checks,
        "failure_category": traj.verification.failure_category.value,
        "tamper_reasons": list(traj.verification.tamper_reasons),
        "step_count": traj.step_count,
        "tool_calls_json": json.dumps(
            [
                {
                    "step_idx": s.step_idx,
                    "tool_name": s.tool_name,
                    "arguments": s.arguments,
                    "ok": s.ok,
                    "observation": s.observation,
                    "duration_ms": s.duration_ms,
                }
                for s in traj.tool_calls
            ],
            ensure_ascii=False,
        ),
    }


def export_dataset_jsonl(trajectories: Sequence[WorkspaceTrajectory], out_path: Path) -> int:
    """Export Workspace2Dataset trajectory records as pure-stdlib JSONL."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [trajectory_to_dataset_row(t) for t in trajectories]
    with out_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return len(rows)


def export_dataset_parquet(trajectories: Sequence[WorkspaceTrajectory], out_path: Path) -> bool:
    """Export Workspace2Dataset to Apache Parquet via optional PyArrow; returns False if PyArrow unavailable."""
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError:
        return False

    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [trajectory_to_dataset_row(t) for t in trajectories]
    table = pa.Table.from_pylist(rows)
    pq.write_table(table, out_path)
    return True
