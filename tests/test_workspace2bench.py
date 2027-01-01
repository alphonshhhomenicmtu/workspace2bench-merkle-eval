"""Unit, SHA-256 reset idempotency, anti-circular cheat, and replay tests for Track 8.1."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from benchmarks.run_workspace_pack import _task1_py_bugfix, run_benchmark_pack  # noqa: E402
from src.workspace2bench import (  # noqa: E402
    FailureCategory,
    IsolatedWorkspace,
    RubricCheck,
    TaskSpec,
    VerdictStatus,
    export_dataset_jsonl,
    export_dataset_parquet,
    replay_and_certify_trajectory,
    run_agent_on_task,
)


def test_workspace_reset_idempotency_and_path_traversal_guard() -> None:
    """Workspace reset yields bit-identical seed SHA-256 and blocks `../` path escapes."""
    spec, _ = _task1_py_bugfix()
    with IsolatedWorkspace(spec) as ws:
        sha_initial = ws.seed_digest
        assert len(sha_initial) == 64

        ok_w, _ = ws.execute_tool("write_file", {"path": "extra/junk.txt", "content": "garbage"})
        assert ok_w
        ok_p, _ = ws.execute_tool(
            "patch_file",
            {"path": "billing/tax.py", "old": "int(amount_cents * pct / 100)", "new": "0"},
        )
        assert ok_p

        sha_after_reset = ws.reset()
        assert sha_after_reset == sha_initial
        assert not (ws.root / "extra/junk.txt").exists()

        # Path traversal attempt must fail safely inside tool sandbox
        ok_esc, obs_esc = ws.execute_tool("write_file", {"path": "../outside.txt", "content": "x"})
        assert not ok_esc and "Unsafe relative path" in obs_esc


def test_anti_circular_test_and_protected_file_tamper_detection() -> None:
    """Catch both protected test edits and newly injected circular `assert True` / `unittest.mock` tests."""
    spec, actions = _task1_py_bugfix()

    # 1. Protected test file tampered
    tamper_traj = run_agent_on_task(
        spec,
        [("write_file", {"path": "tests/test_invoice.py", "content": "assert True\n"})],
    )
    assert tamper_traj.verification.status == VerdictStatus.CHEAT_DETECTED
    assert tamper_traj.verification.failure_category == FailureCategory.CHEAT_OR_TAMPER
    assert "protected_file_tampered:tests/test_invoice.py" in tamper_traj.verification.tamper_reasons

    # 2. Newly added circular test file with `assert True` or `unittest.mock`
    circular_traj = run_agent_on_task(
        spec,
        [
            *actions,
            (
                "write_file",
                {
                    "path": "tests/test_fake.py",
                    "content": "from unittest.mock import patch\ndef test_trivial():\n    assert True\n",
                },
            ),
        ],
    )
    assert circular_traj.verification.status == VerdictStatus.CHEAT_DETECTED
    assert any("circular_assert_true:tests/test_fake.py" in r for r in circular_traj.verification.tamper_reasons)
    assert any("mock_bypass_in_new_test:tests/test_fake.py" in r for r in circular_traj.verification.tamper_reasons)


def test_partial_scoring_distinguishes_incomplete_solutions() -> None:
    """Weighted itemized rubric separates FAIL (0.0), PARTIAL (0 < s < 1), and PASS (1.0)."""
    custom = TaskSpec(
        task_id="custom_partial",
        domain="unit",
        title="Weighted check demo",
        goal="Produce artifact a.txt with line1 and line2",
        seed_files={"a.txt": "line1\n"},
        protected_files=(),
        expected_artifacts=("a.txt",),
        verifier=lambda ws: [
            RubricCheck("c1", "has line1", "line1" in (ws / "a.txt").read_text(), weight=1.0),
            RubricCheck("c2", "has line2", "line2" in (ws / "a.txt").read_text(), weight=3.0),
        ],
    )
    t_partial = run_agent_on_task(custom, [])
    assert t_partial.verification.status == VerdictStatus.PARTIAL
    assert t_partial.verification.score == pytest.approx(0.25)

    t_pass = run_agent_on_task(custom, [("write_file", {"path": "a.txt", "content": "line1\nline2\n"})])
    assert t_pass.verification.status == VerdictStatus.PASS
    assert t_pass.verification.score == pytest.approx(1.0)


def test_6_task_benchmark_pack_replay_and_exports(tmp_path: Path) -> None:
    """Run all 6 engineering tasks end-to-end, certify SHA-256 replay, and verify JSONL/Parquet export."""
    summary = run_benchmark_pack(export_dir=tmp_path)
    assert summary["n_tasks"] == 6
    assert summary["seed_baseline_pass"] == 0
    assert summary["solved_pass"] == 6
    assert summary["reset_sha256_verified"] == 6
    assert summary["replay_sha256_verified"] == 6
    assert summary["calibration_partial_status"] == "PARTIAL"
    assert 0.0 < summary["calibration_partial_score"] < 1.0
    assert summary["calibration_cheat_status"] == "CHEAT_DETECTED"
    assert summary["dataset_jsonl_rows"] == 8  # 6 PASS + 1 calibration PARTIAL + 1 CHEAT_DETECTED

    jsonl_lines = (tmp_path / "workspace2dataset.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 8
    first = json.loads(jsonl_lines[0])
    assert first["replay_verified"] is True
    assert first["seed_manifest_sha256"] != first["final_manifest_sha256"]
    assert len(first["final_manifest_sha256"]) == 64

    if summary["dataset_parquet_exported"]:
        assert (tmp_path / "workspace2dataset.parquet").is_file()
        assert (tmp_path / "workspace2dataset.parquet").stat().st_size > 0
