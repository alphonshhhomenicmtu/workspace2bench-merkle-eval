from dataclasses import replace

import pytest

from src.workspace2bench import FailureCategory, IsolatedWorkspace, RubricCheck, TaskSpec
from src.w2b_pro.sandbox_engine import HardenedSandbox
from src.w2b_pro.task_catalog_24 import build_24_task_catalog


@pytest.mark.parametrize("pro", [True, False])
@pytest.mark.parametrize("checks", [
    [], [RubricCheck("a", "bad status", "false")],
    [RubricCheck("a", "bad weight", True, float("nan"))],
    [RubricCheck("a", "bad weight", True, -1.)],
])
def test_bad_rubric_is_a_grader_fault(pro, checks):
    if pro:
        task = replace(build_24_task_catalog()[0], expected_artifacts=(), verifier=lambda *_: checks)
        with HardenedSandbox(task) as ws:
            result = ws.verify(check_empty_patch=False)
    else:
        task = TaskSpec("t", "d", "title", "goal", {"a.txt": "ok"}, (), (), lambda *_: checks)
        with IsolatedWorkspace(task) as ws:
            result = ws.verify()
    assert result.failure_category == FailureCategory.ENV_OR_GRADER_FAULT
    assert not result.ok and result.score == 0


def test_run_check_blocks_arbitrary_python_and_scrubs_host_env(monkeypatch):
    monkeypatch.setenv("SANDBOX_HOST_SECRET_CANARY", "super_secret_token_value")
    task = build_24_task_catalog()[0]
    with HardenedSandbox(task) as ws:
        # 1. Arbitrary -c execution attempting to read host /etc/hosts or env must be blocked fail-closed
        ok_c, obs_c, _, flags_c = ws.execute_tool(
            "run_check",
            {"args": ["-c", "import pathlib; print(pathlib.Path('/etc/hosts').read_text()[:40])"]},
        )
        assert not ok_c
        assert "unauthorized_check_args" in obs_c
        assert any("unauthorized_check_args" in f for f in flags_c)

        # 2. Disallowed -m modules, path traversal, and invalid timeouts must be blocked
        for bad_args in (
            {"args": ["-m", "os"]},
            {"args": ["-m", "unittest", "../../etc/hosts"]},
            {"args": ["-m", "unittest", "/etc/hosts"]},
            {"args": ["-"]},
            {"args": list(task.check_command), "timeout_sec": -1.0},
            {"args": list(task.check_command), "timeout_sec": float("nan")},
        ):
            ok_b, obs_b, _, flags_b = ws.execute_tool("run_check", bad_args)
            assert not ok_b, f"Expected rejection for {bad_args}, got {obs_b}"
            assert flags_b, f"Expected security_flags for {bad_args}"

        # 3. Legitimate allowlisted task check command still runs cleanly and does NOT inherit host secrets
        ok_ok, obs_ok, _, flags_ok = ws.execute_tool("run_check", {"args": list(task.check_command)})
        assert not flags_ok
        assert "SANDBOX_HOST_SECRET_CANARY" not in obs_ok
        assert "rc=" in obs_ok
