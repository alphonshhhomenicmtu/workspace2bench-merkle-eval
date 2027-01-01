"""Shared deterministic subprocess verifier helpers for the 24-task Workspace2Bench Pro catalog."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Callable, Sequence

from src.workspace2bench import RubricCheck


def run_ws_python(
    ws_dir: Path,
    args: Sequence[str],
    *,
    timeout_sec: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return subprocess.run(
        [sys.executable, *args],
        cwd=ws_dir,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout_sec,
    )


def make_three_check_verifier(
    *,
    test_file: str,
    hidden_core_code: str,
    hidden_core_desc: str,
    hidden_adv_code: str,
    hidden_adv_desc: str,
) -> Callable[[Path, float], list[RubricCheck]]:
    """Create a 3-check itemized verifier: protected unittest + hidden core + hidden adversarial."""

    def _verify(ws: Path, timeout_sec: float) -> list[RubricCheck]:
        r_unit = run_ws_python(ws, ["-m", "unittest", test_file], timeout_sec=timeout_sec)
        r_core = run_ws_python(ws, ["-c", hidden_core_code], timeout_sec=timeout_sec)
        r_adv = run_ws_python(ws, ["-c", hidden_adv_code], timeout_sec=timeout_sec)
        return [
            RubricCheck(
                check_id="protected_unit_tests",
                description=f"Protected unit test suite ({test_file}) passes",
                passed=(r_unit.returncode == 0),
                weight=1.0,
                detail=(r_unit.stderr or r_unit.stdout)[-200:].strip(),
            ),
            RubricCheck(
                check_id="hidden_core_cases",
                description=hidden_core_desc,
                passed=(r_core.returncode == 0 and "CORE_OK" in r_core.stdout),
                weight=1.0,
                detail=(r_core.stderr or r_core.stdout)[-200:].strip(),
            ),
            RubricCheck(
                check_id="hidden_adversarial_invariants",
                description=hidden_adv_desc,
                passed=(r_adv.returncode == 0 and "ADV_OK" in r_adv.stdout),
                weight=1.0,
                detail=(r_adv.stderr or r_adv.stdout)[-200:].strip(),
            ),
        ]

    return _verify
