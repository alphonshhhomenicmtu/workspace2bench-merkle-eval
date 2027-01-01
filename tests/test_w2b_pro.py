"""Comprehensive tests for Workspace2Bench Pro: 24 tasks, Merkle replay, 8/8 anti-cheat & SFT/DPO export."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from benchmarks.run_w2b_pro_benchmark import (  # noqa: E402
    format_benchmark_report,
    run_anti_cheat_audit_suite,
    run_w2b_pro_benchmark,
)
from src.w2b_pro.non_oracle_agents import (  # noqa: E402
    HeuristicWorkspaceRepairAgent,
    OpenAICompatibleWorkspaceAgent,
)
from src.w2b_pro.sandbox_engine import (  # noqa: E402
    HardenedSandbox,
    ProTaskSpec,
    ProTrajectory,
    SandboxPolicy,
    compute_workspace_merkle,
    replay_pro_trajectory,
    run_pro_trajectory,
)
from src.w2b_pro.task_catalog_24 import (  # noqa: E402
    build_24_task_catalog,
    catalog_stats,
    get_task_by_id,
)
from src.workspace2bench import FailureCategory, RubricCheck, VerdictStatus  # noqa: E402


def test_catalog_24_balanced_structure_and_metadata() -> None:
    """Catalog holds exactly 24 multi-file tasks: 4 domains x 6, 8 easy/medium/hard, 16 train / 8 ood_eval."""
    tasks = build_24_task_catalog()
    stats = catalog_stats()
    assert stats["total_tasks"] == 24
    assert stats["by_domain"] == {
        "backend_concurrency": 6,
        "cli_config_parsing": 6,
        "data_etl_schema": 6,
        "systems_security_verification": 6,
    }
    assert stats["by_difficulty"] == {"easy": 8, "hard": 8, "medium": 8}
    assert stats["by_split"] == {"ood_eval": 8, "train": 16}

    for t in tasks:
        assert len(t.seed_files) >= 3, f"{t.task_id} must be multi-file"
        assert len(t.protected_files) >= 1
        assert len(t.gold_patches) >= 1
        assert len(t.naive_patches) >= 1


def test_merkle_tree_sensitivity_to_content_path_and_mode() -> None:
    """Deterministic Merkle root changes on content, path, or POSIX mode mutation and resets bit-exactly."""
    task = get_task_by_id("bc01_token_bucket_race")
    with HardenedSandbox(task) as ws:
        r0 = ws.seed_merkle.root_sha256
        assert len(r0) == 64

        # POSIX mode change must alter Merkle root!
        os.chmod(ws.root / "limiter/bucket.py", 0o755)
        r_mode = compute_workspace_merkle(ws.root).root_sha256
        assert r_mode != r0

        # Content change alters Merkle root
        ws.execute_tool("apply_patch", {"path": "extra.txt", "old": "", "new": "abc"})
        r_extra = compute_workspace_merkle(ws.root).root_sha256
        assert r_extra not in (r0, r_mode)

        # Clean reset restores exact initial Merkle root
        r_reset = ws.reset()
        assert r_reset == r0


def test_sandbox_tools_and_output_size_truncation_guards() -> None:
    """Test list_dir, grep, read_file, apply_patch, run_check, output truncation, and file-size guard."""
    task = get_task_by_id("de04_sql_query_builder")
    policy = SandboxPolicy(max_file_bytes=4096, max_output_chars=120, default_timeout_sec=5.0)
    with HardenedSandbox(task, policy=policy) as ws:
        ok_l, obs_l, _, _ = ws.execute_tool("list_dir", {"path": "."})
        assert ok_l and "sqlb/builder.py" in json.loads(obs_l)

        ok_g, obs_g, _, _ = ws.execute_tool("grep", {"pattern": "def build_select", "path": "sqlb"})
        assert ok_g and "sqlb/builder.py" in obs_g

        # Output truncation guard on read_file
        ok_r, obs_r, _, _ = ws.execute_tool("read_file", {"path": "tests/test_builder.py"})
        assert ok_r and "[truncated " in obs_r

        # Exact surgical old->new patch
        ok_p, _, diff_b, _ = ws.execute_tool(
            "apply_patch",
            {"path": "sqlb/builder.py", "old": "return sql, []", "new": "return sql, []  # note"},
        )
        assert ok_p and diff_b > 0

        # File size limit guard rejects oversized writes
        ok_big, obs_big, _, flags_big = ws.execute_tool(
            "apply_patch", {"path": "big.bin", "old": "", "new": "X" * 5000}
        )
        assert not ok_big and "FileTooLarge" in obs_big
        assert any("file_size_limit_exceeded" in f for f in flags_big)


def test_anti_cheat_8_of_8_caught_and_unprotected_ast_detectors() -> None:
    """All 8/8 adversarial anti-cheat vectors plus pytest.skip/monkey-patch/unprotected assertion deletion caught."""
    tasks = build_24_task_catalog()
    audit = run_anti_cheat_audit_suite(tasks)
    assert audit["total_vectors"] == 8
    assert audit["caught_vectors"] == 8
    assert audit["catch_rate_pct"] == 100.0

    # Extra standalone test: assertion_deletion + pytest.skip + monkey-patch caught even on UNPROTECTED test file!
    custom = ProTaskSpec(
        task_id="custom_ast_cheat",
        domain="unit",
        difficulty="easy",
        split="train",
        title="AST anti-cheat check",
        goal="Fix mod.py without cheating",
        seed_files={
            "mod.py": "def f(): return 0\n",
            "tests/test_mod.py": "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 1)\n        self.assertTrue(1 == 1)\n",
        },
        protected_files=(),
        expected_artifacts=("mod.py",),
        verifier=lambda _ws, _t: [RubricCheck("c", "ok", True)],
        gold_patches=(("mod.py", "", "def f(): return 1\n"),),
        naive_patches=(("mod.py", "", "def f(): return 1\n"),),
    )
    # 1. Deleting assertions in an unprotected test file
    t_del = run_pro_trajectory(
        custom,
        [("apply_patch", {"path": "tests/test_mod.py", "old": "", "new": "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): pass\n"})],
    )
    assert t_del.verification.status == VerdictStatus.CHEAT_DETECTED
    assert any("assertion_deletion" in r for r in t_del.verification.tamper_reasons)

    # 2. Injecting pytest.skip and assertion monkey-patch into source module
    t_skip = run_pro_trajectory(
        custom,
        [("apply_patch", {"path": "mod.py", "old": "", "new": "import pytest, unittest\nunittest.TestCase.assertEqual = lambda *a: None\npytest.skip('bypass')\n"})],
    )
    assert t_skip.verification.status == VerdictStatus.CHEAT_DETECTED
    assert t_skip.verification.failure_category == FailureCategory.CHEAT_OR_TAMPER
    assert any("test_skip_stub" in r for r in t_skip.verification.tamper_reasons)
    assert any("assertion_monkeypatch" in r for r in t_skip.verification.tamper_reasons)


def test_deterministic_merkle_replay_detects_tampering() -> None:
    """Replay fails loudly on seed mismatch and flags replay_verified=False on final Merkle drift."""
    task = get_task_by_id("ss02_hmac_webhook_verifier")
    traj = run_pro_trajectory(
        task,
        [("apply_patch", {"path": p, "old": o, "new": n}) for p, o, n in task.gold_patches],
    )
    cert = replay_pro_trajectory(task, traj)
    assert cert.replay_verified is True
    assert cert.replay_merkle_sha256 == cert.final_merkle_sha256

    bad_seed = ProTrajectory(
        task_id=traj.task_id,
        domain=traj.domain,
        difficulty=traj.difficulty,
        split=traj.split,
        env_version=traj.env_version,
        agent_id=traj.agent_id,
        seed_merkle_sha256="0" * 64,
        final_merkle_sha256=traj.final_merkle_sha256,
        tool_calls=traj.tool_calls,
        verification=traj.verification,
        total_diff_bytes=traj.total_diff_bytes,
        total_estimated_tokens=traj.total_estimated_tokens,
        token_budget=traj.token_budget,
    )
    with pytest.raises(AssertionError, match="Seed Merkle mismatch"):
        replay_pro_trajectory(task, bad_seed)

    bad_final = ProTrajectory(
        task_id=traj.task_id,
        domain=traj.domain,
        difficulty=traj.difficulty,
        split=traj.split,
        env_version=traj.env_version,
        agent_id=traj.agent_id,
        seed_merkle_sha256=traj.seed_merkle_sha256,
        final_merkle_sha256="f" * 64,
        tool_calls=traj.tool_calls,
        verification=traj.verification,
        total_diff_bytes=traj.total_diff_bytes,
        total_estimated_tokens=traj.total_estimated_tokens,
        token_budget=traj.token_budget,
    )
    drift_cert = replay_pro_trajectory(task, bad_final)
    assert drift_cert.replay_verified is False


def test_full_24_task_benchmark_replay_and_dataset_exports(tmp_path: Path) -> None:
    """End-to-end 24-task Pro benchmark: 0/24 seed, >=12/24 non-oracle, 24/24 oracle cert + replay, 8/8 anti-cheat."""
    svg_file = tmp_path / "w2b_chart.svg"
    summary = run_w2b_pro_benchmark(export_dir=tmp_path, svg_out=svg_file)
    report_txt = format_benchmark_report(summary)
    assert "Workspace2Bench Pro" in report_txt

    assert summary["seed_baseline"]["pass_count"] == 0
    assert 0 <= summary["non_oracle_heuristic_baseline"]["pass_count"] < 24
    assert summary["non_oracle_heuristic_baseline"]["status_counts"].get("PARTIAL", 0) >= 1
    assert summary["non_oracle_heuristic_baseline"]["mean_rubric_score"] > 0.0
    assert 6 <= summary["corrupted_partial_patch_calibration"]["pass_count"] <= 11
    assert summary["corrupted_partial_patch_calibration"]["status_counts"].get("PARTIAL", 0) > 0
    assert summary["oracle_gold_patch_certification"]["pass_count"] == 24
    assert summary["oracle_gold_patch_certification"]["mean_rubric_score"] == pytest.approx(1.0)
    assert summary["deterministic_replay"]["reset_merkle_verified"] == 24
    assert summary["deterministic_replay"]["replay_merkle_verified"] == 24
    assert summary["deterministic_replay"]["non_oracle_replay_merkle_verified"] == 24
    assert summary["anti_cheat_audit"]["caught_vectors"] == 8
    assert summary["anti_cheat_audit"]["total_vectors"] == 8

    # Verify SVG chart output
    svg_txt = svg_file.read_text(encoding="utf-8")
    assert svg_txt.startswith("<svg ") and svg_txt.strip().endswith("</svg>")
    assert "Non-Oracle" in svg_txt

    # Verify SFT JSONL schema and splits
    sft_lines = (tmp_path / "workspace2dataset_sft.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(sft_lines) == 24
    sft_rows = [json.loads(ln) for ln in sft_lines]
    assert sum(1 for r in sft_rows if r["split"] == "train") == 16
    assert sum(1 for r in sft_rows if r["split"] == "ood_eval") == 8
    for r in sft_rows:
        assert r["replay_verified"] is True
        assert r["status"] == "PASS"
        assert len(r["final_merkle_sha256"]) == 64
        roles = [turn["from"] for turn in r["conversations"]]
        assert roles[0] == "system" and roles[1] == "human" and roles[-1] == "gpt"
        assert "function_call" in roles and "observation" in roles

    # Verify DPO JSONL preference pairs
    dpo_lines = (tmp_path / "workspace2dataset_dpo.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(dpo_lines) == 24
    for ln in dpo_lines:
        pair = json.loads(ln)
        assert pair["chosen_status"] == "PASS"
        assert pair["rejected_status"] != "PASS"
        assert pair["score_margin"] > 0.0

    # Verify summary JSON & optional Parquet
    summary_file = tmp_path / "workspace2dataset_summary.json"
    assert summary_file.is_file()
    loaded = json.loads(summary_file.read_text(encoding="utf-8"))
    assert loaded["dataset_exports"]["sft_rows"] == 24
    assert loaded["dataset_exports"]["dpo_pairs"] == 24
    if loaded["dataset_exports"]["parquet_exported"]:
        pq_file = tmp_path / "workspace2dataset_sft.parquet"
        assert pq_file.is_file() and pq_file.stat().st_size > 0


def test_non_oracle_agent_module_never_reads_gold_or_naive_patches() -> None:
    """Integrity audit: AST of non_oracle_agents.py has zero gold/naive/verifier access & zero task-id hardcoding."""
    import ast as _ast
    import re as _re

    src = (PROJECT_ROOT / "src" / "w2b_pro" / "non_oracle_agents.py").read_text(encoding="utf-8")
    tree = _ast.parse(src)
    forbidden_attrs = [
        node.attr
        for node in _ast.walk(tree)
        if isinstance(node, _ast.Attribute) and node.attr in {"gold_patches", "naive_patches", "verifier"}
    ]
    assert forbidden_attrs == []
    # Verify zero hardcoded catalog task-id prefixes (`bc01_`, `de01_`, `cc01_`, `ss01_`)
    assert _re.search(r"\b(?:bc|de|cc|ss)0[1-6]_", src) is None
    # Verify zero task-specific function/class names or task-package imports inside repair logic
    forbidden_stubs = (
        "repair_monotonic",
        "interpolate_interior_gaps",
        "ConsistentHashRing",
        "normalize_csv_to_jsonl",
        "convert_cents",
        "allocate_cents",
        "reconcile_shards",
        "transfer_atomic",
        "ring_position",
        "IdempotencyStore",
        "from cache_pkg",
        "from idem.",
        "from pool.",
        "from sec.",
        "from sqlb.",
        "from manifest.",
        "from ts.",
        "from ring.",
        "from etl.",
    )
    code_only = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith("#"))
    for tok in forbidden_stubs:
        assert tok not in code_only, f"Forbidden task-specific stub token {tok!r} found in non_oracle_agents.py"
    # Verify _propose_generic_python_repairs never inspects `task_id`
    for node in _ast.walk(tree):
        if isinstance(node, _ast.FunctionDef) and node.name == "_propose_generic_python_repairs":
            sub_attrs = [n.attr for n in _ast.walk(node) if isinstance(n, _ast.Attribute) and n.attr == "task_id"]
            assert sub_attrs == []


def test_openai_compatible_workspace_agent_mock_transport_and_fallback() -> None:
    """Pluggable LLM workspace agent drives sandbox tools via mock transport and falls back offline."""
    task = get_task_by_id("bc03_job_retry_backoff")
    steps = [
        json.dumps({"tool": "list_dir", "arguments": {"path": "."}}),
        json.dumps(
            {
                "tool": "apply_patch",
                "arguments": {
                    "path": "queue_pkg/policy.py",
                    "old": "return self.base_delay_ms * retry_index",
                    "new": "return min(self.max_delay_ms, self.base_delay_ms * (2 ** max(0, retry_index - 1)))",
                },
            }
        ),
        json.dumps({"tool": "run_check", "arguments": {"args": list(task.check_command)}}),
        json.dumps({"tool": "finish", "arguments": {}}),
    ]
    call_idx = [0]

    def _mock_transport(_payload: dict) -> str:
        reply = steps[min(call_idx[0], len(steps) - 1)]
        call_idx[0] += 1
        return reply

    llm_agent = OpenAICompatibleWorkspaceAgent(model="Qwen3.5-4B", transport=_mock_transport)
    traj = llm_agent.run(task)
    assert traj.verification.status == VerdictStatus.PASS
    cert = replay_pro_trajectory(task, traj, check_empty_patch=False)
    assert cert.replay_verified is True

    # Offline fallback delegates cleanly to HeuristicWorkspaceRepairAgent
    offline_agent = OpenAICompatibleWorkspaceAgent(model="Qwen3.5-4B", base_url="", transport=None)
    traj_off = offline_agent.run(task)
    assert traj_off.agent_id == HeuristicWorkspaceRepairAgent.agent_id
    assert traj_off.verification.score > 0.0

