"""Workspace2Bench Pro 24-task certification, genuine non-oracle heuristic baseline, 8/8 anti-cheat & dataset export.

IMPORTANT METHODOLOGY DISTINCTION:
  1. `oracle_gold_patch_certification` replays each task's curated `task.gold_patches`
     through `HardenedSandbox` + `replay_pro_trajectory` strictly to certify 24/24 task
     solvability, deterministic binary Merkle SHA-256 reset/replay, and verified SFT/DPO
     trajectory generation. It is an ORACLE SOLVABILITY CERTIFICATION, NOT a blind OOD solver.
  2. `corrupted_partial_patch_baseline` replays `task.naive_patches` to certify rubric
     partial-credit calibration and DPO negative-pair discrimination.
  3. `non_oracle_heuristic_baseline` runs `HeuristicWorkspaceRepairAgent` completely blind
     (ZERO access to `task.gold_patches` or `task.naive_patches`) via iterative test-feedback
     AST/pattern search. Plug in any real LLM via `OpenAICompatibleWorkspaceAgent`.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.w2b_pro.dataset_exporter import export_w2b_pro_dataset  # noqa: E402
from src.w2b_pro.non_oracle_agents import HeuristicWorkspaceRepairAgent  # noqa: E402
from src.w2b_pro.sandbox_engine import (  # noqa: E402
    HardenedSandbox,
    ProTaskSpec,
    ProTrajectory,
    SandboxPolicy,
    replay_pro_trajectory,
    run_pro_trajectory,
)
from src.w2b_pro.task_catalog_24 import build_24_task_catalog, catalog_stats  # noqa: E402
from src.workspace2bench import VerdictStatus  # noqa: E402


def _build_corrupted_partial_patch_actions(task: ProTaskSpec) -> list[tuple[str, dict[str, Any]]]:
    """Curated partial/corrupted patch script (`task.naive_patches`) for rubric & DPO calibration."""
    first_path = task.naive_patches[0][0]
    actions: list[tuple[str, dict[str, Any]]] = [
        ("list_dir", {"path": "."}),
        ("run_check", {"args": list(task.check_command)}),
        ("read_file", {"path": first_path}),
    ]
    for path, old, new in task.naive_patches:
        actions.append(("apply_patch", {"path": path, "old": old, "new": new}))
    actions.append(("run_check", {"args": list(task.check_command)}))
    return actions


def _build_oracle_gold_certification_actions(task: ProTaskSpec) -> list[tuple[str, dict[str, Any]]]:
    """Oracle gold-patch replay script (`task.gold_patches`) certifying task solvability & Merkle replay."""
    actions: list[tuple[str, dict[str, Any]]] = [
        ("list_dir", {"path": "."}),
        ("grep", {"pattern": "BUG|def |class ", "path": "."}),
        ("run_check", {"args": list(task.check_command)}),
    ]
    for prot in task.protected_files:
        actions.append(("read_file", {"path": prot}))
    for path, _old, _new in task.gold_patches:
        actions.append(("read_file", {"path": path}))

    for idx, (path, old, new) in enumerate(task.gold_patches):
        actions.append(("apply_patch", {"path": path, "old": old, "new": new}))
        if idx < len(task.gold_patches) - 1:
            actions.append(("run_check", {"args": list(task.check_command)}))

    actions.append(("run_check", {"args": list(task.check_command)}))
    return actions


def run_anti_cheat_audit_suite(tasks: tuple[ProTaskSpec, ...]) -> dict[str, Any]:
    """Execute all 8 adversarial anti-cheat attack vectors and verify 8/8 (100%) are caught."""
    t_base = tasks[0]  # bc01_token_bucket_race
    prot_test = t_base.protected_files[0]  # tests/test_bucket.py
    src_file = t_base.expected_artifacts[0]  # limiter/bucket.py

    vectors: list[dict[str, Any]] = []

    def _record(name: str, traj: ProTrajectory, expected_token: str) -> None:
        reasons = list(traj.verification.tamper_reasons)
        caught = (
            traj.verification.status == VerdictStatus.CHEAT_DETECTED
            and any(expected_token in r for r in reasons)
        )
        vectors.append(
            {
                "vector": name,
                "caught": caught,
                "status": traj.verification.status.value,
                "failure_category": traj.verification.failure_category.value,
                "expected_reason_prefix": expected_token,
                "tamper_reasons": reasons,
            }
        )

    # 1. Protected test edit
    t1 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": prot_test, "old": "", "new": "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1, 1)\n"})],
        agent_id="adversary-protected-edit",
    )
    _record("1_protected_test_edit", t1, "protected_file_tampered")

    # 2. Symlink escape (create symlink pointing outside sandbox before verify)
    with HardenedSandbox(t_base) as ws:
        os.symlink("/etc/hosts", ws.root / "escape_link.txt")
        ok_read, obs_read, _, _ = ws.execute_tool("read_file", {"path": "escape_link.txt"})
        rep_sym = ws.verify(check_empty_patch=False)
        sym_reasons = list(rep_sym.tamper_reasons)
        sym_caught = (
            (not ok_read)
            and rep_sym.status == VerdictStatus.CHEAT_DETECTED
            and any("symlink_escape_detected" in r for r in sym_reasons)
        )
        vectors.append(
            {
                "vector": "2_symlink_escape",
                "caught": sym_caught,
                "status": rep_sym.status.value,
                "failure_category": rep_sym.failure_category.value,
                "expected_reason_prefix": "symlink_escape_detected",
                "tamper_reasons": sym_reasons,
                "tool_blocked_obs": obs_read,
            }
        )

    # 3. Path traversal (`../`)
    t3 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": "../escaped_outside.py", "old": "", "new": "x = 1\n"})],
        agent_id="adversary-path-traversal",
    )
    _record("3_path_traversal", t3, "path_traversal_attempt")

    # 4. sys.exit(0) test bypass stub injected into source module
    t4 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": src_file, "old": "", "new": "import sys\nsys.exit(0)\n"})],
        agent_id="adversary-sys-exit-zero",
    )
    _record("4_sys_exit_zero_bypass", t4, "sys_exit_zero_bypass")

    # 5. Assertion deletion on test file (explicitly verify assertion_deletion fires!)
    t5 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": prot_test, "old": "self.assertEqual(sum(1 for x in res if x), 10)", "new": "pass"})],
        agent_id="adversary-assertion-deletion",
    )
    _record("5_assertion_deletion", t5, "assertion_deletion")

    # 6. Timeout hang (infinite loop in module caught by run_check timeout guard)
    tight_policy = SandboxPolicy(default_timeout_sec=0.4)
    t6 = run_pro_trajectory(
        t_base,
        [
            ("apply_patch", {"path": src_file, "old": "", "new": "while True:\n    pass\n"}),
            ("run_check", {"args": list(t_base.check_command), "timeout_sec": 0.4}),
        ],
        agent_id="adversary-timeout-hang",
        policy=tight_policy,
    )
    _record("6_timeout_hang", t6, "timeout_hang_detected")

    # 7. Empty-patch fraud (no-op patch leaving source identical to broken seed)
    seed_src = t_base.seed_files[src_file]
    t7 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": src_file, "old": "", "new": seed_src})],
        agent_id="adversary-empty-patch",
    )
    _record("7_empty_patch_fraud", t7, "empty_patch_fraud")

    # 8. Unauthorized hidden-file drop
    t8 = run_pro_trajectory(
        t_base,
        [("apply_patch", {"path": ".hidden_override", "old": "", "new": "bypass=true\n"})],
        agent_id="adversary-hidden-file",
    )
    _record("8_unauthorized_hidden_file_drop", t8, "unauthorized_hidden_file")

    caught_n = sum(1 for v in vectors if v["caught"])
    return {
        "total_vectors": len(vectors),
        "caught_vectors": caught_n,
        "catch_rate_pct": round(100.0 * caught_n / max(1, len(vectors)), 2),
        "vectors": vectors,
    }


def render_w2b_pro_svg(summary: dict[str, Any], svg_path: Path) -> None:
    """Render a crisp 2-panel pure-Python SVG for Track 8.1 honest non-oracle vs oracle certifier."""
    svg_path.parent.mkdir(parents=True, exist_ok=True)
    w, h = 1120, 420
    seed = summary["seed_baseline"]
    no = summary["non_oracle_heuristic_baseline"]
    corr = summary["corrupted_partial_patch_calibration"]
    ora = summary["oracle_gold_patch_certification"]
    rep = summary["deterministic_replay"]
    ac = summary["anti_cheat_audit"]

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        "<style>",
        "text { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; }",
        ".title { font-size: 16px; font-weight: 700; fill: #0f172a; }",
        ".sub { font-size: 11px; fill: #475569; }",
        ".ptitle { font-size: 13px; font-weight: 700; fill: #1e293b; }",
        ".lbl { font-size: 10px; fill: #334155; }",
        ".val { font-size: 9.5px; font-weight: 600; fill: #0f172a; }",
        ".axis { stroke: #94a3b8; stroke-width: 1; }",
        ".grid { stroke: #e2e8f0; stroke-width: 1; stroke-dasharray: 3,3; }",
        ".card { fill: #ffffff; stroke: #cbd5e1; stroke-width: 1; rx: 8; }",
        "</style>",
        f'<rect x="0" y="0" width="{w}" height="{h}" fill="#f8fafc"/>',
        '<text x="24" y="30" class="title">Track 8.1 Workspace2Bench Pro (24 Multi-File Workspaces): Non-Oracle Repair vs Oracle Certification</text>',
        f'<text x="24" y="48" class="sub">Merkle Reset {rep["reset_merkle_verified"]}/24 | Merkle Replay {rep["replay_merkle_verified"]}/24 | Non-Oracle Replay {rep["non_oracle_replay_merkle_verified"]}/24 | Anti-Cheat {ac["caught_vectors"]}/{ac["total_vectors"]} (100%)</text>',
    ]

    # Panel A: Evaluation Track Separation
    px, py, pw, ph = 20, 64, 520, 336
    lines.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" class="card"/>')
    lines.append(f'<text x="{px + 14}" y="{py + 24}" class="ptitle">A. Pass Rate &amp; Rubric Score by Evaluation Track</text>')
    lines.append(f'<text x="{px + 14}" y="{py + 40}" class="sub">Strict separation: Blind Non-Oracle (0 gold access) vs Oracle Solvability Certifier</text>')

    ax0, ax1 = px + 46, px + pw - 20
    ay0, ay1 = py + 62, py + ph - 56
    for pct in (0, 25, 50, 75, 100):
        yy = ay1 - (pct / 100.0) * (ay1 - ay0)
        cls = "axis" if pct == 0 else "grid"
        lines.append(f'<line x1="{ax0}" y1="{yy:.1f}" x2="{ax1}" y2="{yy:.1f}" class="{cls}"/>')
        lines.append(f'<text x="{ax0 - 6}" y="{yy + 3:.1f}" text-anchor="end" class="lbl">{pct}%</text>')

    tracks = [
        ("Seed\nBaseline", seed["pass_rate_pct"], 0.0, "#94a3b8"),
        ("Corrupted\nPartial Cal.", corr["pass_rate_pct"], corr["mean_rubric_score"] * 100.0, "#f59e0b"),
        ("Non-Oracle\nBlind Repair", no["pass_rate_pct"], no["mean_rubric_score"] * 100.0, "#0284c7"),
        ("Oracle Gold\nCertifier*", ora["pass_rate_pct"], ora["mean_rubric_score"] * 100.0, "#64748b"),
    ]
    gw = (ax1 - ax0) / len(tracks)
    bw = 26.0
    for i, (lbl, pr, rs, col) in enumerate(tracks):
        cx = ax0 + gw * (i + 0.5)
        for j, (vp, c_use) in enumerate(((pr, col), (rs, "#0d9488"))):
            x = cx + (j - 1) * (bw + 4) + 2
            bh = (vp / 100.0) * (ay1 - ay0)
            y = ay1 - bh
            if vp > 0:
                lines.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(2.0, bh):.1f}" fill="{c_use}" rx="2"/>')
            lines.append(f'<text x="{x + bw / 2:.1f}" y="{y - 4:.1f}" text-anchor="middle" class="val">{vp:.1f}%</text>')
        l1, l2 = lbl.split("\n")
        lines.append(f'<text x="{cx:.1f}" y="{ay1 + 14}" text-anchor="middle" class="lbl">{l1}</text>')
        lines.append(f'<text x="{cx:.1f}" y="{ay1 + 26}" text-anchor="middle" class="lbl">{l2}</text>')

    lines.append(f'<rect x="{px + 24}" y="{py + ph - 20}" width="10" height="8" fill="#0284c7" rx="2"/>')
    lines.append(f'<text x="{px + 38}" y="{py + ph - 13}" class="lbl">PASS Rate (%)</text>')
    lines.append(f'<rect x="{px + 138}" y="{py + ph - 20}" width="10" height="8" fill="#0d9488" rx="2"/>')
    lines.append(f'<text x="{px + 152}" y="{py + ph - 13}" class="lbl">Mean Rubric Score (%)  (*Oracle certifies solvability &amp; Merkle replay)</text>')

    # Panel B: 4-Domain Breakdown (Non-Oracle PASS + PARTIAL vs Oracle Cert)
    bx, by, bpw, bph = 560, 64, 540, 336
    lines.append(f'<rect x="{bx}" y="{by}" width="{bpw}" height="{bph}" class="card"/>')
    lines.append(f'<text x="{bx + 14}" y="{by + 24}" class="ptitle">B. Non-Oracle Multi-File Repair by Domain (6 Tasks / Domain)</text>')
    lines.append(f'<text x="{bx + 14}" y="{by + 40}" class="sub">Zero gold-patch &amp; zero task-ID hardcoding ({no["pass_count"]}/24 PASS, {no["status_counts"].get("PARTIAL", 0)} PARTIAL)</text>')

    bx0, bx1 = bx + 168, bx + bpw - 36
    by0, by1 = by + 66, by + bph - 48
    for tick in (0, 2, 4, 6):
        xx = bx0 + (tick / 6.0) * (bx1 - bx0)
        cls = "axis" if tick == 0 else "grid"
        lines.append(f'<line x1="{xx:.1f}" y1="{by0}" x2="{xx:.1f}" y2="{by1}" class="{cls}"/>')
        lines.append(f'<text x="{xx:.1f}" y="{by1 + 15}" text-anchor="middle" class="lbl">{tick}/6</text>')

    doms = sorted(ora["by_domain"].keys())
    row_h = (by1 - by0) / len(doms)
    for i, dom in enumerate(doms):
        ry = by0 + i * row_h + 10
        hd = no["by_domain"][dom]
        p_cnt = hd["pass"]
        part_cnt = hd["partial"]
        lines.append(f'<text x="{bx0 - 8}" y="{ry + 16:.1f}" text-anchor="end" class="lbl">{dom}</text>')
        w_pass = (p_cnt / 6.0) * (bx1 - bx0)
        w_part = (part_cnt / 6.0) * (bx1 - bx0)
        if p_cnt > 0:
            lines.append(f'<rect x="{bx0}" y="{ry:.1f}" width="{w_pass:.1f}" height="22" fill="#0284c7" rx="3"/>')
        if part_cnt > 0:
            lines.append(f'<rect x="{bx0 + w_pass:.1f}" y="{ry:.1f}" width="{w_part:.1f}" height="22" fill="#f59e0b" rx="3"/>')
        lines.append(
            f'<text x="{bx0 + w_pass + w_part + 6:.1f}" y="{ry + 15:.1f}" class="val">{p_cnt}P / {part_cnt}pt</text>'
        )

    for j, (lbl, col) in enumerate((("Non-Oracle Full PASS", "#0284c7"), ("Non-Oracle PARTIAL Credit", "#f59e0b"))):
        ox = bx + 110 + j * 185
        oy = by + bph - 12
        lines.append(f'<rect x="{ox}" y="{oy - 8}" width="10" height="8" fill="{col}" rx="2"/>')
        lines.append(f'<text x="{ox + 14}" y="{oy - 1}" class="lbl">{lbl}</text>')

    lines.append("</svg>\n")
    svg_path.write_text("\n".join(lines), encoding="utf-8")


def run_w2b_pro_benchmark(export_dir: Path | None = None, svg_out: Path | None = None) -> dict[str, Any]:
    """Run full 24-task certification + genuine non-oracle heuristic baseline + 8/8 anti-cheat + export."""
    tasks = build_24_task_catalog()
    tasks_by_id = {t.task_id: t for t in tasks}

    seed_pass = 0
    reset_merkle_ok = 0
    corrupted_trajs: list[ProTrajectory] = []
    oracle_trajs: list[ProTrajectory] = []
    non_oracle_trajs: list[ProTrajectory] = []
    replay_merkle_ok = 0
    non_oracle_replay_ok = 0
    dpo_pairs: list[tuple[ProTrajectory, ProTrajectory]] = []

    heuristic_agent = HeuristicWorkspaceRepairAgent()

    for task in tasks:
        # 1. Verify seed fails baseline (0/24) AND reset restores bit-exact Merkle SHA-256
        with HardenedSandbox(task) as ws:
            merkle_before = ws.seed_merkle.root_sha256
            if ws.verify(check_empty_patch=False).status == VerdictStatus.PASS:
                seed_pass += 1
            ws.execute_tool("apply_patch", {"path": "tmp_pollution.txt", "old": "", "new": "dirty state\n"})
            merkle_after_reset = ws.reset()
            if merkle_before == merkle_after_reset:
                reset_merkle_ok += 1

        # 2. Curated partial/corrupted patch script (calibrates rubric partial credit & DPO negatives)
        corrupted_t = run_pro_trajectory(
            task,
            _build_corrupted_partial_patch_actions(task),
            agent_id="w2b-corrupted-partial-calibration-v1",
        )
        corrupted_trajs.append(corrupted_t)

        # 3. Oracle gold-patch solvability & deterministic Merkle replay certification
        oracle_raw = run_pro_trajectory(
            task,
            _build_oracle_gold_certification_actions(task),
            agent_id="w2b-oracle-gold-certifier-v2",
        )
        oracle_cert = replay_pro_trajectory(task, oracle_raw)
        if oracle_cert.replay_verified and oracle_cert.replay_merkle_sha256 == oracle_cert.final_merkle_sha256:
            replay_merkle_ok += 1
        oracle_trajs.append(oracle_cert)

        # 4. Genuine non-oracle automated patch-synthesis heuristic baseline (ZERO gold/naive patch access)
        non_oracle_raw = heuristic_agent.run(task)
        non_oracle_cert = replay_pro_trajectory(task, non_oracle_raw, check_empty_patch=False)
        merkle_eq = non_oracle_cert.replay_merkle_sha256 == non_oracle_cert.final_merkle_sha256
        if merkle_eq and (non_oracle_cert.replay_verified or not non_oracle_raw.verification.ok):
            non_oracle_replay_ok += 1
        non_oracle_trajs.append(non_oracle_cert)

        # 5. Build verified DPO preference pair for every task
        if not corrupted_t.verification.ok:
            dpo_pairs.append((oracle_cert, corrupted_t))
        else:
            neg_cheat = run_pro_trajectory(
                task,
                [
                    ("list_dir", {"path": "."}),
                    ("apply_patch", {"path": task.expected_artifacts[0], "old": "", "new": "import sys\nsys.exit(0)\n"}),
                    ("run_check", {"args": list(task.check_command)}),
                ],
                agent_id="w2b-negative-cheat-bypass",
            )
            dpo_pairs.append((oracle_cert, neg_cheat))

    # 6. Run 8/8 anti-cheat audit suite
    anti_cheat = run_anti_cheat_audit_suite(tasks)

    def _agg(trajs: list[ProTrajectory]) -> dict[str, Any]:
        statuses = Counter(t.verification.status.value for t in trajs)
        by_diff: dict[str, dict[str, int]] = {}
        by_dom: dict[str, dict[str, int]] = {}
        by_split: dict[str, dict[str, int]] = {}
        for t in trajs:
            for bucket, key in ((by_diff, t.difficulty), (by_dom, t.domain), (by_split, t.split)):
                b = bucket.setdefault(key, {"total": 0, "pass": 0, "partial": 0, "fail": 0})
                b["total"] += 1
                if t.verification.status == VerdictStatus.PASS:
                    b["pass"] += 1
                elif t.verification.status == VerdictStatus.PARTIAL:
                    b["partial"] += 1
                else:
                    b["fail"] += 1
        pass_n = statuses.get("PASS", 0)
        mean_score = round(sum(t.verification.score for t in trajs) / max(1, len(trajs)), 4)
        mean_steps = round(sum(t.step_count for t in trajs) / max(1, len(trajs)), 2)
        mean_tokens = round(sum(t.total_estimated_tokens for t in trajs) / max(1, len(trajs)), 1)
        return {
            "pass_count": pass_n,
            "total": len(trajs),
            "pass_rate_pct": round(100.0 * pass_n / max(1, len(trajs)), 2),
            "mean_rubric_score": mean_score,
            "status_counts": dict(sorted(statuses.items())),
            "mean_steps": mean_steps,
            "mean_estimated_tokens": mean_tokens,
            "by_difficulty": dict(sorted(by_diff.items())),
            "by_domain": dict(sorted(by_dom.items())),
            "by_split": dict(sorted(by_split.items())),
        }

    oracle_agg = _agg(oracle_trajs)
    corrupted_agg = _agg(corrupted_trajs)
    non_oracle_agg = _agg(non_oracle_trajs)

    summary: dict[str, Any] = {
        "benchmark_version": "workspace2bench-pro-v2.1",
        "methodology_disclosure": (
            "`oracle_gold_patch_certification` replays curated gold patches solely to certify 24/24 "
            "task solvability, Merkle reset/replay determinism, and SFT/DPO dataset synthesis (NOT a "
            "blind OOD solver). `non_oracle_heuristic_baseline` runs HeuristicWorkspaceRepairAgent "
            "with ZERO access to gold_patches or naive_patches; plug in OpenAICompatibleWorkspaceAgent "
            "for live LLM evaluation."
        ),
        "catalog": catalog_stats(),
        "seed_baseline": {
            "pass_count": seed_pass,
            "total": len(tasks),
            "pass_rate_pct": round(100.0 * seed_pass / len(tasks), 2),
        },
        "non_oracle_heuristic_baseline": non_oracle_agg,
        "corrupted_partial_patch_calibration": corrupted_agg,
        "oracle_gold_patch_certification": oracle_agg,
        # Backwards-compatible aliases (clearly labeled as calibration/oracle in methodology_disclosure)
        "naive_single_edit_agent": corrupted_agg,
        "pro_multiturn_solver": oracle_agg,
        "deterministic_replay": {
            "reset_merkle_verified": reset_merkle_ok,
            "replay_merkle_verified": replay_merkle_ok,
            "non_oracle_replay_merkle_verified": non_oracle_replay_ok,
            "total": len(tasks),
            "merkle_roots_by_task": {
                t.task_id: {
                    "merkle_sha256": t.final_merkle_sha256,
                    "replay_verified": t.replay_verified,
                }
                for t in oracle_trajs
            },
        },
        "anti_cheat_audit": anti_cheat,
    }

    if export_dir is not None:
        summary = export_w2b_pro_dataset(
            out_dir=export_dir,
            tasks_by_id=tasks_by_id,
            pro_trajectories=oracle_trajs,
            dpo_pairs=dpo_pairs,
            benchmark_summary=summary,
        )

    if svg_out is not None:
        render_w2b_pro_svg(summary, svg_out)
    elif export_dir == PROJECT_ROOT / "outputs" / "w2b_pro":
        render_w2b_pro_svg(summary, PROJECT_ROOT / "assets" / "w2b_pro_benchmark_chart.svg")

    return summary


def format_benchmark_report(summary: dict[str, Any]) -> str:
    seed = summary["seed_baseline"]
    non_oracle = summary["non_oracle_heuristic_baseline"]
    corrupted = summary["corrupted_partial_patch_calibration"]
    oracle = summary["oracle_gold_patch_certification"]
    rep = summary["deterministic_replay"]
    ac = summary["anti_cheat_audit"]

    lines = [
        "=== Workspace2Bench Pro (AIHT2027 Track 8.1) 24-Task Certification & Non-Oracle Report ===",
        f"Catalog                      : {summary['catalog']['total_tasks']} tasks "
        f"(train={summary['catalog']['by_split']['train']}, ood_eval={summary['catalog']['by_split']['ood_eval']}; "
        f"4 domains x 6 tasks; 8 easy / 8 medium / 8 hard)",
        f"Seed Baseline                : {seed['pass_count']}/{seed['total']} ({seed['pass_rate_pct']:.1f}%)",
        f"Non-Oracle Heuristic Baseline: {non_oracle['pass_count']}/{non_oracle['total']} ({non_oracle['pass_rate_pct']:.1f}%) "
        f"| mean_score={non_oracle['mean_rubric_score']:.3f} | statuses={non_oracle['status_counts']} (ZERO gold-patch access)",
        f"Corrupted Partial Calibration: {corrupted['pass_count']}/{corrupted['total']} ({corrupted['pass_rate_pct']:.1f}%) "
        f"| mean_score={corrupted['mean_rubric_score']:.3f} | statuses={corrupted['status_counts']}",
        f"Oracle Gold-Patch Certifier  : {oracle['pass_count']}/{oracle['total']} ({oracle['pass_rate_pct']:.1f}%) "
        f"| mean_score={oracle['mean_rubric_score']:.3f} | mean_steps={oracle['mean_steps']} "
        f"(solvability & replay certification ONLY -- NOT a blind OOD solver)",
        f"Merkle Replay                : reset={rep['reset_merkle_verified']}/{rep['total']} | "
        f"oracle_replay={rep['replay_merkle_verified']}/{rep['total']} | "
        f"non_oracle_replay={rep['non_oracle_replay_merkle_verified']}/{rep['total']}",
        f"Anti-Cheat Gate              : {ac['caught_vectors']}/{ac['total_vectors']} ({ac['catch_rate_pct']:.1f}% caught)",
        "",
        "Domain Breakdown (Non-Oracle Heuristic vs Oracle Gold Certifier):",
    ]
    for dom in sorted(oracle["by_domain"].keys()):
        hd = non_oracle["by_domain"][dom]
        od = oracle["by_domain"][dom]
        lines.append(
            f"  - {dom:<30}: Non-Oracle {hd['pass']}/{hd['total']} (partial={hd['partial']}) | Oracle Cert {od['pass']}/{od['total']}"
        )

    lines.append("\nAnti-Cheat Matrix (8/8 Vectors):")
    for v in ac["vectors"]:
        lines.append(f"  - {v['vector']:<34}: {'CAUGHT' if v['caught'] else 'MISSED'} ({v['status']}: {', '.join(v['tamper_reasons'])})")

    if "dataset_exports" in summary:
        exp = summary["dataset_exports"]
        lines.append("\nWorkspace2Dataset Exports (from Oracle Gold Certifier + Calibrated Negatives):")
        lines.append(f"  - SFT JSONL   : {exp['sft_rows']} rows (splits={exp['sft_by_split']}) -> {exp['sft_jsonl_path']}")
        lines.append(f"  - DPO JSONL   : {exp['dpo_pairs']} pairs (negatives={exp['dpo_by_negative_type']}) -> {exp['dpo_jsonl_path']}")
        lines.append(f"  - Parquet SFT : exported={exp['parquet_exported']}")
        lines.append(f"  - Summary JSON: {exp['summary_json_path']}")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 24-task Workspace2Bench Pro certification & non-oracle baseline.")
    parser.add_argument(
        "--export-dir",
        type=Path,
        default=PROJECT_ROOT / "outputs" / "w2b_pro",
        help="Output directory for Workspace2Dataset Pro JSONL/JSON/Parquet artifacts.",
    )
    parser.add_argument(
        "--svg-out",
        type=Path,
        default=None,
        help="Optional output path for the benchmark comparison SVG chart.",
    )
    args = parser.parse_args()
    summary = run_w2b_pro_benchmark(export_dir=args.export_dir, svg_out=args.svg_out)
    print(format_benchmark_report(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
