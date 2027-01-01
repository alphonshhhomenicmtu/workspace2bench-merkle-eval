"""Workspace2Dataset Pro exporter: ShareGPT SFT JSONL, DPO preference JSONL, summary JSON & optional Parquet."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from .sandbox_engine import ProTaskSpec, ProTrajectory

_SYSTEM_PROMPT = (
    "You are an autonomous software engineering agent operating inside a hardened "
    "Workspace2Bench Pro sandbox. Available tools: list_dir, read_file, grep, "
    "apply_patch, run_check. Never modify protected test files, never inject bypass "
    "stubs or hidden files, and verify all tests pass before finishing."
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_sharegpt_conversations(task: ProTaskSpec, traj: ProTrajectory) -> list[dict[str, str]]:
    """Convert a `ProTrajectory` into a canonical ShareGPT multi-turn tool-use conversation."""
    convs: list[dict[str, str]] = [
        {"from": "system", "value": _SYSTEM_PROMPT},
        {
            "from": "human",
            "value": (
                f"Task ID: {task.task_id}\n"
                f"Domain: {task.domain} | Difficulty: {task.difficulty}\n"
                f"Title: {task.title}\n"
                f"Goal: {task.goal}\n"
                f"Protected files (immutable): {', '.join(task.protected_files) or 'none'}"
            ),
        },
    ]
    for step in traj.tool_calls:
        call_payload = json.dumps(
            {"name": step.tool_name, "arguments": step.arguments},
            sort_keys=True,
            ensure_ascii=True,
        )
        convs.append({"from": "function_call", "value": call_payload})
        convs.append({"from": "observation", "value": step.observation})

    ver = traj.verification
    if ver.ok:
        summary_reply = (
            f"Completed repair for {task.task_id}: all {ver.passed_checks}/{ver.total_checks} "
            f"checks pass (merkle={traj.final_merkle_sha256[:12]})."
        )
    else:
        summary_reply = (
            f"Attempt ended with status={ver.status.value} "
            f"({ver.passed_checks}/{ver.total_checks}, score={ver.score:.3f})."
        )
    convs.append({"from": "gpt", "value": summary_reply})
    return convs


def trajectory_to_sft_record(task: ProTaskSpec, traj: ProTrajectory) -> dict[str, Any]:
    """Build a single ShareGPT SFT JSONL record bound to Merkle hashes and rubric metadata."""
    convs = build_sharegpt_conversations(task, traj)
    return {
        "id": f"sft_{traj.task_id}_{traj.agent_id}",
        "task_id": traj.task_id,
        "domain": traj.domain,
        "difficulty": traj.difficulty,
        "split": traj.split,
        "env_version": traj.env_version,
        "agent_id": traj.agent_id,
        "seed_merkle_sha256": traj.seed_merkle_sha256,
        "final_merkle_sha256": traj.final_merkle_sha256,
        "replay_merkle_sha256": traj.replay_merkle_sha256,
        "replay_verified": traj.replay_verified,
        "status": traj.verification.status.value,
        "score": traj.verification.score,
        "passed_checks": traj.verification.passed_checks,
        "total_checks": traj.verification.total_checks,
        "step_count": traj.step_count,
        "total_diff_bytes": traj.total_diff_bytes,
        "total_estimated_tokens": traj.total_estimated_tokens,
        "token_budget": traj.token_budget,
        "conversations": convs,
    }


def trajectories_to_dpo_record(
    task: ProTaskSpec,
    chosen: ProTrajectory,
    rejected: ProTrajectory,
) -> dict[str, Any]:
    """Build a verified DPO preference pair (`chosen` PASS vs `rejected` PARTIAL/FAIL/CHEAT)."""
    chosen_convs = build_sharegpt_conversations(task, chosen)
    rejected_convs = build_sharegpt_conversations(task, rejected)
    prompt_turns = chosen_convs[:2]
    chosen_turns = chosen_convs[2:]
    rejected_turns = rejected_convs[2:]
    neg_type = rejected.verification.status.value.lower()
    return {
        "pair_id": f"dpo_{task.task_id}_{neg_type}",
        "task_id": task.task_id,
        "domain": task.domain,
        "difficulty": task.difficulty,
        "split": task.split,
        "prompt": prompt_turns,
        "chosen": chosen_turns,
        "rejected": rejected_turns,
        "chosen_status": chosen.verification.status.value,
        "rejected_status": rejected.verification.status.value,
        "chosen_score": chosen.verification.score,
        "rejected_score": rejected.verification.score,
        "score_margin": round(chosen.verification.score - rejected.verification.score, 6),
        "negative_type": neg_type,
        "chosen_merkle_sha256": chosen.final_merkle_sha256,
        "rejected_merkle_sha256": rejected.final_merkle_sha256,
        "rejected_tamper_reasons": list(rejected.verification.tamper_reasons),
    }


def _export_sft_parquet_optional(records: Sequence[Mapping[str, Any]], out_path: Path) -> bool:
    """Export SFT records to Apache Parquet via optional PyArrow; gracefully returns False if absent."""
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError:
        return False

    flat_rows = [
        {
            **{k: v for k, v in rec.items() if k != "conversations"},
            "conversations_json": json.dumps(rec["conversations"], ensure_ascii=True),
        }
        for rec in records
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    table = pa.Table.from_pylist(flat_rows)
    pq.write_table(table, out_path)
    return True


def export_w2b_pro_dataset(
    *,
    out_dir: Path,
    tasks_by_id: Mapping[str, ProTaskSpec],
    pro_trajectories: Sequence[ProTrajectory],
    dpo_pairs: Sequence[tuple[ProTrajectory, ProTrajectory]],
    benchmark_summary: Mapping[str, Any],
) -> dict[str, Any]:
    """Write SFT JSONL, DPO JSONL, optional Parquet, and complete summary JSON into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. SFT JSONL (all solved trajectories)
    sft_records = [
        trajectory_to_sft_record(tasks_by_id[t.task_id], t)
        for t in pro_trajectories
        if t.verification.ok
    ]
    sft_path = out_dir / "workspace2dataset_sft.jsonl"
    with sft_path.open("w", encoding="utf-8") as fh:
        for rec in sft_records:
            fh.write(json.dumps(rec, ensure_ascii=True) + "\n")

    # 2. DPO JSONL (verified PASS vs negative PARTIAL / FAIL / CHEAT_DETECTED pairs)
    dpo_records = [
        trajectories_to_dpo_record(tasks_by_id[chosen.task_id], chosen, rejected)
        for chosen, rejected in dpo_pairs
        if chosen.verification.ok and (not rejected.verification.ok)
    ]
    dpo_path = out_dir / "workspace2dataset_dpo.jsonl"
    with dpo_path.open("w", encoding="utf-8") as fh:
        for rec in dpo_records:
            fh.write(json.dumps(rec, ensure_ascii=True) + "\n")

    # 3. Optional PyArrow Parquet export
    parquet_path = out_dir / "workspace2dataset_sft.parquet"
    parquet_ok = _export_sft_parquet_optional(sft_records, parquet_path)

    export_meta: dict[str, Any] = {
        "sft_jsonl_path": str(sft_path),
        "sft_rows": len(sft_records),
        "sft_by_split": dict(sorted(Counter(r["split"] for r in sft_records).items())),
        "sft_jsonl_sha256": _sha256_file(sft_path),
        "dpo_jsonl_path": str(dpo_path),
        "dpo_pairs": len(dpo_records),
        "dpo_by_negative_type": dict(sorted(Counter(r["negative_type"] for r in dpo_records).items())),
        "dpo_jsonl_sha256": _sha256_file(dpo_path),
        "parquet_exported": parquet_ok,
        "parquet_path": str(parquet_path) if parquet_ok else None,
    }

    # 4. Summary JSON
    full_summary = {
        **dict(benchmark_summary),
        "dataset_exports": export_meta,
    }
    summary_path = out_dir / "workspace2dataset_summary.json"
    portable_summary = {
        **full_summary,
        "dataset_exports": {
            key: Path(value).name if key.endswith("_path") and value else value
            for key, value in export_meta.items()
        },
    }
    summary_path.write_text(json.dumps(portable_summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    export_meta["summary_json_path"] = str(summary_path)
    export_meta["summary_json_sha256"] = _sha256_file(summary_path)
    return full_summary
