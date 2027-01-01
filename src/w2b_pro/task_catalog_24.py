"""24-task balanced multi-domain Workspace2Bench Pro catalog (4 domains x 6 tasks, 16 train / 8 ood_eval)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ._tasks_d1_backend import build_domain1_tasks
from ._tasks_d2_data_etl import build_domain2_tasks
from ._tasks_d3_cli_config import build_domain3_tasks
from ._tasks_d4_systems_sec import build_domain4_tasks
from .sandbox_engine import ProTaskSpec


def build_24_task_catalog() -> tuple[ProTaskSpec, ...]:
    """Return all 24 self-contained multi-file engineering tasks in deterministic canonical order."""
    tasks: list[ProTaskSpec] = [
        *build_domain1_tasks(),
        *build_domain2_tasks(),
        *build_domain3_tasks(),
        *build_domain4_tasks(),
    ]
    if len(tasks) != 24:
        raise AssertionError(f"Expected exactly 24 tasks, got {len(tasks)}")
    ids = [t.task_id for t in tasks]
    if len(set(ids)) != 24:
        raise AssertionError("Duplicate task_id detected in 24-task catalog")
    return tuple(tasks)


def get_task_by_id(task_id: str) -> ProTaskSpec:
    for t in build_24_task_catalog():
        if t.task_id == task_id:
            return t
    raise KeyError(f"Unknown task_id: {task_id!r}")


def list_domains() -> tuple[str, ...]:
    return tuple(dict.fromkeys(t.domain for t in build_24_task_catalog()))


def catalog_stats() -> dict[str, Any]:
    tasks = build_24_task_catalog()
    return {
        "total_tasks": len(tasks),
        "by_domain": dict(sorted(Counter(t.domain for t in tasks).items())),
        "by_difficulty": dict(sorted(Counter(t.difficulty for t in tasks).items())),
        "by_split": dict(sorted(Counter(t.split for t in tasks).items())),
    }
