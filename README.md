---
license: apache-2.0
language:
  - en
  - zh
tags:
  - aiht2027
  - modelscope
  - opendcai
  - coding-agent
  - benchmark
  - dataset-construction
  - merkle-replay
  - sft-dpo
frameworks:
  - Python
---

[![Open in ModelScope](https://img.shields.io/badge/Open_in-ModelScope-624AFF)](https://modelscope.cn/models/JoeyLee2026/workspace2bench-merkle-eval)
[![GitHub Repository](https://img.shields.io/badge/GitHub-workspace2bench--merkle--eval-181717?logo=github)](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval)
[![CI](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Dual Open-Source Mirror (AIHT2027 Track 8.1)**:
> - GitHub: `https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval`
> - ModelScope: `https://modelscope.cn/models/JoeyLee2026/workspace2bench-merkle-eval`
> - Contest Portal: `https://modelscope.cn/active/AIHT2027`

# AIHT2027 Track 8.1 -- Workspace2Bench / Workspace2Dataset Pro

Hardened, zero-dependency core (+ optional `pyarrow` Apache Parquet export) 24-task multi-file coding workspace benchmark, binary Merkle SHA-256 deterministic reset/replay verifier, 8-vector AST + sandbox anti-cheat gate, truly generic domain-agnostic Python idiom repair baseline (zero task-stub hardcoding), pluggable OpenAI-compatible LLM agent hook, and ShareGPT SFT/DPO/Parquet dataset exporter for **ModelScope MS-455 AIHT2027 Track 8.1** (PKU DCAI / OpenDCAI DataFlow).

![Track 8.1 Non-Oracle Multi-File Repair vs Oracle Certification](assets/w2b_pro_benchmark_chart.svg)

## Architecture & Methodology Honesty

1. **24 Multi-File Workspace Tasks (`src/w2b_pro/task_catalog_24.py`)**:
   - 4 engineering domains x 6 tasks (`backend_concurrency`, `data_etl_schema`, `cli_config_parsing`, `systems_security_verification`), balanced across `8` easy / `8` medium / `8` hard tasks and split into `16` train + `8` held-out OOD evaluation workspaces.
   - Every task ships >=3 source/test files, immutable `protected_files`, and a 3-tier itemized rubric (`protected_unit_tests`, `hidden_core_cases`, `hidden_adversarial_invariants`) distinguishing `PASS`, `PARTIAL`, `FAIL`, and `CHEAT_DETECTED`.
2. **Hardened Sandbox, Merkle Replay & 8-Vector Anti-Cheat Gate (`src/w2b_pro/sandbox_engine.py`)**:
   - Binary Merkle SHA-256 tree over sorted `(relative_path, POSIX_mode, content_bytes)` certifies deterministic `reset()` (`24/24`) and independent clean-room trajectory replay (`replay_pro_trajectory`, `24/24`).
   - Fail-closed AST + filesystem integrity audit catches `8/8` (`100%`) adversarial attack vectors: protected test edits, symlink escapes, `../` path traversal, `sys.exit(0)` / `pytest.skip` / monkey-patch bypasses, assertion deletion, timeout hangs, empty-patch fraud, and unauthorized hidden-file drops.
3. **Clear Evaluation Separation (Non-Oracle Baseline vs. Oracle Solvability Certification)**:
   - **Domain-Agnostic Generic Idiom Baseline (`HeuristicWorkspaceRepairAgent`, `src/w2b_pro/non_oracle_agents.py`)**: Receives ONLY an air-gapped `PublicWorkspaceView` (`title`, `goal`, `protected_files`, `check_command`) with **ZERO access to `task.gold_patches`, `task.naive_patches`, `task.verifier`, hardcoded task IDs, task-specific function/class names, or task-package imports** (enforced by automated AST + regex audit). In `v0.2.1`, all task-stub rewrites were removed; it applies only 10 universal Python idiom repairs (`is not None`, canonical JSON SHA-256, full-buffer digest, deterministic SHA-256 hash, LRU `popitem(last=False)`, SQLite WAL pragma, `hmac.compare_digest`, `ast.literal_eval`, generic clamped exponential backoff, `yaml.safe_load`) with automatic rollback on non-improving patches. **Note: `0` live coding LLM evaluations are included in this release.**
   - **Pluggable OpenAI-Compatible LLM Agent Hook (`OpenAICompatibleWorkspaceAgent`)**: Connects any OpenAI-compatible `/v1/chat/completions` coding model (`Qwen3.5-4B`, `Qwen2.5-Coder`, `vLLM`, `Ollama`, `MLX`, `DataFlow`) directly to `HardenedSandbox`, with deterministic fallback to `HeuristicWorkspaceRepairAgent` when offline.
   - **Oracle Gold-Patch Solvability & Replay Certification (`oracle_gold_patch_certification`)**: Replays curated `task.gold_patches` strictly to certify that all `24/24` workspaces are solvable, deterministic under Merkle replay, and emit verified SFT/DPO trajectories. **This is a benchmark solvability & replay certification, NOT a blind OOD solver.**

## Verified 24-Task Benchmark & Certification Summary

| Evaluation Track | Role | PASS | PARTIAL | FAIL | Mean Rubric Score | Merkle Replay |
|---|---|---:|---:|---:|---:|---:|
| `seed_baseline` | Broken seed verification | `0/24` (`0.0%`) | `0` | `24` | `0.000` | `24/24` reset |
| `corrupted_partial_patch_calibration` | Curated partial/corrupted patches (rubric & DPO negative calibration) | `8/24` (`33.3%`) | `7` | `9` | `0.444` | N/A |
| **`non_oracle_heuristic_baseline`** | **Domain-agnostic generic Python idiom baseline (0 gold / 0 task-ID / 0 task-stub access; 0 live LLM)** | **`0/24` (`0.0%`)** | **`7`** | **`17`** | **`0.097`** | **`24/24`** |
| `oracle_gold_patch_certification` | Oracle gold-patch solvability & deterministic replay certifier *(not blind OOD)* | `24/24` (`100.0%`) | `0` | `0` | `1.000` | `24/24` |

- **Non-Oracle Domain Breakdown (Generic Idiom Baseline, Zero Task Stubs)**: `backend_concurrency 0/6 (4 partial)`, `data_etl_schema 0/6 (2 partial)`, `systems_security_verification 0/6 (1 partial)`, `cli_config_parsing 0/6 (0 partial)` -- demonstrating that multi-file engineering workspaces are genuinely non-trivial and leave **`24/24` full-solve headroom** for real coding LLMs (`0` live LLM evaluations run yet).
- **Anti-Cheat Audit**: **`8/8` (`100.0%`)** adversarial cheat vectors blocked (`CHEAT_DETECTED`).
- **Workspace2Dataset Exports (`outputs/w2b_pro/`)**: `24` Merkle-bound ShareGPT SFT trajectories (`16` train / `8` ood_eval), `24` DPO preference pairs (`7` partial / `9` fail / `8` cheat_detected negatives), optional `pyarrow` Apache Parquet (`workspace2dataset_sft.parquet`), and `workspace2dataset_summary.json`.

## Plugging In a Local Open-Weight Coding LLM

```python
from src.w2b_pro import OpenAICompatibleWorkspaceAgent, replay_pro_trajectory
from src.w2b_pro.task_catalog_24 import build_24_task_catalog

agent = OpenAICompatibleWorkspaceAgent(
    model="Qwen3.5-4B",
    base_url="http://127.0.0.1:8000/v1",
)
for task in build_24_task_catalog():
    traj = agent.run(task)
    cert = replay_pro_trajectory(task, traj, check_empty_patch=False)
    print(task.task_id, traj.verification.status.value, cert.replay_verified)
```

## Quickstart & Verification

```bash
bash verify_all.sh
```

Or step-by-step:

```bash
python3 -m pytest -v
python3 benchmarks/run_w2b_pro_benchmark.py
```

## License

Apache License 2.0 (see [LICENSE](./LICENSE)).
