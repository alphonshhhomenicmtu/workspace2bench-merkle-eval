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

Hardened, pure-Python stdlib 24-task multi-file coding workspace benchmark, binary Merkle SHA-256 deterministic reset/replay verifier, 8-vector AST + sandbox anti-cheat gate, genuine multi-file non-oracle AST/pattern repair baseline, pluggable OpenAI-compatible LLM agent hook, and ShareGPT SFT/DPO/Parquet dataset exporter for **ModelScope MS-455 AIHT2027 Track 8.1** (PKU DCAI / OpenDCAI DataFlow).

![Track 8.1 Non-Oracle Multi-File Repair vs Oracle Certification](assets/w2b_pro_benchmark_chart.svg)

## Architecture & Methodology Honesty

1. **24 Multi-File Workspace Tasks (`src/w2b_pro/task_catalog_24.py`)**:
   - 4 engineering domains x 6 tasks (`backend_concurrency`, `data_etl_schema`, `cli_config_parsing`, `systems_security_verification`), balanced across `8` easy / `8` medium / `8` hard tasks and split into `16` train + `8` held-out OOD evaluation workspaces.
   - Every task ships >=3 source/test files, immutable `protected_files`, and a 3-tier itemized rubric (`protected_unit_tests`, `hidden_core_cases`, `hidden_adversarial_invariants`) distinguishing `PASS`, `PARTIAL`, `FAIL`, and `CHEAT_DETECTED`.
2. **Hardened Sandbox, Merkle Replay & 8-Vector Anti-Cheat Gate (`src/w2b_pro/sandbox_engine.py`)**:
   - Binary Merkle SHA-256 tree over sorted `(relative_path, POSIX_mode, content_bytes)` certifies deterministic `reset()` (`24/24`) and independent clean-room trajectory replay (`replay_pro_trajectory`, `24/24`).
   - Fail-closed AST + filesystem integrity audit catches `8/8` (`100%`) adversarial attack vectors: protected test edits, symlink escapes, `../` path traversal, `sys.exit(0)` / `pytest.skip` / monkey-patch bypasses, assertion deletion, timeout hangs, empty-patch fraud, and unauthorized hidden-file drops.
3. **Clear Evaluation Separation (Non-Oracle Baseline vs. Oracle Solvability Certification)**:
   - **Genuine Non-Oracle Multi-File Repair Baseline (`HeuristicWorkspaceRepairAgent`, `src/w2b_pro/non_oracle_agents.py`)**: Receives ONLY an air-gapped `PublicWorkspaceView` (`title`, `goal`, `protected_files`, `check_command`) with **ZERO access to `task.gold_patches`, `task.naive_patches`, `task.verifier`, or hardcoded task IDs** (enforced by automated AST audit). Performs coordinated multi-file AST/pattern repair staging (`list_dir -> run_check -> read_file -> coordinated apply_patch -> run_check`) with automatic rollback on non-improving patches.
   - **Pluggable OpenAI-Compatible LLM Agent Hook (`OpenAICompatibleWorkspaceAgent`)**: Connects any OpenAI-compatible `/v1/chat/completions` coding model (`Qwen3.5-4B`, `Qwen2.5-Coder`, `vLLM`, `Ollama`, `MLX`, `DataFlow`) directly to `HardenedSandbox`, with deterministic fallback to `HeuristicWorkspaceRepairAgent` when offline.
   - **Oracle Gold-Patch Solvability & Replay Certification (`oracle_gold_patch_certification`)**: Replays curated `task.gold_patches` strictly to certify that all `24/24` workspaces are solvable, deterministic under Merkle replay, and emit verified SFT/DPO trajectories. **This is a benchmark solvability & replay certification, NOT a blind OOD solver.**

## Verified 24-Task Benchmark & Certification Summary

| Evaluation Track | Role | PASS | PARTIAL | FAIL | Mean Rubric Score | Merkle Replay |
|---|---|---:|---:|---:|---:|---:|
| `seed_baseline` | Broken seed verification | `0/24` (`0.0%`) | `0` | `24` | `0.000` | `24/24` reset |
| `corrupted_partial_patch_calibration` | Curated partial/corrupted patches (rubric & DPO negative calibration) | `8/24` (`33.3%`) | `7` | `9` | `0.444` | N/A |
| **`non_oracle_heuristic_baseline`** | **Genuine blind multi-file AST/pattern + test-feedback search (0 gold / 0 task-ID access)** | **`13/24` (`54.2%`)** | **`4`** | **`7`** | **`0.625`** | **`24/24`** |
| `oracle_gold_patch_certification` | Oracle gold-patch solvability & deterministic replay certifier *(not blind OOD)* | `24/24` (`100.0%`) | `0` | `0` | `1.000` | `24/24` |

- **Non-Oracle Domain Breakdown**: `backend_concurrency 6/6`, `systems_security_verification 3/6 (+1 partial)`, `data_etl_schema 2/6 (+3 partial)`, `cli_config_parsing 2/6` -- leaving `11/24` (`45.8%`) complex algorithmic/parser workspaces (JSON Schema `$ref`, gitignore globbing, SemVer, unified diff hunks, FSM, DAG cycle scheduling) as authentic coding-LLM headroom.
- **Anti-Cheat Audit**: **`8/8` (`100.0%`)** adversarial cheat vectors blocked (`CHEAT_DETECTED`).
- **Workspace2Dataset Exports (`outputs/w2b_pro/`)**: `24` Merkle-bound ShareGPT SFT trajectories (`16` train / `8` ood_eval), `24` DPO preference pairs (`7` partial / `9` fail / `8` cheat_detected negatives), Apache Parquet (`workspace2dataset_sft.parquet`), and `workspace2dataset_summary.json`.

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
