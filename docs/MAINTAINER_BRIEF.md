# Track 8.1 (`workspace2bench` v0.2.1) — Maintainer Brief & Dual-OS Launch Card

- **Target Maintainers**: `北京大学 DCAI 课题组` / `张文涛` (`PKU` Researcher, `OpenDCAI` Maintainer)
- **Upstream Alignment**: Open-source toolchain for constructing verifiable multi-file long-horizon Agent reasoning datasets (`Workspace2Dataset` / `Workspace2Bench` SFT/DPO/Parquet pipeline)
- **Suggested Dual-OS Repo Slug**: `workspace2bench-merkle-eval`
- **License**: `Apache-2.0` (verbatim `11,357 B` `LICENSE`)
- **Certified Release Artifact**: `domestic/modelscope-aiht2027-workspace2bench/release/aiht2027-track81-workspace2bench-v0.2.0.tar.gz` (`209,827 B`, `29` files, SHA-256 `ffd9fef073bbc331bab7c42263f54d37122d7db6a7340a08f90c59c87c4ecfba`)

---

## 1. ModelScope Repo Card YAML Frontmatter (Copy-Paste to ModelScope `README.md`)

```yaml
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
```

## 2. Reciprocal GitHub <-> ModelScope Cross-Link Block

```markdown
[![Open in ModelScope](https://img.shields.io/badge/Open_in-ModelScope-624AFF)](https://modelscope.cn/models/JoeyLee2026/workspace2bench-merkle-eval)
[![GitHub Repository](https://img.shields.io/badge/GitHub-workspace2bench--merkle--eval-181717?logo=github)](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval)
[![CI](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Dual Open-Source Mirror (AIHT2027 Track 8.1)**:
> - GitHub: `https://github.com/alphonshhhomenicmtu/workspace2bench-merkle-eval`
> - ModelScope: `https://modelscope.cn/models/JoeyLee2026/workspace2bench-merkle-eval`
> - Contest Portal: `https://modelscope.cn/active/AIHT2027`
```

---

## 3. Maintainer Pitch & Verified Technical Summary (EN)

`workspace2bench` is a hardened, zero-dependency core (+ optional `pyarrow` Apache Parquet export, `dataset_exporter.py:124-128`) 24-task multi-file coding workspace benchmark and verifiable Agent trajectory dataset generator featuring binary Merkle workspace replay, an 8-vector AST/sandbox anti-cheat gate, a domain-agnostic generic Python idiom baseline (zero task-stub hardcoding), a pluggable coding-LLM agent hook, and SFT/DPO/Parquet-ready exporters.

- **Strict Generic Non-Oracle Repair Discipline (`src/w2b_pro/non_oracle_agents.py`)**: `HeuristicWorkspaceRepairAgent` has **zero AST access** to `gold_patches`, `naive_patches`, `verifier`, task-id hardcoding, task-specific function/class names, or task-package imports (enforced by automated AST + regex audit). In `v0.2.1`, all 17 exact task-stub templates were removed and replaced with 10 strictly universal Python idiom repairs (`is not None`, canonical JSON SHA-256, full-buffer digest, deterministic SHA-256 hash, `OrderedDict.popitem(last=False)`, SQLite WAL pragma, `hmac.compare_digest`, `ast.literal_eval`, generic clamped exponential backoff, `yaml.safe_load`). **`0` live coding LLM evaluations are bundled yet.**
- **Verified 24-Task Benchmark Separation**:
  - **Generic Idiom Non-Oracle Baseline (Zero Task Stubs)**: **`0/24` PASS + `7/24` PARTIAL** (mean rubric score **`0.097`**; `backend_concurrency: 4 partial`, `data_etl_schema: 2 partial`, `systems_security_verification: 1 partial`, `cli_config_parsing: 0 partial`) with **`24/24` binary Merkle replay**, confirming genuine non-trivial multi-file headroom (`24/24` full-solve room for coding LLMs).
  - **Oracle Gold-Patch & Anti-Cheat Certification** (explicitly separated): **`24/24`** gold pass, **`8/8` anti-cheat vectors blocked**, and `corrupted_partial_patch_calibration` **`8/24` PASS / `7 PARTIAL` / `9 FAIL` (`0.444`)**.
- **Verification**: **`21/21` pytest PASS** (`0` fail, `0` skip) + 24-task benchmark & export CLI + 2-panel SVG (`assets/w2b_pro_benchmark_chart.svg`).

---

## 4. 开源维护者评审要点与验证摘要（中文）

`workspace2bench` 面向 `OpenDCAI` 长程代码 Agent 推理数据集构建与可验证评测，提供零外部依赖核心（Parquet 导出按需依赖 `pyarrow`，见 `dataset_exporter.py:124-128`）、24 个多文件真实工程工作区任务、二进制 Merkle 树状态回放、8 维 AST/沙箱防作弊门与 SFT/DPO 数据导出管道：

- **严格通用零先知修复（自动化 AST + 正则审计）**：`v0.2.1` 已彻底移除所有任务特定函数/类名与模块导入模板，仅保留 10 条通用 Python 惯用法修复规则；不接触 `gold_patches / naive_patches / verifier` 或任务 ID（当前不含实跑 Coding LLM 结果，可直连 `OpenAICompatibleWorkspaceAgent`）。
- **24 任务严格分栏评测**：通用惯用法基线 **`0/24 PASS` + `7/24 PARTIAL`**（均分 **`0.097`**，证明题库具备真实多文件难度与充足 LLM 提升空间），**`24/24`** 二进制 Merkle 逐位回放一致；显式隔离的 Oracle 黄金补丁认证 `24/24` 全通、**`8/8` 防作弊攻击向量全拦**。
- **开箱即用验证**：**`21/21` pytest** 全绿 + 24 任务导出 CLI 与图表一键复现。

---

## 5. Upstream Integration Roadmap & Honest Scope Caveats

- **Upstream Seams**: Modular task-factory, Merkle trajectory verifier, and SFT/DPO exporter designed for direct integration with `OpenDCAI` data pipelines and containerized SWE-bench-style coding-agent evaluation.
- **Honest Caveats**: Zero live coding-LLM runs are included yet (`HeuristicWorkspaceRepairAgent` is strictly a generic Python idiom pipeline baseline achieving `0/24` full pass and `7/24` partial credit); large-scale live coding-LLM rollout collection over external GitHub repositories is a post-screening milestone.

## 6. One-Command Reproducibility

```bash
tar -xzf aiht2027-track81-workspace2bench-v0.2.0.tar.gz && cd aiht2027-track81-workspace2bench-v0.2.0
bash verify_all.sh
```
