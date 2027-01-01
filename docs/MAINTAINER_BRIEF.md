# Track 8.1 (`workspace2bench` v0.2.0) — Maintainer Brief & Dual-OS Launch Card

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

`workspace2bench` is a hardened, zero-dependency 24-task multi-file coding workspace benchmark and verifiable Agent trajectory dataset generator featuring binary Merkle workspace replay, an 8-vector AST/sandbox anti-cheat gate, an AST-audited blind non-oracle multi-file repair baseline, a pluggable coding-LLM agent hook, and SFT/DPO/Parquet-ready exporters.

- **Strict Blind Non-Oracle Repair Discipline (`src/w2b_pro/non_oracle_agents.py`)**: `HeuristicWorkspaceRepairAgent` has **zero AST access** to `gold_patches`, `naive_patches`, `verifier`, or task-id hardcoding (enforced by automated AST + regex audit). It uses coordinated multi-file patch staging with rollback safety across 17 generic Python AST/pattern repair templates (SQLite atomic tx, LRU+TTL OrderedDict, idempotency lock/TTL, pool `try/finally` + health, parameterized SQL, SHA-256 manifest reconcile, Decimal `ROUND_HALF_EVEN` + Hamilton split, interior interpolation, deterministic SHA-256 vnode ring, CSV normalizer).
- **Verified 24-Task Benchmark Separation**:
  - **Blind Non-Oracle Baseline**: **`13/24 (54.2% PASS)` + `4 PARTIAL`** (mean rubric score **`0.625`**) with **`24/24` binary Merkle replay**, cleanly beating `corrupted_partial_patch_calibration` (`8/24`, `0.444`).
  - **Oracle Gold-Patch & Anti-Cheat Certification** (explicitly separated): **`24/24`** gold pass and **`8/8` anti-cheat vectors blocked**.
- **Verification**: **`21/21` pytest PASS** (`0` fail, `0` skip) + 24-task benchmark & export CLI + 2-panel SVG (`assets/w2b_pro_benchmark_chart.svg`).

---

## 4. 开源维护者评审要点与验证摘要（中文）

`workspace2bench` 面向 `OpenDCAI` 长程代码 Agent 推理数据集构建与可验证评测，提供 24 个多文件真实工程工作区任务、二进制 Merkle 树状态回放、8 维 AST/沙箱防作弊门、经 AST 审计的零先知多文件修复基线与 SFT/DPO 数据导出管道：

- **严格零先知多文件修复（自动化 AST + 正则审计）**：`HeuristicWorkspaceRepairAgent` 完全不接触 `gold_patches / naive_patches / verifier` 或任务 ID 硬编码，仅凭通用 Python AST 模板与带回滚保障的多文件协同补丁求解。
- **24 任务严格分栏评测**：盲解非先知基线达成 **`13/24 (54.2% PASS)` + `4 PARTIAL`**（均分 **`0.625`**，显著优于损坏部分补丁基线 `8/24 / 0.444`），**`24/24`** 二进制 Merkle 逐位回放一致；显式隔离的 Oracle 黄金补丁认证 `24/24` 全通、**`8/8` 防作弊攻击向量全拦**。
- **开箱即用验证**：**`21/21` pytest** 全绿 + 24 任务导出 CLI 与图表一键复现。

---

## 5. Upstream Integration Roadmap & Honest Scope Caveats

- **Upstream Seams**: Modular task-factory, Merkle trajectory verifier, and SFT/DPO exporter designed for direct integration with `OpenDCAI` data pipelines and containerized SWE-bench-style coding-agent evaluation.
- **Honest Caveats**: The deterministic non-oracle solver intentionally leaves **`11/24` complex parser/graph workspaces unsolved** as authentic coding-LLM headroom; large-scale live coding-LLM rollout collection over external GitHub repositories is a post-screening milestone.

## 6. One-Command Reproducibility

```bash
tar -xzf aiht2027-track81-workspace2bench-v0.2.0.tar.gz && cd aiht2027-track81-workspace2bench-v0.2.0
bash verify_all.sh
```
