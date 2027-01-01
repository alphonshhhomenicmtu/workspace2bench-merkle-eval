# ModelScope MS-455 (AIHT2027) Track 8.1 — Workspace2Dataset / Workspace2Bench Spec

> **Event URL**: `https://modelscope.cn/active/AIHT2027` (`?topic=8.1`)  
> **Signup URL**: `https://modelscope.cn/events/455/signup` (Rolling registration closes `2027-01-10 18:00 CST`; final Track 8.1 artifact delivery early March 2027)  
> **Track**: `方向八 · 大模型数据 / 课题 8.1 — 构建 Agent 长程推理数据的开源工具`  
> **Proposer & Mentor**: `北京大学 DCAI 课题组` / `张文涛` (PKU Researcher, `OpenDCAI` Maintainer)  
> **Ecosystem Targets**: `https://github.com/OpenDCAI/DataFlow`, `https://github.com/OpenDCAI/DataFlow-WebUI`, ModelScope + GitHub (`Apache-2.0`)

---

## 1. Core Objective & Deliverables (5 Required Submission Artifacts)

1. **Open-Source Standalone Tool**: Clean, runnable engine converting real project workspaces into deterministic resettable tasks (`Workspace2Bench`) and verified tool-call trajectory training datasets (`Workspace2Dataset`), with install instructions, tests, and reproducibility scripts.
2. **Resettable Task Pack (`Workspace2Bench`)**: Curated tasks documenting source/license provenance, seed files, runtime/dependency pins, exact reset procedure (`SHA-256` manifest), expected artifacts, and outcome/constraint-based grading rules.
3. **Agent Execution Trajectories & Artifacts (`Workspace2Dataset`)**: Sequentially logged tool calls `(step_idx, tool_name, arguments, observation, duration_ms)` bound to `task_id`, `env_version`, `seed_sha256`, `artifact_sha256`, and itemized verification breakdown (preserving both solved and diagnostic failure trajectories).
4. **Automated Verification & Scoring Calibration**: Itemized constraint evaluators distinguishing **full pass (`PASS`)**, **partial completion (`PARTIAL`, e.g. wrong output format or broken auxiliary constraint)**, and **failure (`FAIL`)**, permitting valid alternative implementations while blocking test-tampering / circular cheating.
5. **Baseline Evaluation Report**: Reports `solved / total`, model/agent & tool environment, call budget, attempt count, and standardized failure taxonomy:
   - `missing_material`
   - `env_or_grader_fault`
   - `agent_execution_error`
   - `cheat_or_tamper_detected`

---

## 2. Official Acceptance Rubric

1. **Independent Reproduction & Replay**: Another operator resets a task from clean state, verifies seed `SHA-256` hashes, replays a recorded trajectory step-by-step, and obtains identical artifact hashes and itemized verification scores.
2. **Material Swap Generalization**: Replacing input files within a supported scenario (e.g., new schema/query/data table) works cleanly under the same verification & dataset pipeline.
3. **Score Calibration & Anti-Cheat Gate**: Rubric separates correct/alternative solutions from partial/buggy attempts and blocks agents modifying protected test/rubric files or hardcoding trivial test bypasses (zero circular tests).
