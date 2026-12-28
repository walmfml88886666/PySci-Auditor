# PySci-Auditor Architecture & Benchmark Notes

This document summarizes the research motivation, strictly read-only two-layer architecture, `bubblewrap (bwrap)` sandboxing model, and external benchmark evaluations behind **PySci-Auditor v0.4.0**.

> Visual diagrams: [Workflow Diagram](pysci_auditor_workflow.png) · [Architecture Diagram](pysci_auditor_architecture.png) · [Triage Packet Preview](demo_findings_card.png)

## 1. Why Strictly Read-Only?

Empirical studies on coding agents and deep-learning bugs highlight two recurring failure modes:

- **Silent bugs pass with exit code 0**: Data leakage, broken autograd graphs, implicit broadcasting `(B, 1) - (B,) -> (B, B)`, unguarded `log(0)`, wrong `clip_grad_norm_` placement, missing `model.eval()`, and cross-library quaternion order mismatches (`xyzw` vs `wxyz`) rarely crash execution yet silently invalidate scientific results.
- **Unverified auto-editing causes action bias**: Letting an automated linter or agent patch research code directly can mask errors or alter experiment semantics.

**PySci-Auditor** strictly separates **discovery and evidence collection** from **code modification**. It never passes `--fix` and never writes to any user source or test file. Instead, it hands structured `CodeIssue` entries, `±5`-line numbered code slices, and targeted `llm_verify_question` prompts to the host LLM for independent verification.

## 2. Research Lineage & Design Trade-offs

| Reference / Tool | Role in PySci-Auditor |
| :--- | :--- |
| **`OrderLab/TrainCheck`** (`arXiv:2506.14813`) | Integrated: two-sided `clip_grad_norm_`/`value_` ordering, `zero_grad()` ordering, control-flow `train() -> no_grad()` missing `eval()` tracking, and PyTorch backward-hook checks. |
| **`jaxtyping` + `beartype`** | Integrated: static check for missing `@jaxtyped` decorators plus dynamic runtime shape/dtype enforcement. |
| **`deepchecks` & `DataLeakage_Fall2023`** | Integrated: pre-split `fit`/`fit_transform` and global statistics, target-column `groupby` encoding leakage, and batch-permutation metamorphic probes. |
| **`mmaaz-git/agentic-pbt`** (`arXiv:2510.09907`) | Integrated: bounded deterministic `Hypothesis` property-based testing to surface minimal non-finite counterexamples. |
| **`Qodo / PR-Agent`** | Integrated: incremental `git_diff_only=True` scanning, structured evidence cards, and low-noise verification questions. |
| **`torch.autograd.detect_anomaly`** | Integrated on demand: zero overhead on healthy networks; triggered locally only after hooks capture `NaN`/`Inf` gradients. |
| **`ropas/pytea` (Z3 SMT)** | Out of scope (complementary): heavy SMT solving times out on complex control flow and omits leakage/robotics contracts. |
| **`Semgrep MCP`** | Out of scope (complementary): Layer 1 uses lightweight `ruff --no-fix`, `basedpyright`, and built-in AST rules instead. |
| **Silent Bugs in DL Frameworks** (Tambon et al., EMSE 2024) | Informed the 6-lineage taxonomy used in Layer 2. |

## 3. Two-Layer Engine Design

### Layer 1 — General Python Static, Type, and Security (`probes/layer1_general.py`)
- **`ruff check --no-fix --output-format json`**: Syntax, undefined/unused symbols, Bugbear, Bandit security rules (`S*`), NumPy norms (`NPY*`), and high-SNR `PIE`/`SIM`/`RUF` checks.
- **`basedpyright --outputjson`**: Cross-file type checking, attribute errors, unbound variables, and `None` dereferences. `reportMissingImports` is downgraded to `low` with a prompt checking whether it reflects an isolated interpreter.
- **Built-in zero-dependency AST fallback**: Catches syntax errors, bare `except` / `except: pass`, mutable defaults, `eval`/`exec`/`pickle`/`yaml.load` without `SafeLoader`, `subprocess(..., shell=True)`, suspected hardcoded secrets, always-true tuple assertions, and literal `is` comparisons. Deduplicates overlapping Ruff findings automatically.
- **Per-file noisy-rule collapsing**: When one rule exceeds `5` alerts in a single file (e.g., repeated `B033` set literals), keeps `3` representative samples and annotates `collapsed_additional` so high-severity findings are never truncated out of view.

### Layer 2 — Scientific Silent Bugs (`probes/static_ast.py`, `probes/sandbox.py`, `probes/dynamic_microprobe.py`)
- **6 Static AST Lineages (zero execution)**:
  1. `data_leakage`
  2. `rng_contamination` (including `DataLoader(num_workers>0)` without `worker_init_fn` and loop seed resets)
  3. `autograd_breakage` (distinguishes active `.detach()`/`.data`/`.item()` from logging, post-backward stats, `no_grad` eval chains, string-key dictionary counters `+=`, and scalar accumulators)
  4. `broadcast_reduction` (including `.view()` after `transpose`/`permute` and missing `@jaxtyped`)
  5. `numerical_instability` (including cross-line two-sided `clip`/`clamp` tracking and double `softmax`/`sigmoid`)
  6. `sim_geometry_contract` (multi-engine robotics/simulation contracts: `xyzw` ecosystems [`scipy.spatial.transform`, `pybullet`, `ros`, `gazebo`, `pinocchio`, `newton`] vs `wxyz` ecosystems [`mujoco`, `isaac_lab`, `genesis`, `brax`, `drake`, `transforms3d`], oversized `dt`/`setTimeStep > 0.05`, and common degree literals passed directly to `sin`/`cos`/`tan`)
- **8 `bwrap`-Sandboxed Dynamic Micro-Probes (`run_dynamic_probe="auto"`)**:
  - Uses Linux `bubblewrap (bwrap)` with `--unshare-all` (network & PID isolation), `--clearenv`, read-only OS/Python mounts, least-privilege AST-imported sibling `.py` mounts (blocking `.env`, `.txt`, `~/.ssh`, and unimported files), ephemeral writable temp dir, `RLIMIT_CPU=14s`, `RLIMIT_FSIZE=32MB`, `RLIMIT_NOFILE=256`, and a 15-second timeout.
  - Automatically falls back to static-only (`dynamic_isolation="disabled"`) when `bwrap` is unavailable.
  - Fuses matching static + dynamic hits into `engine="hybrid"`, `confidence="confirmed"`.

## 4. External Benchmark Results

To prevent overfitting to synthetic unit tests, the auditor was evaluated read-only against public benchmarks and real open-source repositories:

| Benchmark / Repository | Metric | Before General Fixes | After General Fixes | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **`Json604/silentbug-bench`** (14 bugs + 4 controls) | True Positives (TP) | 3 / 14 (21.4%) | **5 / 14 (35.7%)** | Newly caught `tb-07-bn-pollute` and `tb-09-clip-before`; refined `tb-03-no-eval` line localization |
| **`Json604/silentbug-bench`** | Control FPR | 1 / 4 (25.0%) | **0 / 4 (0.0%)** | Logging `.item()` false positives eliminated |
| **`Json604/silentbug-bench`** | `bwrap` dynamic errors | `ModuleNotFoundError` | **0 errors** | Least-privilege AST-imported sibling `.py` mounts enabled `torch_fn_grad:compute_loss` |
| **`karpathy/nanoGPT`** | L1 / L2 findings | 86 / 3 | **65 / 0** | Zero Layer 2 false positives |
| **`OrderLab/TrainCheck`** (`84911.py` / `mnist.py`) | Layer 2 false positives | 1 / 2 | **0 / 0** | Logging `.item()`, `no_grad`, and dict counter `+=` properly exempted |
| **`PyCQA/bandit`** (`examples/`) | Total alerts / files w/ security hits | 8,325 / 36 of 92 | **556 / 71 of 92** | 93.3% noise reduction via collapsing unmasked security alerts |

### Multi-Engine Robotics Simulation Evaluation
- Cross-ecosystem synthetic matrix (12 positive & negative cases across `ros2`, `gazebo`, `pybullet`, `scipy.spatial.transform`, `pinocchio`, `newton`, `mujoco`, `isaaclab`, `genesis`, `brax`, `drake`, `transforms3d`): **12 / 12 passed**.
- Real open-source robotics repos (read-only): `mjctrl` (3 files, L2=0), `pink` (31 files, L2=0), `brax/envs` (19 files, L2=1 non-simulation alert, **0** `sim_geometry_contract` false positives).

### Known Boundaries
- Cross-statement semantic data-flow bugs (e.g., manual array-slice leakage, custom statistical utilities) remain outside lightweight AST rules and are intentionally delegated to the host LLM during triage using `llm_triage_packet`.
