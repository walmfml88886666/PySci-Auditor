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

To avoid relying on a single synthetic demo file, **PySci-Auditor v0.4.0** was benchmarked read-only alongside **Ruff `0.17.8`** (default & `--select E9,F,B,S,NPY,PIE,SIM,RUF`), **BasedPyright `1.40.3`**, **Bandit `1.9.4`**, **Semgrep `1.190.0` (`--config p/python`)**, and **mypy `2.5.0`** across 4 public open-source repositories:

### Multi-Tool Comparison on Public Datasets

| Tool (Version) | `silentbug-bench` TP / 14 | Ctrl FP / 4 | `silentbug` Total Alerts | `bandit/examples` Sec Files / 92 | `bandit` Total Alerts | ML Repos Alerts (7 files) | Robotics Alerts (34 files) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`PySci-Auditor 0.4.0`** | **5 / 14** | **0 / 4** | 132 | **69 / 92** | **556** *(collapsed)* | 68 (`L2=0`) | 57 (`L2=0`) |
| **`Bandit 1.9.4`** | 0 / 14 | 0 / 4 | 0 | **83 / 92** | 597 | 26 | 15 |
| **`Ruff 0.17.8` (`+S,B,NPY`)** | 0 / 14 | 0 / 4 | 32 | 70 / 92 | 8,027 *(7,275 B033)* | 33 | 18 |
| **`Ruff 0.17.8` (repo cfg, no S)** | 0 / 14 | 0 / 4 | 24 | 6 / 92 | 7,720 *(7,275 B033)* | 43 | 3 |
| **`Semgrep 1.190.0` (`p/python`)** | 0 / 14 | 0 / 4 | 0 | 16 / 92 | 120 | 0 | 0 |
| **`BasedPyright 1.40.3`** | 0 / 14 | 0 / 4 | 3,569 | 0 / 92 | 1,534 | 1,179 | 1,847 |
| **`mypy 2.5.0`** | 0 / 14 | 0 / 4 | 0 | 0 / 92 | 0 | 6 | 1 |

**Scoring methodology & datasets:**
- **`Json604/silentbug-bench`** (14 defective PyTorch repos + 4 clean controls): A TP is counted **only** when a finding matches the defect class within `±5` lines of the gold location after manual review. Unrelated findings (e.g., `F841`/`RUF059` unused variables, `reportUnknown*`/`reportMissingTypeArgument` type hints) are excluded from TP counts. `PySci-Auditor` hit `tb-01-zero-grad`, `tb-03-no-eval`, `tb-07-bn-pollute`, `tb-09-clip-before`, and `tb-12-detach`.
- **`PyCQA/bandit/examples`** (92 Python security examples): Counts files flagged by security rules (`B*`, `S*`, `AST*`/security, `p/python`), run with `max_issues=2000` (no truncation). Note that **Ruff `repo cfg, no S`** inherits Bandit's own `pyproject.toml` (which does not enable `S*`); once `S*` is enabled, Ruff reaches **`70/92`**. Of Ruff's `8,027` total alerts (`7,720` without `S*`), **`7,275` (`90.6%`) originate from a single file (`long_set.py`, rule `B033`)**; the other 91 files account for `752` alerts. `PySci-Auditor` builds on Ruff/BasedPyright, adds ML/robotics silent-bug checks and the `bwrap` sandbox, and collapses per-file noisy rules (`>5 → 3`) down to **`556`** alerts without masking security hits.
- **Real-world noise & FP check** (41 open-source files): `karpathy/nanoGPT` (5 files) + `OrderLab/TrainCheck` (`84911.py`, `mnist.py`), and `mjctrl` (3 files) + `pink/pink` (31 files). Ruff is very clean on these normal repositories (`33`/`18` alerts); `PySci-Auditor` adds BasedPyright + AST checks and produces **0** Layer 2 silent-bug false positives across all 41 files.

### Multi-Engine Robotics Simulation Evaluation
- Cross-ecosystem synthetic matrix (12 positive & negative cases across `ros2`, `gazebo`, `pybullet`, `scipy.spatial.transform`, `pinocchio`, `newton`, `mujoco`, `isaaclab`, `genesis`, `brax`, `drake`, `transforms3d`): **12 / 12 passed**.
- Real open-source robotics repos (read-only): `mjctrl` (3 files, L2=0), `pink` (31 files, L2=0), `brax/envs` (19 files, L2=1 non-simulation alert, **0** `sim_geometry_contract` false positives).

### Known Boundaries
- **Bandit leads pure security (`83/92`)** because it specializes exclusively in Bandit AST security tests (`B*`).
- On **`silentbug-bench`**, `9/14` complex cross-statement bugs (e.g., `scheduler.step()` frequency, feature/label misalignment, early-stopping sign flip) remain intentionally outside lightweight AST rules and are delegated to the host LLM via `llm_triage_packet`.
- Cross-statement semantic data-flow bugs (e.g., manual array-slice leakage, custom statistical utilities) are similarly handled during host LLM triage.
