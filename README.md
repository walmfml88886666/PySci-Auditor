<div align="center">
  <img src="antigravity-plugin/assets/logo.svg" width="104" height="104" alt="PySci-Auditor logo" />
  <h1>PySci-Auditor</h1>
  <p><strong>Strictly read-only two-layer Python code auditor for general engineering, PyTorch/ML research, and robotics simulation.</strong></p>
  <p>Combines <code>ruff --no-fix</code>, <code>basedpyright</code>, and built-in AST rules with 6 scientific silent-bug lineages and 8 <code>bubblewrap (bwrap)</code>-sandboxed dynamic micro-probes—returning structured evidence for host-LLM triage without ever modifying user code.</p>
  <p>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml"><img src="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/releases"><img src="https://img.shields.io/github/v/release/walmfml88886666/PySci-Auditor?color=0d9488" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-emerald.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/python-3.12%2B-2563eb.svg" alt="Python 3.12+" />
    <img src="https://img.shields.io/badge/mode-strictly%20read--only-0f766e.svg" alt="Strictly Read-Only" />
    <img src="https://img.shields.io/badge/sandbox-bubblewrap-b45309.svg" alt="bwrap Sandbox" />
    <img src="https://img.shields.io/badge/MCP-6%20tools-7c3aed.svg" alt="6 MCP Tools" />
  </p>
  <p>
    <a href="#why-pysci-auditor">Why?</a> •
    <a href="#architecture--workflow">Architecture</a> •
    <a href="#quickstart">Quickstart</a> •
    <a href="#mcp-tools">MCP Tools</a> •
    <a href="#benchmarks">Benchmarks</a> •
    <a href="#security-model">Security</a>
  </p>
</div>

---

## Why PySci-Auditor?

Traditional linters catch syntax errors and style issues, yet scientific, deep-learning, and robotics scripts frequently **exit with code 0 while producing silently wrong results**—data leakage before `train_test_split`, `clip_grad_norm_` placed before `backward()` or after `step()`, missing `model.eval()` before validation, implicit `(B, 1) - (B,) -> (B, B)` broadcasting, unguarded `log(0)`, or `xyzw` vs `wxyz` quaternion mismatches across simulators.

At the same time, automated repair agents often suffer from *action bias*—patching code on noisy or unverified alerts. **PySci-Auditor** draws a hard boundary:

> **Read-only guarantee:** PySci-Auditor **only discovers issues, collects evidence, and emits verification prompts**. It never passes `--fix` and never edits user source or test files. The host LLM independently verifies every finding against code context, and any subsequent edits happen strictly outside the plugin under user control.

### Key Highlights
- **Two complementary layers**: Layer 1 general Python (`ruff --no-fix` + `basedpyright` + built-in AST fallback) paired with Layer 2 scientific silent-bug detection (6 static lineages + 8 sandboxed micro-probes).
- **OS-level `bubblewrap (bwrap)` sandboxing**: Defaults to `run_dynamic_probe="auto"`—network-isolated (`--unshare-all`), `--clearenv`, read-only OS/Python mounts, least-privilege AST-imported sibling `.py` mounts only (blocks `.env`, `.txt`, `~/.ssh`, and secret env vars). Automatically falls back to static-only when `bwrap` is unavailable.
- **Cross-layer evidence fusion & noise control**: Upgrades matching static + dynamic hits to `hybrid / confirmed`, deduplicates `NPY002` + RNG, collapses per-file noisy repeated rules (`>5` alerts → `3` samples + `collapsed_additional`), and supports incremental `git_diff_only=True` scanning.
- **Multi-engine robotics & simulation contracts**: Detects `xyzw` (`scipy.spatial.transform`, `pybullet`, `ros`, `gazebo`, `pinocchio`, `newton`) vs `wxyz` (`mujoco`, `isaac_lab`, `genesis`, `brax`, `drake`, `transforms3d`) quaternion mixing, oversized `dt`/`setTimeStep > 0.05`, and common degree literals fed directly to `sin`/`cos`/`tan`.
- **Host-LLM triage feedback memory**: Persists verified `M+` real issue patterns and `M-` false-positive fingerprints inside its own `data/auditor_ledger.db`, compacted via `Auto Dream` into `<25 KB` `data/MEMORY.md`.

---

## Architecture & Workflow

For design rationale, academic inspirations (`TrainCheck`, `jaxtyping + beartype`, `deepchecks`, `agentic-pbt`, `PR-Agent`, `detect_anomaly`), and trade-offs, read [docs/architecture.md](docs/architecture.md).

<details open>
<summary><strong>End-to-End Read-Only Audit Workflow</strong></summary>

![PySci-Auditor End-to-End Read-Only Workflow](docs/pysci_auditor_workflow.png)

</details>

<details>
<summary><strong>Architecture, Swimlanes &amp; Full Issue Taxonomy</strong></summary>

![PySci-Auditor Architecture and Detection Matrix](docs/pysci_auditor_architecture.png)

</details>

---

## Quickstart

### Install

```bash
git clone https://github.com/walmfml88886666/PySci-Auditor.git
cd PySci-Auditor
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Optional runtime engines for full Layer 2 dynamic probing:

```bash
# PyTorch CPU (for backward-hook & on-demand detect_anomaly probes)
pip install torch --index-url https://download.pytorch.org/whl/cpu

# Optional lightweight MuJoCo smoke check in check_scientific_runtime()
pip install mujoco
```

For Linux `bwrap` sandboxing, install `bubblewrap`:

```bash
sudo apt-get install -y bubblewrap   # Debian / Ubuntu
```

### Run the Demo Audit (Read-Only)

Try running PySci-Auditor against the included [examples/bad_sci.py](examples/bad_sci.py) file:

```python
from pathlib import Path
from pysci_auditor.probes.report import run_full_python_audit

report = run_full_python_audit(Path("examples/bad_sci.py"), run_dynamic_probe="auto")
print(report.summary)
for issue in report.issues:
    print(f"[{issue.severity}] {issue.engine} {issue.rule_id} @ L{issue.line_no}: {issue.message}")
```

### Connect via MCP

Ready-to-use configuration templates live under [examples/host_configs/](examples/host_configs/) and [antigravity-plugin/](antigravity-plugin/):

- **OpenAI Codex CLI** (`~/.codex/config.toml`): see [codex_mcp_snippet.toml](examples/host_configs/codex_mcp_snippet.toml)
- **ChatGPT Developer Mode** (Streamable HTTP on `:8766`): see [chatgpt_developer_mode.json](examples/host_configs/chatgpt_developer_mode.json)
- **DeepSeek Harness**: see [deepseek_harness_plugin.json](examples/host_configs/deepseek_harness_plugin.json)
- **Antigravity Plugin**: copy/load [antigravity-plugin/](antigravity-plugin/)

Launch manually over `stdio` or `streamable-http`:

```bash
pysci-auditor-mcp --transport stdio
# or
pysci-auditor-mcp --transport streamable-http --port 8766
```

---

## MCP Tools

| Tool | Layer / Scope | Executes Target Code? | Purpose |
| :--- | :--- | :---: | :--- |
| `check_scientific_runtime` | Environment | No | Reports `ok` / `missing` / `timeout` / `failed` for `ruff`, `basedpyright`, `bwrap`, `torch`, and `mujoco` |
| `audit_python_general` | Layer 1 | No | `ruff --no-fix` + `basedpyright` + built-in AST fallback + noisy-rule collapsing |
| `audit_silent_bugs` | Layer 2 | `auto` (`bwrap`) | 6-lineage scientific silent-bug `static_ast` + 8 sandboxed dynamic micro-probes |
| `run_full_python_audit` | Layer 1 + 2 | `auto` (`bwrap`) | Fused audit, `M-` suppression, `git_diff_only` support, and `llm_triage_packet` |
| `record_triage_feedback` | Memory DB | No | Records host-LLM/user verdicts (`confirmed` → `M+` / `false_positive` → `M-`) |
| `consolidate_auditor_auto_dream` | Memory Index | No | Compacts `M+` / `M-` records into `<25 KB` `data/MEMORY.md` |

---

## Detection Matrix

| Layer | Category | Examples |
| :--- | :--- | :--- |
| **Layer 1** | `syntax_error` | Ruff `E9`/`invalid-syntax`, `AST001` |
| **Layer 1** | `undefined_or_import` | Ruff `F821–F823`/`F811`/`F401`/`F841`, `reportMissingImports` (downgraded to low) |
| **Layer 1** | `type_error` | BasedPyright return/arg mismatches, unbound vars, `None` dereferences |
| **Layer 1** | `bug_risk` | Mutable defaults, late-binding closures, bare `except`, tuple `assert`, literal `is` |
| **Layer 1** | `security_risk` | `eval`/`exec`, `pickle.load`, unsafe `yaml.load`, `subprocess(shell=True)`, hardcoded secrets |
| **Layer 1** | `scientific_api_norm` | Ruff `NPY*` (e.g., `NPY002` legacy NumPy global RNG fused with Layer 2) |
| **Layer 1** | `style_and_best_practice` | High-SNR `PIE`/`SIM`/`RUF` + per-file collapsing (`>5` → `3` samples) |
| **Layer 2** | `data_leakage` | Pre-split `fit`/`fit_transform`/global stats, target `groupby` leakage, batch permutation probe |
| **Layer 2** | `rng_contamination` | Unseeded global RNG, `DataLoader(num_workers>0)` without `worker_init_fn`, loop seed resets |
| **Layer 2** | `autograd_breakage` | Active `.detach()`/`.data`/`.item()`, `no_grad` backward/step, two-sided `clip_grad` order, missing `eval()` |
| **Layer 2** | `broadcast_reduction` | `(B,1) - (B,)` broadcast probe, missing `dim=`, `.view()` after `transpose`, missing `@jaxtyped` |
| **Layer 2** | `numerical_instability` | Unguarded `log`/softmax `exp`, double `softmax`, Hypothesis minimal counterexamples |
| **Layer 2** | `sim_geometry_contract` | Cross-ecosystem `xyzw` vs `wxyz` mismatch, `dt`/`setTimeStep > 0.05`, degrees-in-trig, norm drift |

---

## Benchmarks

Evaluated read-only against external public benchmarks and real open-source repositories:

| Benchmark / Repo | Metric | Before Fixes | After Fixes | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **`Json604/silentbug-bench`** | TP (14 bugs) | 3/14 (21.4%) | **5/14 (35.7%)** | Added `tb-07-bn-pollute` & `tb-09-clip-before` |
| **`Json604/silentbug-bench`** | Control FPR | 1/4 (25.0%) | **0/4 (0.0%)** | Logging `.item()` false positives cleared |
| **`Json604/silentbug-bench`** | `bwrap` errors | `ModuleNotFoundError` | **0** | AST-imported sibling `.py` read-only mounts |
| **`karpathy/nanoGPT`** | L1 / L2 alerts | 86 / 3 | **65 / 0** | Zero Layer 2 false positives |
| **`OrderLab/TrainCheck`** | `84911.py` / `mnist.py` L2 | 1 / 2 | **0 / 0** | Exempts `.item()` logs & dict counter `+=` |
| **`PyCQA/bandit` (`examples/`)** | Total alerts / files w/ sec hits | 8,325 / 36 of 92 | **556 / 71 of 92** | 93.3% noise cut; unmasked security alerts |

Multi-engine robotics evaluation: **12 / 12** synthetic cross-ecosystem matrix tests passed; `mjctrl` (L2=0), `pink` (L2=0), and `brax/envs` (L2=1 non-sim alert, 0 `sim_geometry_contract` false positives).

---

## Security Model

- **Zero target execution** in Layer 1 and Layer 2A (`static_ast`).
- **`bwrap` hard sandbox** in Layer 2B (`run_dynamic_probe="auto"`): `--unshare-all`, `--new-session`, `--die-with-parent`, `--clearenv`, read-only OS/Python mounts, AST-imported sibling `.py` mounts only, ephemeral writable temp directory, `RLIMIT_CPU=14s`, `RLIMIT_FSIZE=32MB`, `RLIMIT_NOFILE=256`, 15s wall timeout, max 12 files per run.
- **No `bwrap`? No automatic execution.** `auto` sets `dynamic_status="disabled"` and `dynamic_isolation="disabled"`. See [SECURITY.md](SECURITY.md) for details.

---

## Project Structure

```text
PySci-Auditor/
├── pyproject.toml
├── LICENSE
├── CHANGELOG.md
├── PROJECT_RULE.md
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
├── .github/
│   ├── workflows/ci.yml
│   ├── ISSUE_TEMPLATE/
│   └── pull_request_template.md
├── antigravity-plugin/           # Plugin manifest, rules, skill, verifier agent, SVG logo
├── docs/
│   ├── architecture.md
│   ├── pysci_auditor_workflow.{html,png}
│   └── pysci_auditor_architecture.{html,png}
├── examples/
│   ├── bad_sci.py
│   └── host_configs/
├── src/pysci_auditor/
│   ├── config.py
│   ├── core/state.py
│   ├── probes/                   # layer1_general, static_ast, sandbox, worker, dynamic_microprobe, report, runtime, fs_utils
│   ├── memory/                   # store (M+/M-) & auto_dream (<25KB MEMORY.md)
│   └── adapters/                 # mcp_server (6 read-only tools) & host_configs
└── tests/
    ├── test_sandbox_and_examples.py
    ├── test_silent_bugs_benchmark.py
    └── test_two_layer_readonly_audit.py
```

---

## Development & Testing

```bash
pytest -q -rs
ruff check --no-fix --select E9,F,B src tests
basedpyright --level error src/pysci_auditor/core src/pysci_auditor/config.py src/pysci_auditor/memory
```

## Contributing & Community

- Ask questions, propose new scientific rules, or share false-positive case studies in [GitHub Discussions](https://github.com/walmfml88886666/PySci-Auditor/discussions).
- File bugs, feature requests, or false positives via [Issues](https://github.com/walmfml88886666/PySci-Auditor/issues).
- Contributions are welcome—please read [CONTRIBUTING.md](CONTRIBUTING.md) first.

## License

Released under the [MIT License](LICENSE).
