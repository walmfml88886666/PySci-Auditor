<div align="center">
  <img src="antigravity-plugin/assets/logo.svg" width="88" height="88" alt="PySci-Auditor logo" />
  <h1>PySci-Auditor</h1>
  <p><strong>Strictly read-only Python &amp; ML/robotics silent-bug auditor via MCP.</strong></p>
  <p>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml"><img src="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/releases"><img src="https://img.shields.io/github/v/release/walmfml88886666/PySci-Auditor?color=0d9488" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-emerald.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/python-3.12%2B-2563eb.svg" alt="Python 3.12+" />
    <img src="https://img.shields.io/badge/mode-read--only-0f766e.svg" alt="Read-Only" />
    <img src="https://img.shields.io/badge/MCP-6%20tools-7c3aed.svg" alt="6 MCP Tools" />
  </p>
  <p>
    <a href="#live-demo">Demo</a> &bull;
    <a href="#why-pysci-auditor">Architecture</a> &bull;
    <a href="#quickstart">Quickstart</a> &bull;
    <a href="#benchmarks">Benchmarks</a> &bull;
    <a href="#mcp-tools">MCP Tools</a> &bull;
    <a href="docs/architecture.md">Docs</a>
  </p>
</div>

<p align="center">
  <img src="docs/pysci_auditor_workflow.png" alt="PySci-Auditor end-to-end read-only audit workflow" width="100%" />
</p>

**PySci-Auditor** pairs general Python checks (`ruff --no-fix`, `basedpyright`, built-in AST) with scientific silent-bug detection (6 static lineages + 8 `bubblewrap`-sandboxed micro-probes) and hands structured evidence to your host LLM for independent verification.

> **Read-only guarantee:** PySci-Auditor never passes `--fix` and never modifies user source or test files. Discovery stays strictly decoupled from editing so you and your host LLM decide every change.

---

## Live Demo

Real read-only scan of [`examples/bad_sci.py`](examples/bad_sci.py) (`1.73s`, `bwrap` offline sandbox, **0 edits**):

<p align="center">
  <img src="docs/demo_cli_scan.png" alt="Terminal output from auditing examples/bad_sci.py" width="96%" />
</p>

Every alert ships with highlighted `±5`-line slices, reproducible probe evidence, and a targeted verification prompt inside `llm_triage_packet`:

<p align="center">
  <img src="docs/demo_findings_card.png" alt="Code slice highlights paired with structured triage cards" width="100%" />
</p>

<details>
<summary><strong>Reproduce this demo in Python</strong></summary>

```python
from pathlib import Path
from pysci_auditor.probes.report import run_full_python_audit

report = run_full_python_audit(Path("examples/bad_sci.py"), run_dynamic_probe="auto")
print(report.summary)
for issue in report.issues:
    print(f"[{issue.severity}] {issue.engine} {issue.rule_id} @ L{issue.line_no}: {issue.message}")
```

</details>

---

## Why PySci-Auditor?

Linters catch syntax and style bugs, yet ML and robotics scripts routinely **exit 0 while producing silently wrong results**—pre-split data leakage, `(B,1) - (B,) -> (B,B)` broadcasting, unguarded `log(0)`, wrong `clip_grad_norm_` ordering, missing `model.eval()`, or `xyzw` vs `wxyz` quaternion mismatches across simulators.

<p align="center">
  <img src="docs/pysci_auditor_architecture.png" alt="Standard linter vs PySci-Auditor two-layer architecture" width="100%" />
</p>

- **Zero action bias** — strictly separates finding issues from editing code.
- **OS-level `bwrap` sandbox** — `run_dynamic_probe="auto"` runs offline, read-only, with AST-imported sibling `.py` mounts only (blocks `.env`, `.txt`, `~/.ssh`, and secret env vars). Falls back to static-only if `bwrap` is missing.
- **Cross-layer fusion & noise control** — upgrades matching static + dynamic hits to `hybrid / confirmed`, merges `NPY002` + RNG, collapses repeated rules (`>5` → `3` samples), and supports `git_diff_only=True`.
- **Feedback memory** — optionally persists verified `M+` / `M-` fingerprints in plugin-owned `data/auditor_ledger.db` (compacted via `Auto Dream` to `<25 KB` `data/MEMORY.md`).

Deep-dive rationale and trade-offs: [`docs/architecture.md`](docs/architecture.md).

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/walmfml88886666/PySci-Auditor.git
cd PySci-Auditor
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Optional runtime engines:

```bash
# Ubuntu / Debian: enable offline bwrap sandboxing for Layer 2B
sudo apt-get install -y bubblewrap

# PyTorch CPU (backward-hook & on-demand detect_anomaly probes)
pip install torch --index-url https://download.pytorch.org/whl/cpu

# Optional MuJoCo smoke check in check_scientific_runtime()
pip install mujoco
```

### 2. Connect to Your MCP Host

```bash
pysci-auditor-mcp --transport stdio
# or Streamable HTTP:
pysci-auditor-mcp --transport streamable-http --port 8766
```

Ready-to-use templates live in [`examples/host_configs/`](examples/host_configs/) and [`antigravity-plugin/`](antigravity-plugin/):

- **OpenAI Codex CLI** — [`codex_mcp_snippet.toml`](examples/host_configs/codex_mcp_snippet.toml)
- **ChatGPT Developer Mode** — [`chatgpt_developer_mode.json`](examples/host_configs/chatgpt_developer_mode.json)
- **DeepSeek Harness** — [`deepseek_harness_plugin.json`](examples/host_configs/deepseek_harness_plugin.json)
- **Antigravity Plugin** — [`antigravity-plugin/`](antigravity-plugin/)

---

## Benchmarks

Read-only evaluations on public benchmarks and real open-source ML/robotics repositories (no dataset-specific rules):

<p align="center">
  <img src="docs/demo_benchmarks.png" alt="External benchmark evaluation before vs after general fixes" width="100%" />
</p>

| Benchmark / Repo | Metric | Before | After |
| :--- | :--- | :---: | :---: |
| **`PyCQA/bandit` (`examples/`)** | Total alerts / files w/ sec hits | 8,325 / 36 of 92 | **556 / 71 of 92** (`-93.3%` noise) |
| **`Json604/silentbug-bench`** | TP (14 bugs) / Control FPR (4) | 21.4% / 25.0% | **35.7% / 0.0%** (`0` bwrap errors) |
| **`karpathy/nanoGPT`** | Layer 1 / Layer 2 alerts | 86 / 3 | **65 / 0** |
| **`OrderLab/TrainCheck`** | `84911.py` / `mnist.py` L2 FPs | 1 / 2 | **0 / 0** |
| **Robotics (`mjctrl`, `pink`, `brax/envs`)** | Sim-contract FPs (12/12 matrix) | — | **0** (`brax`: 1 non-sim alert) |

---

## What It Detects

| Layer | Categories | Representative Checks |
| :--- | :--- | :--- |
| **Layer 1 · General** *(Zero exec)* | `syntax_error`, `undefined_or_import`, `type_error`, `bug_risk`, `security_risk`, `scientific_api_norm`, `style_and_best_practice` | Ruff `E9`/`F`/`B`/`S`/`NPY` (`--no-fix`), BasedPyright types (`reportMissingImports` → low), built-in AST fallback (`eval`/`exec`/`pickle`/`shell=True`, mutable defaults, bare `except`), per-file noise collapse |
| **Layer 2 · Scientific** *(AST + bwrap)* | `data_leakage`, `rng_contamination`, `autograd_breakage`, `broadcast_reduction`, `numerical_instability`, `sim_geometry_contract` | Pre-split `fit`/target `groupby`, unseeded RNG & `DataLoader` workers, two-sided `clip_grad` & `eval()` flow, `(B,1)-(B,)` probe & `@jaxtyped`, `log(0)` & Hypothesis counterexamples, `xyzw` vs `wxyz` across 12 sim ecosystems & `dt > 0.05` |

---

## MCP Tools

| Tool | Scope | Executes Target? | Purpose |
| :--- | :--- | :---: | :--- |
| `check_scientific_runtime` | Env | No | Reports `ok` / `missing` / `timeout` / `failed` per engine |
| `audit_python_general` | Layer 1 | No | `ruff --no-fix` + `basedpyright` + built-in AST + noise collapse |
| `audit_silent_bugs` | Layer 2 | `auto` (`bwrap`) | 6 static AST lineages + 8 sandboxed micro-probes |
| `run_full_python_audit` | L1 + L2 | `auto` (`bwrap`) | Fused audit, `M-` suppression, `git_diff_only`, `llm_triage_packet` |
| `record_triage_feedback` | DB | No | Saves verified `M+` / `M-` verdicts inside plugin SQLite DB |
| `consolidate_auditor_auto_dream` | Index | No | Compacts feedback DB into `<25 KB` `data/MEMORY.md` |

---

## Security Model

- **Zero target execution** in Layer 1 and Layer 2A (`static_ast`).
- **`bwrap` hard sandbox** in Layer 2B: `--unshare-all`, `--new-session`, `--die-with-parent`, `--clearenv`, read-only OS/Python mounts, AST-imported sibling `.py` mounts only, ephemeral temp dir, `RLIMIT_CPU=14s`, `RLIMIT_FSIZE=32MB`, `RLIMIT_NOFILE=256`, 15s timeout, max 12 files per run.
- **Safe fallback**: Without `bwrap`, `auto` sets `dynamic_status="disabled"` and never runs target code. See [`SECURITY.md`](SECURITY.md).

---

## Inspirations & Related Projects

| Project | Role in PySci-Auditor |
| :--- | :--- |
| [**astral-sh/ruff**](https://github.com/astral-sh/ruff) | Built-in Layer 1 linter (`--no-fix` read-only) |
| [**DetachHead/basedpyright**](https://github.com/DetachHead/basedpyright) | Built-in Layer 1 static type checker |
| [**HypothesisWorks/hypothesis**](https://github.com/HypothesisWorks/hypothesis) | Built-in Layer 2B bounded property-based counterexample generator |
| [**The-PR-Agent/pr-agent**](https://github.com/The-PR-Agent/pr-agent) | Inspired `git_diff_only=True` scanning & low-noise triage cards |
| [**deepchecks/deepchecks**](https://github.com/deepchecks/deepchecks) | Inspired data-leakage checks (complements runtime data-distribution validation) |
| [**OrderLab/TrainCheck**](https://github.com/OrderLab/TrainCheck) | Inspired `clip_grad` order, `eval()` flow & backward-hook invariants |
| [**semgrep/semgrep**](https://github.com/semgrep/semgrep) ([MCP](https://github.com/semgrep/mcp)) | Complementary external SAST rule engine (not bundled) |
| [**jaxtyping**](https://github.com/patrick-kidger/jaxtyping) + [**beartype**](https://github.com/beartype/beartype) | Runtime tensor shape/dtype contract checking |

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
│   ├── pysci_auditor_architecture.{html,png}
│   ├── demo_cli_scan.{html,png}
│   ├── demo_findings_card.{html,png}
│   └── demo_benchmarks.{html,png}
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

## Development & Community

```bash
pytest -q -rs
ruff check --no-fix --select E9,F,B src tests
basedpyright --level error src/pysci_auditor/core src/pysci_auditor/config.py src/pysci_auditor/memory
```

- Questions, rule ideas & false-positive discussions: [GitHub Discussions](https://github.com/walmfml88886666/PySci-Auditor/discussions)
- Bugs & feature requests: [Issues](https://github.com/walmfml88886666/PySci-Auditor/issues) · [CONTRIBUTING.md](CONTRIBUTING.md)

## License

[MIT License](LICENSE)
