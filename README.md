<div align="center">
  <img src="antigravity-plugin/assets/logo.svg" width="84" height="84" alt="PySci-Auditor logo" />
  <h1>PySci-Auditor</h1>
  <p><strong>Strictly read-only Python &amp; ML/robotics silent-bug auditor via MCP.</strong></p>
  <p>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml"><img src="https://github.com/walmfml88886666/PySci-Auditor/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/walmfml88886666/PySci-Auditor/releases"><img src="https://img.shields.io/github/v/release/walmfml88886666/PySci-Auditor?color=0d9488" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-emerald.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/python-3.12%2B-2563eb.svg" alt="Python 3.12+" />
  </p>
  <p>
    <a href="#demo">Demo</a> &bull;
    <a href="#architecture">Architecture</a> &bull;
    <a href="#quickstart">Quickstart</a> &bull;
    <a href="#mcp-tools">MCP Tools</a> &bull;
    <a href="#evaluations">Evaluations</a> &bull;
    <a href="docs/architecture.md">Docs</a>
  </p>
</div>

<p align="center">
  <img src="docs/pysci_auditor_workflow.png" alt="PySci-Auditor read-only audit workflow" width="100%" />
</p>

> **Strictly read-only:** Never passes `--fix` and never modifies user source or test files. Every finding is handed to your host LLM with evidence and `±5`-line context for independent verification.

---

## Demo

Read-only audit of [`examples/bad_sci.py`](examples/bad_sci.py) inside an offline `bubblewrap` sandbox:

<p align="center">
  <img src="docs/demo_cli_scan.png" alt="Terminal output from auditing examples/bad_sci.py" width="96%" />
</p>

<details>
<summary><strong>Reproduce in Python</strong></summary>

```python
from pathlib import Path
from pysci_auditor.probes.report import run_full_python_audit

report = run_full_python_audit(Path("examples/bad_sci.py"), run_dynamic_probe="auto")
print(report.summary)
```

</details>

---

## Architecture

Standard linters catch syntax and style errors, yet ML and robotics scripts often **exit 0 with silently wrong results**. **PySci-Auditor** separates discovery from editing across two complementary read-only layers:

<p align="center">
  <img src="docs/pysci_auditor_architecture.png" alt="Standard linter vs PySci-Auditor architecture" width="100%" />
</p>

For triage packet previews, research lineage, and full rule taxonomy, see [`docs/architecture.md`](docs/architecture.md).

---

## Quickstart

```bash
git clone https://github.com/walmfml88886666/PySci-Auditor.git
cd PySci-Auditor
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Optional runtime engines:

```bash
sudo apt-get install -y bubblewrap                                  # Linux offline sandbox (Layer 2B)
pip install torch --index-url https://download.pytorch.org/whl/cpu  # PyTorch grad hooks
pip install mujoco                                                  # Optional smoke check
```

Run as an MCP server:

```bash
pysci-auditor-mcp --transport stdio
# or: pysci-auditor-mcp --transport streamable-http --port 8766
```

Host configuration templates: [Codex CLI](examples/host_configs/codex_mcp_snippet.toml) &middot; [ChatGPT Developer Mode](examples/host_configs/chatgpt_developer_mode.json) &middot; [DeepSeek Harness](examples/host_configs/deepseek_harness_plugin.json) &middot; [Antigravity Plugin](antigravity-plugin/).

---

## MCP Tools

| Tool | Scope | Executes Target? | Purpose |
| :--- | :--- | :---: | :--- |
| `check_scientific_runtime` | Env | No | Reports `ok` / `missing` / `timeout` / `failed` per engine |
| `audit_python_general` | Layer 1 | No | `ruff --no-fix`, `basedpyright`, built-in AST & noise collapse |
| `audit_silent_bugs` | Layer 2 | `auto` (`bwrap`) | 6 static AST lineages + 8 sandboxed micro-probes |
| `run_full_python_audit` | L1 + L2 | `auto` (`bwrap`) | Fused audit, `M-` suppression, `git_diff_only`, `llm_triage_packet` |
| `record_triage_feedback` | DB | No | Stores verified `M+` / `M-` fingerprints in plugin SQLite DB |
| `consolidate_auditor_auto_dream` | Index | No | Compacts feedback DB into `<25 KB` `data/MEMORY.md` |

---

## Evaluations

Current read-only results on public benchmarks and open-source repositories:

| Benchmark / Repo | Result |
| :--- | :--- |
| **`PyCQA/bandit` (`examples/`)** | `556` alerts after collapsing (covers `71 / 92` files with security hits) |
| **`Json604/silentbug-bench`** | `5 / 14` bugs caught, `0 / 4` control false positives, `0` `bwrap` errors |
| **`karpathy/nanoGPT`** | `0` Layer 2 false positives |
| **`OrderLab/TrainCheck`** (`84911.py`, `mnist.py`) | `0` Layer 2 false positives |
| **Robotics** (`mjctrl`, `pink`, `brax/envs`) | `12 / 12` cross-ecosystem matrix, `0` simulation-contract false positives |

---

## Security

- **Zero execution** in Layer 1 and Layer 2A (`static_ast`).
- **`bwrap` sandbox** in Layer 2B (`run_dynamic_probe="auto"`): `--unshare-all`, `--clearenv`, read-only OS/Python mounts, AST-imported sibling `.py` mounts only (blocks `.env`, `.txt`, `~/.ssh`), `15s` timeout, max `12` files.
- **Safe fallback**: Sets `dynamic_status="disabled"` when `bwrap` is unavailable. Details in [`SECURITY.md`](SECURITY.md).

---

## Project Structure

```text
PySci-Auditor/
├── antigravity-plugin/           # Manifest, rules, skill, verifier agent & SVG logo
├── docs/                         # architecture.md & clean HTML/PNG diagrams
├── examples/                     # bad_sci.py & host_configs/
├── src/pysci_auditor/
│   ├── core/                     # state.py
│   ├── probes/                   # layer1_general, static_ast, sandbox, worker, dynamic_microprobe, report
│   ├── memory/                   # store (M+/M-) & auto_dream
│   └── adapters/                 # mcp_server & host_configs
└── tests/
    ├── test_sandbox_and_examples.py
    ├── test_silent_bugs_benchmark.py
    └── test_two_layer_readonly_audit.py
```

<details>
<summary><strong>Development &amp; Tests</strong></summary>

```bash
pytest -q -rs
ruff check --no-fix --select E9,F,B src tests
basedpyright --level error src/pysci_auditor/core src/pysci_auditor/config.py src/pysci_auditor/memory
```

</details>

**Inspirations:** [Ruff](https://github.com/astral-sh/ruff) &middot; [BasedPyright](https://github.com/DetachHead/basedpyright) &middot; [Hypothesis](https://github.com/HypothesisWorks/hypothesis) &middot; [PR-Agent](https://github.com/The-PR-Agent/pr-agent) &middot; [deepchecks](https://github.com/deepchecks/deepchecks) &middot; [TrainCheck](https://github.com/OrderLab/TrainCheck) &middot; [Semgrep](https://github.com/semgrep/semgrep) &middot; [jaxtyping](https://github.com/patrick-kidger/jaxtyping) + [beartype](https://github.com/beartype/beartype)

## License

[MIT](LICENSE) &middot; [Contributing](CONTRIBUTING.md) &middot; [Discussions](https://github.com/walmfml88886666/PySci-Auditor/discussions) &middot; [Issues](https://github.com/walmfml88886666/PySci-Auditor/issues)
