# Changelog

All notable changes to **PySci-Auditor** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-30

### Added
- **Four-state audit provenance contract** (`src/pysci_auditor/core/provenance.py`): every `Layer1Report`, `SilentBugReport`, and `FullPythonAuditReport` (plus `llm_triage_packet`) now emits `audit_state` (`PASS` / `FAIL` / `UNKNOWN` / `NOT_RUN`), `preflight_resolved`, `audit_state_reason`, `auditor_version`, `config_hash` (24-char SHA-256 of normalized options, rule sets, engine versions, and suppressed-fingerprint digest), and `report_digest`.
- Enforced **"silence is not evidence"**: missing `auditor_version` or `config_hash`, zero scanned files, `incomplete` dynamic probing, or `missing`/`timeout`/`failed` engines strictly yield `UNKNOWN` (`preflight_resolved=False`) instead of `PASS`. Unchanged `git_diff_only` trees report `NOT_RUN` with provenance attached.
- **SQLite ledger migration** (`AuditorLedger`): idempotently adds `audit_state`, `auditor_version`, `config_hash`, and `preflight_resolved` columns to existing `audit_runs` tables without altering historical rows, and adds `get_audit_run()`.
- Regression suite `tests/test_audit_state_provenance.py` covering version sync, four-state precedence, `config_hash` determinism/sensitivity, legacy DB migration, and MCP ledger persistence.

## [0.4.0] - 2026-12-26

### Added
- Polished PyPI/GitHub-ready README with badges, demo walkthrough (`examples/bad_sci.py`), detection matrix, benchmark tables, security model summary, and multi-host MCP templates (`examples/host_configs/`).
- Documented cross-ecosystem robotics simulation evaluation (`12/12` matrix plus `mjctrl`, `pink`, and `brax/envs`).
- Published `CHANGELOG.md` and aligned package/plugin versions to `0.4.0`.

## [0.3.0] - 2026-12-26

### Added
- High-resolution English workflow (`docs/pysci_auditor_workflow.png`) and architecture/taxonomy (`docs/pysci_auditor_architecture.png`) diagrams with self-contained HTML sources.
- Comprehensive architecture, research lineage, and external benchmark report (`docs/architecture.md`).

## [0.2.0] - 2026-12-26

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running read-only `ruff check --no-fix`, `basedpyright`, and `pytest`.
- Structured issue templates (`bug_report.yml`, `feature_request.yml`, `false_positive.yml`) and pull request checklist template.
- Community governance files: `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md`.

## [0.1.0] - 2026-12-26

### Added
- Initial public strictly read-only release of **PySci-Auditor**.
- **Layer 1**: `ruff check --no-fix`, `basedpyright`, built-in zero-dependency AST safety/bug fallback, and per-file noisy-rule collapsing (`>5` alerts → `3` samples + `collapsed_additional`).
- **Layer 2A**: 6-lineage scientific silent-bug `static_ast` (data leakage, RNG/DataLoader, autograd breakage with two-sided `clip_grad` order and control-flow `eval()` tracking, broadcasting/`@jaxtyped`, numerical/cross-line `clip`/double softmax, and multi-engine robotics simulation contracts).
- **Layer 2B**: 8 `bubblewrap (bwrap)`-sandboxed dynamic micro-probes (`run_dynamic_probe="auto"`) with least-privilege AST-imported sibling `.py` read-only mounts and automatic static-only fallback.
- **MCP Server**: 6 strictly read-only tools (`check_scientific_runtime`, `audit_python_general`, `audit_silent_bugs`, `run_full_python_audit`, `record_triage_feedback`, `consolidate_auditor_auto_dream`) plus `M+`/`M-` SQLite ledger and `Auto Dream` compaction.
- **Antigravity Plugin Template**: English `antigravity-plugin/` bundle with SVG logo, rules, skill guide, and read-only verifier agent definition.
