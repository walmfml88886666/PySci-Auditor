---
name: pysci-auditor
description: Strictly read-only two-layer Python code audits (Ruff --no-fix, BasedPyright, built-in AST + scientific silent-bug AST and bwrap-sandboxed dynamic probes) returning structured evidence for LLM triage. Never modifies user code.
---

# PySci-Auditor: Read-Only Two-Layer Python Code Audit & LLM Triage

> **Boundary**: This plugin is **strictly read-only and never modifies any user source or test file**. It discovers issues, collects evidence, and returns structured verification prompts for the host LLM. Whether and how to edit code is decided by the user with the host LLM, completely outside PySci-Auditor.

## Standard Read-Only Audit Workflow

1. **Runtime Self-Check (optional)**: Call `check_scientific_runtime()` to independently report `ruff`, `basedpyright`, `bwrap` sandbox, `torch` CPU autograd, and `mujoco` headless smoke-test status (`ok` / `missing` / `timeout` / `failed`).
2. **Full Two-Layer Read-Only Audit (recommended)**: Call `run_full_python_audit(target_path, run_dynamic_probe="auto", git_diff_only=False)`:
   - **Layer 1 (general static / typing / security, zero execution, never `--fix`)**: `ruff check --no-fix` + `basedpyright` + built-in zero-dependency AST rules, with per-file noisy-rule collapsing (`>5` findings of one rule collapsed to `3` samples + `collapsed_additional`);
   - **Layer 2 (6 scientific silent-bug lineages)**: `static_ast` (data leakage, RNG/DataLoader, autograd breakage with two-sided `clip_grad` ordering and control-flow `eval()` tracking, broadcasting/view/`@jaxtyped`, numerical/cross-line `clip`/double softmax, and multi-engine robotics simulation contracts for `xyzw` vs `wxyz`, `dt`/`setTimeStep`, and degrees-vs-radians) + 8 `bwrap`-sandboxed dynamic micro-probes (`auto` runs offline read-only with AST-imported sibling `.py` mounts when `bwrap` is usable, or falls back to static-only);
   - Single-layer tools: `audit_python_general` (Layer 1) and `audit_silent_bugs` (Layer 2).
3. **Sandbox, Coverage & Provenance Check**: Inspect `audit_state` (`PASS` / `FAIL` / `UNKNOWN` / `NOT_RUN`), `preflight_resolved`, `auditor_version`, `config_hash`, `report_digest`, `dynamic_isolation` (`bwrap` / `disabled` / `subprocess_fallback`), and `dynamic_status` (`completed` / `not_applicable` / `disabled` / `incomplete`). Missing provenance, zero scanned files, `incomplete` dynamic probing, or degraded engines must be surfaced as `UNKNOWN` (never `PASS`). Never pass `run_dynamic_probe="true"` when `bwrap` is unavailable without explicit user consent.
4. **Independent Host-LLM Triage (required, read-only)**: Review each entry in `issues` and `llm_triage_packet` (`context_slice` + `llm_verify_question`), label it **[Confirmed / False Positive / Needs Context]**, and check the 5 `semantic_blind_spots_to_check`.
5. **Optional Feedback Persistence**: Only after user confirmation, call `record_triage_feedback(...)` to write `M+` / `M-` into the plugin's own ledger DB, and periodically run `consolidate_auditor_auto_dream()` to compact `data/MEMORY.md`.
