"""Strictly read-only MCP Server: Layer 1 (Ruff / BasedPyright / built-in AST) and Layer 2
(scientific silent-bug AST + bwrap-sandboxed dynamic micro-probes).

Reports issues and structured triage packets only. Never modifies user code.
"""

from __future__ import annotations

import argparse
import json
import uuid
from pathlib import Path
from typing import Literal

from mcp.server.mcpserver import MCPServer

from pysci_auditor import __version__
from pysci_auditor.config import DEFAULT_CONFIG
from pysci_auditor.memory.auto_dream import run_auto_dream
from pysci_auditor.memory.store import VerifiedExperienceStore
from pysci_auditor.probes.layer1_general import run_layer1_general_audit
from pysci_auditor.probes.report import (
    run_full_python_audit as _run_full_python_audit,
)
from pysci_auditor.probes.report import (
    run_silent_bug_audit,
)
from pysci_auditor.probes.runtime import check_runtime

mcp = MCPServer("pysci-auditor", title="PySci-Auditor", version=__version__)


@mcp.tool()
def check_scientific_runtime() -> str:
    """Offline self-check for Layer 1 engines (ruff / basedpyright), bwrap sandbox, and optional scientific deps (torch CPU grad / mujoco smoke test)."""
    return json.dumps(check_runtime(), indent=2)


@mcp.tool()
def audit_python_general(
    target_path: str,
    include_rules: str = "auto",
    strict_types: bool = False,
    include_tests: bool = False,
) -> str:
    """Layer 1 read-only check: ruff --no-fix + basedpyright + built-in AST safety/bug rules (never executes or edits target code)."""
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        return json.dumps({"error": f"Target path does not exist: {p}"})
    rep = run_layer1_general_audit(
        p,
        include_rules=include_rules,
        strict_types=strict_types,
        ruff_timeout=DEFAULT_CONFIG.audit.ruff_timeout_seconds,
        pyright_timeout=DEFAULT_CONFIG.audit.pyright_timeout_seconds,
        context_window=DEFAULT_CONFIG.audit.context_window_lines,
        include_tests=include_tests,
    )
    return json.dumps(rep.model_dump(), indent=2)


@mcp.tool()
def audit_silent_bugs(
    target_path: str,
    domain_hint: str = "auto",
    run_dynamic_probe: Literal["auto", "true", "false"] = "auto",
) -> str:
    """Layer 2 read-only check: 6-lineage scientific/DL/simulation silent-bug static AST + bwrap-sandboxed dynamic micro-probes.
    Defaults to "auto": runs dynamically inside a network-isolated read-only bwrap sandbox when available, otherwise falls back to static-only.
    """
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        return json.dumps({"error": f"Target path does not exist: {p}"})
    mode: bool | str = "auto" if run_dynamic_probe == "auto" else (run_dynamic_probe == "true")
    rep = run_silent_bug_audit(p, domain_hint=domain_hint, run_dynamic_probe=mode)
    return json.dumps(rep.model_dump(), indent=2)


@mcp.tool()
def run_full_python_audit(
    target_path: str,
    domain_hint: str = "auto",
    run_dynamic_probe: Literal["auto", "true", "false"] = "auto",
    include_general: bool = True,
    strict_types: bool = False,
    max_issues: int = 80,
    git_diff_only: bool = False,
) -> str:
    """Run unified two-layer read-only audit (Layer 1 general + Layer 2 scientific silent bugs) with fusion,
    deduplication, historical false-positive suppression, optional git_diff_only mode, and an llm_triage_packet.
    Never modifies user code.
    """
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        return json.dumps({"error": f"Target path does not exist: {p}"})
    DEFAULT_CONFIG.paths.ensure_dirs()
    store = VerifiedExperienceStore(DEFAULT_CONFIG.paths.ledger_db)
    suppressed = store.get_suppressed_fingerprints()
    mode: bool | str = "auto" if run_dynamic_probe == "auto" else (run_dynamic_probe == "true")
    rep = _run_full_python_audit(
        p,
        domain_hint=domain_hint,
        run_dynamic_probe=mode,
        include_general=include_general,
        strict_types=strict_types,
        max_issues=max_issues,
        context_window=DEFAULT_CONFIG.audit.context_window_lines,
        suppressed_fingerprints=suppressed,
        git_diff_only=git_diff_only,
    )
    payload = rep.model_dump()
    store.ledger.record_audit_run(
        run_id=f"audit_{uuid.uuid4().hex[:8]}",
        target_path=str(p),
        files_scanned=rep.files_scanned,
        total_issues=rep.total_issues_before_filter,
        suppressed_count=rep.suppressed_count,
        dynamic_status=rep.dynamic_status,
        audit_state=rep.audit_state,
        auditor_version=rep.auditor_version,
        config_hash=rep.config_hash,
        preflight_resolved=rep.preflight_resolved,
        report_digest=rep.report_digest,
        report={
            "summary": rep.summary,
            "audit_state": rep.audit_state,
            "audit_state_reason": rep.audit_state_reason,
            "auditor_version": rep.auditor_version,
            "config_hash": rep.config_hash,
            "preflight_resolved": rep.preflight_resolved,
            "by_layer": rep.by_layer,
            "by_severity": rep.by_severity,
            "by_category": rep.by_category,
        },
    )
    return json.dumps(payload, indent=2)


@mcp.tool()
def record_triage_feedback(
    rule_id: str,
    fingerprint: str,
    verdict: Literal["confirmed", "false_positive"],
    reason: str,
    category: str = "general",
    file_path: str = "",
) -> str:
    """Record a host-LLM/user triage verdict (confirmed M+ or false_positive M-) into the plugin's own ledger DB
    to suppress recurring false positives in future audits. Never modifies user code.
    """
    DEFAULT_CONFIG.paths.ensure_dirs()
    store = VerifiedExperienceStore(DEFAULT_CONFIG.paths.ledger_db)
    exp_id = store.record_triage_feedback(
        verdict=verdict,
        category=category,
        rule_id=rule_id,
        fingerprint=fingerprint,
        reason=reason,
        file_path=file_path,
    )
    return json.dumps(
        {
            "status": "recorded",
            "exp_id": exp_id,
            "channel": "M+" if verdict == "confirmed" else "M-",
            "read_only": True,
        }
    )


@mcp.tool()
def consolidate_auditor_auto_dream() -> str:
    """Run idle-time Auto Dream compaction to deduplicate M+ confirmed patterns and M- false-positive fingerprints into a <25KB MEMORY.md."""
    DEFAULT_CONFIG.paths.ensure_dirs()
    store = VerifiedExperienceStore(DEFAULT_CONFIG.paths.ledger_db)
    stats = run_auto_dream(
        store=store,
        memory_md_path=DEFAULT_CONFIG.paths.memory_index_file,
        max_bytes=DEFAULT_CONFIG.audit.auto_dream_max_bytes,
    )
    return json.dumps(stats, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="PySci-Auditor Read-Only Python Audit MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_CONFIG.audit.mcp_http_port)
    args, _ = parser.parse_known_args()
    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.run(transport=args.transport, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
