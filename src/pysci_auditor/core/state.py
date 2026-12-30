"""Strictly read-only two-layer audit data contracts: Layer 1 (Ruff / BasedPyright / AST) + Layer 2 (scientific silent bugs) + LLM triage packet."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SilentBugCategory = Literal[
    "data_leakage",
    "rng_contamination",
    "autograd_breakage",
    "broadcast_reduction",
    "numerical_instability",
    "sim_geometry_contract",
]

AuditState = Literal["PASS", "FAIL", "UNKNOWN", "NOT_RUN"]

GeneralIssueCategory = Literal[
    "syntax_error",
    "undefined_or_import",
    "type_error",
    "bug_risk",
    "security_risk",
    "style_and_best_practice",
    "scientific_api_norm",
]

IssueCategory = SilentBugCategory | GeneralIssueCategory


class EngineStatus(BaseModel):
    """Execution status of an individual audit engine (reported independently)."""

    engine: str
    status: Literal["ok", "missing", "timeout", "failed", "disabled"] = "ok"
    version: str = ""
    issues_found: int = 0
    error: str = ""


class SilentBugEvidence(BaseModel):
    """Layer 2 Silent-Probe IR atomic diagnostic evidence."""

    evidence_id: str
    file_path: str
    line_no: int = 1
    col_no: int = 1
    symbol: str = "<module>"
    category: SilentBugCategory
    severity: Literal["high", "medium", "low"] = "high"
    source: Literal["static_ast", "dynamic_probe", "hybrid"] = "static_ast"
    code_snippet: str = ""
    runtime_evidence: dict[str, Any] = Field(default_factory=dict)
    suggested_invariant: str = ""
    fingerprint: str = ""
    confidence: Literal["confirmed", "high", "needs_llm_verify", "low"] = "needs_llm_verify"
    llm_verify_question: str = ""


class SilentBugReport(BaseModel):
    """Layer 2 report: scientific / DL / simulation silent-bug static AST and optional dynamic micro-probes."""

    read_only: bool = True
    modifies_code: bool = False
    target_path: str
    domain_hint: str = "auto"
    passed: bool
    evidences: list[SilentBugEvidence] = Field(default_factory=list)
    files_scanned: int = 0
    dynamic_status: Literal["disabled", "not_applicable", "completed", "incomplete"] = "disabled"
    dynamic_isolation: Literal["disabled", "bwrap", "subprocess_fallback"] = "disabled"
    dynamic_errors: dict[str, str] = Field(default_factory=dict)
    dynamic_skipped: list[str] = Field(default_factory=list)
    dynamic_probes_executed: list[str] = Field(default_factory=list)
    auditor_version: str = ""
    config_hash: str = ""
    report_digest: str = ""
    audit_state: AuditState = "NOT_RUN"
    preflight_resolved: bool = False
    audit_state_reason: str = ""
    summary: str = ""


class CodeIssue(BaseModel):
    """Unified normalized issue schema shared across Layer 1 and Layer 2 for host LLM triage."""

    issue_id: str
    layer: Literal["layer1_general", "layer2_scientific"]
    engine: str  # ruff | basedpyright | builtin_ast | static_ast | dynamic_probe | hybrid
    rule_id: str
    category: str
    severity: Literal["high", "medium", "low"] = "medium"
    confidence: Literal["confirmed", "high", "needs_llm_verify", "low"] = "needs_llm_verify"
    file_path: str
    line_no: int = 1
    col_no: int = 1
    symbol: str = "<module>"
    code_snippet: str = ""
    context_slice: str = ""
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    suggestion: str = ""
    llm_verify_question: str = ""
    suppressed_by_history: bool = False
    history_note: str = ""
    fingerprint: str = ""
    sources: list[str] = Field(default_factory=list)


class Layer1Report(BaseModel):
    """Layer 1 report: general Python syntax, undefined symbols, typing, best practices, and security."""

    read_only: bool = True
    modifies_code: bool = False
    target_path: str
    files_scanned: int = 0
    passed: bool
    engine_statuses: list[EngineStatus] = Field(default_factory=list)
    issues: list[CodeIssue] = Field(default_factory=list)
    auditor_version: str = ""
    config_hash: str = ""
    report_digest: str = ""
    audit_state: AuditState = "NOT_RUN"
    preflight_resolved: bool = False
    audit_state_reason: str = ""
    summary: str = ""


class FullPythonAuditReport(BaseModel):
    """Combined two-layer read-only report plus a structured triage packet for the host LLM."""

    read_only: bool = True
    modifies_code: bool = False
    target_path: str
    domain_hint: str = "auto"
    files_scanned: int = 0
    total_issues_before_filter: int = 0
    total_issues_returned: int = 0
    suppressed_count: int = 0
    truncated: bool = False
    by_layer: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    engine_statuses: list[EngineStatus] = Field(default_factory=list)
    dynamic_status: Literal["disabled", "not_applicable", "completed", "incomplete"] = "disabled"
    dynamic_isolation: Literal["disabled", "bwrap", "subprocess_fallback"] = "disabled"
    dynamic_probes_executed: list[str] = Field(default_factory=list)
    dynamic_errors: dict[str, str] = Field(default_factory=dict)
    dynamic_skipped: list[str] = Field(default_factory=list)
    auditor_version: str = ""
    config_hash: str = ""
    report_digest: str = ""
    audit_state: AuditState = "NOT_RUN"
    preflight_resolved: bool = False
    audit_state_reason: str = ""
    issues: list[CodeIssue] = Field(default_factory=list)
    llm_triage_packet: dict[str, Any] = Field(default_factory=dict)
    summary: str = ""
    next_step: str = (
        "Have the host LLM verify each finding against surrounding code context, filter false positives, "
        "and check semantic blind spots before reporting to the user. Any subsequent code edits are "
        "performed under the user's explicit guidance and outside PySci-Auditor."
    )
