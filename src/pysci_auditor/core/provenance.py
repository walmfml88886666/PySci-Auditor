"""Audit provenance metadata and four-state preflight claim derivation (PASS / FAIL / UNKNOWN / NOT_RUN).

Design principle: "silence is not evidence".
- Missing `auditor_version` or `config_hash`, incomplete dynamic probing, or missing/failed/timed-out
  engines always yield `UNKNOWN` (`preflight_resolved=False`) instead of appearing clean by omission.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pysci_auditor.core.state import EngineStatus

AuditState = Literal["PASS", "FAIL", "UNKNOWN", "NOT_RUN"]


def compute_config_hash(config_payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest (first 24 hex chars) of the normalized config snapshot."""
    canonical = json.dumps(config_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def compute_report_digest(report_payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest (first 24 hex chars) of the report summary payload."""
    canonical = json.dumps(report_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def fingerprint_set_digest(fingerprints: set[str] | None) -> str:
    """Compute a stable digest of suppressed false-positive fingerprints for inclusion in config_hash."""
    if not fingerprints:
        return "none"
    ordered = sorted(fingerprints)
    return hashlib.sha256("\n".join(ordered).encode("utf-8")).hexdigest()[:16]


def derive_audit_state(
    *,
    executed: bool,
    auditor_version: str,
    config_hash: str,
    files_scanned: int,
    blocking_issues_count: int,
    dynamic_status: str = "disabled",
    dynamic_errors: dict[str, str] | None = None,
    dynamic_skipped: list[str] | None = None,
    engine_statuses: list[EngineStatus] | None = None,
    not_run_reason: str = "",
) -> tuple[AuditState, bool, str]:
    """Return `(audit_state, preflight_resolved, reason)`.

    Precedence:
    1. Not executed (`not executed`) -> `NOT_RUN`
    2. Missing provenance (`auditor_version` or `config_hash` empty) -> `UNKNOWN`
    3. Unsuppressed high/medium blocking findings -> `FAIL`
    4. Zero files scanned, `incomplete` dynamic probing, or `missing`/`timeout`/`failed` engine -> `UNKNOWN`
    5. Complete run with full provenance and zero blocking findings -> `PASS` (`preflight_resolved=True`)
    """
    if not executed:
        return "NOT_RUN", False, not_run_reason or "audit_not_executed"

    if not auditor_version.strip() or not config_hash.strip():
        missing: list[str] = []
        if not auditor_version.strip():
            missing.append("auditor_version")
        if not config_hash.strip():
            missing.append("config_hash")
        return "UNKNOWN", False, f"missing_provenance:{','.join(missing)}"

    if blocking_issues_count > 0:
        return "FAIL", False, f"blocking_issues:{blocking_issues_count}"

    reasons: list[str] = []
    if files_scanned <= 0:
        reasons.append("no_python_files_scanned")

    if dynamic_status == "incomplete" or dynamic_errors or dynamic_skipped:
        reasons.append(f"dynamic_incomplete(errors={len(dynamic_errors or {})},skipped={len(dynamic_skipped or [])})")

    degraded = [
        f"{st.engine}:{st.status}"
        for st in (engine_statuses or [])
        if st.status in {"missing", "timeout", "failed"}
    ]
    if degraded:
        reasons.append(f"engine_degraded({','.join(degraded)})")

    if reasons:
        return "UNKNOWN", False, ";".join(reasons)

    return "PASS", True, "complete_no_blocking_issues"
