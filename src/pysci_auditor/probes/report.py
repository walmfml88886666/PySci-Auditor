"""Read-only audit report engine fusing Layer 1 (Ruff / BasedPyright / built-in AST) and Layer 2 (scientific silent-bug static + bwrap dynamic micro-probes)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from pysci_auditor.core.provenance import (
    compute_config_hash,
    compute_report_digest,
    derive_audit_state,
    fingerprint_set_digest,
)
from pysci_auditor.core.state import (
    CodeIssue,
    EngineStatus,
    FullPythonAuditReport,
    SilentBugEvidence,
    SilentBugReport,
)
from pysci_auditor.probes.dynamic_microprobe import probe_targets
from pysci_auditor.probes.fs_utils import (
    discover_git_changed_python_files,
    discover_source_files,
    extract_context_slice,
)
from pysci_auditor.probes.layer1_general import (
    DEFAULT_RUFF_IGNORE,
    DEFAULT_RUFF_SELECT,
    run_layer1_general_audit,
)
from pysci_auditor.probes.sandbox import build_bwrap_command, find_bwrap_binary, is_bwrap_usable
from pysci_auditor.probes.static_ast import scan_python_file

MAX_DYNAMIC_FILES = 12
PROBE_TIMEOUT = 15

_SEV_RANK = {"high": 0, "medium": 1, "low": 2}
_CONF_RANK = {"confirmed": 0, "high": 1, "needs_llm_verify": 2, "low": 3}

_SEMANTIC_BLIND_SPOTS = [
    "Mathematical equivalence between code equations and paper/specification formulas (static tools cannot catch wrong equations).",
    "Implicit cross-file/cross-module unit, dimension, physical coordinate-frame, or domain boundary conventions.",
    "Distribution shift, label noise, and offline data quality in real training/evaluation datasets.",
    "High-concurrency race conditions, complex async state machines, and real GPU/external-API runtime behavior.",
    "When basedpyright emits `reportMissingImports`, distinguish genuinely missing dependencies from interpreter isolation differences.",
]


def _resolve_dynamic_mode(run_dynamic_probe: bool | str) -> tuple[bool, str]:
    """Resolve dynamic probing mode:
    - `True`: enable (prefers `bwrap` sandbox; falls back to isolated subprocess labeled `subprocess_fallback`)
    - `"auto"`: enable automatically only when `bwrap` is usable; otherwise disable safely
    - `False`: force static-only zero execution
    """
    if isinstance(run_dynamic_probe, str) and run_dynamic_probe.lower() == "auto":
        if is_bwrap_usable():
            return True, "bwrap"
        return False, "disabled"
    if run_dynamic_probe:
        return True, ("bwrap" if is_bwrap_usable() else "subprocess_fallback")
    return False, "disabled"


def _run_worker(path: Path, targets: dict, *, isolation: str = "bwrap") -> dict:
    with tempfile.TemporaryDirectory(prefix="pysci_probe_") as tmp:
        tmp_path = Path(tmp)
        result = tmp_path / "result.json"
        inner_cmd = [sys.executable, "-I", "-B", "-m", "pysci_auditor.probes.worker", str(path.resolve()), str(result)]
        if isolation == "bwrap":
            bwrap_bin = find_bwrap_binary()
            if not bwrap_bin:
                return {"error": "bwrap unavailable"}
            cmd = build_bwrap_command(
                bwrap_bin=bwrap_bin,
                target_file=path.resolve(),
                work_tmp=tmp_path,
                inner_cmd=inner_cmd,
            )
            env = None  # bwrap resets env via --clearenv + --setenv
        else:
            cmd = inner_cmd
            env = {k: os.environ[k] for k in ("PATH", "LANG", "LD_LIBRARY_PATH") if k in os.environ}
            env.update(HOME=tmp, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1", CUDA_VISIBLE_DEVICES="")
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                env=env,
                input=json.dumps(targets),
                text=True,
                timeout=PROBE_TIMEOUT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if proc.returncode or not result.is_file():
                return {"error": f"probe returned no result (exit={proc.returncode}, isolation={isolation})"}
            return json.loads(result.read_text(encoding="utf-8"))
        except subprocess.TimeoutExpired:
            return {"error": f"probe timed out ({PROBE_TIMEOUT}s, isolation={isolation})"}
        except (OSError, ValueError) as exc:
            return {"error": str(exc)[:240]}


def run_silent_bug_audit(
    target_path: Path,
    *,
    domain_hint: str = "auto",
    run_dynamic_probe: bool | str = "auto",
) -> SilentBugReport:
    """Layer 2 read-only scientific / DL / simulation silent-bug audit.
    Defaults to `run_dynamic_probe="auto"`: executes inside an offline read-only bwrap sandbox when available.
    """
    enabled, isolation = _resolve_dynamic_mode(run_dynamic_probe)
    resolved = target_path.expanduser().resolve()
    files = discover_source_files(resolved, include_tests=False)
    hits: list[SilentBugEvidence] = []
    executed: list[str] = []
    skipped: list[str] = []
    errors: dict[str, str] = {}
    candidates = 0

    for path in files:
        static = scan_python_file(path)
        hits.extend(static)
        if not enabled or any(ev.symbol == "<syntax>" for ev in static):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        targets = probe_targets(tree)
        if not targets:
            continue
        candidates += 1
        if candidates > MAX_DYNAMIC_FILES:
            errors[str(path)] = "exceeded dynamic probe file limit"
            continue
        result = _run_worker(path, targets, isolation=isolation)
        if "error" in result:
            errors[str(path)] = result["error"]
            continue
        hits.extend(SilentBugEvidence.model_validate(ev) for ev in result["hits"])
        executed.extend(result["names"])
        skipped.extend(f"{path}:{name}" for name in result["skipped"])

    from pysci_auditor import __version__

    status = "disabled"
    if enabled:
        status = "incomplete" if errors or skipped else ("completed" if executed else "not_applicable")
    risks = [ev for ev in hits if ev.severity in {"high", "medium"}]
    cfg_hash = compute_config_hash(
        {
            "auditor_version": __version__,
            "layer": "layer2_scientific",
            "domain_hint": domain_hint,
            "run_dynamic_probe": enabled,
            "dynamic_isolation": isolation,
            "max_dynamic_files": MAX_DYNAMIC_FILES,
            "probe_timeout_seconds": PROBE_TIMEOUT,
        }
    )
    audit_state, preflight_resolved, state_reason = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash=cfg_hash,
        files_scanned=len(files),
        blocking_issues_count=len(risks),
        dynamic_status=status,
        dynamic_errors=errors,
        dynamic_skipped=skipped,
    )
    report_digest = compute_report_digest(
        {
            "layer": "layer2_scientific",
            "audit_state": audit_state,
            "auditor_version": __version__,
            "config_hash": cfg_hash,
            "files_scanned": len(files),
            "dynamic_status": status,
            "ev_fps": sorted(f"{e.category}:{e.line_no}:{e.fingerprint}" for e in hits),
        }
    )
    passed = audit_state == "PASS"
    if not files:
        summary = "No auditable Python source files found."
    elif risks:
        cats = ", ".join(sorted({e.category for e in risks}))
        summary = f"Detected {len(risks)} high/medium scientific silent-bug risk(s) ({cats})."
    else:
        summary = "Executed Layer 2 checks found no high/medium silent-bug risks."
    summary += (
        f" Static: {len(files)} file(s); dynamic: {len(executed)} probe(s) "
        f"({status}, isolation={isolation}), {len(skipped)} skipped. Read-only; no files modified."
    )
    if status == "incomplete":
        summary += f" Dynamic coverage is incomplete ({len(errors)} file error(s)); cannot declare passed."
    summary += f" [audit_state={audit_state}, version={__version__}, config_hash={cfg_hash}]"
    return SilentBugReport(
        target_path=str(resolved),
        domain_hint=domain_hint,
        files_scanned=len(files),
        passed=passed,
        evidences=hits,
        dynamic_status=status,
        dynamic_isolation=isolation,  # type: ignore[arg-type]
        dynamic_errors=errors,
        dynamic_skipped=skipped,
        dynamic_probes_executed=executed,
        auditor_version=__version__,
        config_hash=cfg_hash,
        report_digest=report_digest,
        audit_state=audit_state,
        preflight_resolved=preflight_resolved,
        audit_state_reason=state_reason,
        summary=summary,
    )


def _ev_to_issue(ev: SilentBugEvidence, context_window: int) -> CodeIssue:
    return CodeIssue(
        issue_id=ev.evidence_id,
        layer="layer2_scientific",
        engine=ev.source,
        rule_id=f"SCI_{ev.category.upper()}",
        category=ev.category,
        severity=ev.severity,
        confidence=ev.confidence,
        file_path=ev.file_path,
        line_no=ev.line_no,
        col_no=ev.col_no,
        symbol=ev.symbol,
        code_snippet=ev.code_snippet,
        context_slice=extract_context_slice(ev.file_path, ev.line_no, window=context_window),
        message=ev.suggested_invariant or f"Detected {ev.category} silent-bug risk",
        evidence=ev.runtime_evidence,
        suggestion=ev.suggested_invariant,
        llm_verify_question=ev.llm_verify_question,
        fingerprint=ev.fingerprint,
        sources=[ev.source],
    )


def _fuse_two_layers(issues: list[CodeIssue]) -> list[CodeIssue]:
    """Cross-engine evidence fusion:
    1) Layer 2 static_ast + dynamic_probe matching same (file, symbol, category) -> hybrid / confirmed;
    2) Layer 1 ruff NPY002 matching Layer 2 rng_contamination on same line -> merge and upgrade confidence;
    3) Layer 1 syntax_error matching Layer 2 <syntax> on same line -> deduplicate.
    """
    out: list[CodeIssue] = []
    sci_groups: dict[tuple[str, str, str], list[CodeIssue]] = {}
    others: list[CodeIssue] = []
    for iss in issues:
        if iss.layer == "layer2_scientific":
            sci_groups.setdefault((iss.file_path, iss.symbol, iss.category), []).append(iss)
        else:
            others.append(iss)

    fused_sci: list[CodeIssue] = []
    for _key, group in sci_groups.items():
        if len(group) == 1:
            fused_sci.append(group[0])
            continue
        sources = sorted({s for g in group for s in g.sources})
        primary = sorted(group, key=lambda x: (_CONF_RANK.get(x.confidence, 9), _SEV_RANK.get(x.severity, 9)))[0]
        if "static_ast" in sources and "dynamic_probe" in sources:
            primary.engine = "hybrid"
            primary.confidence = "confirmed"
            primary.severity = "high"
        primary.sources = sources
        merged_ev: dict[str, Any] = {}
        for g in group:
            merged_ev.update(g.evidence)
        primary.evidence = merged_ev
        fused_sci.append(primary)

    sci_syntax_keys = {(i.file_path, i.line_no) for i in fused_sci if i.symbol == "<syntax>"}
    sci_rng_keys = {(i.file_path, i.line_no) for i in fused_sci if i.category == "rng_contamination"}
    for iss in others:
        key = (iss.file_path, iss.line_no)
        if iss.category == "syntax_error" and key in sci_syntax_keys:
            fused_sci = [s for s in fused_sci if not ((s.file_path, s.line_no) == key and s.symbol == "<syntax>")]
            if "static_ast" not in iss.sources:
                iss.sources.append("static_ast")
        elif iss.rule_id == "NPY002" and key in sci_rng_keys:
            for s in fused_sci:
                if (s.file_path, s.line_no) == key and s.category == "rng_contamination":
                    if "ruff:NPY002" not in s.sources:
                        s.sources.append("ruff:NPY002")
                    s.confidence = "high"
            continue
        out.append(iss)
    out.extend(fused_sci)
    return out


def _apply_false_positive_history(
    issues: list[CodeIssue],
    suppressed_fingerprints: set[str],
) -> int:
    if not suppressed_fingerprints:
        return 0
    count = 0
    for iss in issues:
        if iss.fingerprint and iss.fingerprint in suppressed_fingerprints:
            iss.suppressed_by_history = True
            iss.history_note = "Previously marked as a false positive by host-LLM/user triage."
            count += 1
    return count


def run_full_python_audit(
    target_path: Path,
    *,
    domain_hint: str = "auto",
    run_dynamic_probe: bool | str = "auto",
    include_general: bool = True,
    strict_types: bool = False,
    max_issues: int = 80,
    context_window: int = 4,
    suppressed_fingerprints: set[str] | None = None,
    git_diff_only: bool = False,
) -> FullPythonAuditReport:
    """Run unified Layer 1 + Layer 2 read-only audit and emit a structured `llm_triage_packet`."""
    from pysci_auditor import __version__

    enabled, isolation = _resolve_dynamic_mode(run_dynamic_probe)
    resolved = target_path.expanduser().resolve()
    engine_statuses: list[EngineStatus] = []
    all_issues: list[CodeIssue] = []
    files_scanned = 0
    suppressed_set = suppressed_fingerprints or set()

    base_config_payload: dict[str, Any] = {
        "auditor_version": __version__,
        "layer": "full_two_layer",
        "domain_hint": domain_hint,
        "include_general": include_general,
        "strict_types": strict_types,
        "git_diff_only": git_diff_only,
        "run_dynamic_probe": enabled,
        "dynamic_isolation": isolation,
        "max_issues": max_issues,
        "context_window": context_window,
        "max_dynamic_files": MAX_DYNAMIC_FILES,
        "probe_timeout_seconds": PROBE_TIMEOUT,
        "ruff_select": DEFAULT_RUFF_SELECT if include_general else "",
        "ruff_ignore": DEFAULT_RUFF_IGNORE if include_general else "",
        "suppressed_fingerprints_count": len(suppressed_set),
        "suppressed_fingerprints_digest": fingerprint_set_digest(suppressed_set),
    }

    target_files: list[Path]
    if git_diff_only:
        target_files = discover_git_changed_python_files(resolved)
        if not target_files:
            cfg_hash = compute_config_hash({**base_config_payload, "engine_versions": {}})
            audit_state, preflight_resolved, state_reason = derive_audit_state(
                executed=False,
                auditor_version=__version__,
                config_hash=cfg_hash,
                files_scanned=0,
                blocking_issues_count=0,
                not_run_reason="no_changed_python_files",
            )
            digest = compute_report_digest(
                {
                    "layer": "full_two_layer",
                    "audit_state": audit_state,
                    "auditor_version": __version__,
                    "config_hash": cfg_hash,
                    "files_scanned": 0,
                    "git_diff_only": True,
                }
            )
            return FullPythonAuditReport(
                target_path=str(resolved),
                domain_hint=domain_hint,
                files_scanned=0,
                auditor_version=__version__,
                config_hash=cfg_hash,
                report_digest=digest,
                audit_state=audit_state,
                preflight_resolved=preflight_resolved,
                audit_state_reason=state_reason,
                summary=(
                    "No added or modified .py files in the Git working tree (git_diff_only=True). Read-only. "
                    f"[audit_state={audit_state}, version={__version__}, config_hash={cfg_hash}]"
                ),
                llm_triage_packet={
                    "role": "llm_independent_triage_reviewer",
                    "read_only": True,
                    "git_diff_only": True,
                    "audit_state": audit_state,
                    "audit_state_reason": state_reason,
                    "preflight_resolved": preflight_resolved,
                    "auditor_version": __version__,
                    "config_hash": cfg_hash,
                    "report_digest": digest,
                    "verification_checklist_count": 0,
                    "verification_checklist": [],
                    "semantic_blind_spots_to_check": _SEMANTIC_BLIND_SPOTS,
                },
            )
    else:
        target_files = [resolved]

    seen_l1_keys: set[tuple[str, int, str]] = set()
    l2_all_evidences: list[SilentBugEvidence] = []
    l2_exec: list[str] = []
    l2_errs: dict[str, str] = {}
    l2_skipped: list[str] = []
    l2_statuses: list[str] = []

    for tf in target_files:
        if include_general:
            l1 = run_layer1_general_audit(
                tf,
                strict_types=strict_types,
                context_window=context_window,
                include_tests=False,
            )
            if not engine_statuses:
                engine_statuses.extend(l1.engine_statuses)
            else:
                for idx, st in enumerate(l1.engine_statuses):
                    engine_statuses[idx].issues_found += st.issues_found
            for iss in l1.issues:
                k = (iss.file_path, iss.line_no, iss.rule_id)
                if k not in seen_l1_keys:
                    seen_l1_keys.add(k)
                    all_issues.append(iss)
            files_scanned += l1.files_scanned if git_diff_only else 0
            if not git_diff_only:
                files_scanned = max(files_scanned, l1.files_scanned)

        l2 = run_silent_bug_audit(
            tf,
            domain_hint=domain_hint,
            run_dynamic_probe=enabled,
        )
        if git_diff_only:
            if not include_general:
                files_scanned += l2.files_scanned
        else:
            files_scanned = max(files_scanned, l2.files_scanned)
        l2_all_evidences.extend(l2.evidences)
        l2_exec.extend(l2.dynamic_probes_executed)
        l2_errs.update(l2.dynamic_errors)
        l2_skipped.extend(l2.dynamic_skipped)
        l2_statuses.append(l2.dynamic_status)

    if not enabled:
        dyn_status = "disabled"
    elif "incomplete" in l2_statuses or l2_errs or l2_skipped:
        dyn_status = "incomplete"
    elif "completed" in l2_statuses or l2_exec:
        dyn_status = "completed"
    else:
        dyn_status = "not_applicable"

    static_cnt = sum(1 for e in l2_all_evidences if e.source == "static_ast")
    dyn_cnt = sum(1 for e in l2_all_evidences if e.source == "dynamic_probe")
    engine_statuses.append(
        EngineStatus(engine="static_ast", status="ok" if files_scanned else "disabled", version="6-lineage+", issues_found=static_cnt)
    )
    engine_statuses.append(
        EngineStatus(
            engine="dynamic_microprobe",
            status=("disabled" if not enabled else ("failed" if l2_errs else "ok")),
            version=f"8-probes/{isolation}",
            issues_found=dyn_cnt,
            error="; ".join(f"{Path(k).name}:{v}" for k, v in list(l2_errs.items())[:3]),
        )
    )
    all_issues.extend(_ev_to_issue(ev, context_window) for ev in l2_all_evidences)

    fused = _fuse_two_layers(all_issues)
    suppressed_count = _apply_false_positive_history(fused, suppressed_fingerprints or set())
    active = [i for i in fused if not i.suppressed_by_history]
    active.sort(
        key=lambda x: (
            _SEV_RANK.get(x.severity, 9),
            _CONF_RANK.get(x.confidence, 9),
            x.layer,
            x.file_path,
            x.line_no,
        )
    )

    total_before = len(active)
    truncated = total_before > max_issues
    returned = active[:max_issues]

    by_layer = dict(Counter(i.layer for i in active))
    by_sev = dict(Counter(i.severity for i in active))
    by_cat = dict(Counter(i.category for i in active))

    blocking_count = by_sev.get("high", 0) + by_sev.get("medium", 0)
    cfg_hash = compute_config_hash(
        {
            **base_config_payload,
            "engine_versions": {st.engine: st.version for st in engine_statuses},
        }
    )
    audit_state, preflight_resolved, state_reason = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash=cfg_hash,
        files_scanned=files_scanned,
        blocking_issues_count=blocking_count,
        dynamic_status=dyn_status,
        dynamic_errors=l2_errs,
        dynamic_skipped=l2_skipped,
        engine_statuses=engine_statuses,
    )
    report_digest = compute_report_digest(
        {
            "layer": "full_two_layer",
            "audit_state": audit_state,
            "auditor_version": __version__,
            "config_hash": cfg_hash,
            "files_scanned": files_scanned,
            "dynamic_status": dyn_status,
            "suppressed_count": suppressed_count,
            "by_layer": by_layer,
            "by_severity": by_sev,
            "by_category": by_cat,
            "issue_fps": sorted(f"{i.rule_id}:{i.line_no}:{i.fingerprint}" for i in active),
        }
    )

    checklist = [
        {
            "issue_id": i.issue_id,
            "location": f"{i.file_path}:{i.line_no}:{i.col_no}",
            "layer": i.layer,
            "engine": i.engine,
            "rule_id": i.rule_id,
            "severity": i.severity,
            "confidence": i.confidence,
            "message": i.message,
            "verify_question": i.llm_verify_question,
            "suggestion": i.suggestion,
        }
        for i in returned[:30]
    ]
    triage_packet = {
        "role": "llm_independent_triage_reviewer",
        "read_only": True,
        "audit_state": audit_state,
        "audit_state_reason": state_reason,
        "preflight_resolved": preflight_resolved,
        "auditor_version": __version__,
        "config_hash": cfg_hash,
        "report_digest": report_digest,
        "instructions": (
            "Verify each candidate issue below using `context_slice` and cross-file inspection as needed. "
            "Label each as [Confirmed / False Positive / Needs Context], filter out false positives, and summarize "
            "confirmed findings by severity. Do not treat unverified alerts as final bugs; any code edits are "
            "performed outside PySci-Auditor under user guidance."
        ),
        "verification_checklist_count": len(checklist),
        "verification_checklist": checklist,
        "semantic_blind_spots_to_check": _SEMANTIC_BLIND_SPOTS,
    }

    summary = (
        f"Two-layer read-only audit scanned {files_scanned} file(s)"
        f"{' (git diff mode)' if git_diff_only else ''}: {total_before} finding(s) pending triage "
        f"(L1 general {by_layer.get('layer1_general', 0)} / L2 scientific {by_layer.get('layer2_scientific', 0)}; "
        f"high {by_sev.get('high', 0)} / medium {by_sev.get('medium', 0)} / low {by_sev.get('low', 0)}; "
        f"suppressed {suppressed_count}; dynamic={dyn_status}, isolation={isolation}). "
        "No user code was modified; hand off to the host LLM for verification. "
        f"[audit_state={audit_state}, version={__version__}, config_hash={cfg_hash}]"
    )
    return FullPythonAuditReport(
        target_path=str(resolved),
        domain_hint=domain_hint,
        files_scanned=files_scanned,
        total_issues_before_filter=total_before,
        total_issues_returned=len(returned),
        suppressed_count=suppressed_count,
        truncated=truncated,
        by_layer=by_layer,
        by_severity=by_sev,
        by_category=by_cat,
        engine_statuses=engine_statuses,
        dynamic_status=dyn_status,  # type: ignore[arg-type]
        dynamic_isolation=isolation,  # type: ignore[arg-type]
        dynamic_probes_executed=l2_exec,
        dynamic_errors=l2_errs,
        dynamic_skipped=l2_skipped,
        auditor_version=__version__,
        config_hash=cfg_hash,
        report_digest=report_digest,
        audit_state=audit_state,
        preflight_resolved=preflight_resolved,
        audit_state_reason=state_reason,
        issues=returned,
        llm_triage_packet=triage_packet,
        summary=summary,
    )
