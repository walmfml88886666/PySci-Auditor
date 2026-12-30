"""Regression tests for the four-state audit provenance contract, config_hash, and ledger migration."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import tomllib
from pathlib import Path

import pytest

from pysci_auditor import __version__
from pysci_auditor.adapters import mcp_server
from pysci_auditor.core.provenance import (
    compute_config_hash,
    derive_audit_state,
    fingerprint_set_digest,
)
from pysci_auditor.core.state import EngineStatus
from pysci_auditor.memory.store import AuditorLedger, VerifiedExperienceStore
from pysci_auditor.probes.layer1_general import run_layer1_general_audit
from pysci_auditor.probes.report import run_full_python_audit, run_silent_bug_audit


def test_version_sync_across_manifests() -> None:
    root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    plugin = json.loads((root / "antigravity-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert __version__ == "0.4.1"
    assert pyproject["project"]["version"] == __version__
    assert plugin["version"] == __version__


def test_derive_audit_state_silence_is_not_evidence() -> None:
    # 1) Not executed -> NOT_RUN
    st, ok, reason = derive_audit_state(
        executed=False,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=0,
        blocking_issues_count=0,
        not_run_reason="opt_in_disabled",
    )
    assert (st, ok, reason) == ("NOT_RUN", False, "opt_in_disabled")

    # 2) Missing auditor_version or config_hash must yield UNKNOWN, never PASS
    for ver, ch in (("", "abc123"), (__version__, ""), ("", "")):
        st, ok, reason = derive_audit_state(
            executed=True,
            auditor_version=ver,
            config_hash=ch,
            files_scanned=1,
            blocking_issues_count=0,
            dynamic_status="completed",
        )
        assert st == "UNKNOWN"
        assert ok is False
        assert "missing_provenance" in reason

    # 3) Blocking high/medium findings -> FAIL
    st, ok, _ = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=1,
        blocking_issues_count=2,
        dynamic_status="completed",
    )
    assert (st, ok) == ("FAIL", False)

    # 4) Incomplete dynamic probing, degraded engine, or zero scanned files -> UNKNOWN
    st, ok, _ = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=1,
        blocking_issues_count=0,
        dynamic_status="incomplete",
        dynamic_errors={"a.py": "timeout"},
    )
    assert (st, ok) == ("UNKNOWN", False)

    st, ok, _ = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=1,
        blocking_issues_count=0,
        engine_statuses=[EngineStatus(engine="ruff", status="missing")],
    )
    assert (st, ok) == ("UNKNOWN", False)

    st, ok, _ = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=0,
        blocking_issues_count=0,
    )
    assert (st, ok) == ("UNKNOWN", False)

    # 5) Complete run with full provenance and zero blocking findings -> PASS
    st, ok, reason = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash="abc123",
        files_scanned=2,
        blocking_issues_count=0,
        dynamic_status="completed",
        engine_statuses=[EngineStatus(engine="ruff", status="ok")],
    )
    assert (st, ok, reason) == ("PASS", True, "complete_no_blocking_issues")


def test_config_hash_deterministic_and_sensitive() -> None:
    base = {"auditor_version": "0.4.1", "strict_types": False, "fp": fingerprint_set_digest(set())}
    same = {"strict_types": False, "fp": fingerprint_set_digest(None), "auditor_version": "0.4.1"}
    changed = {"auditor_version": "0.4.1", "strict_types": True, "fp": fingerprint_set_digest(set())}
    fp_changed = {"auditor_version": "0.4.1", "strict_types": False, "fp": fingerprint_set_digest({"abc"})}

    assert compute_config_hash(base) == compute_config_hash(same)
    assert compute_config_hash(base) != compute_config_hash(changed)
    assert compute_config_hash(base) != compute_config_hash(fp_changed)
    assert len(compute_config_hash(base)) == 24


def test_reports_emit_provenance_and_four_states(tmp_path: Path) -> None:
    clean = tmp_path / "clean.py"
    clean.write_text('"""Clean module."""\n\ndef add(a: int, b: int) -> int:\n    return a + b\n', encoding="utf-8")

    buggy = tmp_path / "buggy.py"
    buggy.write_text(
        "from sklearn.model_selection import train_test_split\n"
        "from sklearn.preprocessing import StandardScaler\n\n"
        "def run(X, y):\n"
        "    scaler = StandardScaler()\n"
        "    X = scaler.fit_transform(X)\n"
        "    return train_test_split(X, y)\n",
        encoding="utf-8",
    )

    l1_clean = run_layer1_general_audit(clean)
    assert l1_clean.auditor_version == __version__
    assert len(l1_clean.config_hash) == 24
    assert len(l1_clean.report_digest) == 24
    assert l1_clean.audit_state == "PASS"
    assert l1_clean.preflight_resolved is True

    l2_clean = run_silent_bug_audit(clean, run_dynamic_probe=False)
    assert l2_clean.auditor_version == __version__
    assert l2_clean.audit_state == "PASS"
    assert l2_clean.preflight_resolved is True

    l2_buggy = run_silent_bug_audit(buggy, run_dynamic_probe=False)
    assert l2_buggy.audit_state == "FAIL"
    assert l2_buggy.preflight_resolved is False
    assert l2_buggy.passed is False

    full_clean = run_full_python_audit(clean, run_dynamic_probe=False)
    full_strict = run_full_python_audit(clean, run_dynamic_probe=False, strict_types=True)
    assert full_clean.audit_state == "PASS"
    assert full_clean.preflight_resolved is True
    assert full_clean.config_hash != full_strict.config_hash
    assert full_clean.llm_triage_packet["audit_state"] == "PASS"
    assert full_clean.llm_triage_packet["auditor_version"] == __version__
    assert full_clean.llm_triage_packet["config_hash"] == full_clean.config_hash
    assert full_clean.llm_triage_packet["report_digest"] == full_clean.report_digest

    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    full_empty = run_full_python_audit(empty_dir, run_dynamic_probe=False)
    assert full_empty.audit_state == "UNKNOWN"
    assert full_empty.preflight_resolved is False

    git_dir = tmp_path / "repo"
    git_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=git_dir, check=True)
    full_diff_empty = run_full_python_audit(git_dir, git_diff_only=True, run_dynamic_probe=False)
    assert full_diff_empty.audit_state == "NOT_RUN"
    assert full_diff_empty.preflight_resolved is False
    assert full_diff_empty.auditor_version == __version__
    assert len(full_diff_empty.config_hash) == 24


def test_ledger_migrates_legacy_schema_and_persists_new_fields(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            """
            CREATE TABLE audit_runs (
                run_id TEXT PRIMARY KEY,
                target_path TEXT NOT NULL,
                files_scanned INTEGER NOT NULL,
                total_issues INTEGER NOT NULL,
                suppressed_count INTEGER NOT NULL,
                dynamic_status TEXT NOT NULL,
                report_hash TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO audit_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("legacy_1", "/tmp/x.py", 1, 0, 0, "disabled", "oldhash", "{}", "2026-12-26T00:00:00+00:00"),
        )

    ledger = AuditorLedger(db)
    old_row = ledger.get_audit_run("legacy_1")
    assert old_row is not None
    assert old_row["audit_state"] == "NOT_RUN"
    assert old_row["auditor_version"] == ""
    assert old_row["config_hash"] == ""
    assert old_row["preflight_resolved"] is False

    ledger.record_audit_run(
        run_id="new_1",
        target_path="/tmp/y.py",
        files_scanned=2,
        total_issues=0,
        suppressed_count=0,
        dynamic_status="completed",
        audit_state="PASS",
        auditor_version=__version__,
        config_hash="cfg_abc123",
        preflight_resolved=True,
        report_digest="dig_123456",
        report={"ok": True},
    )
    new_row = ledger.get_audit_run("new_1")
    assert new_row is not None
    assert new_row["audit_state"] == "PASS"
    assert new_row["auditor_version"] == __version__
    assert new_row["config_hash"] == "cfg_abc123"
    assert new_row["preflight_resolved"] is True
    assert new_row["report_hash"] == "dig_123456"

    store = VerifiedExperienceStore(db)
    exp_id = store.record_triage_feedback(
        verdict="false_positive",
        category="bug_risk",
        rule_id="B009",
        fingerprint="fp_1",
        reason="test",
    )
    assert isinstance(exp_id, int) and exp_id > 0


def test_mcp_full_audit_persists_audit_state_and_provenance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clean = tmp_path / "ok.py"
    clean.write_text('"""Sample."""\n\ndef f(x: int) -> int:\n    return x + 1\n', encoding="utf-8")
    monkeypatch.setattr(mcp_server.DEFAULT_CONFIG.paths, "project_root", tmp_path)

    raw = mcp_server.run_full_python_audit(str(clean), run_dynamic_probe="false")
    data = json.loads(raw)
    assert data["audit_state"] == "PASS"
    assert data["preflight_resolved"] is True
    assert data["auditor_version"] == __version__
    assert len(data["config_hash"]) == 24
    assert len(data["report_digest"]) == 24

    ledger = AuditorLedger(tmp_path / "data" / "auditor_ledger.db")
    with ledger._connect() as conn:
        row = conn.execute("SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT 1").fetchone()
    assert row is not None
    assert row["audit_state"] == "PASS"
    assert row["auditor_version"] == __version__
    assert row["config_hash"] == data["config_hash"]
    assert row["report_hash"] == data["report_digest"]
    assert bool(row["preflight_resolved"]) is True
