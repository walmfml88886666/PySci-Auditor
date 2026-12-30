"""SQLite read-only audit ledger and host-LLM triage feedback store (M+ confirmed / M- false-positive suppression).

Only writes to the plugin's own data/auditor_ledger.db. Never modifies user code.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal


class AuditorLedger:
    """Persists summaries of two-layer read-only audit runs and verified triage feedback."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    run_id TEXT PRIMARY KEY,
                    target_path TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    total_issues INTEGER NOT NULL,
                    suppressed_count INTEGER NOT NULL,
                    dynamic_status TEXT NOT NULL,
                    audit_state TEXT NOT NULL DEFAULT 'NOT_RUN',
                    auditor_version TEXT NOT NULL DEFAULT '',
                    config_hash TEXT NOT NULL DEFAULT '',
                    preflight_resolved INTEGER NOT NULL DEFAULT 0,
                    report_hash TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS experience_store (
                    exp_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    fingerprint TEXT DEFAULT '',
                    pattern_summary TEXT NOT NULL,
                    fix_template TEXT DEFAULT '',
                    reward_score REAL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                );
                """
            )
            existing_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(audit_runs)").fetchall()}
            migrations = [
                ("audit_state", "TEXT NOT NULL DEFAULT 'NOT_RUN'"),
                ("auditor_version", "TEXT NOT NULL DEFAULT ''"),
                ("config_hash", "TEXT NOT NULL DEFAULT ''"),
                ("preflight_resolved", "INTEGER NOT NULL DEFAULT 0"),
            ]
            for col_name, col_def in migrations:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE audit_runs ADD COLUMN {col_name} {col_def}")

    def record_audit_run(
        self,
        *,
        run_id: str,
        target_path: str,
        files_scanned: int,
        total_issues: int,
        suppressed_count: int,
        dynamic_status: str,
        report: dict[str, Any],
        audit_state: str = "NOT_RUN",
        auditor_version: str = "",
        config_hash: str = "",
        preflight_resolved: bool = False,
        report_digest: str = "",
    ) -> str:
        payload_str = json.dumps(report, sort_keys=True)
        report_hash = report_digest or hashlib.sha256(payload_str.encode("utf-8")).hexdigest()[:24]
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs
                (run_id, target_path, files_scanned, total_issues, suppressed_count, dynamic_status,
                 audit_state, auditor_version, config_hash, preflight_resolved, report_hash, report_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    target_path,
                    files_scanned,
                    total_issues,
                    suppressed_count,
                    dynamic_status,
                    audit_state,
                    auditor_version,
                    config_hash,
                    1 if preflight_resolved else 0,
                    report_hash,
                    payload_str,
                    now,
                ),
            )
        return report_hash

    def get_audit_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM audit_runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["preflight_resolved"] = bool(d.get("preflight_resolved", 0))
        return d


class VerifiedExperienceStore:
    """Dual-channel triage feedback store:
    - `M+`: confirmed real high-value issue patterns verified by the host LLM/user;
    - `M-`: confirmed false-positive fingerprints automatically suppressed in future runs.
    """

    def __init__(self, db_path: Path) -> None:
        self.ledger = AuditorLedger(db_path)

    def record_triage_feedback(
        self,
        *,
        verdict: Literal["confirmed", "false_positive"],
        category: str,
        rule_id: str,
        fingerprint: str,
        reason: str,
        file_path: str = "",
    ) -> int:
        channel: Literal["M+", "M-"] = "M+" if verdict == "confirmed" else "M-"
        title = f"{rule_id} ({Path(file_path).name})" if file_path else rule_id
        score = 1.0 if verdict == "confirmed" else -1.0
        now = datetime.now(timezone.utc).isoformat()
        with self.ledger._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO experience_store
                (channel, category, title, fingerprint, pattern_summary, fix_template, reward_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (channel, category, title, fingerprint, reason[:300], "", score, now),
            )
            return int(cur.lastrowid) if cur.lastrowid is not None else 0

    def get_suppressed_fingerprints(self) -> set[str]:
        """Return all fingerprints marked as confirmed false positives (M-)."""
        with self.ledger._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT fingerprint FROM experience_store WHERE channel = 'M-' AND fingerprint != ''"
            ).fetchall()
            return {str(r["fingerprint"]) for r in rows}

    def list_all(self) -> list[dict[str, Any]]:
        with self.ledger._connect() as conn:
            rows = conn.execute("SELECT * FROM experience_store ORDER BY exp_id DESC").fetchall()
            return [dict(r) for r in rows]
