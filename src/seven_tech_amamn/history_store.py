import contextlib
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

DEFAULT_DB_PATH = Path.home() / ".seven_tech_amamn" / "history.db"


class HistoryStore:
    """Privacy-first SQLite store: persists scan metadata, portfolio trends & ASVS sign-offs ONLY."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA secure_delete = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    generated_at TEXT NOT NULL,
                    project_label TEXT NOT NULL,
                    target_url TEXT,
                    security_score INTEGER NOT NULL,
                    findings_count INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    info_count INTEGER NOT NULL,
                    by_module_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS asvs_signoffs (
                    project_label TEXT NOT NULL,
                    asvs_id TEXT NOT NULL,
                    signed_by TEXT NOT NULL,
                    signed_at TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    PRIMARY KEY (project_label, asvs_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS release_approvals (
                    project_label TEXT NOT NULL,
                    release_version TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    PRIMARY KEY (project_label, release_version)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details_json TEXT DEFAULT '{}'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS finding_triage (
                    fingerprint TEXT PRIMARY KEY,
                    project_label TEXT NOT NULL,
                    owner TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'open',
                    sla_due TEXT DEFAULT '',
                    note TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_snapshots (
                    target_url TEXT PRIMARY KEY,
                    release_version TEXT DEFAULT '',
                    captured_at TEXT NOT NULL,
                    fingerprints_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL
                )
                """
            )

    def record_scan(self, summary: Dict[str, Any]) -> int:
        proj = summary.get("project_path") or summary.get("target_url") or "local-project"
        project_label = Path(proj).name if summary.get("project_path") else proj
        sev = summary.get("by_severity", {})
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    generated_at, project_label, target_url, security_score,
                    findings_count, critical_count, high_count, medium_count,
                    low_count, info_count, by_module_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.get("generated_at", ""),
                    project_label,
                    summary.get("target_url"),
                    int(summary.get("security_score", 0)),
                    int(summary.get("findings_count", 0)),
                    int(sev.get("Critical", 0)),
                    int(sev.get("High", 0)),
                    int(sev.get("Medium", 0)),
                    int(sev.get("Low", 0)),
                    int(sev.get("Info", 0)),
                    json.dumps(summary.get("by_module", {})),
                ),
            )
            return int(cur.lastrowid or 0)

    def list_recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "id": r["id"],
                "generated_at": r["generated_at"],
                "project_label": r["project_label"],
                "target_url": r["target_url"],
                "security_score": r["security_score"],
                "findings_count": r["findings_count"],
                "critical": r["critical_count"],
                "high": r["high_count"],
                "medium": r["medium_count"],
                "low": r["low_count"],
                "info": r["info_count"],
                "by_module": json.loads(r["by_module_json"] or "{}"),
            }
            for r in rows
        ]

    def get_portfolio(self) -> List[Dict[str, Any]]:
        """Multi-project portfolio summary with latest score and delta vs previous scan."""
        with self._connect() as conn:
            projects = [
                r["project_label"]
                for r in conn.execute(
                    "SELECT DISTINCT project_label FROM scans ORDER BY project_label ASC"
                ).fetchall()
            ]
            portfolio: List[Dict[str, Any]] = []
            for label in projects:
                rows = conn.execute(
                    "SELECT * FROM scans WHERE project_label = ? ORDER BY id DESC LIMIT 2",
                    (label,),
                ).fetchall()
                if not rows:
                    continue
                latest = rows[0]
                prev_score = rows[1]["security_score"] if len(rows) > 1 else None
                delta = (latest["security_score"] - prev_score) if prev_score is not None else 0
                total_scans = conn.execute(
                    "SELECT COUNT(*) AS c FROM scans WHERE project_label = ?", (label,)
                ).fetchone()["c"]
                portfolio.append(
                    {
                        "project_label": label,
                        "latest_scan_at": latest["generated_at"],
                        "security_score": latest["security_score"],
                        "score_delta": delta,
                        "findings_count": latest["findings_count"],
                        "critical": latest["critical_count"],
                        "high": latest["high_count"],
                        "total_scans": total_scans,
                    }
                )
        return portfolio

    def save_asvs_signoff(
        self, project_label: str, asvs_id: str, signed_by: str, note: str = ""
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO asvs_signoffs (project_label, asvs_id, signed_by, signed_at, note)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_label, asvs_id) DO UPDATE SET
                    signed_by = excluded.signed_by,
                    signed_at = excluded.signed_at,
                    note = excluded.note
                """,
                (project_label, asvs_id, signed_by, now, note),
            )

    def get_asvs_signoffs(self, project_label: str) -> Dict[str, Dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT asvs_id, signed_by, signed_at, note FROM asvs_signoffs WHERE project_label = ?",
                (project_label,),
            ).fetchall()
        return {
            r["asvs_id"]: {
                "signed_by": r["signed_by"],
                "signed_at": r["signed_at"],
                "note": r["note"],
            }
            for r in rows
        }

    def log_audit_event(
        self, actor: str, action: str, target: str, details: Optional[Dict[str, Any]] = None
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO audit_log (created_at, actor, action, target, details_json) VALUES (?, ?, ?, ?, ?)",
                (now, actor, action, target, json.dumps(details or {}, ensure_ascii=False)),
            )
            return int(cur.lastrowid or 0)

    def list_audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "details": json.loads(r["details_json"] or "{}"),
            }
            for r in rows
        ]

    def save_release_approval(
        self,
        project_label: str,
        release_version: str,
        approved_by: str,
        decision: str = "APPROVED",
        note: str = "",
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO release_approvals (project_label, release_version, approved_by, approved_at, decision, note)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_label, release_version)
                DO UPDATE SET approved_by=excluded.approved_by, approved_at=excluded.approved_at,
                              decision=excluded.decision, note=excluded.note
                """,
                (project_label, release_version, approved_by, now, decision, note),
            )
        self.log_audit_event(
            actor=approved_by,
            action="release_approval",
            target=f"{project_label}@{release_version}",
            details={"decision": decision, "note": note},
        )
        return {
            "project_label": project_label,
            "release_version": release_version,
            "approved_by": approved_by,
            "approved_at": now,
            "decision": decision,
            "note": note,
        }

    def get_release_approval(self, project_label: str, release_version: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM release_approvals WHERE project_label = ? AND release_version = ?",
                (project_label, release_version),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def upsert_triage(
        self,
        fingerprint: str,
        project_label: str,
        owner: str = "",
        status: str = "open",
        sla_due: str = "",
        note: str = "",
        actor: str = "local-user",
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO finding_triage (fingerprint, project_label, owner, status, sla_due, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint)
                DO UPDATE SET project_label=excluded.project_label, owner=excluded.owner,
                              status=excluded.status, sla_due=excluded.sla_due,
                              note=excluded.note, updated_at=excluded.updated_at
                """,
                (fingerprint, project_label, owner, status, sla_due, note, now),
            )
        self.log_audit_event(
            actor=actor,
            action="finding_triage",
            target=fingerprint,
            details={"project_label": project_label, "owner": owner, "status": status, "sla_due": sla_due},
        )
        return {
            "fingerprint": fingerprint,
            "project_label": project_label,
            "owner": owner,
            "status": status,
            "sla_due": sla_due,
            "note": note,
            "updated_at": now,
        }

    def list_triage(self, project_label: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if project_label:
                rows = conn.execute(
                    "SELECT * FROM finding_triage WHERE project_label = ? ORDER BY updated_at DESC",
                    (project_label,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM finding_triage ORDER BY updated_at DESC"
                ).fetchall()
        today = datetime.now(timezone.utc).date().isoformat()
        items = []
        for r in rows:
            d = dict(r)
            d["sla_breached"] = bool(d["sla_due"] and d["status"] == "open" and d["sla_due"] < today)
            items.append(d)
        return items

    def save_monitor_snapshot(
        self, target_url: str, release_version: str, fingerprints: List[str], summary: Dict[str, Any]
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitor_snapshots (target_url, release_version, captured_at, fingerprints_json, summary_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(target_url)
                DO UPDATE SET release_version=excluded.release_version, captured_at=excluded.captured_at,
                              fingerprints_json=excluded.fingerprints_json, summary_json=excluded.summary_json
                """,
                (
                    target_url,
                    release_version,
                    now,
                    json.dumps(sorted(set(fingerprints))),
                    json.dumps(summary, ensure_ascii=False),
                ),
            )

    def get_monitor_snapshot(self, target_url: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM monitor_snapshots WHERE target_url = ?", (target_url,)
            ).fetchone()
        if not row:
            return None
        return {
            "target_url": row["target_url"],
            "release_version": row["release_version"],
            "captured_at": row["captured_at"],
            "fingerprints": json.loads(row["fingerprints_json"] or "[]"),
            "summary": json.loads(row["summary_json"] or "{}"),
        }

    def prune_old_records(self, retention_days: int = 90, actor: str = "retention-policy") -> Dict[str, int]:
        """Apply data-retention policy with SQLite secure_delete + VACUUM."""
        if retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._connect() as conn:
            c1 = conn.execute("DELETE FROM scans WHERE generated_at < ?", (cutoff,)).rowcount
            c2 = conn.execute("DELETE FROM audit_log WHERE created_at < ?", (cutoff,)).rowcount
        # Reclaim deleted pages outside a transaction
        conn = sqlite3.connect(str(self.path))
        try:
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("VACUUM")
        finally:
            conn.close()
        self.log_audit_event(
            actor=actor,
            action="retention_prune",
            target=str(self.path.name),
            details={"retention_days": retention_days, "scans_deleted": c1, "audit_deleted": c2},
        )
        return {"scans_deleted": int(c1 or 0), "audit_deleted": int(c2 or 0), "retention_days": retention_days}
