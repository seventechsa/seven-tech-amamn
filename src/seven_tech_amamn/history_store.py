import contextlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

DEFAULT_DB_PATH = Path.home() / ".seven_tech_amamn" / "history.db"


class HistoryStore:
    """Privacy-first SQLite store: persists scan metadata, portfolio trends & ASVS sign-offs ONLY."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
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
