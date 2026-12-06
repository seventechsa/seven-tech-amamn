"""OpenVEX (Vulnerability Exploitability eXchange) filter for SCA findings."""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import Finding


def load_vex_statements(vex_path: str) -> List[Dict[str, Any]]:
    p = Path(vex_path)
    if not p.exists():
        raise ValueError(f"VEX file not found: {vex_path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    stmts = data.get("statements") if isinstance(data, dict) else data
    return [s for s in (stmts or []) if isinstance(s, dict)]


def apply_vex(
    findings: List[Finding], vex_path: str
) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    """Filter SCA findings explicitly marked 'not_affected' or 'fixed' in an OpenVEX document."""
    statements = load_vex_statements(vex_path)
    if not statements:
        return findings, []

    non_affected: List[Dict[str, Any]] = [
        s
        for s in statements
        if str(s.get("status") or "").lower() in ("not_affected", "fixed")
    ]
    if not non_affected:
        return findings, []

    kept: List[Finding] = []
    applied: List[Dict[str, Any]] = []

    for f in findings:
        if f.module != "sca":
            kept.append(f)
            continue

        matched_stmt = None
        for stmt in non_affected:
            vuln = stmt.get("vulnerability")
            vuln_id = (
                vuln.get("name") or vuln.get("@id") or ""
                if isinstance(vuln, dict)
                else str(vuln or "")
            ).strip()
            if not vuln_id:
                continue
            if vuln_id in f.message or vuln_id in f.check:
                matched_stmt = stmt
                break

        if matched_stmt is not None:
            applied.append(
                {
                    "fingerprint": f.fingerprint,
                    "check": f.check,
                    "location": f.location,
                    "status": matched_stmt.get("status"),
                    "justification": matched_stmt.get("justification", "component_not_present"),
                    "impact_statement": matched_stmt.get("impact_statement", ""),
                    "vulnerability": matched_stmt.get("vulnerability"),
                }
            )
        else:
            kept.append(f)

    return kept, applied
