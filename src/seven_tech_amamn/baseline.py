import hashlib
import json
from pathlib import Path
from typing import List, Set, Tuple

from .models import Finding


def fingerprint_finding(finding: Finding) -> str:
    # Include severity + message evidence so escalating or distinct findings on the same line are NEVER suppressed
    msg_norm = " ".join(finding.message.split())
    raw = f"{finding.module}|{finding.check}|{finding.severity}|{finding.location or ''}|{finding.line or ''}|{msg_norm}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def save_baseline(findings: List[Finding], baseline_path: str) -> None:
    fingerprints = sorted({fingerprint_finding(f) for f in findings})
    payload = {
        "version": 1,
        "count": len(fingerprints),
        "fingerprints": fingerprints,
    }
    Path(baseline_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def filter_against_baseline(findings: List[Finding], baseline_path: str) -> Tuple[List[Finding], int]:
    path = Path(baseline_path)
    if not path.exists():
        raise ValueError(f"ملف خط الأساس غير موجود: {baseline_path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    known: Set[str] = set(data.get("fingerprints", []))

    new_findings: List[Finding] = []
    suppressed_count = 0
    for f in findings:
        if fingerprint_finding(f) in known:
            suppressed_count += 1
        else:
            new_findings.append(f)
    return new_findings, suppressed_count
