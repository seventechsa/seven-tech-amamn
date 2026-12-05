import json
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .baseline import fingerprint_finding
from .models import Finding


def load_suppressions(path: str) -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        raise ValueError(f"ملف الاستثناءات غير موجود: {path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    entries = data.get("suppressions", []) if isinstance(data, dict) else []
    if not isinstance(entries, list):
        raise ValueError("صيغة ملف الاستثناءات غير صالحة.")
    return entries


def apply_suppressions(
    findings: List[Finding],
    suppressions_path: str,
    today: date | None = None,
) -> Tuple[List[Finding], int, List[Finding]]:
    """
    Applies governed suppressions requiring reason, owner, issue, and expires (YYYY-MM-DD).
    Expired or incomplete suppressions are NOT honored and emit policy warnings.
    Returns (remaining_findings, suppressed_count, policy_warnings).
    """
    entries = load_suppressions(suppressions_path)
    now = today or date.today()

    active_fps = set()
    active_pairs = set()
    policy_warnings: List[Finding] = []

    for idx, entry in enumerate(entries, start=1):
        reason = str(entry.get("reason") or "").strip()
        owner = str(entry.get("owner") or "").strip()
        issue = str(entry.get("issue") or "").strip()
        expires_str = str(entry.get("expires") or "").strip()

        if not (reason and owner and issue and expires_str):
            policy_warnings.append(
                Finding(
                    module="policy",
                    check="invalid-suppression-metadata",
                    severity="Medium",
                    cwe="CWE-710",
                    owasp="Security Governance",
                    message=f"استثناء غير مكتمل البيانات (#{idx}): يجب تحديد reason و owner و issue و expires.",
                    recommendation="أكمل جميع حقول الحوكمة في ملف الاستثناءات.",
                    location=suppressions_path,
                )
            )
            continue

        try:
            exp_date = date.fromisoformat(expires_str)
        except ValueError:
            policy_warnings.append(
                Finding(
                    module="policy",
                    check="invalid-suppression-date",
                    severity="Medium",
                    cwe="CWE-710",
                    owasp="Security Governance",
                    message=f"تاريخ انتهاء غير صالح للاستثناء #{idx}: {expires_str}",
                    recommendation="استخدم صيغة YYYY-MM-DD لتاريخ expires.",
                    location=suppressions_path,
                )
            )
            continue

        if exp_date < now:
            policy_warnings.append(
                Finding(
                    module="policy",
                    check="expired-suppression",
                    severity="Medium",
                    cwe="CWE-710",
                    owasp="Security Governance",
                    message=f"انتهت صلاحية الاستثناء #{idx} (المالك: {owner}، التذكرة: {issue}، الانتهاء: {expires_str}).",
                    recommendation="عالج الملاحظة الأمنية أو راجع وجدّد الاستثناء بقرار موثّق.",
                    location=suppressions_path,
                )
            )
            continue

        if entry.get("fingerprint"):
            active_fps.add(str(entry["fingerprint"]).strip())
        elif entry.get("check") and entry.get("location"):
            active_pairs.add((str(entry["check"]).strip(), str(entry["location"]).strip()))

    remaining: List[Finding] = []
    suppressed_count = 0
    for f in findings:
        fp = fingerprint_finding(f)
        if fp in active_fps or (f.check, f.location or "") in active_pairs:
            suppressed_count += 1
        else:
            remaining.append(f)

    return remaining, suppressed_count, policy_warnings
