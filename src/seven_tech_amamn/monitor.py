import urllib.parse
from typing import Any, Dict, List, Set

from .models import Finding
from .reporting import build_summary
from .scanners.http_auditor import audit_http_headers


def run_passive_monitor(urls: List[str], allowlist_hosts: Set[str]) -> Dict[str, Any]:
    """
    Post-deploy passive monitor: audits HTTP headers, CSP, CORS, TLS expiry, and security.txt
    STRICTLY on hosts explicitly listed in allowlist_hosts (zero crawling, zero active probing).
    """
    normalized_allow = {h.strip().lower() for h in allowlist_hosts if h.strip()}
    if not normalized_allow:
        raise ValueError("وضع المراقبة (Monitor) يتطلب تحديد --allowlist صريح بالنطاقات المسموح بها.")

    all_findings: List[Finding] = []
    checked_urls: List[str] = []

    for url in urls:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host not in normalized_allow:
            raise ValueError(
                f"مرفوض: النطاق '{host}' غير مدرج في --allowlist ({', '.join(sorted(normalized_allow))})."
            )
        checked_urls.append(url)
        all_findings.extend(audit_http_headers(url, allow_localhost=host in {"localhost", "127.0.0.1", "::1"}))

    summary = build_summary(", ".join(checked_urls), None, all_findings)
    summary["mode"] = "monitor"
    summary["monitored_urls"] = checked_urls
    return summary
