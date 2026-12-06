import urllib.parse
from typing import Any, Dict, List, Optional, Set

from .history_store import HistoryStore
from .models import Finding
from .reporting import build_summary
from .scanners.http_auditor import audit_http_headers


def run_passive_monitor(
    urls: List[str],
    allowlist_hosts: Set[str],
    db_path: Optional[str] = None,
    release_version: str = "",
    detect_drift: bool = False,
) -> Dict[str, Any]:
    """
    Post-deploy passive monitor: audits HTTP headers, CSP, CORS, TLS expiry, and security.txt
    STRICTLY on hosts explicitly listed in allowlist_hosts (zero crawling, zero active probing).
    Supports drift detection, release attribution, and alert deduplication via HistoryStore.
    """
    normalized_allow = {h.strip().lower() for h in allowlist_hosts if h.strip()}
    if not normalized_allow:
        raise ValueError("وضع المراقبة (Monitor) يتطلب تحديد --allowlist صريح بالنطاقات المسموح بها.")

    all_findings: List[Finding] = []
    checked_urls: List[str] = []
    per_url_findings: Dict[str, List[Finding]] = {}

    for url in urls:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host not in normalized_allow:
            raise ValueError(
                f"مرفوض: النطاق '{host}' غير مدرج في --allowlist ({', '.join(sorted(normalized_allow))})."
            )
        checked_urls.append(url)
        url_hits = audit_http_headers(url, allow_localhost=host in {"localhost", "127.0.0.1", "::1"})
        per_url_findings[url] = url_hits
        all_findings.extend(url_hits)

    summary = build_summary(", ".join(checked_urls), None, all_findings)
    summary["mode"] = "monitor"
    summary["monitored_urls"] = checked_urls
    summary["release_version"] = release_version

    if detect_drift:
        store = HistoryStore(db_path=db_path)
        drift_reports: List[Dict[str, Any]] = []
        any_new_alert = False

        for url in checked_urls:
            hits = per_url_findings[url]
            curr_fps = {f.fingerprint for f in hits}
            prev = store.get_monitor_snapshot(url)
            prev_fps = set(prev["fingerprints"]) if prev else set()

            new_fps = curr_fps - prev_fps
            resolved_fps = prev_fps - curr_fps
            new_findings = [f.to_dict() for f in hits if f.fingerprint in new_fps]

            if new_fps:
                any_new_alert = True

            drift_reports.append(
                {
                    "url": url,
                    "drift_detected": bool(new_fps or resolved_fps) if prev else False,
                    "new_findings_count": len(new_fps),
                    "resolved_findings_count": len(resolved_fps),
                    "new_findings": new_findings,
                    "release_version": release_version,
                    "previous_release_version": prev.get("release_version", "") if prev else "",
                    "first_baseline": prev is None,
                }
            )
            store.save_monitor_snapshot(
                url,
                release_version=release_version,
                fingerprints=sorted(curr_fps),
                summary={"security_score": summary["security_score"], "findings_count": len(hits)},
            )

        summary["drift"] = drift_reports
        summary["should_alert"] = any_new_alert

    return summary
