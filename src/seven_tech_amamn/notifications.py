import json
import urllib.error
import urllib.request
from typing import Any, Dict


def build_webhook_payload(summary: Dict[str, Any], project_name: str | None = None) -> Dict[str, Any]:
    """Builds a Slack/Discord/Generic JSON webhook payload (metadata only — never source code)."""
    sev = summary.get("by_severity", {})
    score = summary.get("security_score", 0)
    label = project_name or summary.get("project_path") or summary.get("target_url") or "local-project"
    status = "PASS" if sev.get("Critical", 0) == 0 and sev.get("High", 0) == 0 else "ACTION REQUIRED"

    text = (
        f"🛡️ *Seven Tech Amamn* — `{label}` ({status})\n"
        f"Score: *{score}/100* | Findings: *{summary.get('findings_count', 0)}* "
        f"(Critical: {sev.get('Critical', 0)}, High: {sev.get('High', 0)}, Medium: {sev.get('Medium', 0)})"
    )
    return {
        "text": text,
        "content": text,  # Discord compatibility
        "amamn_summary": {
            "project": label,
            "status": status,
            "security_score": score,
            "findings_count": summary.get("findings_count", 0),
            "by_severity": sev,
        },
    }


def send_webhook_notification(
    webhook_url: str, summary: Dict[str, Any], project_name: str | None = None, timeout: int = 8
) -> bool:
    if not webhook_url.startswith(("http://", "https://")):
        raise ValueError("رابط Webhook غير صالح.")
    payload = build_webhook_payload(summary, project_name=project_name)
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "SevenTechAmamn/2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except urllib.error.URLError:
        return False
