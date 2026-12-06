"""Issue tracker & notification connectors (Jira, Linear, Slack Block Kit).

Privacy-first: exports finding metadata ONLY (never raw source code).
All outbound calls require HTTPS and support dry-run mode for safe testing.
"""

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from .models import Finding


def _require_https(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Integration endpoint must use HTTPS with a valid hostname.")


def build_jira_issue_payload(
    finding: Finding,
    project_key: str,
    issue_type: str = "Bug",
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    loc = f"{finding.location}:{finding.line}" if finding.line else (finding.location or "project")
    return {
        "fields": {
            "project": {"key": project_key},
            "issuetype": {"name": issue_type},
            "summary": f"[{finding.severity}] {finding.check} ({loc})",
            "description": (
                f"Seven Tech Amamn Security Finding\n"
                f"Fingerprint: {finding.fingerprint}\n"
                f"Module: {finding.module} | CWE: {finding.cwe} | OWASP: {finding.owasp}\n"
                f"Location: {loc}\n\n"
                f"Finding: {finding.message}\n"
                f"Remediation: {finding.recommendation}\n"
            ),
            "labels": list(labels or []) + ["seven-tech-amamn", f"fp-{finding.fingerprint}"],
        }
    }


def create_jira_issue(
    base_url: str,
    email: str,
    api_token: str,
    finding: Finding,
    project_key: str,
    dry_run: bool = False,
) -> Dict[str, Any]:
    endpoint = base_url.rstrip("/") + "/rest/api/2/issue"
    _require_https(endpoint)
    payload = build_jira_issue_payload(finding, project_key)
    if dry_run:
        return {"dry_run": True, "endpoint": endpoint, "payload": payload}
    auth = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_linear_mutation(
    finding: Finding,
    team_id: str,
    priority: Optional[int] = None,
) -> Dict[str, Any]:
    sev_prio = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 0}
    loc = f"{finding.location}:{finding.line}" if finding.line else (finding.location or "project")
    return {
        "query": (
            "mutation IssueCreate($input: IssueCreateInput!) { "
            "issueCreate(input: $input) { success issue { id identifier url } } }"
        ),
        "variables": {
            "input": {
                "teamId": team_id,
                "title": f"[{finding.severity}] {finding.check} ({loc})",
                "priority": priority if priority is not None else sev_prio.get(finding.severity, 3),
                "description": (
                    f"**Fingerprint:** `{finding.fingerprint}`\n"
                    f"**CWE:** `{finding.cwe}` | **OWASP:** `{finding.owasp}`\n"
                    f"**Location:** `{loc}`\n\n"
                    f"**Finding:** {finding.message}\n\n"
                    f"**Remediation:** {finding.recommendation}"
                ),
            }
        },
    }


def create_linear_issue(
    api_key: str,
    team_id: str,
    finding: Finding,
    dry_run: bool = False,
) -> Dict[str, Any]:
    endpoint = "https://api.linear.app/graphql"
    payload = build_linear_mutation(finding, team_id)
    if dry_run:
        return {"dry_run": True, "endpoint": endpoint, "payload": payload}
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": api_key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_slack_blocks(summary: Dict[str, Any], project_name: str = "Seven Tech Amamn") -> Dict[str, Any]:
    sev = summary.get("by_severity", {})
    score = summary.get("security_score", 0)
    partial_tag = " [PARTIAL]" if summary.get("is_partial") else ""
    return {
        "text": f"Seven Tech Amamn ({project_name}{partial_tag}): Score {score}/100",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"Seven Tech Amamn — {project_name}{partial_tag}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Security Score:*\n`{score} / 100`"},
                    {"type": "mrkdwn", "text": f"*Findings:*\n`{summary.get('findings_count', 0)}`"},
                    {"type": "mrkdwn", "text": f"*Critical / High:*\n`{sev.get('Critical', 0)} / {sev.get('High', 0)}`"},
                    {"type": "mrkdwn", "text": f"*Medium / Low:*\n`{sev.get('Medium', 0)} / {sev.get('Low', 0)}`"},
                ],
            },
        ],
    }
