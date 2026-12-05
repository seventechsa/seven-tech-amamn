from pathlib import Path
from typing import Any, Dict


def render_pr_comment(summary: Dict[str, Any], max_items: int = 10) -> str:
    score = summary["security_score"]
    sev = summary["by_severity"]
    status = "✅ PASS" if sev["Critical"] == 0 and sev["High"] == 0 else "⚠️ ACTION REQUIRED"

    lines = [
        "<!-- seven-tech-amamn-pr-report -->",
        f"## 🛡️ Seven Tech Amamn — Pre-Release Security Audit ({status})",
        "",
        f"**Security Score:** `{score} / 100` | **New Findings:** `{summary['findings_count']}` | **Suppressed by Baseline:** `{summary.get('suppressed_by_baseline', 0)}`",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {sev['Critical']} | {sev['High']} | {sev['Medium']} | {sev['Low']} | {sev['Info']} |",
        "",
    ]

    priority = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    top = sorted(summary.get("findings", []), key=lambda x: priority.get(x["severity"], 9))[:max_items]

    if top:
        lines.append("### Top Findings")
        lines.append("| Severity | Module | CWE | Location | Finding |")
        lines.append("| :---: | :---: | :---: | :--- | :--- |")
        for item in top:
            loc = item.get("location") or "-"
            if item.get("line"):
                loc = f"{loc}:{item['line']}"
            msg = item["message"].replace("|", "\\|")
            lines.append(
                f"| **{item['severity']}** | `{item['module']}` | `{item['cwe']}` | `{loc}` | {msg} |"
            )
    else:
        lines.append("🎉 No new security issues detected in this Pull Request.")

    return "\n".join(lines) + "\n"


def export_pr_comment(summary: Dict[str, Any], output_path: str, max_items: int = 10) -> None:
    Path(output_path).write_text(render_pr_comment(summary, max_items=max_items), encoding="utf-8")
