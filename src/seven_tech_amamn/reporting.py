import html
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .i18n import localize_finding
from .models import Finding

SEVERITY_CAPS = {
    "Critical": (22.0, 45.0),
    "High": (10.0, 35.0),
    "Medium": (4.0, 15.0),
    "Low": (1.5, 5.0),
    "Info": (0.0, 0.0),
}

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

SARIF_LEVELS = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}


def compute_score(findings: List[Finding]) -> int:
    counts = Counter(f.severity for f in findings)
    total_penalty = 0.0
    for sev, (weight, cap) in SEVERITY_CAPS.items():
        n = counts.get(sev, 0)
        if n > 0 and weight > 0:
            penalty = min(cap, weight * (1.0 + math.log(n)))
            total_penalty += penalty
    return max(0, round(100.0 - min(100.0, total_penalty)))


def exceeds_fail_threshold(findings: List[Finding], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER.get(fail_on, 99)
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_summary(
    target_url: Optional[str],
    project_path: Optional[str],
    findings: List[Finding],
    suppressed_by_baseline: int = 0,
    scanner_telemetry: Optional[List[Dict[str, Any]]] = None,
    scan_scope: str = "full",
    is_partial: bool = False,
    base_ref: Optional[str] = None,
) -> Dict[str, Any]:
    severity_counts = Counter(f.severity for f in findings)
    module_counts = Counter(f.module for f in findings)
    score = compute_score(findings)

    summary_doc: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_url": target_url,
        "project_path": project_path,
        "security_score": score,
        "findings_count": len(findings),
        "suppressed_by_baseline": suppressed_by_baseline,
        "scan_scope": scan_scope,
        "is_partial": is_partial,
        "base_ref": base_ref,
        "by_severity": {
            "Critical": severity_counts.get("Critical", 0),
            "High": severity_counts.get("High", 0),
            "Medium": severity_counts.get("Medium", 0),
            "Low": severity_counts.get("Low", 0),
            "Info": severity_counts.get("Info", 0),
        },
        "by_module": {
            "http": module_counts.get("http", 0),
            "sast": module_counts.get("sast", 0),
            "taint": module_counts.get("taint", 0),
            "laravel": module_counts.get("laravel", 0),
            "frameworks": module_counts.get("frameworks", 0),
            "authz": module_counts.get("authz", 0),
            "frontend": module_counts.get("frontend", 0),
            "sca": module_counts.get("sca", 0),
            "hygiene": module_counts.get("hygiene", 0),
            "git": module_counts.get("git", 0),
            "infra": module_counts.get("infra", 0),
            "cloud": module_counts.get("cloud", 0),
            "supply_chain": module_counts.get("supply_chain", 0),
            "api": module_counts.get("api", 0),
            "mobile": module_counts.get("mobile", 0),
            "openapi": module_counts.get("openapi", 0),
            "prod": module_counts.get("prod", 0),
            "policy": module_counts.get("policy", 0),
            "custom": module_counts.get("custom", 0),
        },
        "findings": [f.to_dict() for f in findings],
    }
    if scanner_telemetry is not None:
        summary_doc["scanner_telemetry"] = scanner_telemetry
    return summary_doc


def export_sarif(
    findings: List[Finding],
    output_path: str,
    scan_scope: str = "full",
    is_partial: bool = False,
    base_ref: Optional[str] = None,
) -> None:
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = f"{f.module}/{f.check}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.recommendation},
                "properties": {"tags": [f.cwe, f.owasp, f.severity]},
            }

        loc_uri = f.location or "local-target"
        location_obj: Dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": loc_uri},
            }
        }
        if f.line is not None:
            location_obj["physicalLocation"]["region"] = {"startLine": f.line}

        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVELS.get(f.severity, "note"),
                "message": {"text": f"{f.message} — {f.recommendation}"},
                "locations": [location_obj],
            }
        )

    run_obj: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "SevenTechAmamn",
                "version": __version__,
                "rules": list(rules_map.values()),
            }
        },
        "results": results,
        "properties": {
            "scanScope": scan_scope,
            "isPartial": is_partial,
            "baseRef": base_ref,
        },
    }

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }
    Path(output_path).write_text(json.dumps(sarif_doc, ensure_ascii=False, indent=2), encoding="utf-8")


def export_html(
    summary: Dict[str, Any],
    output_path: str,
    company_name: str = "Seven Tech Amamn",
    lang: str = "ar",
    logo_url: Optional[str] = None,
    project_name: Optional[str] = None,
    asvs: Optional[Dict[str, Any]] = None,
) -> None:
    is_en = lang.lower() == "en"
    direction = "ltr" if is_en else "rtl"
    align = "left" if is_en else "right"

    labels = {
        "title": f"Pre-Release Security Audit Report — {company_name}" if is_en else f"تقرير التدقيق الأمني قبل النشر — {company_name}",
        "score": "Security Score" if is_en else "درجة الأمان التقديرية",
        "project": "Project" if is_en else "المشروع",
        "url": "Local URL" if is_en else "الرابط المحلي",
        "path": "Path" if is_en else "المسار",
        "none": "N/A" if is_en else "غير محدد",
        "empty": "No security findings detected." if is_en else "لا توجد ملاحظات أمنية مرصودة.",
        "col_sev": "Severity" if is_en else "الخطورة",
        "col_mod": "Module" if is_en else "الوحدة",
        "col_cwe": "CWE",
        "col_loc": "Location" if is_en else "الموقع",
        "col_msg": "Finding" if is_en else "الملاحظة",
        "col_rec": "Remediation" if is_en else "التوصية الدفاعية",
        "print_btn": "Print / Save as PDF" if is_en else "طباعة / حفظ كـ PDF",
        "partial": (
            "Partial coverage: this score is not a full-project assessment."
            if is_en
            else "تغطية جزئية: لا تمثل هذه الدرجة تقييماً كاملاً للمشروع."
        ),
    }

    score = summary["security_score"]
    score_color = "#15803d" if score >= 80 else ("#b45309" if score >= 50 else "#b91c1c")

    rows_html = []
    for item in summary["findings"]:
        sev = html.escape(item["severity"])
        loc = html.escape(item["location"] or "-")
        if item.get("line"):
            loc = f"{loc}:{item['line']}"
        msg_txt, rec_txt = localize_finding(item, lang=lang)
        rows_html.append(
            f"""
            <tr>
              <td><span class="badge sev-{sev.lower()}">{sev}</span></td>
              <td><code>{html.escape(item['module'].upper())}</code></td>
              <td><code>{html.escape(item['cwe'])}</code></td>
              <td><code>{loc}</code></td>
              <td>{html.escape(msg_txt)}</td>
              <td>{html.escape(rec_txt)}</td>
            </tr>
            """
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else f'<tr><td colspan="6" style="text-align:center;">{labels["empty"]}</td></tr>'
    )

    logo_html = (
        f'<img src="{html.escape(logo_url)}" alt="{html.escape(company_name)}" style="height:40px;object-fit:contain;" />'
        if logo_url
        else ""
    )
    proj_line = (
        f'{labels["project"]}: <strong>{html.escape(project_name)}</strong> | '
        if project_name
        else ""
    )
    by_sev = summary["by_severity"]
    partial_notice = (
        f'<div class="notice">{html.escape(labels["partial"])}</div>'
        if summary.get("is_partial")
        else ""
    )

    asvs_section = ""
    if asvs and asvs.get("items"):
        asvs_rows = []
        for it in asvs["items"]:
            st = it.get("status", "")
            signed = it.get("signed_by")
            if signed:
                st_badge = f'<span class="badge" style="background:#15803d">SIGNED ({html.escape(signed)})</span>'
            elif st == "AUTO_PASS":
                st_badge = '<span class="badge" style="background:#15803d">AUTO PASS</span>'
            elif st == "AUTO_FAIL":
                st_badge = '<span class="badge sev-high">AUTO FAIL</span>'
            elif st == "NOT_ASSESSED":
                st_badge = '<span class="badge sev-info">NOT ASSESSED</span>'
            else:
                st_badge = '<span class="badge sev-medium">MANUAL REVIEW</span>'
            asvs_rows.append(
                f"<tr><td><code>{html.escape(it['id'])}</code></td><td>{html.escape(it['category'])}</td><td>{html.escape(it['title'])}</td><td>{st_badge}</td></tr>"
            )
        asvs_title = "OWASP ASVS v4.0 Sign-Off Checklist" if is_en else "قائمة التحقق والاعتماد (OWASP ASVS v4.0)"
        asvs_section = f"""
    <h2 style="margin:24px 0 10px;font-size:1.15rem;">{asvs_title}</h2>
    <table>
      <thead><tr><th>ID</th><th>Category</th><th>Control</th><th>Status</th></tr></thead>
      <tbody>{''.join(asvs_rows)}</tbody>
    </table>"""

    doc = f"""<!DOCTYPE html>
<html lang="{html.escape(lang)}" dir="{direction}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html.escape(labels['title'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; line-height: 1.6; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    .header {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
    .score {{ font-size: 2rem; font-weight: 800; color: {score_color}; direction: ltr; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 18px 0; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; text-align: center; }}
    .card strong {{ display: block; font-size: 1.5rem; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 11px 12px; border-bottom: 1px solid #e2e8f0; text-align: {align}; vertical-align: top; font-size: 0.9rem; }}
    th {{ background: #f1f5f9; font-weight: 700; white-space: nowrap; }}
    td:nth-child(1), td:nth-child(2), td:nth-child(3) {{ white-space: nowrap; }}
    code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 0.82rem; direction: ltr; unicode-bidi: isolate; display: inline-block; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 700; font-size: 0.78rem; color: #fff; white-space: nowrap; }}
    .sev-critical {{ background: #7f1d1d; }}
    .sev-high {{ background: #dc2626; }}
    .sev-medium {{ background: #d97706; }}
    .sev-low {{ background: #2563eb; }}
    .sev-info {{ background: #475569; }}
    .print-btn {{ background: #0f766e; color: #fff; border: none; border-radius: 8px; padding: 8px 14px; cursor: pointer; font-weight: 700; margin-top: 8px; }}
    .notice {{ margin: 16px 0; padding: 12px 14px; border: 1px solid #d97706; border-radius: 8px; background: #fffbeb; color: #92400e; font-weight: 700; }}
    @media print {{
      body {{ background: #fff; padding: 0; }}
      .print-btn {{ display: none; }}
      .header, .card, table {{ box-shadow: none; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div style="display:flex;align-items:center;gap:14px;">
        {logo_html}
        <div>
          <h1 style="margin:0 0 6px 0;font-size:1.35rem;">{html.escape(labels['title'])}</h1>
          <div style="color:#475569;font-size:0.88rem;">
            {proj_line}
            {labels['url']}: <code>{html.escape(summary['target_url'] or labels['none'])}</code> |
            {labels['path']}: <code>{html.escape(summary['project_path'] or labels['none'])}</code>
          </div>
        </div>
      </div>
      <div style="text-align:center;">
        <div style="font-size:0.85rem;color:#475569;">{labels['score']}</div>
        <div class="score">{score} / 100</div>
        <button class="print-btn" onclick="window.print()">{labels['print_btn']}</button>
      </div>
    </div>

    {partial_notice}

    <div class="grid">
      <div class="card">Critical<strong>{by_sev['Critical']}</strong></div>
      <div class="card">High<strong>{by_sev['High']}</strong></div>
      <div class="card">Medium<strong>{by_sev['Medium']}</strong></div>
      <div class="card">Low<strong>{by_sev['Low']}</strong></div>
      <div class="card">Info<strong>{by_sev['Info']}</strong></div>
    </div>

    <table>
      <thead>
        <tr>
          <th>{labels['col_sev']}</th>
          <th>{labels['col_mod']}</th>
          <th>{labels['col_cwe']}</th>
          <th>{labels['col_loc']}</th>
          <th>{labels['col_msg']}</th>
          <th>{labels['col_rec']}</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>
    {asvs_section}
  </div>
</body>
</html>
"""
    Path(output_path).write_text(doc, encoding="utf-8")


def format_console_summary(summary: Dict[str, Any], top_n: int = 15, lang: str = "ar") -> str:
    is_en = lang.lower() == "en"
    sev = summary["by_severity"]
    mod = summary["by_module"]
    header_title = (
        f"  Seven Tech Amamn — Pre-Release Security Audit (v{__version__})"
        if is_en
        else f"  Seven Tech Amamn — تقرير التدقيق الأمني قبل النشر (v{__version__})"
    )
    lines = [
        "=" * 64,
        header_title,
        "=" * 64,
        f"  {'Security Score       ' if is_en else 'درجة الأمان التقديرية'} : {summary['security_score']} / 100",
        f"  {'Total Findings       ' if is_en else 'إجمالي الملاحظات     '} : {summary['findings_count']} ({'baseline suppressed' if is_en else 'مستبعد بالـ baseline'}: {summary.get('suppressed_by_baseline', 0)})",
        f"  {'By Severity          ' if is_en else 'حسب الخطورة          '} : Critical={sev['Critical']} | High={sev['High']} | Medium={sev['Medium']} | Low={sev['Low']} | Info={sev['Info']}",
        f"  {'By Module            ' if is_en else 'حسب الوحدة           '} : "
        + " | ".join(f"{k}={v}" for k, v in mod.items() if v > 0),
        "-" * 64,
    ]
    if summary.get("is_partial"):
        lines.insert(
            3,
            "  WARNING: Partial coverage; score is not a full-project assessment."
            if is_en
            else "  تحذير: التغطية جزئية؛ لا تمثل الدرجة تقييماً كاملاً للمشروع.",
        )
    priority = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    sorted_findings = sorted(
        summary["findings"], key=lambda x: priority.get(x["severity"], 9)
    )
    if not sorted_findings:
        lines.append("  No security findings detected." if is_en else "  لا توجد ملاحظات أمنية مرصودة.")
    else:
        lines.append(
            f"  Top {min(top_n, len(sorted_findings))} findings by priority:"
            if is_en
            else f"  أعلى {min(top_n, len(sorted_findings))} ملاحظات حسب الأولوية:"
        )
        for item in sorted_findings[:top_n]:
            loc = item.get("location") or "-"
            if item.get("line"):
                loc = f"{loc}:{item['line']}"
            msg_txt, _ = localize_finding(item, lang=lang)
            lines.append(
                f"  - [{item['severity']}] ({item['module']}/{item['check']}) {loc}"
            )
            lines.append(f"      {msg_txt}")
    lines.append("=" * 64)
    return "\n".join(lines)


def export_svg_badge(summary: Dict[str, Any], output_path: str, label: str = "Seven Tech Amamn") -> None:
    score = int(summary.get("security_score", 0))
    color = "#15803d" if score >= 80 else ("#d97706" if score >= 50 else "#dc2626")
    value_text = f"{score}/100"
    left_w = max(110, len(label) * 7 + 16)
    right_w = 64
    total_w = left_w + right_w
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" role="img" aria-label="{html.escape(label)}: {value_text}">
  <rect width="{left_w}" height="22" rx="4" fill="#0f172a"/>
  <rect x="{left_w}" width="{right_w}" height="22" rx="4" fill="{color}"/>
  <rect x="{left_w}" width="4" height="22" fill="{color}"/>
  <g fill="#ffffff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="{left_w / 2:.1f}" y="15">{html.escape(label)}</text>
    <text x="{left_w + right_w / 2:.1f}" y="15">{value_text}</text>
  </g>
</svg>
"""
    Path(output_path).write_text(svg, encoding="utf-8")
