import re
from pathlib import Path
from typing import List

from ..context import ScanContext
from ..models import Finding

EXT_SCRIPT_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"][^>]*>", re.IGNORECASE)
POST_FORM_RE = re.compile(r"<form\b[^>]*\bmethod\s*=\s*['\"]post['\"][^>]*>", re.IGNORECASE)


def audit_frontend_file(content: str, rel_path: str) -> List[Finding]:
    """Audit one HTML or Blade template supplied by a workspace snapshot."""
    findings: List[Finding] = []
    is_blade = rel_path.endswith(".blade.php")
    is_html = rel_path.endswith(".html")
    if not (is_blade or is_html):
        return findings

    lines = content.splitlines()

    # 1. External <script> without SRI integrity attribute
    for line_no, line in enumerate(lines, start=1):
        if "auditor-ignore" in line:
            continue
        for m in EXT_SCRIPT_RE.finditer(line):
            tag = m.group(0)
            if "integrity=" not in tag.lower():
                findings.append(
                    Finding(
                        module="frontend",
                        check="external-script-missing-sri",
                        severity="Medium",
                        cwe="CWE-353",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        message="تحميل سكربت خارجي من CDN دون خاصية Subresource Integrity (integrity).",
                        recommendation="أضف integrity=\"sha384-...\" و crossorigin=\"anonymous\" أو استضف المكتبة محلياً.",
                        location=rel_path,
                        line=line_no,
                    )
                )

    # 2. Blade POST <form> without @csrf
    if is_blade:
        for m in POST_FORM_RE.finditer(content):
            start_pos = m.start()
            line_no = content.count("\n", 0, start_pos) + 1
            # Inspect the next 15 lines inside the form
            snippet = "\n".join(lines[line_no - 1 : line_no + 15])
            if "auditor-ignore" in snippet:
                continue
            if not re.search(r"(@csrf|csrf_field\s*\(|name\s*=\s*['\"]_token['\"])", snippet):
                findings.append(
                    Finding(
                        module="frontend",
                        check="blade-post-form-missing-csrf",
                        severity="High",
                        cwe="CWE-352",
                        owasp="A01:2021-Broken Access Control",
                        message="نموذج POST في قالب Blade يفتقد توجيه @csrf للحماية من هجمات CSRF.",
                        recommendation="أضف @csrf مباشرة داخل وسم <form method=\"POST\">.",
                        location=rel_path,
                        line=line_no,
                    )
                )

    return findings


def audit_frontend_templates_context(ctx: ScanContext) -> List[Finding]:
    """Audit templates from a shared project snapshot."""
    findings: List[Finding] = []
    for entry in ctx.files_with_extensions({".php", ".html"}):
        if not (entry.rel_path.endswith(".blade.php") or entry.rel_path.endswith(".html")):
            continue
        content = ctx.read_text(entry)
        if content is not None:
            findings.extend(audit_frontend_file(content, entry.rel_path))
    return findings


def audit_frontend_templates(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_frontend_templates_context(ScanContext(project_path))
