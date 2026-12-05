import os
import re
from pathlib import Path
from typing import List

from ..models import Finding
from .sast_scanner import IGNORED_DIRS, MAX_FILE_BYTES

EXT_SCRIPT_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"][^>]*>", re.IGNORECASE)
POST_FORM_RE = re.compile(r"<form\b[^>]*\bmethod\s*=\s*['\"]post['\"][^>]*>", re.IGNORECASE)


def audit_frontend_templates(project_path: str) -> List[Finding]:
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []

    findings: List[Finding] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            is_blade = filename.endswith(".blade.php")
            is_html = filename.endswith(".html")
            if not (is_blade or is_html):
                continue

            fpath = Path(dirpath) / filename
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            rel = str(fpath.relative_to(root))
            lines = content.splitlines()

            # 1. External <script> without SRI integrity attribute
            for line_no, line in enumerate(lines, start=1):
                if "auditor-ignore" in line:
                    continue
                for m in EXT_SCRIPT_RE.finditer(line):
                    tag = m.group(0)
                    if "localhost" in tag or "127.0.0.1" in tag:
                        continue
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
                                location=rel,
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
                                location=rel,
                                line=line_no,
                            )
                        )

    return findings
