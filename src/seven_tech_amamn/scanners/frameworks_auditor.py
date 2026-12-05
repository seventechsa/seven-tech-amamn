import os
import re
from pathlib import Path
from typing import List

from ..models import Finding
from .sast_scanner import IGNORED_DIRS, MAX_FILE_BYTES
from .structural_lexer import mask_comments_and_strings


def audit_multi_frameworks(project_path: str) -> List[Finding]:
    """Framework-specific defensive checks for Next.js, Express, Django, and WordPress."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []

    findings: List[Finding] = []

    # 1. Next.js & Express checks
    pkg_json = root / "package.json"
    pkg_text = pkg_json.read_text(encoding="utf-8", errors="ignore") if pkg_json.exists() else ""
    is_next = '"next"' in pkg_text
    is_express = '"express"' in pkg_text

    if is_next:
        for cfg_name in ("next.config.js", "next.config.mjs", "next.config.ts"):
            ncfg = root / cfg_name
            if ncfg.exists():
                nc_text = ncfg.read_text(encoding="utf-8", errors="ignore")
                if re.search(r"dangerouslyAllowSVG\s*:\s*true", nc_text):
                    findings.append(
                        Finding(
                            module="frameworks",
                            check="nextjs-dangerously-allow-svg",
                            severity="Medium",
                            cwe="CWE-79",
                            owasp="A03:2021-Injection",
                            message=f"تفعيل dangerouslyAllowSVG: true في {cfg_name} قد يسمح بحقن سكربتات عبر ملفات SVG.",
                            recommendation="أضف contentSecurityPolicy صارمة لـ next/image أو عطّل dangerouslyAllowSVG.",
                            location=cfg_name,
                        )
                    )
        for env_name in (".env", ".env.local", ".env.production"):
            ef = root / env_name
            if not ef.exists():
                continue
            for line_no, line in enumerate(ef.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                if re.match(r"(?i)^NEXT_PUBLIC_.*(SECRET|KEY|TOKEN|PASSWORD)\s*=", line.strip()):
                    findings.append(
                        Finding(
                            module="frameworks",
                            check="nextjs-public-secret-env",
                            severity="Critical",
                            cwe="CWE-200",
                            owasp="A02:2021-Cryptographic Failures",
                            message=f"متغير سري يبدأ بـ NEXT_PUBLIC_ في {env_name} — يتم تضمينه في كود المتصفح (Client Bundle)!",
                            recommendation="احذف البادئة NEXT_PUBLIC_ من أي مفتاح سري واجعله يُستخدم على الخادم فقط.",
                            location=env_name,
                            line=line_no,
                        )
                    )

    # 2. Django checks (settings.py)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))

            if fname == "settings.py":
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for line_no, line in enumerate(lines, start=1):
                    s = line.strip()
                    if s.startswith("#") or "auditor-ignore" in s:
                        continue
                    if re.match(r"^DEBUG\s*=\s*True\b", s):
                        findings.append(
                            Finding(
                                module="frameworks",
                                check="django-debug-true",
                                severity="High",
                                cwe="CWE-489",
                                owasp="A05:2021-Security Misconfiguration",
                                message="تفعيل DEBUG = True في إعدادات Django.",
                                recommendation="اقرأ DEBUG من متغير بيئة واضبطه False في الإنتاج.",
                                location=rel,
                                line=line_no,
                            )
                        )
                    if re.match(r"^ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]", s):
                        findings.append(
                            Finding(
                                module="frameworks",
                                check="django-allowed-hosts-wildcard",
                                severity="High",
                                cwe="CWE-644",
                                owasp="A05:2021-Security Misconfiguration",
                                message="استخدام ALLOWED_HOSTS = ['*'] في Django يعرّض التطبيق لهجمات Host Header Injection.",
                                recommendation="حدّد النطاقات المسموح بها صراحةً في ALLOWED_HOSTS.",
                                location=rel,
                                line=line_no,
                            )
                        )
                    if re.match(r"^(CSRF_COOKIE_SECURE|SESSION_COOKIE_SECURE)\s*=\s*False\b", s):
                        findings.append(
                            Finding(
                                module="frameworks",
                                check="django-insecure-cookie-setting",
                                severity="Medium",
                                cwe="CWE-614",
                                owasp="A02:2021-Cryptographic Failures",
                                message=f"تعطيل حماية الكوكيز المشفرة في Django ({s}).",
                                recommendation="اضبط CSRF_COOKIE_SECURE = True و SESSION_COOKIE_SECURE = True في الإنتاج.",
                                location=rel,
                                line=line_no,
                            )
                        )
            elif fname.endswith(".py") and not fname.startswith("test_"):
                try:
                    if fpath.stat().st_size <= MAX_FILE_BYTES:
                        py_text = fpath.read_text(encoding="utf-8", errors="ignore")
                        if "from django" in py_text and "mark_safe" in py_text:
                            masked_lines = mask_comments_and_strings(py_text).splitlines()
                            for line_no, (ln, mln) in enumerate(
                                zip(py_text.splitlines(), masked_lines), start=1
                            ):
                                if re.search(r"\bmark_safe\s*\(", mln) and "auditor-ignore" not in ln and not ln.strip().startswith("#"):
                                    findings.append(
                                        Finding(
                                            module="frameworks",
                                            check="django-mark-safe-xss",
                                            severity="Medium",
                                            cwe="CWE-79",
                                            owasp="A03:2021-Injection",
                                            message="استخدام mark_safe() في Django يتجاوز ترميز HTML التلقائي.",
                                            recommendation="تأكد من تعقيم المدخلات أو استخدم format_html() بدلاً من mark_safe().",
                                            location=rel,
                                            line=line_no,
                                        )
                                    )
                except OSError:
                    pass

            # 3. Express.js missing helmet / reflected res.send
            if is_express and fname.endswith((".js", ".ts", ".mjs")):
                try:
                    if fpath.stat().st_size > MAX_FILE_BYTES:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "express()" in content and "helmet" not in content and "auditor-ignore" not in content:
                    findings.append(
                        Finding(
                            module="frameworks",
                            check="express-missing-helmet",
                            severity="Medium",
                            cwe="CWE-693",
                            owasp="A05:2021-Security Misconfiguration",
                            message="تطبيق Express لا يستخدم middleware الحماية helmet() لضبط ترويسات الأمان.",
                            recommendation="ثبّت helmet وأضف app.use(helmet()) في نقطة تشغيل Express.",
                            location=rel,
                        )
                    )
                for line_no, ln in enumerate(content.splitlines(), start=1):
                    if "auditor-ignore" in ln or ln.strip().startswith("//"):
                        continue
                    if re.search(r"res\.send\s*\([^)]*req\.(query|params|body)\b", ln):
                        findings.append(
                            Finding(
                                module="frameworks",
                                check="express-reflected-xss",
                                severity="High",
                                cwe="CWE-79",
                                owasp="A03:2021-Injection",
                                message="إرسال مدخلات المستخدم مباشرة عبر res.send() في Express (احتمال Reflected XSS).",
                                recommendation="استخدم res.json() أو قم بترميز المخرجات قبل إرسالها كـ HTML.",
                                location=rel,
                                line=line_no,
                            )
                        )

            # 4. WordPress checks (wp-config.php & $wpdb)
            if fname == "wp-config.php":
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for line_no, line in enumerate(lines, start=1):
                    if re.search(r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)", line, re.IGNORECASE):
                        findings.append(
                            Finding(
                                module="frameworks",
                                check="wordpress-wp-debug-true",
                                severity="Medium",
                                cwe="CWE-489",
                                owasp="A05:2021-Security Misconfiguration",
                                message="تفعيل WP_DEBUG في wp-config.php.",
                                recommendation="اضبط WP_DEBUG إلى false في الإنتاج.",
                                location=rel,
                                line=line_no,
                            )
                        )
                wp_text = "\n".join(lines)
                if "DISALLOW_FILE_EDIT" not in wp_text:
                    findings.append(
                        Finding(
                            module="frameworks",
                            check="wordpress-file-edit-allowed",
                            severity="Low",
                            cwe="CWE-250",
                            owasp="A05:2021-Security Misconfiguration",
                            message="لم يتم تعريف DISALLOW_FILE_EDIT في wp-config.php (يسمح بتحرير ملفات PHP من لوحة التحكم).",
                            recommendation="أضف define('DISALLOW_FILE_EDIT', true); في wp-config.php.",
                            location=rel,
                        )
                    )
            elif fname.endswith(".php"):
                try:
                    if fpath.stat().st_size > MAX_FILE_BYTES:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "$wpdb->" in content:
                    for line_no, line in enumerate(content.splitlines(), start=1):
                        if "auditor-ignore" in line or line.strip().startswith(("//", "*")):
                            continue
                        if re.search(r"\$wpdb->(query|get_results|get_row|get_var)\s*\([^)]*\$", line) and "prepare(" not in line:
                            findings.append(
                                Finding(
                                    module="frameworks",
                                    check="wordpress-wpdb-unprepared-sql",
                                    severity="High",
                                    cwe="CWE-89",
                                    owasp="A03:2021-Injection",
                                    message="استخدام $wpdb مع متغير دون $wpdb->prepare() في WordPress.",
                                    recommendation="غلف الاستعلام دائماً بـ $wpdb->prepare('SELECT ... WHERE id = %d', $id).",
                                    location=rel,
                                    line=line_no,
                                )
                            )

    return findings
