import re
from pathlib import Path
from typing import List

from ..context import ScanContext
from ..models import Finding

GUARDED_EMPTY_RE = re.compile(r"\$guarded\s*=\s*\[\s*\]\s*;")
SESSION_HTTP_ONLY_FALSE_RE = re.compile(r"['\"]http_only['\"]\s*=>\s*false\b", re.IGNORECASE)
SESSION_SAME_SITE_NONE_OR_NULL_RE = re.compile(
    r"['\"]same_site['\"]\s*=>\s*(null|['\"]none['\"])", re.IGNORECASE
)
CORS_WILDCARD_RE = re.compile(r"['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]\s*\]")
CORS_CREDS_TRUE_RE = re.compile(r"['\"]supports_credentials['\"]\s*=>\s*true\b", re.IGNORECASE)


def audit_laravel_project_context(ctx: ScanContext) -> List[Finding]:
    """Audit Laravel-specific security misconfigurations using the shared snapshot."""
    php_files = ctx.files_with_extensions({".php"})
    model_entries = sorted(
        (e for e in php_files if e.rel_path.replace("\\", "/").startswith("app/Models/")),
        key=lambda e: e.rel_path,
    )
    if ctx.get_file("artisan") is None and not model_entries:
        return []

    findings: List[Finding] = []

    # 1. Mass Assignment check in app/Models
    for entry in model_entries:
        text = ctx.read_text(entry)
        if text is None:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "auditor-ignore" in line:
                continue
            if GUARDED_EMPTY_RE.search(line):
                findings.append(
                    Finding(
                        module="laravel",
                        check="laravel-mass-assignment-guarded-empty",
                        severity="High",
                        cwe="CWE-915",
                        owasp="A04:2021-Insecure Design",
                        message="تعطيل حماية Mass Assignment عبر $guarded = [] في نموذج Eloquent.",
                        recommendation="استبدل $guarded = [] بقائمة صريحة $fillable للحقول المسموح بتعبئتها فقط.",
                        location=entry.rel_path,
                        line=line_no,
                    )
                )

    # 2. config/session.php checks
    session_entry = ctx.get_file("config/session.php")
    session_text = ctx.read_text(session_entry) if session_entry else None
    if session_text is not None:
        for line_no, line in enumerate(session_text.splitlines(), start=1):
            if line.strip().startswith(("//", "*", "/*")):
                continue
            if SESSION_HTTP_ONLY_FALSE_RE.search(line):
                findings.append(
                    Finding(
                        module="laravel",
                        check="laravel-session-httponly-disabled",
                        severity="High",
                        cwe="CWE-1004",
                        owasp="A05:2021-Security Misconfiguration",
                        message="تعطيل خاصية http_only في إعدادات الجلسات (config/session.php).",
                        recommendation="اضبط 'http_only' => true لحماية كوكي الجلسة من وصول JavaScript.",
                        location="config/session.php",
                        line=line_no,
                    )
                )
            if SESSION_SAME_SITE_NONE_OR_NULL_RE.search(line):
                findings.append(
                    Finding(
                        module="laravel",
                        check="laravel-session-samesite-weak",
                        severity="Medium",
                        cwe="CWE-1275",
                        owasp="A05:2021-Security Misconfiguration",
                        message="إعداد same_site ضعيف أو غير محدد في config/session.php.",
                        recommendation="اضبط 'same_site' => 'lax' أو 'strict' للحد من هجمات CSRF.",
                        location="config/session.php",
                        line=line_no,
                    )
                )

    # 3. config/cors.php check
    cors_entry = ctx.get_file("config/cors.php")
    cors_text = ctx.read_text(cors_entry) if cors_entry else None
    if cors_text and CORS_WILDCARD_RE.search(cors_text) and CORS_CREDS_TRUE_RE.search(cors_text):
        findings.append(
            Finding(
                module="laravel",
                check="laravel-cors-wildcard-credentials",
                severity="High",
                cwe="CWE-942",
                owasp="A05:2021-Security Misconfiguration",
                message="إعداد CORS يسمح بجميع النطاقات (*) مع تفعيل supports_credentials في config/cors.php.",
                recommendation="حدّد النطاقات الموثوقة صراحةً في allowed_origins بدلاً من '*'.",
                location="config/cors.php",
            )
        )

    # 4. routes/api.php rate limiting check
    api_entry = ctx.get_file("routes/api.php")
    api_text = ctx.read_text(api_entry) if api_entry else None
    if api_text is not None:
        has_routes = bool(re.search(r"Route::(post|put|patch|delete)\s*\(", api_text, re.IGNORECASE))
        has_throttle = "throttle" in api_text
        if has_routes and not has_throttle:
            findings.append(
                Finding(
                    module="laravel",
                    check="laravel-api-no-explicit-throttle",
                    severity="Low",
                    cwe="CWE-770",
                    owasp="A04:2021-Insecure Design",
                    message="ملف routes/api.php يحتوي مسارات تعديل بيانات دون ذكر صريح لـ throttle (تحقق من تطبيق Rate Limiting عاماً).",
                    recommendation="طبّق middleware('throttle:api') أو حدود مخصصة لحماية نقاط النهاية من إساءة الاستخدام.",
                    location="routes/api.php",
                )
            )

    # 5. File Upload security check in Controllers (CWE-434)
    ctrl_entries = sorted(
        (e for e in php_files if e.rel_path.replace("\\", "/").startswith("app/Http/Controllers/")),
        key=lambda e: e.rel_path,
    )
    for entry in ctrl_entries:
        content = ctx.read_text(entry)
        if not content or ("getClientOriginalName" not in content and "->move(" not in content):
            continue
        for line_no, line in enumerate(content.splitlines(), start=1):
            if "auditor-ignore" in line or line.strip().startswith(("//", "*")):
                continue
            if re.search(r"(storeAs|move)\s*\(.*getClientOriginalName\s*\(", line):
                findings.append(
                    Finding(
                        module="laravel",
                        check="laravel-unsafe-upload-filename",
                        severity="High",
                        cwe="CWE-434",
                        owasp="A04:2021-Insecure Design",
                        message="حفظ ملف مرفوع باستخدام getClientOriginalName() مباشرة قد يعرّض التطبيق لرفع ملفات خبيثة أو Path Traversal.",
                        recommendation="استخدم store() بأسماء عشوائية (UUID/Hash) وتحقق من mimes و max في قواعد التحقق.",
                        location=entry.rel_path,
                        line=line_no,
                    )
                )

    return findings


def audit_laravel_project(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_laravel_project_context(ScanContext(project_path))
