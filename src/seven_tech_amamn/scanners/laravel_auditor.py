import re
from pathlib import Path
from typing import List

from ..models import Finding

GUARDED_EMPTY_RE = re.compile(r"\$guarded\s*=\s*\[\s*\]\s*;")
SESSION_HTTP_ONLY_FALSE_RE = re.compile(r"['\"]http_only['\"]\s*=>\s*false\b", re.IGNORECASE)
SESSION_SAME_SITE_NONE_OR_NULL_RE = re.compile(
    r"['\"]same_site['\"]\s*=>\s*(null|['\"]none['\"])", re.IGNORECASE
)
CORS_WILDCARD_RE = re.compile(r"['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]\s*\]")
CORS_CREDS_TRUE_RE = re.compile(r"['\"]supports_credentials['\"]\s*=>\s*true\b", re.IGNORECASE)


def audit_laravel_project(project_path: str) -> List[Finding]:
    root = Path(project_path).resolve()
    # Only activate if this looks like a Laravel project (artisan + composer.json)
    if not (root / "artisan").exists() and not (root / "app" / "Models").exists():
        return []

    findings: List[Finding] = []

    # 1. Mass Assignment check in app/Models
    models_dir = root / "app" / "Models"
    if models_dir.exists() and models_dir.is_dir():
        for model_file in sorted(models_dir.rglob("*.php")):
            try:
                lines = model_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel = str(model_file.relative_to(root))
            for line_no, line in enumerate(lines, start=1):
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
                            location=rel,
                            line=line_no,
                        )
                    )

    # 2. config/session.php checks
    session_cfg = root / "config" / "session.php"
    if session_cfg.exists():
        lines = session_cfg.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line_no, line in enumerate(lines, start=1):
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
    cors_cfg = root / "config" / "cors.php"
    if cors_cfg.exists():
        content = cors_cfg.read_text(encoding="utf-8", errors="ignore")
        if CORS_WILDCARD_RE.search(content) and CORS_CREDS_TRUE_RE.search(content):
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
    api_routes = root / "routes" / "api.php"
    if api_routes.exists():
        content = api_routes.read_text(encoding="utf-8", errors="ignore")
        has_routes = bool(re.search(r"Route::(post|put|patch|delete)\s*\(", content, re.IGNORECASE))
        has_throttle = "throttle" in content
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
    controllers_dir = root / "app" / "Http" / "Controllers"
    if controllers_dir.exists() and controllers_dir.is_dir():
        for ctrl_file in sorted(controllers_dir.rglob("*.php")):
            try:
                content = ctrl_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "getClientOriginalName" not in content and "->move(" not in content:
                continue
            rel = str(ctrl_file.relative_to(root))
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
                            location=rel,
                            line=line_no,
                        )
                    )

    return findings
