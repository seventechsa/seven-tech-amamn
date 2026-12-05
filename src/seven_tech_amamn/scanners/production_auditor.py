import re
from pathlib import Path
from typing import Dict, List

from ..models import Finding


def _parse_env_file(path: Path) -> Dict[str, tuple[str, int]]:
    values: Dict[str, tuple[str, int]] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip().upper()] = (v.strip().strip('"').strip("'"), line_no)
    return values


def audit_production_readiness(project_path: str) -> List[Finding]:
    """Strict pre-release production configuration audit (--profile production)."""
    root = Path(project_path).resolve()
    findings: List[Finding] = []

    # 1. Inspect .env.production (or .env if .env.production absent)
    env_file = root / ".env.production" if (root / ".env.production").exists() else (root / ".env")
    if env_file.exists() and env_file.is_file():
        rel = env_file.name
        env = _parse_env_file(env_file)

        if "APP_DEBUG" in env and env["APP_DEBUG"][0].lower() == "true":
            findings.append(
                Finding(
                    module="prod",
                    check="prod-app-debug-true",
                    severity="Critical",
                    cwe="CWE-489",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"تفعيل APP_DEBUG=true في {rel} خطر حرج في بيئة الإنتاج (يكشف Stack Traces وأسرار البيئة).",
                    recommendation="اضبط APP_DEBUG=false فوراً قبل النشر.",
                    location=rel,
                    line=env["APP_DEBUG"][1],
                )
            )

        if "APP_ENV" in env and env["APP_ENV"][0].lower() != "production":
            findings.append(
                Finding(
                    module="prod",
                    check="prod-app-env-not-production",
                    severity="High",
                    cwe="CWE-489",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"قيمة APP_ENV هي '{env['APP_ENV'][0]}' وليست 'production' في {rel}.",
                    recommendation="اضبط APP_ENV=production في بيئة الإنتاج.",
                    location=rel,
                    line=env["APP_ENV"][1],
                )
            )

        if "APP_URL" in env and env["APP_URL"][0].lower().startswith("http://"):
            findings.append(
                Finding(
                    module="prod",
                    check="prod-app-url-not-https",
                    severity="High",
                    cwe="CWE-319",
                    owasp="A02:2021-Cryptographic Failures",
                    message=f"الرابط APP_URL يستخدم HTTP غير مشفر ({env['APP_URL'][0]}) في {rel}.",
                    recommendation="استخدم https:// في APP_URL وفعّل إعادة التوجيه الإجباري إلى HTTPS.",
                    location=rel,
                    line=env["APP_URL"][1],
                )
            )

        if "DB_USERNAME" in env and env["DB_USERNAME"][0].lower() in {"root", "sa", "postgres", "admin"}:
            findings.append(
                Finding(
                    module="prod",
                    check="prod-db-privileged-user",
                    severity="High",
                    cwe="CWE-250",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"التطبيق يتصل بقاعدة البيانات بمستخدم عالي الصلاحيات ('{env['DB_USERNAME'][0]}') في {rel}.",
                    recommendation="أنشئ مستخدم قاعدة بيانات مخصصاً بأقل صلاحيات لازمة للتطبيق فقط (Least Privilege).",
                    location=rel,
                    line=env["DB_USERNAME"][1],
                )
            )

        sec_cookie = env.get("SESSION_SECURE_COOKIE")
        if not sec_cookie or sec_cookie[0].lower() != "true":
            findings.append(
                Finding(
                    module="prod",
                    check="prod-session-secure-cookie-disabled",
                    severity="High",
                    cwe="CWE-614",
                    owasp="A02:2021-Cryptographic Failures",
                    message=f"لم يتم تفعيل SESSION_SECURE_COOKIE=true في {rel}.",
                    recommendation="أضف SESSION_SECURE_COOKIE=true لضمان إرسال كوكي الجلسة عبر HTTPS فقط.",
                    location=rel,
                    line=sec_cookie[1] if sec_cookie else None,
                )
            )

    # 2. Check php.ini if present in project/deploy
    for ini_rel in ("php.ini", "deploy/php.ini", "docker/php.ini"):
        ini = root / ini_rel
        if not ini.exists() or not ini.is_file():
            continue
        for line_no, raw in enumerate(ini.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            ln = raw.strip()
            if ln.startswith(";"):
                continue
            if re.match(r"(?i)^display_errors\s*=\s*(On|1|true)\b", ln):
                findings.append(
                    Finding(
                        module="prod",
                        check="prod-php-display-errors-on",
                        severity="High",
                        cwe="CWE-209",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"تفعيل display_errors = On في {ini_rel}.",
                        recommendation="اضبط display_errors = Off و log_errors = On في الإنتاج.",
                        location=ini_rel,
                        line=line_no,
                    )
                )
            if re.match(r"(?i)^expose_php\s*=\s*(On|1|true)\b", ln):
                findings.append(
                    Finding(
                        module="prod",
                        check="prod-php-expose-on",
                        severity="Low",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"تفعيل expose_php = On في {ini_rel} يكشف إصدار PHP في الترويسات.",
                        recommendation="اضبط expose_php = Off.",
                        location=ini_rel,
                        line=line_no,
                    )
                )

    # 3. Check nginx.conf if present
    for ng_rel in ("nginx.conf", "deploy/nginx.conf", "docker/nginx.conf"):
        ng = root / ng_rel
        if not ng.exists() or not ng.is_file():
            continue
        for line_no, raw in enumerate(ng.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            ln = raw.strip()
            if ln.startswith("#"):
                continue
            if re.search(r"(?i)ssl_protocols.*\b(TLSv1(\.0|\.1)?|SSLv[23])\b", ln):
                findings.append(
                    Finding(
                        module="prod",
                        check="prod-nginx-legacy-tls",
                        severity="High",
                        cwe="CWE-327",
                        owasp="A02:2021-Cryptographic Failures",
                        message=f"تفعيل بروتوكول TLS/SSL قديم وغير آمن في {ng_rel}.",
                        recommendation="اقتصر على ssl_protocols TLSv1.2 TLSv1.3;",
                        location=ng_rel,
                        line=line_no,
                    )
                )

    return findings
