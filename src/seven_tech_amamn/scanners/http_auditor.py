import urllib.error
import urllib.parse
import urllib.request
from typing import List

from ..models import Finding

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


def validate_local_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("يجب أن يبدأ الرابط بـ http:// أو https://")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            f"مرفوض: الفحص مقيّد بالبيئة المحلية فقط ({', '.join(sorted(ALLOWED_HOSTS))})."
        )
    return parsed


def audit_http_headers(url: str, timeout: int = 5) -> List[Finding]:
    parsed = validate_local_url(url)
    findings: List[Finding] = []

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DefensiveLocalAuditor/2.0 (Academic Passive Check)"},
        method="GET",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            set_cookies = response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()}
        set_cookies = err.headers.get_all("Set-Cookie") or []
    except urllib.error.URLError as err:
        raise RuntimeError(f"تعذر الاتصال بالخادم المحلي: {err.reason}") from err

    required_headers = [
        (
            "content-security-policy",
            "High",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
            "غياب ترويسة Content-Security-Policy (CSP).",
            "أضف سياسة CSP مناسبة للحد من مخاطر حقن السكربتات (XSS).",
        ),
        (
            "x-content-type-options",
            "Medium",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
            "غياب ترويسة X-Content-Type-Options.",
            "أضف X-Content-Type-Options: nosniff لمنع تخمين نوع المحتوى.",
        ),
        (
            "x-frame-options",
            "Medium",
            "CWE-1021",
            "A05:2021-Security Misconfiguration",
            "غياب ترويسة X-Frame-Options.",
            "أضف X-Frame-Options: DENY أو SAMEORIGIN (أو استخدم frame-ancestors في CSP).",
        ),
        (
            "referrer-policy",
            "Low",
            "CWE-200",
            "A05:2021-Security Misconfiguration",
            "غياب ترويسة Referrer-Policy.",
            "أضف Referrer-Policy: strict-origin-when-cross-origin.",
        ),
        (
            "permissions-policy",
            "Low",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
            "غياب ترويسة Permissions-Policy.",
            "قيّد صلاحيات المتصفح غير المستخدمة مثل الكاميرا والموقع.",
        ),
    ]

    for header_name, severity, cwe, owasp, msg, rec in required_headers:
        if header_name not in headers:
            findings.append(
                Finding("http", header_name, severity, cwe, owasp, msg, rec, location=url)
            )

    if parsed.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                "http",
                "strict-transport-security",
                "High",
                "CWE-319",
                "A02:2021-Cryptographic Failures",
                "غياب ترويسة HSTS على اتصال HTTPS.",
                "أضف Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                location=url,
            )
        )

    for leak_header in ("server", "x-powered-by"):
        if leak_header in headers:
            findings.append(
                Finding(
                    "http",
                    leak_header,
                    "Info",
                    "CWE-200",
                    "A05:2021-Security Misconfiguration",
                    f"ترويسة {leak_header} تكشف معلومات تقنية: {headers[leak_header]}",
                    f"أخفِ أو قلّل تفاصيل ترويسة {leak_header} في إعدادات الخادم.",
                    location=url,
                )
            )

    for cookie in set_cookies:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        if "httponly" not in cookie_lower:
            findings.append(
                Finding(
                    "http",
                    f"cookie:{cookie_name}:httponly",
                    "Medium",
                    "CWE-1004",
                    "A05:2021-Security Misconfiguration",
                    f"ملف تعريف الارتباط '{cookie_name}' يفتقد خاصية HttpOnly.",
                    "أضف HttpOnly لملفات الجلسات لمنع وصول JavaScript إليها.",
                    location=url,
                )
            )
        if "samesite" not in cookie_lower:
            findings.append(
                Finding(
                    "http",
                    f"cookie:{cookie_name}:samesite",
                    "Low",
                    "CWE-1275",
                    "A05:2021-Security Misconfiguration",
                    f"ملف تعريف الارتباط '{cookie_name}' يفتقد خاصية SameSite.",
                    "أضف SameSite=Lax أو SameSite=Strict حسب حاجة التطبيق.",
                    location=url,
                )
            )
        if parsed.scheme == "https" and "secure" not in cookie_lower:
            findings.append(
                Finding(
                    "http",
                    f"cookie:{cookie_name}:secure",
                    "Medium",
                    "CWE-614",
                    "A02:2021-Cryptographic Failures",
                    f"ملف تعريف الارتباط '{cookie_name}' يفتقد خاصية Secure على HTTPS.",
                    "أضف الخاصية Secure لضمان إرسال الكوكي عبر اتصال مشفر فقط.",
                    location=url,
                )
            )

    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                "http",
                "cors-wildcard-credentials",
                "High",
                "CWE-942",
                "A05:2021-Security Misconfiguration",
                "إعداد CORS غير آمن: Access-Control-Allow-Origin: * مع Allow-Credentials: true.",
                "حدّد النطاقات المسموح بها صراحةً بدلاً من استخدام الرمز *.",
                location=url,
            )
        )

    return findings
