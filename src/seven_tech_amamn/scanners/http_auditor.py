import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import List

from ..models import Finding


def validate_http_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("يجب أن يبدأ الرابط بـ http:// أو https://")
    host = parsed.hostname
    if not host:
        raise ValueError("رابط غير صالح: لا يحتوي على اسم نطاق أو عنوان IP.")

    # SSRF guard: block link-local / cloud metadata addresses (e.g. 169.254.169.254)
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("مرفوض: لا يُسمح بفحص عناوين Link-Local أو Cloud Metadata (حماية SSRF).")
    except ValueError as exc:
        if "حماية SSRF" in str(exc):
            raise
    return parsed


# Backward-compatible alias
validate_local_url = validate_http_url


def audit_http_headers(url: str, timeout: int = 8) -> List[Finding]:
    parsed = validate_http_url(url)
    findings: List[Finding] = []

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SevenTechAmamn/2.2 (Passive Security Header Check)"},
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
        raise RuntimeError(f"تعذر الاتصال بالرابط المطلوب: {err.reason}") from err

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

    # Passive TLS/SSL certificate expiry check for HTTPS URLs
    if parsed.scheme == "https" and parsed.hostname:
        port = parsed.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                    cert = ssock.getpeercert() or {}
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            findings.append(
                                Finding(
                                    "http",
                                    "tls-certificate-expired",
                                    "Critical",
                                    "CWE-298",
                                    "A02:2021-Cryptographic Failures",
                                    f"شهادة SSL/TLS منتهية الصلاحية منذ {abs(days_left)} يوماً.",
                                    "جدّد شهادة SSL/TLS فوراً وفعّل التجديد التلقائي (مثل Certbot/Let's Encrypt).",
                                    location=url,
                                )
                            )
                        elif days_left <= 30:
                            findings.append(
                                Finding(
                                    "http",
                                    "tls-certificate-expiring-soon",
                                    "Medium",
                                    "CWE-298",
                                    "A02:2021-Cryptographic Failures",
                                    f"شهادة SSL/TLS ستنتهي خلال {days_left} يوماً فقط.",
                                    "جدّد الشهادة وتأكد من عمل التجديد التلقائي قبل انتهائها.",
                                    location=url,
                                )
                            )
        except ssl.SSLError as ssl_err:
            findings.append(
                Finding(
                    "http",
                    "tls-certificate-invalid",
                    "High",
                    "CWE-295",
                    "A02:2021-Cryptographic Failures",
                    f"مشكلة في التحقق من شهادة SSL/TLS: {ssl_err}",
                    "تأكد من تثبيت سلسلة شهادات صالحة وموثوقة ومطابقة لاسم النطاق.",
                    location=url,
                )
            )
        except OSError:
            pass

    # Passive /.well-known/security.txt check (RFC 9116)
    sec_txt_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/security.txt"
    try:
        sec_req = urllib.request.Request(
            sec_txt_url,
            headers={"User-Agent": "SevenTechAmamn/2.3 (Passive Security Check)"},
            method="GET",
        )
        with urllib.request.urlopen(sec_req, timeout=3) as sec_resp:
            if sec_resp.status != 200:
                raise urllib.error.HTTPError(sec_txt_url, sec_resp.status, "Not OK", sec_resp.headers, None)
    except Exception:
        findings.append(
            Finding(
                "http",
                "missing-security-txt",
                "Info",
                "CWE-710",
                "A05:2021-Security Misconfiguration",
                "غياب ملف /.well-known/security.txt (معيار RFC 9116 للإبلاغ المسؤول عن الثغرات).",
                "أضف ملف /.well-known/security.txt يحتوي بريد التواصل الأمني لتمكين الإبلاغ المسؤول.",
                location=sec_txt_url,
            )
        )

    return findings
