import http.client
import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import List, Tuple

from ..models import Finding


LOCAL_DEV_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_REDIRECTS = 3


def _check_ip_allowed(ip_str: str, allow_loopback: bool) -> None:
    ip = ipaddress.ip_address(ip_str)
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError(
            f"مرفوض: العنوان {ip_str} محظور لحماية SSRF (Link-Local / Cloud Metadata / Reserved)."
        )
    if ip.is_loopback:
        if not allow_loopback:
            raise ValueError(f"مرفوض: العنوان المحلي {ip_str} غير مسموح به في هذا الوضع (حماية SSRF).")
        return
    if ip.is_private:
        raise ValueError(
            f"مرفوض: العنوان الخاص {ip_str} داخل شبكة داخلية محظور لحماية SSRF."
        )


def validate_http_url_with_ip(
    url: str, allow_localhost: bool = True, resolve_dns: bool = True
) -> Tuple[urllib.parse.ParseResult, str | None]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("يجب أن يبدأ الرابط بـ http:// أو https://")
    host = parsed.hostname
    if not host:
        raise ValueError("رابط غير صالح: لا يحتوي على اسم نطاق أو عنوان IP.")

    is_explicit_local = host.lower() in LOCAL_DEV_HOSTS
    allow_loopback = allow_localhost and is_explicit_local

    # 1. Direct IP check
    try:
        _check_ip_allowed(host, allow_loopback=allow_loopback)
        return parsed, host
    except ValueError as exc:
        if "حماية SSRF" in str(exc):
            raise

    # 2. DNS resolution check — validate EVERY resolved IP and return pinned IP to prevent DNS rebinding
    pinned_ip: str | None = None
    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return parsed, None
        for info in infos:
            resolved_ip = info[4][0]
            _check_ip_allowed(resolved_ip, allow_loopback=allow_loopback)
            if pinned_ip is None:
                pinned_ip = resolved_ip

    return parsed, pinned_ip


def validate_http_url(url: str, allow_localhost: bool = True, resolve_dns: bool = True) -> urllib.parse.ParseResult:
    parsed, _ = validate_http_url_with_ip(url, allow_localhost=allow_localhost, resolve_dns=resolve_dns)
    return parsed


# Backward-compatible alias
validate_local_url = validate_http_url


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """Connects directly to the pre-validated pinned IP (prevents DNS rebinding)."""

    def __init__(self, allow_localhost: bool = True) -> None:
        super().__init__()
        self.allow_localhost = allow_localhost

    def http_open(self, req):
        parsed, pinned_ip = validate_http_url_with_ip(
            req.full_url, allow_localhost=self.allow_localhost, resolve_dns=True
        )
        port = parsed.port or 80

        class _PinnedConn(http.client.HTTPConnection):
            def connect(self_conn):
                target = pinned_ip or self_conn.host
                self_conn.sock = socket.create_connection((target, port), self_conn.timeout)

        return self.do_open(_PinnedConn, req)


SYSTEM_CA_CANDIDATES = (
    "/etc/ssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
)


def _build_verified_ssl_context() -> ssl.SSLContext:
    """Create a strictly verified SSLContext, supplementing with OS CA bundle if needed (e.g. macOS)."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) < 10:
        for candidate in SYSTEM_CA_CANDIDATES:
            try:
                ctx.load_verify_locations(cafile=candidate)
                if ctx.cert_store_stats().get("x509_ca", 0) >= 10:
                    break
            except OSError:
                continue
        else:
            try:
                import certifi  # type: ignore[import-not-found]
                ctx.load_verify_locations(cafile=certifi.where())
            except Exception:
                pass
    return ctx


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Connects to the pre-validated pinned IP while keeping TLS SNI = original hostname."""

    def __init__(self, allow_localhost: bool = True) -> None:
        super().__init__(context=_build_verified_ssl_context())
        self.allow_localhost = allow_localhost

    def https_open(self, req):
        parsed, pinned_ip = validate_http_url_with_ip(
            req.full_url, allow_localhost=self.allow_localhost, resolve_dns=True
        )
        orig_host = parsed.hostname or ""
        port = parsed.port or 443
        ssl_ctx = self._context

        class _PinnedSSLConn(http.client.HTTPSConnection):
            def connect(self_conn):
                target = pinned_ip or self_conn.host
                raw_sock = socket.create_connection((target, port), self_conn.timeout)
                self_conn.sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=orig_host)

        return self.do_open(_PinnedSSLConn, req)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_localhost: bool = True) -> None:
        super().__init__()
        self.allow_localhost = allow_localhost
        self.redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_count += 1
        if self.redirect_count > MAX_REDIRECTS:
            raise urllib.error.HTTPError(
                newurl, code, f"تم تجاوز الحد الأقصى لإعادة التوجيه ({MAX_REDIRECTS}).", headers, fp
            )
        # Re-validate EVERY redirect target (scheme + DNS + IP) against SSRF
        validate_http_url_with_ip(newurl, allow_localhost=self.allow_localhost, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_safe_opener(allow_localhost: bool = True) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _PinnedHTTPHandler(allow_localhost=allow_localhost),
        _PinnedHTTPSHandler(allow_localhost=allow_localhost),
        _SafeRedirectHandler(allow_localhost=allow_localhost),
    )


def audit_http_headers(url: str, timeout: int = 8, allow_localhost: bool = True) -> List[Finding]:
    parsed, pinned_ip = validate_http_url_with_ip(url, allow_localhost=allow_localhost, resolve_dns=True)
    findings: List[Finding] = []

    opener = _build_safe_opener(allow_localhost=allow_localhost)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SevenTechAmamn/2.7 (Passive Security Header Check)"},
        method="GET",
    )

    try:
        with opener.open(req, timeout=timeout) as response:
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

    # Passive TLS/SSL certificate expiry check using the pre-validated pinned IP
    if parsed.scheme == "https" and parsed.hostname:
        port = parsed.port or 443
        try:
            ctx = _build_verified_ssl_context()
            connect_host = pinned_ip or parsed.hostname
            with socket.create_connection((connect_host, port), timeout=timeout) as sock:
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

    # Passive /.well-known/security.txt check (RFC 9116) — strictly via SSRF-safe opener!
    sec_txt_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/security.txt"
    try:
        sec_opener = _build_safe_opener(allow_localhost=allow_localhost)
        sec_req = urllib.request.Request(
            sec_txt_url,
            headers={"User-Agent": "SevenTechAmamn/2.7 (Passive Security Check)"},
            method="GET",
        )
        with sec_opener.open(sec_req, timeout=3) as sec_resp:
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
