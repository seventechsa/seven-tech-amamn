from typing import Any, Dict, Tuple

# English translations keyed by check_id (or prefix) for clean English reports
EN_CHECK_MESSAGES: Dict[str, Tuple[str, str]] = {
    "content-security-policy": (
        "Missing Content-Security-Policy (CSP) header.",
        "Add a strict Content-Security-Policy header to mitigate XSS and data injection.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options header.",
        "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    "x-frame-options": (
        "Missing X-Frame-Options header.",
        "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or CSP frame-ancestors) to prevent clickjacking.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy header.",
        "Add 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
    "permissions-policy": (
        "Missing Permissions-Policy header.",
        "Restrict unused browser features (camera, microphone, geolocation).",
    ),
    "strict-transport-security": (
        "Missing Strict-Transport-Security (HSTS) header over HTTPS.",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    "missing-security-txt": (
        "Missing /.well-known/security.txt (RFC 9116 responsible disclosure).",
        "Add /.well-known/security.txt with security contact details.",
    ),
    "tls-certificate-expired": (
        "SSL/TLS certificate has expired.",
        "Renew the SSL/TLS certificate immediately and enable auto-renewal.",
    ),
    "tls-certificate-expiring-soon": (
        "SSL/TLS certificate is expiring within 30 days.",
        "Renew the certificate and verify automated renewal.",
    ),
    "tls-certificate-invalid": (
        "SSL/TLS certificate validation failed.",
        "Install a valid trusted certificate chain matching the domain.",
    ),
    "hardcoded-secret": (
        "Potential hardcoded secret or API key in source code.",
        "Move secrets to environment variables (.env) and rotate exposed credentials.",
    ),
    "dangerous-eval": (
        "Dangerous use of eval() executing dynamic code.",
        "Avoid eval() and use safe parsers or explicit logic.",
    ),
    "php-unsafe-unserialize": (
        "Unsafe unserialize() on a variable (Object Injection risk).",
        "Use json_decode() instead of unserialize(), or pass ['allowed_classes' => false].",
    ),
    "php-raw-sql-interpolation": (
        "Potential SQL injection via variable interpolation in raw SQL.",
        "Use Prepared Statements / Parameterized Queries (PDO bindings or Eloquent bindings).",
    ),
    "php-unescaped-superglobal-echo": (
        "Direct unescaped output of user input superglobal (XSS risk).",
        "Escape output with htmlspecialchars($val, ENT_QUOTES, 'UTF-8') or Blade {{ ... }}.",
    ),
    "blade-unescaped-output": (
        "Unescaped Blade output ({!! ... !!}) without clear sanitization.",
        "Use {{ ... }} for automatic escaping unless sanitized with HTMLPurifier.",
    ),
    "os-command-execution": (
        "OS command execution call with dynamic variable (Command Injection risk).",
        "Avoid passing user input to shell commands; use Symfony Process with argument arrays.",
    ),
    "js-dangerously-set-innerhtml": (
        "Direct HTML injection into DOM (XSS risk).",
        "Use textContent or sanitize HTML with DOMPurify before rendering.",
    ),
    "weak-hash-algorithm": (
        "Weak hash algorithm (MD5/SHA1) detected.",
        "Use Argon2/bcrypt (password_hash) for passwords or SHA-256 for general hashing.",
    ),
    "tls-verification-disabled": (
        "SSL/TLS certificate verification is disabled for outbound requests.",
        "Keep certificate verification enabled to prevent MITM attacks.",
    ),
    "laravel-mass-assignment-guarded-empty": (
        "Mass assignment protection disabled via $guarded = [] in Eloquent model.",
        "Replace $guarded = [] with an explicit $fillable whitelist.",
    ),
    "laravel-missing-explicit-authz": (
        "Mutating controller method lacks explicit authorization/ownership check (potential IDOR).",
        "Add $this->authorize(...), a Policy/Gate check, or a dedicated FormRequest.",
    ),
    "laravel-unsafe-upload-filename": (
        "Uploaded file saved using getClientOriginalName() directly.",
        "Use store() with randomized filenames and validate mimes and max size.",
    ),
    "external-script-missing-sri": (
        "External CDN <script> loaded without Subresource Integrity (integrity attribute).",
        "Add integrity='sha384-...' and crossorigin='anonymous', or self-host the script.",
    ),
    "blade-post-form-missing-csrf": (
        "POST <form> in Blade template is missing @csrf protection.",
        "Add @csrf directly inside <form method='POST'>.",
    ),
    "app-debug-enabled": (
        "APP_DEBUG=true is enabled in .env (must be false in production).",
        "Ensure APP_DEBUG=false in production deployments.",
    ),
    "prod-app-debug-true": (
        "APP_DEBUG=true in production configuration exposes stack traces and secrets.",
        "Set APP_DEBUG=false immediately before deploying.",
    ),
    "prod-app-env-not-production": (
        "APP_ENV is not set to 'production'.",
        "Set APP_ENV=production in production environments.",
    ),
    "prod-app-url-not-https": (
        "APP_URL uses unencrypted HTTP instead of HTTPS.",
        "Use https:// in APP_URL and enforce HTTPS redirection.",
    ),
    "prod-db-privileged-user": (
        "Database connection uses a privileged account (e.g. root).",
        "Create a dedicated least-privilege database user for the application.",
    ),
    "prod-session-secure-cookie-disabled": (
        "SESSION_SECURE_COOKIE=true is not enabled.",
        "Set SESSION_SECURE_COOKIE=true so session cookies are sent only over HTTPS.",
    ),
    "htaccess-directory-listing": (
        ".htaccess does not include 'Options -Indexes' to prevent directory listing.",
        "Add 'Options -Indexes' to .htaccess.",
    ),
    "htaccess-hidden-files-not-blocked": (
        ".htaccess does not explicitly deny access to hidden files (.env, .git).",
        "Add <FilesMatch '^\\.'> Require all denied </FilesMatch> to .htaccess.",
    ),
    "openapi-http-server": (
        "Unencrypted http:// server URL defined in OpenAPI specification.",
        "Use https:// for all production API servers in OpenAPI specs.",
    ),
    "openapi-missing-security-schemes": (
        "OpenAPI specification does not define any securitySchemes.",
        "Define authentication schemes (Bearer JWT / OAuth2) under components.securitySchemes.",
    ),
    "openapi-unauthenticated-mutation": (
        "Mutating API endpoint lacks security requirement in OpenAPI spec.",
        "Add a security requirement at the operation or global OpenAPI level.",
    ),
    "cross-file-taint-flow": (
        "Cross-file taint flow: user input passed into a sink method in another file.",
        "Sanitize input before calling the method or use parameterized queries / allowlists.",
    ),
}


def localize_finding(item: Dict[str, Any], lang: str = "ar") -> Tuple[str, str]:
    """Returns (message, recommendation) in requested language ('ar' or 'en')."""
    if lang.lower() != "en":
        return str(item.get("message", "")), str(item.get("recommendation", ""))

    check = str(item.get("check", ""))
    if check in EN_CHECK_MESSAGES:
        return EN_CHECK_MESSAGES[check]
    if check.startswith("vulnerable-dependency:"):
        pkg = check.split(":", 1)[1]
        return (
            f"Dependency '{pkg}' has known security advisories reported in OSV.dev.",
            f"Upgrade '{pkg}' to the latest patched version and review advisories on osv.dev.",
        )
    if check.startswith("cookie:"):
        return (
            f"Cookie attribute issue detected ({check}).",
            "Set HttpOnly, Secure (over HTTPS), and SameSite=Lax/Strict on session cookies.",
        )
    return str(item.get("message", "")), str(item.get("recommendation", ""))
