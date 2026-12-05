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
    "server": (
        "HTTP 'Server' header discloses web server technology/version.",
        "Hide or minimize the 'Server' banner in your web server configuration.",
    ),
    "x-powered-by": (
        "HTTP 'X-Powered-By' header discloses backend framework/runtime version.",
        "Disable 'X-Powered-By' (e.g. expose_php = Off or app.disable('x-powered-by')).",
    ),
    "cors-wildcard-credentials": (
        "Insecure CORS configuration: Access-Control-Allow-Origin: * with Allow-Credentials: true.",
        "Explicitly list trusted origins instead of using wildcard '*'.",
    ),
    "py-dangerous-eval": (
        "Use of eval()/exec() in Python (detected via AST).",
        "Replace eval/exec with ast.literal_eval or json.loads.",
    ),
    "py-os-system": (
        "Use of os.system() in Python (detected via AST).",
        "Use subprocess.run with an argument list and shell=False.",
    ),
    "py-subprocess-shell-true": (
        "Subprocess called with shell=True in Python (detected via AST).",
        "Set shell=False and pass command arguments as a list.",
    ),
    "py-weak-hash": (
        "Weak hash function (hashlib.md5/sha1) detected via AST.",
        "Use SHA-256 for general hashing or Argon2/bcrypt for passwords.",
    ),
    "py-tls-verify-false": (
        "TLS certificate verification disabled via verify=False (detected via AST).",
        "Remove verify=False and keep TLS verification enabled.",
    ),
    "taint-sql-sink": (
        "Tainted user input flows into a raw SQL sink without parameter bindings.",
        "Use parameterized queries / bindings (e.g. whereRaw('col = ?', [$var])).",
    ),
    "taint-command-sink": (
        "Tainted user input flows into an OS command execution sink.",
        "Validate against an allowlist or escape arguments with escapeshellarg().",
    ),
    "taint-unserialize-sink": (
        "Tainted user input flows into unserialize().",
        "Replace unserialize() with json_decode().",
    ),
    "taint-file-sink": (
        "Tainted user input flows into a file operation (Path Traversal / SSRF risk).",
        "Sanitize with basename() or enforce an allowlist within a fixed directory.",
    ),
    "laravel-session-httponly-disabled": (
        "Session cookie http_only is disabled in config/session.php.",
        "Set 'http_only' => true in config/session.php.",
    ),
    "laravel-session-samesite-weak": (
        "Weak or missing same_site attribute in config/session.php.",
        "Set 'same_site' => 'lax' or 'strict' to mitigate CSRF.",
    ),
    "laravel-cors-wildcard-credentials": (
        "CORS allows '*' with supports_credentials enabled in config/cors.php.",
        "Specify explicit trusted origins in allowed_origins.",
    ),
    "laravel-api-no-explicit-throttle": (
        "routes/api.php defines mutating routes without explicit throttle middleware.",
        "Apply middleware('throttle:api') or custom rate limits.",
    ),
    "laravel-unprotected-admin-route": (
        "Mutating admin route appears outside an auth middleware group.",
        "Wrap admin routes inside Route::middleware(['auth', ...])->group(...).",
    ),
    "sca-offline-mode": (
        "Local dependencies detected, but OSV.dev lookup was skipped (--offline).",
        "Re-run without --offline to check dependencies against OSV.dev.",
    ),
    "sca-osv-unavailable": (
        "Could not reach OSV.dev API to check dependencies.",
        "Check internet connectivity or run local composer audit / npm audit.",
    ),
    "missing-gitignore": (
        "Missing .gitignore file in project root.",
        "Add a .gitignore excluding .env, logs, and backup files.",
    ),
    "env-not-gitignored": (
        ".env is not excluded in .gitignore.",
        "Add .env to .gitignore to prevent accidental secret leaks.",
    ),
    "weak-or-empty-env-secret": (
        "Weak or empty password/secret configured in .env.",
        "Generate strong random secrets for all production credentials.",
    ),
    "sensitive-file-present": (
        "Sensitive backup or debug file present in repository/public directory.",
        "Delete the file or move it outside the web root before deployment.",
    ),
    "docker-runs-as-root": (
        "Dockerfile does not specify a non-root USER.",
        "Create a non-root user and add a USER instruction before CMD/ENTRYPOINT.",
    ),
    "docker-latest-tag": (
        "Dockerfile uses mutable ':latest' base image tag.",
        "Pin an explicit version tag (e.g. php:8.3-fpm-alpine).",
    ),
    "compose-exposed-db-port": (
        "Database/cache port exposed on all interfaces in docker-compose.",
        "Bind to 127.0.0.1 only or remove external port mapping.",
    ),
    "compose-weak-db-password": (
        "Weak hardcoded database password in docker-compose.",
        "Inject secrets via environment variables (${DB_PASSWORD}).",
    ),
    "git-env-committed": (
        ".env file was committed in Git history.",
        "Purge .env from Git history (git filter-repo) and rotate all secrets.",
    ),
    "git-aws-access-key": (
        "Potential AWS Access Key leaked in Git history (value redacted).",
        "Revoke/rotate the AWS key immediately and clean Git history.",
    ),
    "git-github-token": (
        "Potential GitHub token leaked in Git history (value redacted).",
        "Revoke the token immediately and clean Git history.",
    ),
    "git-openai-or-api-key": (
        "Potential API key (sk-...) leaked in Git history (value redacted).",
        "Revoke/rotate the API key immediately and clean Git history.",
    ),
    "git-private-key": (
        "Private cryptographic key leaked in Git history (value redacted).",
        "Revoke/replace the private key immediately and purge Git history.",
    ),
    "git-hardcoded-db-or-app-secret": (
        "Hardcoded secret committed in Git history (value redacted).",
        "Rotate the secret immediately and scrub Git history.",
    ),
    "prod-php-display-errors-on": (
        "display_errors = On in php.ini exposes internal errors in production.",
        "Set display_errors = Off and log_errors = On.",
    ),
    "prod-php-expose-on": (
        "expose_php = On in php.ini leaks PHP version in headers.",
        "Set expose_php = Off.",
    ),
    "prod-nginx-legacy-tls": (
        "Deprecated TLS/SSL protocol enabled in nginx.conf.",
        "Restrict ssl_protocols to TLSv1.2 TLSv1.3.",
    ),
    "nextjs-public-secret-env": (
        "Secret variable prefixed with NEXT_PUBLIC_ is exposed to browser bundles.",
        "Remove NEXT_PUBLIC_ prefix and use the secret server-side only.",
    ),
    "nextjs-dangerously-allow-svg": (
        "dangerouslyAllowSVG: true enabled in next.config.",
        "Disable dangerouslyAllowSVG or enforce a strict CSP for next/image.",
    ),
    "express-missing-helmet": (
        "Express app does not use helmet() security headers middleware.",
        "Install helmet and add app.use(helmet()).",
    ),
    "express-reflected-xss": (
        "User input passed directly to res.send() in Express (Reflected XSS risk).",
        "Use res.json() or encode HTML output properly.",
    ),
    "django-debug-true": (
        "DEBUG = True enabled in Django settings.py.",
        "Load DEBUG from environment and keep False in production.",
    ),
    "django-allowed-hosts-wildcard": (
        "ALLOWED_HOSTS = ['*'] in Django allows Host Header Injection.",
        "Explicitly list trusted hostnames in ALLOWED_HOSTS.",
    ),
    "django-insecure-cookie-setting": (
        "CSRF_COOKIE_SECURE or SESSION_COOKIE_SECURE is set to False in Django.",
        "Set both to True in production.",
    ),
    "django-mark-safe-xss": (
        "mark_safe() bypasses Django HTML auto-escaping.",
        "Use format_html() or sanitize input before calling mark_safe().",
    ),
    "wordpress-wp-debug-true": (
        "WP_DEBUG enabled in wp-config.php.",
        "Set WP_DEBUG to false in production.",
    ),
    "wordpress-file-edit-allowed": (
        "DISALLOW_FILE_EDIT is not defined in wp-config.php.",
        "Add define('DISALLOW_FILE_EDIT', true); in wp-config.php.",
    ),
    "wordpress-wpdb-unprepared-sql": (
        "$wpdb query uses a variable without $wpdb->prepare().",
        "Always wrap queries with $wpdb->prepare().",
    ),
    "high-entropy-secret": (
        "High-entropy secret literal detected in source code (value redacted).",
        "Move secret to environment variables and rotate the credential immediately.",
    ),
    "k8s-privileged-container": (
        "Kubernetes container runs with privileged: true.",
        "Set securityContext.privileged: false and allowPrivilegeEscalation: false.",
    ),
    "k8s-host-network": (
        "Kubernetes pod uses hostNetwork: true.",
        "Remove hostNetwork: true unless strictly required.",
    ),
    "k8s-run-as-root": (
        "Kubernetes container runs as root (runAsUser: 0).",
        "Set runAsNonRoot: true and a non-zero UID.",
    ),
    "gha-permissions-write-all": (
        "GitHub Actions workflow grants permissions: write-all.",
        "Use least-privilege permissions (e.g. contents: read).",
    ),
    "gha-script-injection": (
        "Potential GitHub Actions script injection from untrusted event context.",
        "Pass event fields via env: variables instead of direct ${{ ... }} interpolation in run.",
    ),
    "tf-publicly-accessible-db": (
        "Terraform database resource has publicly_accessible = true.",
        "Set publicly_accessible = false and place the resource in a private subnet.",
    ),
    "tf-encryption-disabled": (
        "Terraform resource has encryption at rest disabled.",
        "Enable encrypted = true / storage_encrypted = true.",
    ),
    "expired-suppression": (
        "A governed suppression entry has expired.",
        "Remediate the underlying finding or renew the suppression with a documented review.",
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
