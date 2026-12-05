from typing import Any, Dict, List

from .models import Finding

# (asvs_id, category, title_ar, title_en, mode, related_checks_or_modules)
ASVS_CONTROLS = [
    (
        "V2.1",
        "Authentication & Secrets",
        "عدم وجود أسرار أو مفاتيح API مكتوبة داخل الكود أو سجل Git",
        "No hardcoded secrets, passwords, or API keys in source code or Git history",
        "auto",
        {"hardcoded-secret", "git-env-committed", "git-aws-access-key", "git-github-token", "git-openai-or-api-key", "git-private-key", "git-hardcoded-db-or-app-secret"},
    ),
    (
        "V3.4",
        "Session Management",
        "تأمين ملفات الجلسات (HttpOnly, SameSite, Secure Cookie)",
        "Session cookies hardened with HttpOnly, SameSite, and Secure attributes",
        "auto",
        {"laravel-session-httponly-disabled", "laravel-session-samesite-weak", "prod-session-secure-cookie-disabled"},
    ),
    (
        "V4.1",
        "Access Control",
        "وجود تحقق صلاحيات صريح (Policies/Gates) على دوال التعديل والحذف وحماية المسارات",
        "Explicit authorization checks (Policies/Gates) on mutating controller methods and admin routes",
        "auto",
        {"laravel-missing-explicit-authz", "laravel-unprotected-admin-route", "laravel-mass-assignment-guarded-empty"},
    ),
    (
        "V4.2",
        "Business Logic & IDOR",
        "اختبار يدوي/آلي لسيناريوهات IDOR وتجاوز خطوات الدفع أو التسجيل (User A vs User B)",
        "Manual/automated verification of IDOR and business-logic workflows (User A vs User B)",
        "manual",
        set(),
    ),
    (
        "V5.3",
        "Injection & Output Encoding",
        "الحماية من حقن SQL و XSS وحقن الأوامر و CSRF في النماذج",
        "Protection against SQL Injection, XSS, OS Command Injection, and missing CSRF tokens",
        "auto",
        {"php-raw-sql-interpolation", "taint-sql-sink", "taint-command-sink", "cross-file-taint-flow", "php-unescaped-superglobal-echo", "blade-post-form-missing-csrf", "dangerous-eval", "py-dangerous-eval"},
    ),
    (
        "V6.2",
        "Cryptography & TLS",
        "عدم تعطيل التحقق من TLS وعدم استخدام خوارزميات تجزئة ضعيفة لكلمات المرور",
        "TLS certificate verification enabled, HTTPS enforced, and strong cryptography used",
        "auto",
        {"tls-verification-disabled", "py-tls-verify-false", "prod-nginx-legacy-tls", "prod-app-url-not-https", "tls-certificate-expired", "tls-certificate-invalid"},
    ),
    (
        "V12.1",
        "File Upload Security",
        "التحقق من امتدادات وحجم الملفات المرفوعة وعدم استخدام اسم الملف الأصلي مباشرة",
        "Uploaded files validated for type/size and stored with randomized filenames",
        "auto",
        {"laravel-unsafe-upload-filename"},
    ),
    (
        "V14.2",
        "Dependency Management",
        "خلو المكتبات والتبعيات من ثغرات معروفة عالية أو حرجة (OSV.dev)",
        "No known High or Critical vulnerabilities in third-party dependencies (OSV.dev)",
        "auto_module_sca_high",
        set(),
    ),
    (
        "V14.3",
        "Production Hardening",
        "تعطيل APP_DEBUG وتفعيل ترويسات الأمان ومنع تصفح المجلدات وحساب DB بأقل صلاحية",
        "APP_DEBUG disabled, security headers enforced, directory listing off, and least-privilege DB user",
        "auto",
        {"prod-app-debug-true", "app-debug-enabled", "prod-db-privileged-user", "htaccess-directory-listing", "content-security-policy"},
    ),
    (
        "V14.5",
        "Backups, WAF & Monitoring",
        "التحقق البشري من تفعيل النسخ الاحتياطي المشفر، جدار الحماية (WAF)، ومراقبة السجلات في الإنتاج",
        "Human verification of encrypted backups, WAF/firewall rules, and production log monitoring",
        "manual",
        set(),
    ),
]


def evaluate_asvs_checklist(findings: List[Finding], lang: str = "ar") -> Dict[str, Any]:
    is_en = lang.lower() == "en"
    hit_checks = {f.check for f in findings}
    sca_high_or_crit = any(
        f.module == "sca" and f.severity in {"Critical", "High"} for f in findings
    )

    items: List[Dict[str, Any]] = []
    passed = failed = manual = 0

    for asvs_id, cat, title_ar, title_en, mode, related in ASVS_CONTROLS:
        if mode == "manual":
            status = "MANUAL_REVIEW"
            matched: List[str] = []
            manual += 1
        elif mode == "auto_module_sca_high":
            if sca_high_or_crit:
                status = "AUTO_FAIL"
                matched = [f.check for f in findings if f.module == "sca" and f.severity in {"Critical", "High"}][:5]
                failed += 1
            else:
                status = "AUTO_PASS"
                matched = []
                passed += 1
        else:
            matched = sorted(hit_checks.intersection(related))
            if matched:
                status = "AUTO_FAIL"
                failed += 1
            else:
                status = "AUTO_PASS"
                passed += 1

        items.append(
            {
                "id": asvs_id,
                "category": cat,
                "title": title_en if is_en else title_ar,
                "status": status,
                "matched_checks": matched,
            }
        )

    return {
        "standard": "OWASP ASVS v4.0 (Guided Pre-Release Checklist)",
        "auto_pass": passed,
        "auto_fail": failed,
        "manual_review": manual,
        "items": items,
    }
