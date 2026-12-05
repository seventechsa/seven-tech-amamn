import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .models import Finding
from .scanners.sast_scanner import IGNORED_DIRS, SCAN_EXTENSIONS
from .scanners.sca_scanner import collect_dependencies

# (asvs_id, category, title_ar, title_en, mode, evidence_key, related_checks)
ASVS_CONTROLS = [
    (
        "V2.1",
        "Authentication & Secrets",
        "عدم وجود أسرار أو مفاتيح API مكتوبة داخل الكود أو سجل Git",
        "No hardcoded secrets, passwords, or API keys in source code or Git history",
        "auto",
        "source",
        {"hardcoded-secret", "git-env-committed", "git-aws-access-key", "git-github-token", "git-openai-or-api-key", "git-private-key", "git-hardcoded-db-or-app-secret"},
    ),
    (
        "V3.4",
        "Session Management",
        "تأمين ملفات الجلسات (HttpOnly, SameSite, Secure Cookie)",
        "Session cookies hardened with HttpOnly, SameSite, and Secure attributes",
        "auto",
        "session_cfg",
        {"laravel-session-httponly-disabled", "laravel-session-samesite-weak", "prod-session-secure-cookie-disabled"},
    ),
    (
        "V4.1",
        "Access Control",
        "وجود تحقق صلاحيات صريح (Policies/Gates) على دوال التعديل والحذف وحماية المسارات",
        "Explicit authorization checks (Policies/Gates) on mutating controller methods and admin routes",
        "auto",
        "laravel",
        {"laravel-missing-explicit-authz", "laravel-unprotected-admin-route", "laravel-mass-assignment-guarded-empty"},
    ),
    (
        "V4.2",
        "Business Logic & IDOR",
        "اختبار يدوي/آلي لسيناريوهات IDOR وتجاوز خطوات الدفع أو التسجيل (User A vs User B)",
        "Manual/automated verification of IDOR and business-logic workflows (User A vs User B)",
        "manual",
        "manual",
        set(),
    ),
    (
        "V5.3",
        "Injection & Output Encoding",
        "الحماية من حقن SQL و XSS وحقن الأوامر و CSRF في النماذج",
        "Protection against SQL Injection, XSS, OS Command Injection, and missing CSRF tokens",
        "auto",
        "source",
        {"php-raw-sql-interpolation", "taint-sql-sink", "taint-command-sink", "cross-file-taint-flow", "php-unescaped-superglobal-echo", "blade-post-form-missing-csrf", "dangerous-eval", "py-dangerous-eval"},
    ),
    (
        "V6.2",
        "Cryptography & TLS",
        "عدم تعطيل التحقق من TLS وعدم استخدام خوارزميات تجزئة ضعيفة لكلمات المرور",
        "TLS certificate verification enabled, HTTPS enforced, and strong cryptography used",
        "auto",
        "source_or_env",
        {"tls-verification-disabled", "py-tls-verify-false", "prod-nginx-legacy-tls", "prod-app-url-not-https", "tls-certificate-expired", "tls-certificate-invalid"},
    ),
    (
        "V12.1",
        "File Upload Security",
        "التحقق من امتدادات وحجم الملفات المرفوعة وعدم استخدام اسم الملف الأصلي مباشرة",
        "Uploaded files validated for type/size and stored with randomized filenames",
        "auto",
        "laravel",
        {"laravel-unsafe-upload-filename"},
    ),
    (
        "V14.2",
        "Dependency Management",
        "خلو المكتبات والتبعيات من ثغرات معروفة عالية أو حرجة (OSV.dev)",
        "No known High or Critical vulnerabilities in third-party dependencies (OSV.dev)",
        "auto_module_sca_high",
        "deps",
        set(),
    ),
    (
        "V14.3",
        "Production Hardening",
        "تعطيل APP_DEBUG وتفعيل ترويسات الأمان ومنع تصفح المجلدات وحساب DB بأقل صلاحية",
        "APP_DEBUG disabled, security headers enforced, directory listing off, and least-privilege DB user",
        "auto",
        "env_or_web",
        {"prod-app-debug-true", "app-debug-enabled", "prod-db-privileged-user", "htaccess-directory-listing", "content-security-policy"},
    ),
    (
        "V14.5",
        "Backups, WAF & Monitoring",
        "التحقق البشري من تفعيل النسخ الاحتياطي المشفر، جدار الحماية (WAF)، ومراقبة السجلات في الإنتاج",
        "Human verification of encrypted backups, WAF/firewall rules, and production log monitoring",
        "manual",
        "manual",
        set(),
    ),
]


def _detect_evidence(project_path: Optional[str], findings: List[Finding]) -> Set[str]:
    """Determines which evidence domains actually exist so empty folders report NOT_ASSESSED."""
    evidence: Set[str] = set()
    if any(f.module == "http" for f in findings):
        evidence.update({"session_cfg", "env_or_web", "source_or_env"})

    if not project_path:
        return evidence

    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return evidence

    has_source = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            if Path(fname).suffix.lower() in SCAN_EXTENSIONS:
                has_source = True
                break
        if has_source:
            break

    if has_source:
        evidence.update({"source", "source_or_env"})
    if (root / "artisan").exists() or (root / "app" / "Http" / "Controllers").exists():
        evidence.add("laravel")
    if (root / "config" / "session.php").exists() or (root / ".env.production").exists() or (root / ".env").exists():
        evidence.update({"session_cfg", "env_or_web", "source_or_env"})
    if (root / ".htaccess").exists() or (root / "public" / ".htaccess").exists():
        evidence.add("env_or_web")
    if collect_dependencies(str(root)):
        evidence.add("deps")

    return evidence


def evaluate_asvs_checklist(
    findings: List[Finding],
    lang: str = "ar",
    project_path: Optional[str] = None,
) -> Dict[str, Any]:
    is_en = lang.lower() == "en"
    hit_checks = {f.check for f in findings}
    evidence = _detect_evidence(project_path, findings)
    sca_high_or_crit = any(
        f.module == "sca" and f.severity in {"Critical", "High"} for f in findings
    )
    sca_skipped = any(f.check in {"sca-offline-mode", "sca-osv-unavailable"} for f in findings)

    items: List[Dict[str, Any]] = []
    passed = failed = manual = not_assessed = 0

    for asvs_id, cat, title_ar, title_en, mode, ev_key, related in ASVS_CONTROLS:
        matched: List[str] = []
        if mode == "manual":
            status = "MANUAL_REVIEW"
            manual += 1
        elif mode == "auto_module_sca_high":
            if sca_high_or_crit:
                status = "AUTO_FAIL"
                matched = [f.check for f in findings if f.module == "sca" and f.severity in {"Critical", "High"}][:5]
                failed += 1
            elif ev_key not in evidence or sca_skipped:
                status = "NOT_ASSESSED"
                not_assessed += 1
            else:
                status = "AUTO_PASS"
                passed += 1
        else:
            matched = sorted(hit_checks.intersection(related))
            if matched:
                status = "AUTO_FAIL"
                failed += 1
            elif ev_key not in evidence:
                status = "NOT_ASSESSED"
                not_assessed += 1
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
        "not_assessed": not_assessed,
        "manual_review": manual,
        "items": items,
    }
