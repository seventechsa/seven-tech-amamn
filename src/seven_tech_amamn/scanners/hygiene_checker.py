import re
from pathlib import Path
from typing import List

from ..models import Finding

SENSITIVE_BACKUP_FILES = {
    ".env.backup",
    ".env.old",
    ".env.save",
    "backup.sql",
    "dump.sql",
    "database.sql",
    "phpinfo.php",
    "info.php",
}


def check_project_hygiene(project_path: str) -> List[Finding]:
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"المسار غير موجود أو ليس مجلداً: {project_path}")

    findings: List[Finding] = []

    # 1. فحص .gitignore
    gitignore = root / ".gitignore"
    if not gitignore.exists():
        findings.append(
            Finding(
                module="hygiene",
                check="missing-gitignore",
                severity="Low",
                cwe="CWE-200",
                owasp="A05:2021-Security Misconfiguration",
                message="غياب ملف .gitignore في جذر المشروع.",
                recommendation="أضف ملف .gitignore يستثني .env وملفات السجلات والنسخ الاحتياطية.",
                location=".gitignore",
            )
        )
    else:
        content = gitignore.read_text(encoding="utf-8", errors="ignore")
        if not re.search(r"(?m)^\s*\.env\b", content):
            findings.append(
                Finding(
                    module="hygiene",
                    check="env-not-gitignored",
                    severity="High",
                    cwe="CWE-200",
                    owasp="A05:2021-Security Misconfiguration",
                    message="ملف .env غير مستثنى داخل .gitignore.",
                    recommendation="أضف .env إلى .gitignore لمنع تسريب الأسرار عند رفع المشروع إلى Git.",
                    location=".gitignore",
                )
            )

    # 2. فحص إعدادات .env المحلية
    env_file = root / ".env"
    if env_file.exists():
        env_lines = env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line_no, raw in enumerate(env_lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"(?i)^APP_DEBUG\s*=\s*true\b", line):
                findings.append(
                    Finding(
                        module="hygiene",
                        check="app-debug-enabled",
                        severity="Medium",
                        cwe="CWE-489",
                        owasp="A05:2021-Security Misconfiguration",
                        message="وضع التصحيح APP_DEBUG=true مفعّل في .env (مناسب محلياً لكن يجب تعطيله في الإنتاج).",
                        recommendation="تأكد من ضبط APP_DEBUG=false عند النشر على بيئة الإنتاج.",
                        location=".env",
                        line=line_no,
                    )
                )
            if re.match(r"(?i)^(DB_PASSWORD|APP_KEY|JWT_SECRET)\s*=\s*(|secret|password|123456|admin)\s*$", line):
                findings.append(
                    Finding(
                        module="hygiene",
                        check="weak-or-empty-env-secret",
                        severity="High",
                        cwe="CWE-521",
                        owasp="A07:2021-Identification and Authentication Failures",
                        message="كلمة مرور أو مفتاح ضعيف أو فارغ في ملف .env.",
                        recommendation="استخدم مفاتيح عشوائية قوية وطويلة لبيئات التشغيل الفعلية.",
                        location=".env",
                        line=line_no,
                    )
                )

    # 3. فحص وجود ملفات نسخ احتياطي أو تصحيح حساسة في الجذر أو public/
    for check_dir in (root, root / "public"):
        if not check_dir.exists() or not check_dir.is_dir():
            continue
        for item in check_dir.iterdir():
            if item.is_file() and item.name.lower() in SENSITIVE_BACKUP_FILES:
                rel = str(item.relative_to(root))
                findings.append(
                    Finding(
                        module="hygiene",
                        check="sensitive-file-present",
                        severity="High",
                        cwe="CWE-538",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"وجود ملف حساس أو ملف تصحيح غير ضروري: {rel}",
                        recommendation=f"احذف الملف {rel} أو انقله خارج مجلد الويب قبل النشر.",
                        location=rel,
                    )
                )

    return findings
