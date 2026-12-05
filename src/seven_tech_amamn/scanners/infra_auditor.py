import re
from pathlib import Path
from typing import List

from ..models import Finding


def audit_infra_configs(project_path: str) -> List[Finding]:
    root = Path(project_path).resolve()
    findings: List[Finding] = []

    # 1. Apache .htaccess checks (root and public/)
    for rel_path in (".htaccess", "public/.htaccess"):
        ht = root / rel_path
        if not ht.exists() or not ht.is_file():
            continue
        content = ht.read_text(encoding="utf-8", errors="ignore")

        if not re.search(r"(?i)Options\s+[^\n]*-Indexes", content):
            findings.append(
                Finding(
                    module="infra",
                    check="htaccess-directory-listing",
                    severity="Medium",
                    cwe="CWE-548",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"ملف {rel_path} لا يحتوي على 'Options -Indexes' لمنع استعراض محتويات المجلدات.",
                    recommendation=f"أضف Options -Indexes في {rel_path}.",
                    location=rel_path,
                )
            )

        if not re.search(r"(?i)FilesMatch.*\.(env|git|ht)", content) and "RedirectMatch 404" not in content:
            findings.append(
                Finding(
                    module="infra",
                    check="htaccess-hidden-files-not-blocked",
                    severity="Low",
                    cwe="CWE-538",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"ملف {rel_path} لا يتضمن قاعدة صريحة لحجب الوصول إلى الملفات المخفية (مثل .env و .git).",
                    recommendation="أضف قاعدة <FilesMatch \"^\\.\"> Require all denied </FilesMatch> في .htaccess.",
                    location=rel_path,
                )
            )

    # 2. Dockerfile checks
    dockerfile = root / "Dockerfile"
    if dockerfile.exists() and dockerfile.is_file():
        lines = dockerfile.read_text(encoding="utf-8", errors="ignore").splitlines()
        has_non_root_user = any(
            re.match(r"(?i)^\s*USER\s+(?!root\b|0\b)\S+", ln) for ln in lines
        )
        if not has_non_root_user:
            findings.append(
                Finding(
                    module="infra",
                    check="docker-runs-as-root",
                    severity="Medium",
                    cwe="CWE-250",
                    owasp="A05:2021-Security Misconfiguration",
                    message="ملف Dockerfile لا يحدد مستخدماً غير root (USER)، مما يشغّل الحاوية بصلاحيات root.",
                    recommendation="أنشئ مستخدماً محدود الصلاحيات وأضف تعليمة USER قبل CMD/ENTRYPOINT.",
                    location="Dockerfile",
                )
            )
        for line_no, ln in enumerate(lines, start=1):
            if re.match(r"(?i)^\s*FROM\s+\S+:latest\b", ln):
                findings.append(
                    Finding(
                        module="infra",
                        check="docker-latest-tag",
                        severity="Low",
                        cwe="CWE-1104",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        message="استخدام الوسم :latest في تعليمة FROM يجعل البناء غير حتمي.",
                        recommendation="ثبّت رقم إصدار محدد للصورة الأساسية (مثل php:8.3-fpm-alpine).",
                        location="Dockerfile",
                        line=line_no,
                    )
                )

    # 3. docker-compose.yml / compose.yml checks
    for cname in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        cfile = root / cname
        if not cfile.exists() or not cfile.is_file():
            continue
        lines = cfile.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line_no, ln in enumerate(lines, start=1):
            if ln.strip().startswith("#"):
                continue
            if re.search(r"['\"]?(0\.0\.0\.0:)?(3306|5432|6379|27017):\s*(3306|5432|6379|27017)", ln):
                findings.append(
                    Finding(
                        module="infra",
                        check="compose-exposed-db-port",
                        severity="Medium",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"منفذ قاعدة بيانات/كاش مكشوف على جميع الواجهات في {cname}.",
                        recommendation="قيّد الربط بالعنوان المحلي فقط (127.0.0.1:3306:3306) أو أزِل المنفذ الخارجي.",
                        location=cname,
                        line=line_no,
                    )
                )
            if re.search(r"(?i)(MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD)\s*[:=]\s*['\"]?(root|password|123456|secret|admin)['\"]?\s*$", ln):
                findings.append(
                    Finding(
                        module="infra",
                        check="compose-weak-db-password",
                        severity="High",
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        message=f"كلمة مرور ضعيفة مكتوبة مباشرة في {cname}.",
                        recommendation="اقرأ كلمة المرور من متغير بيئة (مثل ${DB_PASSWORD}) بدلاً من كتابتها ثابتة.",
                        location=cname,
                        line=line_no,
                    )
                )

    return findings
