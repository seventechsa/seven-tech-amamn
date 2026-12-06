import re
from pathlib import Path
from typing import List

from ..context import ScanContext
from ..models import Finding


def audit_infra_configs_context(ctx: ScanContext) -> List[Finding]:
    """Audit IaC & deployment configs using the shared symlink-safe snapshot."""
    findings: List[Finding] = []

    # 1. Apache .htaccess checks (root and public/)
    for rel_path in (".htaccess", "public/.htaccess"):
        ht = ctx.get_file(rel_path)
        content = ctx.read_text(ht) if ht else None
        if content is None:
            continue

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
    dockerfile = ctx.get_file("Dockerfile")
    docker_text = ctx.read_text(dockerfile) if dockerfile else None
    if docker_text is not None:
        lines = docker_text.splitlines()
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
        cfile = ctx.get_file(cname)
        ctext = ctx.read_text(cfile) if cfile else None
        if ctext is None:
            continue
        for line_no, ln in enumerate(ctext.splitlines(), start=1):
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

    # 4 & 5. Kubernetes manifests & GitHub Actions Workflows (*.yml / *.yaml)
    yaml_entries = sorted(ctx.files_with_extensions({".yml", ".yaml"}), key=lambda e: e.rel_path)
    for entry in yaml_entries:
        if entry.size > 256 * 1024:
            continue
        text = ctx.read_text(entry)
        if text is None:
            continue
        rel = entry.rel_path
        lines = text.splitlines()

        if "apiVersion:" in text and "kind:" in text:
            for line_no, ln in enumerate(lines, start=1):
                s = ln.strip()
                if s.startswith("#") or "auditor-ignore" in s:
                    continue
                if re.match(r"^privileged\s*:\s*true\b", s):
                    findings.append(
                        Finding(
                            module="infra",
                            check="k8s-privileged-container",
                            severity="Critical",
                            cwe="CWE-250",
                            owasp="A05:2021-Security Misconfiguration",
                            message=f"حاوية Kubernetes بصلاحية privileged: true في {rel}.",
                            recommendation="اضبط securityContext.privileged: false و allowPrivilegeEscalation: false.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if re.match(r"^hostNetwork\s*:\s*true\b", s):
                    findings.append(
                        Finding(
                            module="infra",
                            check="k8s-host-network",
                            severity="High",
                            cwe="CWE-250",
                            owasp="A05:2021-Security Misconfiguration",
                            message=f"تفعيل hostNetwork: true في {rel} يعرّض شبكة العقدة المضيفة.",
                            recommendation="أزل hostNetwork: true إلا للضرورة القصوى.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if re.match(r"^runAsUser\s*:\s*0\b", s):
                    findings.append(
                        Finding(
                            module="infra",
                            check="k8s-run-as-root",
                            severity="High",
                            cwe="CWE-250",
                            owasp="A05:2021-Security Misconfiguration",
                            message=f"تشغيل حاوية Kubernetes كمستخدم root (runAsUser: 0) في {rel}.",
                            recommendation="استخدم runAsNonRoot: true ومعرّف مستخدم غير صفري (مثل 1000).",
                            location=rel,
                            line=line_no,
                        )
                    )

        parts = Path(rel).parts
        if ".github" in parts and "workflows" in parts:
            for line_no, ln in enumerate(lines, start=1):
                s = ln.strip()
                if s.startswith("#") or "auditor-ignore" in s:
                    continue
                if re.match(r"^permissions\s*:\s*write-all\b", s):
                    findings.append(
                        Finding(
                            module="infra",
                            check="gha-permissions-write-all",
                            severity="High",
                            cwe="CWE-250",
                            owasp="A01:2021-Broken Access Control",
                            message=f"منح permissions: write-all في {rel}.",
                            recommendation="طبّق مبدأ أقل صلاحية (مثل contents: read).",
                            location=rel,
                            line=line_no,
                        )
                    )
                if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment)\.(title|body)\s*\}\}", s):
                    findings.append(
                        Finding(
                            module="infra",
                            check="gha-script-injection",
                            severity="High",
                            cwe="CWE-94",
                            owasp="A03:2021-Injection",
                            message=f"حقن محتمل في GitHub Actions عبر تضمين مدخل غير موثوق مباشرة في run ({rel}).",
                            recommendation="مرّر القيمة عبر متغير env: بدلاً من التضمين المباشر داخل run.",
                            location=rel,
                            line=line_no,
                        )
                    )

    # 6. Terraform (*.tf)
    tf_entries = sorted(ctx.files_with_extensions({".tf"}), key=lambda e: e.rel_path)
    for entry in tf_entries:
        if ".terraform" in Path(entry.rel_path).parts or entry.size > 256 * 1024:
            continue
        text = ctx.read_text(entry)
        if text is None:
            continue
        rel = entry.rel_path
        for line_no, ln in enumerate(text.splitlines(), start=1):
            s = ln.strip()
            if s.startswith(("#", "//")) or "auditor-ignore" in s:
                continue
            if re.search(r"publicly_accessible\s*=\s*true\b", s):
                findings.append(
                    Finding(
                        module="infra",
                        check="tf-publicly-accessible-db",
                        severity="High",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"مورد قاعدة بيانات مكشوف للإنترنت (publicly_accessible = true) في {rel}.",
                        recommendation="اضبط publicly_accessible = false وضع المورد داخل شبكة خاصة (Private Subnet).",
                        location=rel,
                        line=line_no,
                    )
                )
            if re.search(r"\b(storage_encrypted|encrypted)\s*=\s*false\b", s):
                findings.append(
                    Finding(
                        module="infra",
                        check="tf-encryption-disabled",
                        severity="High",
                        cwe="CWE-311",
                        owasp="A02:2021-Cryptographic Failures",
                        message=f"تعطيل التشفير أثناء التخزين ({s}) في {rel}.",
                        recommendation="فعّل encrypted = true / storage_encrypted = true.",
                        location=rel,
                        line=line_no,
                    )
                )

    return findings


def audit_infra_configs(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_infra_configs_context(ScanContext(project_path))
