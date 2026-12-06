import json
import re
from pathlib import Path
from typing import List

from ..context import ScanContext
from ..models import Finding

FIREBASE_OPEN_WRITE_RE = re.compile(
    r"\ballow\s+[^;]*\b(write|create|update|delete)\b[^;]*:\s*if\s+true\b",
    re.IGNORECASE,
)
FIREBASE_OPEN_READ_RE = re.compile(
    r"\ballow\s+[^;]*\b(read|get|list)\b[^;]*:\s*if\s+true\b",
    re.IGNORECASE,
)
SQL_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?[\"']?([A-Za-z_]\w*)[\"']?",
    re.IGNORECASE,
)
SQL_WEAK_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+[^\n;]+?\bFOR\s+(ALL|INSERT|UPDATE|DELETE)\b[^\n;]*?\b(USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
    re.IGNORECASE | re.DOTALL,
)
GHA_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s'\"#]+)")
FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SUSPICIOUS_SCRIPT_RE = re.compile(
    r"(\bcurl\b|\bwget\b|\bbash\s+-c\b|\bsh\s+-c\b|\beval\b|base64\s+-d|powershell|Invoke-WebRequest|\|\s*(sh|bash)\b)",
    re.IGNORECASE,
)
STRONG_COPYLEFT_RE = re.compile(r"\b(A?GPL(?:-\d(?:\.\d)?)?(?:-only|-or-later)?)\b", re.IGNORECASE)


def audit_cloud_and_supply_chain_context(ctx: ScanContext) -> List[Finding]:
    """Audit Firebase Rules, Postgres/Supabase RLS, Nginx, GHA Supply Chain, npm lifecycle scripts, and Copyleft licenses."""
    findings: List[Finding] = []

    # 1. Firebase Firestore / Storage Rules
    for entry in ctx.files_with_extensions({".rules"}):
        text = ctx.read_text(entry)
        if text is None:
            continue
        for line_no, ln in enumerate(text.splitlines(), start=1):
            s = ln.strip()
            if s.startswith("//") or "auditor-ignore" in s:
                continue
            if FIREBASE_OPEN_WRITE_RE.search(s):
                findings.append(
                    Finding(
                        module="cloud",
                        check="firebase-open-write-rules",
                        severity="Critical",
                        cwe="CWE-284",
                        owasp="A01:2021-Broken Access Control",
                        message=f"قواعد Firebase مفتوحة للكتابة للجميع (allow write: if true) في {entry.rel_path}.",
                        recommendation="قيّد القواعد بالتحقق من request.auth != null وملكية السجل (request.auth.uid == resource.data.userId).",
                        location=entry.rel_path,
                        line=line_no,
                    )
                )
            elif FIREBASE_OPEN_READ_RE.search(s):
                findings.append(
                    Finding(
                        module="cloud",
                        check="firebase-open-read-rules",
                        severity="High",
                        cwe="CWE-284",
                        owasp="A01:2021-Broken Access Control",
                        message=f"قواعد Firebase مفتوحة للقراءة للجميع (allow read: if true) في {entry.rel_path}.",
                        recommendation="تأكد من أن البيانات عامة عمداً، وإلا فاشترط request.auth != null وصلاحية الوصول.",
                        location=entry.rel_path,
                        line=line_no,
                    )
                )

    # 2. Supabase / PostgreSQL RLS migrations (*.sql)
    for entry in ctx.files_with_extensions({".sql"}):
        text = ctx.read_text(entry)
        if text is None or "auditor-ignore" in text:
            continue
        rel = entry.rel_path
        lower = text.lower()
        is_rls_context = (
            "supabase" in rel.lower()
            or "row level security" in lower
            or "create policy" in lower
            or "auth.uid()" in lower
        )
        if is_rls_context:
            for m in SQL_CREATE_TABLE_RE.finditer(text):
                tbl = m.group(1)
                if not re.search(
                    rf"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:public\.)?[\"']?{re.escape(tbl)}[\"']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
                    text,
                    re.IGNORECASE,
                ):
                    line_no = text.count("\n", 0, m.start()) + 1
                    findings.append(
                        Finding(
                            module="cloud",
                            check="postgres-table-missing-rls",
                            severity="Medium",
                            cwe="CWE-862",
                            owasp="A01:2021-Broken Access Control",
                            message=f"الجدول '{tbl}' في {rel} أنشئ دون تفعيل ROW LEVEL SECURITY.",
                            recommendation=f"أضف ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY; وسياسات وصول صريحة.",
                            location=rel,
                            line=line_no,
                        )
                    )
            for m in SQL_WEAK_POLICY_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    Finding(
                        module="cloud",
                        check="postgres-rls-policy-using-true",
                        severity="High",
                        cwe="CWE-862",
                        owasp="A01:2021-Broken Access Control",
                        message=f"سياسة RLS تسمح بالتعديل/الحذف دون قيد (USING/WITH CHECK true) في {rel}.",
                        recommendation="استبدل true بشرط ملكية صريح مثل (auth.uid() = user_id).",
                        location=rel,
                        line=line_no,
                    )
                )

    # 3. Nginx Configuration (*.conf, nginx.conf, *.nginx)
    for entry in ctx.files_with_extensions({".conf", ".nginx"}):
        fname = entry.abs_path.name.lower()
        text = ctx.read_text(entry)
        if text is None:
            continue
        if "nginx" not in fname and not re.search(r"\b(server|http)\s*\{", text):
            continue
        rel = entry.rel_path
        lines = text.splitlines()
        for line_no, ln in enumerate(lines, start=1):
            s = ln.strip()
            if s.startswith("#") or "auditor-ignore" in s:
                continue
            if re.search(r"\bautoindex\s+on\s*;", s, re.IGNORECASE):
                findings.append(
                    Finding(
                        module="cloud",
                        check="nginx-autoindex-on",
                        severity="Medium",
                        cwe="CWE-548",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"تفعيل autoindex on في Nginx ({rel}) يكشف قائمة الملفات.",
                        recommendation="اضبط autoindex off; في إعدادات Nginx.",
                        location=rel,
                        line=line_no,
                    )
                )
            if re.search(r"\bssl_protocols\b[^;]*\b(SSLv2|SSLv3|TLSv1(\.0|\.1)?)\b", s, re.IGNORECASE):
                findings.append(
                    Finding(
                        module="cloud",
                        check="nginx-weak-tls-protocol",
                        severity="High",
                        cwe="CWE-327",
                        owasp="A02:2021-Cryptographic Failures",
                        message=f"تفعيل بروتوكول TLS/SSL قديم وغير آمن في Nginx ({rel}).",
                        recommendation="اقتصر على ssl_protocols TLSv1.2 TLSv1.3; فقط.",
                        location=rel,
                        line=line_no,
                    )
                )
            if re.search(r"\bserver_tokens\s+on\s*;", s, re.IGNORECASE):
                findings.append(
                    Finding(
                        module="cloud",
                        check="nginx-server-tokens-on",
                        severity="Low",
                        cwe="CWE-200",
                        owasp="A05:2021-Security Misconfiguration",
                        message=f"تفعيل server_tokens on في Nginx ({rel}) يكشف رقم إصدار الخادم.",
                        recommendation="اضبط server_tokens off; لإخفاء إصدار Nginx.",
                        location=rel,
                        line=line_no,
                    )
                )

    # 4. GitHub Actions Supply Chain (unpinned SHA & pull_request_target checkout)
    for entry in ctx.files_with_extensions({".yml", ".yaml"}):
        parts = Path(entry.rel_path).parts
        if not (".github" in parts and "workflows" in parts):
            continue
        text = ctx.read_text(entry)
        if text is None:
            continue
        rel = entry.rel_path
        lines = text.splitlines()
        has_prt = bool(re.search(r"\bpull_request_target\b", text))
        if has_prt and re.search(r"github\.event\.pull_request\.head\.(sha|ref)", text):
            findings.append(
                Finding(
                    module="supply_chain",
                    check="gha-pull-request-target-checkout",
                    severity="Critical",
                    cwe="CWE-829",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    message=f"تشغيل pull_request_target مع سحب كود PR غير الموثوق في {rel} قد يسمح بسرقة الأسرار.",
                    recommendation="تجنب checkout لـ pull_request.head داخل pull_request_target أو استخدم pull_request.",
                    location=rel,
                )
            )
        for line_no, ln in enumerate(lines, start=1):
            s = ln.strip()
            if s.startswith("#") or "auditor-ignore" in s:
                continue
            m = GHA_USES_RE.match(ln)
            if m:
                action_name, ref = m.group(1), m.group(2)
                if not FULL_SHA_RE.match(ref):
                    findings.append(
                        Finding(
                            module="supply_chain",
                            check="gha-unpinned-action",
                            severity="Medium",
                            cwe="CWE-829",
                            owasp="A08:2021-Software and Data Integrity Failures",
                            message=f"إجراء GitHub Action غير مثبت بـ commit SHA كامل ({action_name}@{ref}) في {rel}.",
                            recommendation="ثبّت الـ Action بمعرّف commit SHA الكامل (40 محرفاً) بدلاً من الوسم القابل للتغيير.",
                            location=rel,
                            line=line_no,
                        )
                    )

    # 5. npm package.json suspicious lifecycle scripts & copyleft license checks
    for entry in ctx.files_with_extensions({".json", ".lock"}):
        fname = entry.abs_path.name
        if fname == "package.json":
            text = ctx.read_text(entry)
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            scripts = data.get("scripts") if isinstance(data, dict) else None
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    cmd = scripts.get(hook)
                    if isinstance(cmd, str) and SUSPICIOUS_SCRIPT_RE.search(cmd):
                        findings.append(
                            Finding(
                                module="supply_chain",
                                check="npm-suspicious-lifecycle-script",
                                severity="High",
                                cwe="CWE-506",
                                owasp="A08:2021-Software and Data Integrity Failures",
                                message=f"سكربت دورة حياة مشبوه ({hook}) في {entry.rel_path} ينفّذ أوامر تنزيل أو تقييم ديناميكي.",
                                recommendation="راجع أمر التثبيت بدقة وأزل أي تنزيل أو تنفيذ غير موثوق أثناء npm install.",
                                location=entry.rel_path,
                            )
                        )
        elif fname in ("package-lock.json", "composer.lock"):
            text = ctx.read_text(entry)
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            seen_pkgs: set[str] = set()
            if fname == "package-lock.json" and isinstance(data.get("packages"), dict):
                for pkg_path, meta in data["packages"].items():
                    if not pkg_path or not isinstance(meta, dict):
                        continue
                    lic = str(meta.get("license") or "")
                    if STRONG_COPYLEFT_RE.search(lic):
                        pkg_name = meta.get("name") or pkg_path.split("node_modules/")[-1]
                        if pkg_name not in seen_pkgs:
                            seen_pkgs.add(pkg_name)
                            findings.append(
                                Finding(
                                    module="supply_chain",
                                    check="copyleft-license-detected",
                                    severity="Low",
                                    cwe="CWE-1104",
                                    owasp="A06:2021-Vulnerable and Outdated Components",
                                    message=f"الحزمة '{pkg_name}' في {entry.rel_path} تستخدم ترخيص Copyleft مقيد ({lic}).",
                                    recommendation="تحقق من توافق الترخيص مع السياسة القانونية للمشروع قبل النشر التجاري.",
                                    location=entry.rel_path,
                                )
                            )
            elif fname == "composer.lock" and isinstance(data.get("packages"), list):
                for pkg in data["packages"]:
                    if not isinstance(pkg, dict):
                        continue
                    lics = " ".join(str(x) for x in (pkg.get("license") or []))
                    if STRONG_COPYLEFT_RE.search(lics):
                        pkg_name = str(pkg.get("name") or "unknown")
                        if pkg_name not in seen_pkgs:
                            seen_pkgs.add(pkg_name)
                            findings.append(
                                Finding(
                                    module="supply_chain",
                                    check="copyleft-license-detected",
                                    severity="Low",
                                    cwe="CWE-1104",
                                    owasp="A06:2021-Vulnerable and Outdated Components",
                                    message=f"الحزمة '{pkg_name}' في {entry.rel_path} تستخدم ترخيص Copyleft مقيد ({lics}).",
                                    recommendation="تحقق من توافق الترخيص مع السياسة القانونية للمشروع قبل النشر التجاري.",
                                    location=entry.rel_path,
                                )
                            )

    return findings


def audit_cloud_and_supply_chain(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_cloud_and_supply_chain_context(ScanContext(project_path))
