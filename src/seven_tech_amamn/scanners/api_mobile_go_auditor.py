import re
from pathlib import Path
from typing import List

from ..context import ScanContext
from ..models import Finding
from .structural_lexer import mask_comments_and_strings

GRAPHQL_INTROSPECTION_RE = re.compile(r"\bintrospection\s*:\s*true\b", re.IGNORECASE)
GRAPHQL_PLAYGROUND_RE = re.compile(r"\b(playground|graphiql)\s*:\s*true\b", re.IGNORECASE)
JWT_ALG_NONE_RE = re.compile(
    r"(algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]|algorithm\s*[:=]\s*['\"]none['\"])",
    re.IGNORECASE,
)
JWT_VERIFY_DISABLED_RE = re.compile(
    r"(verify_signature['\"]?\s*[:=]\s*False\b|jwt\.decode\s*\([^)]*verify\s*=\s*False\b)",
    re.IGNORECASE,
)
GO_TLS_SKIP_RE = re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")
GO_SQL_CONCAT_RE = re.compile(r"\.(Query|QueryRow|Exec|QueryContext|ExecContext)\s*\([^)]*(\+|fmt\.Sprintf)")
GO_EXEC_SHELL_RE = re.compile(r'exec\.Command\s*\(\s*["\'](?:sh|bash|cmd)["\']\s*,\s*["\'](?:-c|/c)["\']')
REACT_DANGEROUS_HTML_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
VUE_V_HTML_RE = re.compile(r"\bv-html\s*=")
ANGULAR_BYPASS_RE = re.compile(r"\bbypassSecurityTrust(Html|Script|ResourceUrl)\s*\(")
ANDROID_CLEARTEXT_RE = re.compile(r'android:usesCleartextTraffic\s*=\s*["\']true["\']')
ANDROID_BACKUP_RE = re.compile(r'android:allowBackup\s*=\s*["\']true["\']')
ANDROID_DEBUGGABLE_RE = re.compile(r'android:debuggable\s*=\s*["\']true["\']')


def audit_api_mobile_go_context(ctx: ScanContext) -> List[Finding]:
    """Audit GraphQL, JWT, Go SAST, React/Vue/Angular XSS, and AndroidManifest.xml using ScanContext."""
    findings: List[Finding] = []

    code_exts = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".vue", ".py", ".php", ".go", ".html", ".xml"}
    for entry in ctx.files_with_extensions(code_exts):
        fname = entry.abs_path.name
        ext = entry.ext
        rel = entry.rel_path
        if fname.startswith("test_") or fname.endswith(("_test.go", ".test.js", ".test.ts", ".spec.ts", ".spec.js")):
            continue
        text = ctx.read_text(entry)
        if text is None:
            continue

        # 1. AndroidManifest.xml
        if fname == "AndroidManifest.xml":
            for line_no, ln in enumerate(text.splitlines(), start=1):
                if "auditor-ignore" in ln:
                    continue
                if ANDROID_DEBUGGABLE_RE.search(ln):
                    findings.append(
                        Finding(
                            module="mobile",
                            check="android-debuggable-true",
                            severity="Critical",
                            cwe="CWE-489",
                            owasp="A05:2021-Security Misconfiguration",
                            message="تفعيل android:debuggable=\"true\" في AndroidManifest.xml.",
                            recommendation="أزل android:debuggable=\"true\" أو اضبطه false لإصدارات الإنتاج.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if ANDROID_CLEARTEXT_RE.search(ln):
                    findings.append(
                        Finding(
                            module="mobile",
                            check="android-cleartext-traffic",
                            severity="High",
                            cwe="CWE-319",
                            owasp="A02:2021-Cryptographic Failures",
                            message="تفعيل android:usesCleartextTraffic=\"true\" يسمح باتصالات HTTP غير مشفرة.",
                            recommendation="اضبط android:usesCleartextTraffic=\"false\" واعتمد HTTPS و Network Security Config.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if ANDROID_BACKUP_RE.search(ln):
                    findings.append(
                        Finding(
                            module="mobile",
                            check="android-allow-backup",
                            severity="Medium",
                            cwe="CWE-530",
                            owasp="A05:2021-Security Misconfiguration",
                            message="تفعيل android:allowBackup=\"true\" قد يسمح باستخراج بيانات التطبيق عبر ADB backup.",
                            recommendation="اضبط android:allowBackup=\"false\" أو حدّد قواعد backup دقيقة للبيانات غير الحساسة.",
                            location=rel,
                            line=line_no,
                        )
                    )
            continue

        if ext == ".xml":
            continue

        lines = text.splitlines()
        masked_lines = mask_comments_and_strings(text).splitlines() if ext in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".php", ".go"} else lines

        # 2. Go SAST
        if ext == ".go":
            if '"math/rand"' in text and '"crypto/rand"' not in text and re.search(r"\b(token|secret|password|key|nonce)\b", text, re.IGNORECASE):
                findings.append(
                    Finding(
                        module="sast",
                        check="go-weak-math-rand",
                        severity="Medium",
                        cwe="CWE-338",
                        owasp="A02:2021-Cryptographic Failures",
                        message=f"استخدام math/rand غير الآمن تشفيرياً في ملف Go يتعامل مع مفاتيح أو رموز ({rel}).",
                        recommendation="استخدم crypto/rand لتوليد المفاتيح والرموز الأمنية.",
                        location=rel,
                    )
                )
            for line_no, (ln, mln) in enumerate(zip(lines, masked_lines), start=1):
                if "auditor-ignore" in ln or ln.strip().startswith("//"):
                    continue
                if GO_TLS_SKIP_RE.search(mln):
                    findings.append(
                        Finding(
                            module="sast",
                            check="go-tls-insecure-skip-verify",
                            severity="High",
                            cwe="CWE-295",
                            owasp="A02:2021-Cryptographic Failures",
                            message="تعطيل التحقق من شهادة TLS عبر InsecureSkipVerify: true في Go.",
                            recommendation="أزل InsecureSkipVerify: true وتحقق دائماً من شهادات الخادم.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if GO_SQL_CONCAT_RE.search(mln):
                    findings.append(
                        Finding(
                            module="sast",
                            check="go-sql-concat",
                            severity="High",
                            cwe="CWE-89",
                            owasp="A03:2021-Injection",
                            message="بناء استعلام SQL في Go عبر دمج النصوص أو fmt.Sprintf (احتمال SQL Injection).",
                            recommendation="استخدم الاستعلامات المُعامَلة ($1 / ?) مع db.Query(sql, arg).",
                            location=rel,
                            line=line_no,
                        )
                    )
                if GO_EXEC_SHELL_RE.search(ln):
                    findings.append(
                        Finding(
                            module="sast",
                            check="go-exec-command-shell",
                            severity="High",
                            cwe="CWE-78",
                            owasp="A03:2021-Injection",
                            message="تنفيذ أوامر عبر shell (sh -c / bash -c) في Go exec.Command.",
                            recommendation="استدعِ البرنامج مباشرة بقائمة معاملات منفصلة دون تمريره عبر shell.",
                            location=rel,
                            line=line_no,
                        )
                    )

        # 3. GraphQL & JWT checks (JS/TS/Py/PHP/Go)
        if ext in {".js", ".ts", ".mjs", ".py", ".php", ".go"}:
            has_gql = "graphql" in text.lower() or "apolloserver" in text.lower()
            has_jwt = "jwt" in text.lower() or "jsonwebtoken" in text.lower()
            py_masked = mask_comments_and_strings(text).splitlines() if ext == ".py" else masked_lines
            for line_no, (ln, mln) in enumerate(zip(lines, py_masked), start=1):
                s = ln.strip()
                if "auditor-ignore" in s or s.startswith(("//", "#", "/*", "*", '"', "'")):
                    continue
                if has_gql and GRAPHQL_INTROSPECTION_RE.search(mln) and "NODE_ENV" not in s and "DEBUG" not in s:
                    findings.append(
                        Finding(
                            module="api",
                            check="graphql-introspection-enabled",
                            severity="Medium",
                            cwe="CWE-200",
                            owasp="A05:2021-Security Misconfiguration",
                            message="تفعيل GraphQL introspection: true بشكل ثابت قد يكشف مخطط API كاملاً في الإنتاج.",
                            recommendation="عطّل introspection في الإنتاج (introspection: process.env.NODE_ENV !== 'production').",
                            location=rel,
                            line=line_no,
                        )
                    )
                if has_gql and GRAPHQL_PLAYGROUND_RE.search(mln) and "NODE_ENV" not in s and "DEBUG" not in s:
                    findings.append(
                        Finding(
                            module="api",
                            check="graphql-playground-enabled",
                            severity="Low",
                            cwe="CWE-200",
                            owasp="A05:2021-Security Misconfiguration",
                            message="تفعيل GraphQL Playground/GraphiQL بشكل ثابت في الإنتاج.",
                            recommendation="عطّل الواجهة التفاعلية في بيئة الإنتاج.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if has_jwt and not s.startswith(("message=", "recommendation=")):
                    if JWT_ALG_NONE_RE.search(s):
                        findings.append(
                            Finding(
                                module="api",
                                check="jwt-alg-none",
                                severity="Critical",
                                cwe="CWE-347",
                                owasp="A02:2021-Cryptographic Failures",
                                message="السماح بخوارزمية JWT غير موقّعة ('none') يسمح بتزوير التوكن بالكامل.",
                                recommendation="حدّد خوارزمية توقيع قوية صراحةً (مثل HS256 أو RS256) وامنع 'none'.",
                                location=rel,
                                line=line_no,
                            )
                        )
                    if JWT_VERIFY_DISABLED_RE.search(s):
                        findings.append(
                            Finding(
                                module="api",
                                check="jwt-verify-disabled",
                                severity="Critical",
                                cwe="CWE-347",
                                owasp="A02:2021-Cryptographic Failures",
                                message="تعطيل التحقق من توقيع JWT (verify_signature=False / verify=False).",
                                recommendation="فعّل التحقق الكامل من التوقيع وتاريخ الانتهاء في كل استدعاء jwt.decode().",
                                location=rel,
                                line=line_no,
                            )
                        )

        # 4. React / Vue / Angular Frontend XSS
        if ext in {".jsx", ".tsx", ".vue", ".ts", ".js", ".html"}:
            for line_no, ln in enumerate(lines, start=1):
                s = ln.strip()
                if "auditor-ignore" in s or s.startswith(("//", "/*", "*")):
                    continue
                if REACT_DANGEROUS_HTML_RE.search(s) and not re.search(r"DOMPurify|sanitize", s, re.IGNORECASE):
                    findings.append(
                        Finding(
                            module="frontend",
                            check="react-dangerously-set-inner-html",
                            severity="High",
                            cwe="CWE-79",
                            owasp="A03:2021-Injection",
                            message="استخدام dangerouslySetInnerHTML في React دون تعقيم واضح (احتمال DOM XSS).",
                            recommendation="استخدم DOMPurify.sanitize(...) قبل التمرير أو اعرض النص كعناصر JSX آمنة.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if ext in {".vue", ".html"} and VUE_V_HTML_RE.search(s) and not re.search(r"DOMPurify|sanitize", s, re.IGNORECASE):
                    findings.append(
                        Finding(
                            module="frontend",
                            check="vue-v-html-xss",
                            severity="High",
                            cwe="CWE-79",
                            owasp="A03:2021-Injection",
                            message="استخدام v-html في Vue دون تعقيم واضح يعرّض الواجهة لهجمات XSS.",
                            recommendation="استخدم {{ text }} للترميز التلقائي أو عقّم المحتوى بـ DOMPurify قبل v-html.",
                            location=rel,
                            line=line_no,
                        )
                    )
                if ext in {".ts", ".js"} and ANGULAR_BYPASS_RE.search(s):
                    findings.append(
                        Finding(
                            module="frontend",
                            check="angular-bypass-security-trust",
                            severity="High",
                            cwe="CWE-79",
                            owasp="A03:2021-Injection",
                            message="استدعاء bypassSecurityTrust* في Angular يتجاوز حماية XSS المدمجة.",
                            recommendation="تجنب bypassSecurityTrust* مع أي مدخلات مستخدم وعقّم البيانات بصرامة.",
                            location=rel,
                            line=line_no,
                        )
                    )

    return findings


def audit_api_mobile_go(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_api_mobile_go_context(ScanContext(project_path))
