"""Developer experience utilities: `explain` (bilingual check encyclopedia) & `diff` (scan comparison)."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EXPLAIN_CATALOG: Dict[str, Dict[str, Any]] = {
    "php-taint-sql-injection": {
        "cwe": "CWE-89",
        "owasp": "A03:2021-Injection",
        "severity": "Critical",
        "title_ar": "حقن SQL عبر تتبع المدخلات في PHP",
        "title_en": "PHP Tainted SQL Injection",
        "summary_ar": "تدفق مدخل مستخدم غير معقّم (مثل $_GET أو $request->input) مباشرة إلى استعلام SQL.",
        "summary_en": "Untrusted user input flows into a raw SQL query without parameterization.",
        "bad": "$q = $request->input('q');\nDB::select(\"SELECT * FROM users WHERE name = '\" . $q . \"'\");",
        "good": "$q = $request->input('q');\nDB::select('SELECT * FROM users WHERE name = ?', [$q]);",
    },
    "jwt-alg-none": {
        "cwe": "CWE-347",
        "owasp": "A02:2021-Cryptographic Failures",
        "severity": "Critical",
        "title_ar": "السماح بخوارزمية JWT غير الموقّعة (alg: none)",
        "title_en": "JWT Unsigned Algorithm ('none') Allowed",
        "summary_ar": "السماح بـ none يمكّن المهاجم من تزوير أي توكن دون معرفة المفتاح السري.",
        "summary_en": "Allowing 'none' lets attackers forge arbitrary JWT payloads without the signing secret.",
        "bad": "jwt.verify(token, secret, { algorithms: ['HS256', 'none'] });",
        "good": "jwt.verify(token, secret, { algorithms: ['HS256'] });",
    },
    "firebase-open-write-rules": {
        "cwe": "CWE-284",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "Critical",
        "title_ar": "قواعد Firebase مفتوحة للكتابة للجميع",
        "title_en": "Publicly Writable Firebase Security Rules",
        "summary_ar": "القاعدة allow write: if true تسمح لأي شخص على الإنترنت بتعديل أو حذف قاعدة البيانات.",
        "summary_en": "allow write: if true grants unauthenticated internet users write/delete access.",
        "bad": "match /users/{userId} {\n  allow read, write: if true;\n}",
        "good": "match /users/{userId} {\n  allow read, write: if request.auth != null && request.auth.uid == userId;\n}",
    },
    "gha-unpinned-action": {
        "cwe": "CWE-829",
        "owasp": "A08:2021-Software and Data Integrity Failures",
        "severity": "Medium",
        "title_ar": "استخدام GitHub Action بوسم متحرك بدل commit SHA",
        "title_en": "Unpinned GitHub Action Reference",
        "summary_ar": "الوسوم مثل @v4 قابلة لإعادة التوجيه إذا تم اختراق مستودع الإجراء؛ تثبيت SHA الكامل يمنع التلاعب.",
        "summary_en": "Mutable tags like @v4 can be retargeted if an upstream action is compromised; pin full 40-char SHAs.",
        "bad": "- uses: actions/checkout@v4",
        "good": "- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1",
    },
    "react-dangerously-set-inner-html": {
        "cwe": "CWE-79",
        "owasp": "A03:2021-Injection",
        "severity": "High",
        "title_ar": "استخدام dangerouslySetInnerHTML دون تعقيم",
        "title_en": "Unsanitized React dangerouslySetInnerHTML",
        "summary_ar": "حقن HTML خام من مدخلات المستخدم يؤدي مباشرة إلى ثغرة DOM XSS.",
        "summary_en": "Injecting raw HTML from untrusted input directly enables DOM-based XSS.",
        "bad": "<div dangerouslySetInnerHTML={{ __html: userBio }} />",
        "good": "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />",
    },
    "go-tls-insecure-skip-verify": {
        "cwe": "CWE-295",
        "owasp": "A02:2021-Cryptographic Failures",
        "severity": "High",
        "title_ar": "تعطيل التحقق من شهادة TLS في Go",
        "title_en": "Go TLS Certificate Verification Disabled",
        "summary_ar": "تفعيل InsecureSkipVerify: true يعرّض الاتصالات لهجمات الوسيط (MITM).",
        "summary_en": "Setting InsecureSkipVerify: true accepts any TLS certificate, exposing traffic to MITM.",
        "bad": "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}",
        "good": "tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}",
    },
    "laravel-mass-assignment-guarded-empty": {
        "cwe": "CWE-915",
        "owasp": "A04:2021-Insecure Design",
        "severity": "High",
        "title_ar": "تعطيل حماية Mass Assignment في Laravel",
        "title_en": "Laravel Mass Assignment Protection Disabled",
        "summary_ar": "تعريف $guarded = [] يسمح للمستخدم بتعديل حقول حساسة مثل role أو is_admin عبر الطلب.",
        "summary_en": "Setting $guarded = [] allows attackers to overwrite sensitive columns like role or is_admin.",
        "bad": "class User extends Model {\n  protected $guarded = [];\n}",
        "good": "class User extends Model {\n  protected $fillable = ['name', 'email'];\n}",
    },
    "blade-post-form-missing-csrf": {
        "cwe": "CWE-352",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "High",
        "title_ar": "نموذج POST في Blade بدون رمز CSRF",
        "title_en": "Laravel Blade POST Form Missing @csrf",
        "summary_ar": "غياب @csrf يعرّض النموذج لهجمات تزوير الطلبات عبر المواقع (CSRF).",
        "summary_en": "Omitting @csrf exposes state-changing POST forms to Cross-Site Request Forgery.",
        "bad": "<form method=\"POST\" action=\"/profile\">\n  <input name=\"email\">\n</form>",
        "good": "<form method=\"POST\" action=\"/profile\">\n  @csrf\n  <input name=\"email\">\n</form>",
    },
    "postgres-rls-policy-using-true": {
        "cwe": "CWE-862",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "High",
        "title_ar": "سياسة PostgreSQL/Supabase RLS مفتوحة بشرط true",
        "title_en": "Overly Permissive PostgreSQL/Supabase RLS Policy",
        "summary_ar": "استخدام USING (true) أو WITH CHECK (true) في سياسات التعديل يلغي عزل بيانات المستخدمين.",
        "summary_en": "USING (true) / WITH CHECK (true) on mutating policies bypasses per-user row isolation.",
        "bad": "CREATE POLICY p_upd ON orders FOR UPDATE USING (true);",
        "good": "CREATE POLICY p_upd ON orders FOR UPDATE USING (auth.uid() = user_id);",
    },
    "graphql-introspection-enabled": {
        "cwe": "CWE-200",
        "owasp": "A05:2021-Security Misconfiguration",
        "severity": "Medium",
        "title_ar": "تفعيل GraphQL Introspection في الإنتاج",
        "title_en": "GraphQL Introspection Enabled Unconditionally",
        "summary_ar": "يتيح للمهاجمين استكشاف كامل مخطط الـ API والطفرات المخفية تلقائياً.",
        "summary_en": "Allows external callers to enumerate the entire GraphQL schema, types, and mutations.",
        "bad": "new ApolloServer({ typeDefs, resolvers, introspection: true });",
        "good": "new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== 'production' });",
    },
}


def explain_check(check_id: str, lang: str = "ar") -> Optional[Dict[str, Any]]:
    """Return structured bilingual explanation with Vulnerable vs Secure code examples."""
    key = check_id.strip().lower()
    if key in EXPLAIN_CATALOG:
        entry = EXPLAIN_CATALOG[key]
        is_en = lang == "en"
        return {
            "check": key,
            "cwe": entry["cwe"],
            "owasp": entry["owasp"],
            "severity": entry["severity"],
            "title": entry["title_en"] if is_en else entry["title_ar"],
            "summary": entry["summary_en"] if is_en else entry["summary_ar"],
            "vulnerable_example": entry["bad"],
            "secure_example": entry["good"],
        }
    return None


def format_explain_text(info: Dict[str, Any], lang: str = "ar") -> str:
    is_en = lang == "en"
    return "\n".join(
        [
            "=" * 64,
            f"  {info['check']} — {info['title']}",
            "=" * 64,
            f"  Severity: {info['severity']} | CWE: {info['cwe']} | OWASP: {info['owasp']}",
            "",
            ("  Summary: " if is_en else "  الشرح: ") + info["summary"],
            "",
            "  [Vulnerable Example]" if is_en else "  [مثال غير آمن]",
            "\n".join("    " + ln for ln in info["vulnerable_example"].splitlines()),
            "",
            "  [Secure Example]" if is_en else "  [مثال آمن]",
            "\n".join("    " + ln for ln in info["secure_example"].splitlines()),
            "=" * 64,
        ]
    )


def _finding_key(item: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(item.get("module") or ""),
        str(item.get("check") or ""),
        str(item.get("location") or ""),
        str(item.get("severity") or ""),
    )


def diff_scan_reports(old_json_path: str, new_json_path: str) -> Dict[str, Any]:
    """Compare two JSON scan summary reports to identify newly introduced vs fixed findings."""
    old_doc = json.loads(Path(old_json_path).read_text(encoding="utf-8"))
    new_doc = json.loads(Path(new_json_path).read_text(encoding="utf-8"))

    old_findings: List[Dict[str, Any]] = old_doc.get("findings") or []
    new_findings: List[Dict[str, Any]] = new_doc.get("findings") or []

    old_keys = {_finding_key(f) for f in old_findings}
    new_keys = {_finding_key(f) for f in new_findings}

    introduced = [f for f in new_findings if _finding_key(f) not in old_keys]
    fixed = [f for f in old_findings if _finding_key(f) not in new_keys]
    persisting = [f for f in new_findings if _finding_key(f) in old_keys]

    old_score = int(old_doc.get("security_score", 0))
    new_score = int(new_doc.get("security_score", 0))

    return {
        "old_score": old_score,
        "new_score": new_score,
        "score_delta": new_score - old_score,
        "introduced_count": len(introduced),
        "fixed_count": len(fixed),
        "persisting_count": len(persisting),
        "introduced": introduced,
        "fixed": fixed,
    }
