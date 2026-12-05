import ast
import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import List, Pattern, Set, Tuple

from ..models import Finding
from .structural_lexer import mask_comments_and_strings

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "storage",
    "cache",
    ".idea",
    ".vscode",
}

SCAN_EXTENSIONS = {".php", ".py", ".js", ".ts", ".jsx", ".tsx"}
MAX_FILE_BYTES = 512 * 1024  # 512 KB

IGNORE_PATTERN = re.compile(r"auditor-ignore(?:\s*:\s*([a-zA-Z0-9_,\-\s]+))?")
CACHE_HASH_CONTEXT = re.compile(r"(?i)(cache|etag|fingerprint|key|slug|checksum|dedup|hash|filename|file_hash)")
PASSWORD_CONTEXT = re.compile(r"(?i)(password|passwd|passphrase|pwd|secret|api_?key|private_?key|jwt_?secret|auth_?token|access_?token|credential)")

# (check_id, severity, cwe, owasp, extensions_or_empty, regex, message, recommendation)
SAST_RULES: List[Tuple[str, str, str, str, Set[str], Pattern[str], str, str]] = [
    (
        "hardcoded-secret",
        "Critical",
        "CWE-798",
        "A07:2021-Identification and Authentication Failures",
        set(),
        re.compile(
            r"(?i)\b(api_key|apikey|secret_key|private_key|db_password|aws_secret_access_key|jwt_secret)\s*[:=]\s*['\"][A-Za-z0-9_\-/+=]{12,}['\"]"
        ),
        "احتمال وجود مفتاح سري أو كلمة مرور مكتوبة مباشرة داخل الكود.",
        "انقل الأسرار إلى متغيرات البيئة (.env) وتجنب تضمينها في الشيفرة المصدرية.",
    ),
    (
        "dangerous-eval",
        "High",
        "CWE-95",
        "A03:2021-Injection",
        {".php", ".js", ".ts"},
        re.compile(r"(?<!->)(?<!\.)\beval\s*\("),
        "استخدام الدالة الخطرة eval() لتنفيذ نصوص ككود برمجي.",
        "تجنب eval() واستبدلها بمنطق صريح أو محلل بيانات آمن.",
    ),
    (
        "php-unsafe-unserialize",
        "High",
        "CWE-502",
        "A08:2021-Software and Data Integrity Failures",
        {".php"},
        re.compile(r"\bunserialize\s*\(\s*\$"),
        "استخدام unserialize() على متغير قد يؤدي إلى ثغرة Object Injection.",
        "استخدم json_decode() بدلاً من unserialize()، أو مرّر ['allowed_classes' => false].",
    ),
    (
        "php-raw-sql-interpolation",
        "High",
        "CWE-89",
        "A03:2021-Injection",
        {".php"},
        re.compile(
            r"(?i)(mysql_query|mysqli_query|->query\s*\(|DB::raw\s*\(|whereRaw\s*\().*(\$_GET|\$_POST|\$_REQUEST|\.\s*\$[a-zA-Z_]\w*|\"[^\"]*\$[a-zA-Z_]\w*[^\"]*\")"
        ),
        "احتمال بناء استعلام SQL عبر دمج متغيرات مباشرة دون ربط معاملات.",
        "استخدم Prepared Statements أو Parameterized Queries (مثل PDO bindParam أو Eloquent bindings).",
    ),
    (
        "php-unescaped-superglobal-echo",
        "High",
        "CWE-79",
        "A03:2021-Injection",
        {".php"},
        re.compile(r"\b(echo|print)\s+.*\$_(GET|POST|REQUEST|COOKIE)\b"),
        "طباعة مدخلات المستخدم مباشرة دون ترميز HTML.",
        "استخدم htmlspecialchars($val, ENT_QUOTES, 'UTF-8') أو محرك قوالب بترميز تلقائي.",
    ),
    (
        "blade-unescaped-output",
        "Medium",
        "CWE-79",
        "A03:2021-Injection",
        {".php"},
        re.compile(r"\{!!\s*\$(?!.*(clean|purify|sanitize|svg|csrf)).*?!!\}", re.IGNORECASE),
        "استخدام طباعة Blade غير المرمّزة ({!! ... !!}) دون مؤشر واضح للتنقية.",
        "استخدم {{ ... }} للترميز التلقائي إلا إذا تم تنقية المحتوى بمكتبة موثوقة مثل HTMLPurifier.",
    ),
    (
        "os-command-execution",
        "High",
        "CWE-78",
        "A03:2021-Injection",
        {".php", ".js", ".ts"},
        re.compile(r"(?<!->)(?<!::)(?<!\.)\b(shell_exec|passthru|system|proc_open)\s*\("),
        "استدعاء تنفيذ أوامر نظام تشغيل قد يكون عرضة لحقن الأوامر.",
        "تجنب تمرير مدخلات المستخدم مباشرة، واستخدم واجهات آمنة (مثل Symfony Process بمصفوفة معاملات).",
    ),
    (
        "js-dangerously-set-innerhtml",
        "Medium",
        "CWE-79",
        "A03:2021-Injection",
        {".js", ".ts", ".jsx", ".tsx"},
        re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=)"),
        "حقن HTML مباشر في DOM قد يفتح مجالاً لثغرات XSS.",
        "استخدم textContent أو عقم HTML باستخدام DOMPurify قبل عرضه.",
    ),
    (
        "weak-hash-algorithm",
        "Medium",
        "CWE-328",
        "A02:2021-Cryptographic Failures",
        {".php", ".js", ".ts"},
        re.compile(r"(?<!->)(?<!\.)\b(md5|sha1)\s*\("),
        "استخدام خوارزمية تجزئة ضعيفة (MD5 أو SHA1).",
        "لا تستخدم MD5/SHA1 لكلمات المرور أو التوقيعات؛ استخدم password_hash / Argon2 / bcrypt أو SHA-256.",
    ),
    (
        "tls-verification-disabled",
        "High",
        "CWE-295",
        "A02:2021-Cryptographic Failures",
        {".php", ".js", ".ts"},
        re.compile(r"(CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|rejectUnauthorized\s*:\s*false)"),
        "تعطيل التحقق من شهادات SSL/TLS في الاتصالات الصادرة.",
        "أبقِ التحقق من الشهادات مفعّلاً دائماً لمنع هجمات الوسيط (MITM).",
    ),
]


ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b([a-zA-Z_]*(?:token|secret|key|credential|auth)[a-zA-Z0-9_]*)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{24,})['\"]"
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_suppressed(line: str, prev_line: str, check_id: str) -> bool:
    for candidate in (line, prev_line):
        match = IGNORE_PATTERN.search(candidate)
        if match:
            rules_raw = match.group(1)
            if not rules_raw:
                return True
            ignored = {r.strip() for r in rules_raw.split(",") if r.strip()}
            if check_id in ignored or "all" in ignored:
                return True
    return False


def _scan_python_ast(content: str, rel_path: str) -> List[Finding]:
    """AST-based static analysis for Python files (eliminates comment/string false positives)."""
    findings: List[Finding] = []
    lines = content.splitlines()
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return findings

    def add_if_not_suppressed(
        line_no: int, check_id: str, severity: str, cwe: str, owasp: str, msg: str, rec: str
    ) -> None:
        cur = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        prev = lines[line_no - 2] if 2 <= line_no <= len(lines) else ""
        if _is_suppressed(cur, prev, check_id):
            return
        findings.append(
            Finding("sast", check_id, severity, cwe, owasp, msg, rec, location=rel_path, line=line_no)
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                func_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            if func_name in {"eval", "exec"}:
                add_if_not_suppressed(
                    node.lineno,
                    "py-dangerous-eval",
                    "High",
                    "CWE-95",
                    "A03:2021-Injection",
                    f"استخدام {func_name}() في بايثون (مكتشف عبر AST).",
                    "استبدل eval/exec بتحليل آمن مثل ast.literal_eval أو json.loads.",
                )
            elif func_name == "os.system":
                add_if_not_suppressed(
                    node.lineno,
                    "py-os-system",
                    "High",
                    "CWE-78",
                    "A03:2021-Injection",
                    "استخدام os.system() لتنفيذ أوامر نظام التشغيل (مكتشف عبر AST).",
                    "استخدم subprocess.run بقائمة معاملات و shell=False.",
                )
            elif func_name in {"subprocess.run", "subprocess.Popen", "subprocess.call"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        add_if_not_suppressed(
                            node.lineno,
                            "py-subprocess-shell-true",
                            "High",
                            "CWE-78",
                            "A03:2021-Injection",
                            f"استدعاء {func_name} مع shell=True (مكتشف عبر AST).",
                            "اضبط shell=False ومرّر الأمر كقائمة معاملات.",
                        )
            elif func_name in {"hashlib.md5", "hashlib.sha1"}:
                cur_line = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
                sev = "High" if PASSWORD_CONTEXT.search(cur_line) else "Info"
                add_if_not_suppressed(
                    node.lineno,
                    "py-weak-hash",
                    sev,
                    "CWE-328",
                    "A02:2021-Cryptographic Failures",
                    f"استخدام {func_name}() في بايثون (مكتشف عبر AST).",
                    "استخدم SHA-256 للتجزئة العامة أو Argon2/bcrypt لكلمات المرور.",
                )
            elif func_name.endswith(".get") or func_name.endswith(".post") or func_name.endswith(".request"):
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        add_if_not_suppressed(
                            node.lineno,
                            "py-tls-verify-false",
                            "High",
                            "CWE-295",
                            "A02:2021-Cryptographic Failures",
                            "تعطيل التحقق من شهادات TLS عبر verify=False (مكتشف عبر AST).",
                            "احذف verify=False وأبقِ التحقق من الشهادات مفعّلاً.",
                        )
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 12:
                for target in node.targets:
                    if isinstance(target, ast.Name) and PASSWORD_CONTEXT.search(target.id):
                        add_if_not_suppressed(
                            node.lineno,
                            "hardcoded-secret",
                            "Critical",
                            "CWE-798",
                            "A07:2021-Identification and Authentication Failures",
                            f"قيمة سرية مكتوبة مباشرة في المتغير '{target.id}' (مكتشف عبر AST).",
                            "اقرأ الأسرار من os.environ بدلاً من كتابتها في الكود.",
                        )

    return findings


def scan_source_content(content: str, rel_path: str) -> List[Finding]:
    """Scans a single file's content (reused by both directory scanner and benchmark)."""
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        return _scan_python_ast(content, rel_path)

    findings: List[Finding] = []
    lines = content.splitlines()
    masked_lines = mask_comments_and_strings(content).splitlines()
    structural_rules = {
        "dangerous-eval",
        "os-command-execution",
        "php-unsafe-unserialize",
        "weak-hash-algorithm",
        "js-dangerously-set-innerhtml",
    }
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "#", "/*", "*")):
            continue
        prev_line = lines[line_no - 2] if line_no >= 2 else ""
        masked_line = masked_lines[line_no - 1] if (line_no - 1) < len(masked_lines) else line

        for check_id, severity, cwe, owasp, exts, pattern, msg, rec in SAST_RULES:
            if exts and ext not in exts:
                continue
            target_line = masked_line if check_id in structural_rules else line
            if not pattern.search(target_line):
                continue
            if _is_suppressed(line, prev_line, check_id):
                continue

            # Precision filter 1: php-raw-sql-interpolation — inspect ONLY the SQL arg inside DB::raw/whereRaw/query
            if check_id == "php-raw-sql-interpolation":
                if re.search(r"\b(intval|floatval)\s*\(|\(\s*(int|float)\s*\)", prev_line):
                    continue
                call_m = re.search(
                    r"(?i)(?:mysql_query|mysqli_query|->query|DB::raw|whereRaw|orWhereRaw|selectRaw|orderByRaw)\s*\(([^)]+)\)",
                    line,
                )
                if call_m:
                    inner = call_m.group(1)
                    # Split first argument if bindings array is passed (e.g. whereRaw("col LIKE ?", [$x]))
                    first_arg = inner.split(",", 1)[0] if ("," in inner and ("[" in inner or "?" in inner)) else inner
                    # If no PHP variable is inside the SQL expression itself, it's a safe constant expression
                    if "$" not in first_arg:
                        continue

            # Precision filter 2: os-command-execution — ignore pure constant commands with no variable
            if check_id == "os-command-execution" and ext == ".php":
                cmd_m = re.search(r"\b(?:shell_exec|passthru|system|proc_open)\s*\(([^)]+)\)", line)
                if cmd_m:
                    cmd_arg = cmd_m.group(1)
                    if "$" not in cmd_arg:
                        continue
                    # Ignore if the only variable used was cast to (int) in the preceding 15 lines
                    vars_in_cmd = re.findall(r"\$[a-zA-Z_]\w*", cmd_arg)
                    window = "\n".join(lines[max(0, line_no - 16) : line_no - 1])
                    if vars_in_cmd and all(
                        re.search(rf"{re.escape(v)}\s*=\s*(?:\(\s*int\s*\)|intval\s*\()", window)
                        for v in vars_in_cmd
                    ):
                        continue

            # Context-aware severity adjustment for md5/sha1
            effective_sev = severity
            effective_msg = msg
            if check_id == "weak-hash-algorithm":
                if CACHE_HASH_CONTEXT.search(line) and not PASSWORD_CONTEXT.search(line):
                    effective_sev = "Info"
                    effective_msg = "استخدام MD5/SHA1 في سياق يبدو أنه مفتاح Cache أو تجزئة غير أمنية (تحقق للتأكد)."
                elif PASSWORD_CONTEXT.search(line):
                    effective_sev = "High"
                    effective_msg = "استخدام MD5/SHA1 في سياق كلمات مرور أو مصادقة — خطر عالٍ."

            findings.append(
                Finding(
                    module="sast",
                    check=check_id,
                    severity=effective_sev,
                    cwe=cwe,
                    owasp=owasp,
                    message=effective_msg,
                    recommendation=rec,
                    location=rel_path,
                    line=line_no,
                )
            )

        # High-entropy secret detector (redacts secret value; never prints it)
        ent_m = ENTROPY_ASSIGN_RE.search(line)
        if ent_m and not _is_suppressed(line, prev_line, "high-entropy-secret"):
            var_name, literal_val = ent_m.group(1), ent_m.group(2)
            if _shannon_entropy(literal_val) >= 4.2 and not any(
                f.line == line_no and f.check == "hardcoded-secret" for f in findings
            ):
                findings.append(
                    Finding(
                        module="sast",
                        check="high-entropy-secret",
                        severity="Critical",
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        message=f"قيمة عالية العشوائية (High-Entropy) مكتوبة مباشرة في '{var_name}' (تم حجب القيمة للأمان).",
                        recommendation="انقل المفتاح السري إلى متغيرات البيئة وقم بتدويره (Rotate) فوراً.",
                        location=rel_path,
                        line=line_no,
                    )
                )
    return findings


def scan_source_directory(project_path: str) -> List[Finding]:
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"المسار غير موجود أو ليس مجلداً: {project_path}")

    findings: List[Finding] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            file_path = Path(dirpath) / filename
            ext = file_path.suffix.lower()
            if ext not in SCAN_EXTENSIONS:
                continue
            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            rel_path = str(file_path.relative_to(root))
            findings.extend(scan_source_content(content, rel_path))

    return findings
