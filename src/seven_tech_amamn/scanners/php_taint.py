import re
from typing import Iterable, List, Set, Tuple

from ..context import ScanContext
from ..models import Finding

FUNC_DEF_RE = re.compile(r"\bfunction\s+[a-zA-Z_]\w*\s*\([^)]*\)\s*(?::[^{]*)?\{")

TAINT_SOURCE_RE = re.compile(
    r"(\$_(GET|POST|REQUEST|COOKIE)\b|\$request->(input|get|post|query|all|header|cookie|route)\s*\(|request\(\)->(input|get|all)\s*\()"
)
ASSIGN_VAR_RE = re.compile(r"(\$[a-zA-Z_]\w*)\s*=\s*(.+?);")
SANITIZER_RE = re.compile(
    r"\b(intval|floatval|boolval|htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|basename|preg_replace|filter_var|e)\s*\(|\(\s*(int|float|bool)\s*\)"
)

# (sink_id, severity, cwe, owasp, regex, message, recommendation)
TAINT_SINKS: List[Tuple[str, str, str, str, re.Pattern, str, str]] = [
    (
        "taint-sql-sink",
        "High",
        "CWE-89",
        "A03:2021-Injection",
        re.compile(r"\b(DB::raw|whereRaw|orderByRaw|selectRaw|havingRaw|mysqli_query|mysql_query)\s*\(([^)]+)\)"),
        "تدفق متغير قادم من مدخلات المستخدم إلى استعلام SQL خام دون ربط معاملات.",
        "استخدم Bindings مثل whereRaw('col = ?', [$var]) أو Eloquent Query Builder الآمن.",
    ),
    (
        "taint-command-sink",
        "Critical",
        "CWE-78",
        "A03:2021-Injection",
        re.compile(r"(?<!->)(?<!::)\b(shell_exec|system|passthru|proc_open|exec)\s*\(([^)]+)\)"),
        "تدفق متغير قادم من مدخلات المستخدم إلى دالة تنفيذ أوامر نظام التشغيل.",
        "لا تمرر مدخلات المستخدم لأوامر النظام؛ استخدم قائمة قيم مسموحة (Allowlist) أو escapeshellarg().",
    ),
    (
        "taint-unserialize-sink",
        "High",
        "CWE-502",
        "A08:2021-Software and Data Integrity Failures",
        re.compile(r"\bunserialize\s*\(([^)]+)\)"),
        "تدفق متغير قادم من مدخلات المستخدم إلى unserialize().",
        "استبدل unserialize() بـ json_decode().",
    ),
    (
        "taint-file-sink",
        "High",
        "CWE-22",
        "A01:2021-Broken Access Control",
        re.compile(r"\b(file_get_contents|include|include_once|require|require_once|unlink)\s*\(([^)]+)\)"),
        "تدفق متغير قادم من مدخلات المستخدم إلى عملية قراءة/تضمين/حذف ملف (احتمال Path Traversal أو SSRF).",
        "تحقق من المسار باستخدام basename() أو قائمة بيضاء (Allowlist) وتأكد أن المسار يقع داخل المجلد المسموح.",
    ),
]


def _extract_php_functions(content: str) -> List[Tuple[int, str]]:
    blocks: List[Tuple[int, str]] = []
    for match in FUNC_DEF_RE.finditer(content):
        start_idx = match.end() - 1
        start_line = content.count("\n", 0, match.start()) + 1
        depth = 0
        end_idx = start_idx
        for i in range(start_idx, len(content)):
            ch = content[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = i + 1
                    break
        blocks.append((start_line, content[start_idx:end_idx]))
    return blocks


def scan_php_taint_content(content: str, rel_path: str) -> List[Finding]:
    """Intra-procedural taint flow analysis for PHP functions."""
    findings: List[Finding] = []
    seen_hits = set()

    for func_start_line, body in _extract_php_functions(content):
        tainted_vars: Set[str] = set()
        lines = body.splitlines()

        for offset, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith(("//", "#", "/*", "*")) or "auditor-ignore" in line:
                continue
            abs_line = func_start_line + offset

            # 1. Track variable assignments (source / propagation / sanitization)
            assign = ASSIGN_VAR_RE.search(line)
            if assign:
                lhs, rhs = assign.group(1), assign.group(2)
                if SANITIZER_RE.search(rhs):
                    tainted_vars.discard(lhs)
                elif TAINT_SOURCE_RE.search(rhs):
                    tainted_vars.add(lhs)
                elif any(re.search(rf"{re.escape(v)}\b", rhs) for v in tainted_vars):
                    tainted_vars.add(lhs)

            if not tainted_vars:
                continue

            # 2. Check if any tainted variable reaches a sensitive sink
            for sink_id, severity, cwe, owasp, sink_re, msg, rec in TAINT_SINKS:
                m = sink_re.search(line)
                if not m:
                    continue
                args_str = m.group(m.lastindex or 1)
                if SANITIZER_RE.search(args_str):
                    continue
                # For whereRaw/selectRaw, if bindings array is passed (comma + '[') and var isn't interpolated inside quotes
                if sink_id == "taint-sql-sink" and "," in args_str and "[" in args_str:
                    first_arg = args_str.split(",", 1)[0]
                    if not any(re.search(rf"{re.escape(v)}\b", first_arg) for v in tainted_vars):
                        continue

                hit_vars = [v for v in tainted_vars if re.search(rf"{re.escape(v)}\b", args_str)]
                if hit_vars:
                    key = (rel_path, abs_line, sink_id)
                    if key in seen_hits:
                        continue
                    seen_hits.add(key)
                    findings.append(
                        Finding(
                            module="taint",
                            check=sink_id,
                            severity=severity,
                            cwe=cwe,
                            owasp=owasp,
                            message=f"{msg} (المتغير المتتبّع: {', '.join(sorted(hit_vars))})",
                            recommendation=rec,
                            location=rel_path,
                            line=abs_line,
                        )
                    )

    return findings


def scan_php_taint_files(files: Iterable[Tuple[str, str]]) -> List[Finding]:
    """Analyze PHP source supplied by a caller-owned workspace snapshot."""
    findings: List[Finding] = []
    for rel_path, content in files:
        if rel_path.endswith(".blade.php"):
            continue
        findings.extend(scan_php_taint_content(content, rel_path))
    return findings


def scan_php_taint_context(ctx: ScanContext) -> List[Finding]:
    """Adapter for the shared project snapshot used by the coordinator."""
    php_files: List[Tuple[str, str]] = []
    for entry in ctx.files_with_extensions({".php"}):
        if entry.rel_path.endswith(".blade.php"):
            continue
        content = ctx.read_text(entry)
        if content is not None:
            php_files.append((entry.rel_path, content))
    return scan_php_taint_files(php_files)


def scan_php_taint_directory(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    return scan_php_taint_context(ScanContext(project_path))
