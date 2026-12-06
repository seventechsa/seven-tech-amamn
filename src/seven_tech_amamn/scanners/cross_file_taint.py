import re
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

from ..context import ScanContext
from ..models import Finding
from .php_taint import SANITIZER_RE, TAINT_SINKS, TAINT_SOURCE_RE, _extract_php_functions

CLASS_DEF_RE = re.compile(r"\bclass\s+([A-Za-z_]\w*)\b")
METHOD_SIG_RE = re.compile(r"\bfunction\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)")
PARAM_VAR_RE = re.compile(r"\$[a-zA-Z_]\w*")


def _index_sink_methods(php_files: List[Tuple[str, str]]) -> Dict[str, List[Tuple[str, int, str, str]]]:
    """
    Phase 1: Finds methods where a parameter directly flows into a sensitive sink.
    Returns map: method_name -> list of (defining_file, param_index, sink_id, cwe).
    """
    sink_methods: Dict[str, List[Tuple[str, int, str, str]]] = {}

    for rel, content in php_files:
        for func_start, body in _extract_php_functions(content):
            # Look at the line right before or at func_start for the method signature
            lines_before = content.splitlines()[:func_start]
            sig_line = lines_before[-1] if lines_before else ""
            m = METHOD_SIG_RE.search(sig_line)
            if not m:
                continue
            method_name = m.group(1)
            params = PARAM_VAR_RE.findall(m.group(2))
            if not params:
                continue

            for idx, param_var in enumerate(params):
                # Check if param_var reaches a sensitive sink without sanitization
                for sink_id, _sev, cwe, _owasp, sink_re, _msg, _rec in TAINT_SINKS:
                    for sm in sink_re.finditer(body):
                        args_str = sm.group(sm.lastindex or 1)
                        if SANITIZER_RE.search(args_str):
                            continue
                        if sink_id == "taint-sql-sink" and "," in args_str and "[" in args_str:
                            first_arg = args_str.split(",", 1)[0]
                            if not re.search(rf"{re.escape(param_var)}\b", first_arg):
                                continue
                        if re.search(rf"{re.escape(param_var)}\b", args_str):
                            sink_methods.setdefault(method_name, []).append((rel, idx, sink_id, cwe))
                            break
    return sink_methods


def scan_cross_file_php_taint_files(php_files: Sequence[Tuple[str, str]]) -> List[Finding]:
    """
    Two-pass Cross-File (Inter-procedural) PHP Taint Analyzer:
    Pass 1: Index methods whose parameters flow into SQL/Command/File/Unserialize sinks.
    Pass 2: Detect callers in other files passing tainted $request/$_GET/$_POST args into them.
    """
    sink_methods = _index_sink_methods(php_files)
    if not sink_methods:
        return []

    findings: List[Finding] = []
    seen = set()

    for rel, content in php_files:
        for func_start, body in _extract_php_functions(content):
            tainted: Set[str] = set()
            for offset, line in enumerate(body.splitlines()):
                if line.strip().startswith(("//", "#", "/*", "*")) or "auditor-ignore" in line:
                    continue
                abs_line = func_start + offset

                assign = re.search(r"(\$[a-zA-Z_]\w*)\s*=\s*(.+?);", line)
                if assign:
                    lhs, rhs = assign.group(1), assign.group(2)
                    if SANITIZER_RE.search(rhs):
                        tainted.discard(lhs)
                    elif TAINT_SOURCE_RE.search(rhs):
                        tainted.add(lhs)
                    elif any(re.search(rf"{re.escape(v)}\b", rhs) for v in tainted):
                        tainted.add(lhs)

                if not tainted:
                    continue

                for method_name, defs in sink_methods.items():
                    call_re = re.compile(rf"(?:->|::)\s*{re.escape(method_name)}\s*\(([^)]+)\)")
                    cm = call_re.search(line)
                    if not cm:
                        continue
                    call_args = [a.strip() for a in cm.group(1).split(",")]
                    for def_file, param_idx, sink_id, cwe in defs:
                        if def_file == rel:
                            continue  # cross-file only
                        if param_idx >= len(call_args):
                            continue
                        passed_arg = call_args[param_idx]
                        if SANITIZER_RE.search(passed_arg):
                            continue
                        if any(re.search(rf"{re.escape(v)}\b", passed_arg) for v in tainted):
                            key = (rel, abs_line, method_name, def_file)
                            if key in seen:
                                continue
                            seen.add(key)
                            findings.append(
                                Finding(
                                    module="taint",
                                    check="cross-file-taint-flow",
                                    severity="High",
                                    cwe=cwe,
                                    owasp="A03:2021-Injection",
                                    message=f"تدفق بيانات ملوثة عبر الملفات: تمرير متغير قادم من مدخلات المستخدم إلى {method_name}() المعرّفة في {def_file} والتي تصل إلى ({sink_id}).",
                                    recommendation=f"عقم المدخل قبل تمريره إلى {method_name}() أو استخدم Parameterized Queries / Allowlist داخل {def_file}.",
                                    location=rel,
                                    line=abs_line,
                                )
                            )

    return findings


def scan_cross_file_php_taint_context(ctx: ScanContext) -> List[Finding]:
    """Run the inter-file analysis over a shared, symlink-safe snapshot."""
    php_files: List[Tuple[str, str]] = []
    for entry in ctx.files_with_extensions({".php"}):
        if entry.rel_path.endswith(".blade.php"):
            continue
        content = ctx.read_text(entry)
        if content is not None:
            php_files.append((entry.rel_path, content))
    return scan_cross_file_php_taint_files(php_files)


def scan_cross_file_php_taint(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return scan_cross_file_php_taint_context(ScanContext(project_path))
