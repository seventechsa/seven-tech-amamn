import re
from pathlib import Path
from typing import List, Tuple

from ..context import ScanContext
from ..models import Finding

METHOD_DEF_RE = re.compile(
    r"public\s+function\s+(update|destroy|delete)\s*\(([^)]*)\)\s*(?::[^{]*)?\{"
)
AUTHZ_CALL_RE = re.compile(
    r"(\$this->authorize\s*\(|Gate::(allows|denies|authorize|forUser)|->can\s*\(|->cannot\s*\(|abort_if\s*\(|abort_unless\s*\(|auth\(\)->id\(\)|Auth::id\(\)|user\(\)->id|hasRole\s*\(|hasPermission|isAdmin|role\s*===|role\s*!==)"
)
CONTROLLER_AUTHZ_RE = re.compile(r"(authorizeResource\s*\(|middleware\s*\([^)]*can:)")
CUSTOM_FORM_REQUEST_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*Request)\s+\$")
STANDARD_REQUEST_NAMES = {"Request", "HttpRequest", "ServerRequest"}


def _extract_method_blocks(content: str) -> List[Tuple[str, str, int, str]]:
    """Returns list of (method_name, params, start_line, body)."""
    blocks: List[Tuple[str, str, int, str]] = []
    for match in METHOD_DEF_RE.finditer(content):
        name = match.group(1)
        params = match.group(2)
        start_idx = match.end() - 1  # position of '{'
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
        blocks.append((name, params, start_line, content[start_idx:end_idx]))
    return blocks


def audit_authorization_context(ctx: ScanContext) -> List[Finding]:
    """Audit Laravel controller and route authorization using the shared snapshot."""
    findings: List[Finding] = []

    ctrl_entries = sorted(
        (
            e
            for e in ctx.files_with_extensions({".php"})
            if e.rel_path.replace("\\", "/").startswith("app/Http/Controllers/")
        ),
        key=lambda e: e.rel_path,
    )
    for entry in ctrl_entries:
        content = ctx.read_text(entry)
        if content is None or CONTROLLER_AUTHZ_RE.search(content):
            continue

        for method_name, params, line_no, body in _extract_method_blocks(content):
            if "auditor-ignore" in body:
                continue
            req_match = CUSTOM_FORM_REQUEST_RE.search(params)
            if req_match and req_match.group(1) not in STANDARD_REQUEST_NAMES:
                continue
            if AUTHZ_CALL_RE.search(body):
                continue

            findings.append(
                Finding(
                    module="authz",
                    check="laravel-missing-explicit-authz",
                    severity="Medium",
                    cwe="CWE-862",
                    owasp="A01:2021-Broken Access Control",
                    message=f"الدالة {method_name}() في {entry.abs_path.name} لا تحتوي على تحقق صلاحيات صريح (authorize/Gate/ownership check) — راجع احتمالية IDOR.",
                    recommendation="أضف $this->authorize(...) أو Policy أو تحقق ملكية السجل (مثل where('user_id', auth()->id()))، أو استخدم FormRequest مع authorize().",
                    location=entry.rel_path,
                    line=line_no,
                )
            )

    # Check routes/web.php and routes/api.php for unprotected admin/mutating routes
    for route_rel in ("routes/web.php", "routes/api.php"):
        rfile = ctx.get_file(route_rel)
        text = ctx.read_text(rfile) if rfile else None
        if text is None:
            continue
        in_auth_group = False
        brace_depth = 0
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "#", "/*", "*")):
                continue
            if "middleware" in line and ("auth" in line or "sanctum" in line or "admin" in line):
                if "group" in line:
                    in_auth_group = True
                    brace_depth = line.count("{") - line.count("}")
                    continue
            if in_auth_group:
                brace_depth += line.count("{") - line.count("}")
                if brace_depth <= 0:
                    in_auth_group = False
                continue

            if re.search(r"Route::(delete|put|patch)\s*\(\s*['\"][^'\"]*admin", line, re.IGNORECASE):
                if "middleware" not in line and "auditor-ignore" not in line:
                    findings.append(
                        Finding(
                            module="authz",
                            check="laravel-unprotected-admin-route",
                            severity="High",
                            cwe="CWE-862",
                            owasp="A01:2021-Broken Access Control",
                            message="مسار إداري لتعديل/حذف بيانات يبدو خارج مجموعة middleware المصادقة.",
                            recommendation="ضمّن المسار داخل Route::middleware(['auth', ...])->group(...) وتأكد من التحقق من الدور.",
                            location=route_rel,
                            line=line_no,
                        )
                    )

    return findings


def audit_authorization(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return audit_authorization_context(ScanContext(project_path))
