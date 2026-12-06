import json
import re
from pathlib import Path
from typing import Any, Dict, List, Pattern, Tuple

from ..context import ScanContext
from ..models import Finding


def _parse_simple_yaml_rules(text: str) -> List[Dict[str, Any]]:
    """Minimal zero-dependency parser for flat list-of-dicts YAML (.amamn.yml)."""
    rules: List[Dict[str, Any]] = []
    current: Dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line == "rules:":
            continue
        if line.startswith("- "):
            if current:
                rules.append(current)
            current = {}
            line = line[2:].strip()
        if current is None or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if val.startswith("[") and val.endswith("]"):
            items = [x.strip().strip('"').strip("'") for x in val[1:-1].split(",") if x.strip()]
            current[key] = items
        else:
            current[key] = val
    if current:
        rules.append(current)
    return rules


def load_custom_rules(project_path: str) -> List[Dict[str, Any]]:
    root = Path(project_path).resolve()
    json_cfg = root / ".amamn.json"
    if json_cfg.exists():
        try:
            data = json.loads(json_cfg.read_text(encoding="utf-8"))
            return data.get("rules", []) if isinstance(data, dict) else []
        except (OSError, json.JSONDecodeError):
            return []

    for yname in (".amamn.yml", ".amamn.yaml"):
        ycfg = root / yname
        if ycfg.exists():
            try:
                return _parse_simple_yaml_rules(ycfg.read_text(encoding="utf-8"))
            except OSError:
                return []
    return []


MAX_PATTERN_LEN = 250
MAX_LINE_SCAN_LEN = 4096
NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?]")


def _is_safe_regex(pattern_str: str) -> bool:
    if len(pattern_str) > MAX_PATTERN_LEN:
        return False
    if NESTED_QUANTIFIER_RE.search(pattern_str):
        return False
    return True


CompiledCustomRule = Tuple[str, str, str, str, set[str], Pattern[str], str, str]


def compile_custom_rules(project_path: str) -> List[CompiledCustomRule]:
    """Load and compile project policy once for reuse across source files."""
    rules = load_custom_rules(project_path)
    compiled: List[CompiledCustomRule] = []
    for r in rules:
        pattern_str = r.get("pattern")
        if not pattern_str or not isinstance(pattern_str, str) or not _is_safe_regex(pattern_str):
            continue
        try:
            regex = re.compile(pattern_str)
        except re.error:
            continue
        exts = {str(e).lower() for e in (r.get("extensions") or [])}
        compiled.append(
            (
                str(r.get("id", "custom-rule")),
                str(r.get("severity", "Medium")),
                str(r.get("cwe", "CWE-710")),
                str(r.get("owasp", "Custom Policy")),
                exts,
                regex,
                str(r.get("message", "مخالفة لقاعدة مخصصة.")),
                str(r.get("recommendation", "راجع سياسة الأمان الداخلية للمشروع.")),
            )
        )
    return compiled


def scan_custom_rules_file(
    content: str, rel_path: str, rules: List[CompiledCustomRule]
) -> List[Finding]:
    """Evaluate already-validated custom rules against one source file."""
    findings: List[Finding] = []
    ext = Path(rel_path).suffix.lower()
    for line_no, line in enumerate(content.splitlines(), start=1):
        if "auditor-ignore" in line:
            continue
        bounded = line[:MAX_LINE_SCAN_LEN]
        for rid, sev, cwe, owasp, exts, regex, msg, rec in rules:
            if exts and ext not in exts:
                continue
            if regex.search(bounded):
                findings.append(
                    Finding(
                        module="custom",
                        check=rid,
                        severity=sev,
                        cwe=cwe,
                        owasp=owasp,
                        message=msg,
                        recommendation=rec,
                        location=rel_path,
                        line=line_no,
                    )
                )
    return findings


def scan_with_custom_rules_context(ctx: ScanContext) -> List[Finding]:
    """Evaluate custom policy using the coordinator's shared file snapshot."""
    compiled = compile_custom_rules(str(ctx.root))
    if not compiled:
        return []

    if all(bool(r[4]) for r in compiled):
        target_exts: set[str] = set()
        for r in compiled:
            target_exts.update(r[4])
        entries = ctx.files_with_extensions(target_exts)
    else:
        entries = ctx.files

    findings: List[Finding] = []
    for entry in entries:
        content = ctx.read_text(entry)
        if content is not None:
            findings.extend(scan_custom_rules_file(content, entry.rel_path, compiled))
    return findings


def scan_with_custom_rules(project_path: str) -> List[Finding]:
    """Backward-compatible path API for callers outside the coordinator."""
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        return []
    return scan_with_custom_rules_context(ScanContext(project_path))
