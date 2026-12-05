import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List

from ..models import Finding
from .sast_scanner import IGNORED_DIRS, MAX_FILE_BYTES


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


def scan_with_custom_rules(project_path: str) -> List[Finding]:
    rules = load_custom_rules(project_path)
    if not rules:
        return []

    root = Path(project_path).resolve()
    compiled = []
    for r in rules:
        pattern_str = r.get("pattern")
        if not pattern_str or not isinstance(pattern_str, str) or not _is_safe_regex(pattern_str):
            continue
        try:
            regex = re.compile(pattern_str)
        except re.error:
            continue
        exts = set(r.get("extensions") or [])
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

    findings: List[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            fpath = Path(dirpath) / filename
            ext = fpath.suffix.lower()
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            rel = str(fpath.relative_to(root))
            for line_no, line in enumerate(content.splitlines(), start=1):
                if "auditor-ignore" in line:
                    continue
                bounded = line[:MAX_LINE_SCAN_LEN]
                for rid, sev, cwe, owasp, exts, regex, msg, rec in compiled:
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
                                location=rel,
                                line=line_no,
                            )
                        )
    return findings
