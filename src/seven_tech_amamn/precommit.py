import os
import stat
import subprocess
from pathlib import Path
from typing import List

from .models import Finding
from .scanners.sast_scanner import SCAN_EXTENSIONS, scan_source_content


def scan_staged_files(project_path: str) -> List[Finding]:
    """Fast pre-commit check: scans only Git staged files for secrets & high/critical issues."""
    root = Path(project_path).resolve()
    if not (root / ".git").exists():
        return []

    # Security: use -z (NUL-delimited) so filenames with spaces, quotes, or newlines cannot bypass checks
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACM"],
        cwd=str(root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return []

    findings: List[Finding] = []
    staged_paths = [p.decode("utf-8", errors="surrogateescape") for p in proc.stdout.split(b"\x00") if p]
    for rel in staged_paths:
        fpath = root / rel
        if fpath.name == ".env" or fpath.name.startswith(".env.") and not fpath.name.endswith(".example"):
            findings.append(
                Finding(
                    module="precommit",
                    check="staged-env-file",
                    severity="Critical",
                    cwe="CWE-200",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"محاولة عمل commit لملف بيئة حساس ({rel}).",
                    recommendation=f"ألغِ تجهيز الملف عبر git reset HEAD {rel} وتأكد من وجوده في .gitignore.",
                    location=rel,
                )
            )
            continue

        if fpath.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        # Security: read the ACTUAL staged blob from Git index (git show :path),
        # NOT the working-tree file, so unstaged edits cannot hide staged secrets/vulnerabilities.
        blob = subprocess.run(
            ["git", "show", f":{rel}"],
            cwd=str(root),
            capture_output=True,
            text=True,
            errors="ignore",
            check=False,
        )
        if blob.returncode != 0:
            continue
        content = blob.stdout
        for f in scan_source_content(content, rel):
            if f.severity in {"Critical", "High"}:
                findings.append(f)

    return findings


def install_precommit_hook(project_path: str) -> Path:
    root = Path(project_path).resolve()
    hooks_dir = root / ".git" / "hooks"
    if not hooks_dir.exists():
        raise ValueError(f"المجلد ليس مستودع Git صالحاً: {project_path}")

    hook_path = hooks_dir / "pre-commit"
    hook_script = (
        "#!/bin/sh\n"
        "# Installed by Seven Tech Amamn — Pre-Commit Security Guard\n"
        "if command -v seven-tech-amamn >/dev/null 2>&1; then\n"
        "  seven-tech-amamn pre-commit --path .\n"
        "else\n"
        "  python3 -m seven_tech_amamn.cli pre-commit --path .\n"
        "fi\n"
    )
    hook_path.write_text(hook_script, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    os.chmod(hook_path, current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
