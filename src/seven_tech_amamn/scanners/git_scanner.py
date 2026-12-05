import re
import subprocess
from pathlib import Path
from typing import List, Tuple

from ..models import Finding

# (check_id, severity, pattern, description)
SECRET_PATTERNS: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "git-aws-access-key",
        "Critical",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "احتمال تسرب مفتاح AWS Access Key في سجل Git.",
    ),
    (
        "git-github-token",
        "Critical",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
        "احتمال تسرب رمز GitHub Token في سجل Git.",
    ),
    (
        "git-openai-or-api-key",
        "Critical",
        re.compile(r"\bsk-[A-Za-z0-9\-_]{24,}\b"),
        "احتمال تسرب مفتاح API (نمط sk-...) في سجل Git.",
    ),
    (
        "git-private-key",
        "Critical",
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "تسرب مفتاح تشفير خاص (Private Key) في سجل Git.",
    ),
    (
        "git-hardcoded-db-or-app-secret",
        "High",
        re.compile(
            r"(?i)^\+\s*(DB_PASSWORD|APP_KEY|JWT_SECRET|OPENAI_API_KEY|GEMINI_API_KEY|STRIPE_SECRET)\s*=\s*(?!\s*$)(?!base64:\s*$)(?!your_|changeme|example|null|false|true)[A-Za-z0-9_:\-/+=]{10,}"
        ),
        "تسرب قيمة سرية في تعديل سابق داخل سجل Git.",
    ),
]


def scan_git_history(project_path: str, max_commits: int = 50) -> List[Finding]:
    root = Path(project_path).resolve()
    if not (root / ".git").exists():
        return []

    findings: List[Finding] = []

    # 1. Check if .env was ever tracked/committed in recent history
    try:
        env_check = subprocess.run(
            ["git", "log", f"-n{max_commits}", "--pretty=format:%h", "--", ".env"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if env_check.returncode == 0 and env_check.stdout.strip():
            commits = env_check.stdout.strip().splitlines()
            findings.append(
                Finding(
                    module="git",
                    check="git-env-committed",
                    severity="Critical",
                    cwe="CWE-200",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"تم العثور على ملف .env في سجل Git ({len(commits)} commit، آخرها {commits[0]}).",
                    recommendation="أزل .env من تاريخ Git (عبر git filter-repo) وقم بتدوير (Rotate) جميع المفاتيح وكلمات المرور التي كانت بداخله.",
                    location=".git (history:.env)",
                )
            )
    except (OSError, subprocess.SubprocessError):
        return findings

    # 2. Scan recent commit diffs for leaked secrets (values are never printed)
    try:
        diff_proc = subprocess.run(
            [
                "git",
                "log",
                f"-n{max_commits}",
                "-p",
                "--no-color",
                "--pretty=format:===COMMIT:%h===",
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return findings

    if diff_proc.returncode != 0:
        return findings

    current_commit = "unknown"
    current_file = "unknown"
    seen = set()

    for line in diff_proc.stdout.splitlines():
        if line.startswith("===COMMIT:") and line.endswith("==="):
            current_commit = line[len("===COMMIT:") : -3]
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        if current_file.endswith((".example", ".sample", ".md", ".lock")):
            continue

        for check_id, severity, pattern, desc in SECRET_PATTERNS:
            if pattern.search(line):
                key = (check_id, current_file)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        module="git",
                        check=check_id,
                        severity=severity,
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        message=f"{desc} (الملف: {current_file}، commit: {current_commit} — تم حجب القيمة للأمان).",
                        recommendation="أبطل/بدّل (Rotate) المفتاح المتأثر فوراً ونظّف سجل Git قبل أي مشاركة للمستودع.",
                        location=f"{current_file}@{current_commit}",
                    )
                )

    return findings
