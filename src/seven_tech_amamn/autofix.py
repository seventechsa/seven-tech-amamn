import difflib
import errno
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List

from .models import Finding

POST_FORM_RE = re.compile(r"(<form\b[^>]*\bmethod\s*=\s*['\"]post['\"][^>]*>)", re.IGNORECASE)


@dataclass
class PatchProposal:
    file_path: str
    rule: str
    description: str
    diff: str
    new_content: str


def _is_safe_project_file(root: Path, target: Path) -> bool:
    """Rejects symlinks (on target or any parent inside root) and paths escaping project root."""
    try:
        # Check target itself and every ancestor up to root for symlinks
        cur = target
        while True:
            if cur.is_symlink():
                return False
            if cur == root or cur == cur.parent:
                break
            cur = cur.parent
        resolved_root = root.resolve(strict=True)
        resolved_target = target.resolve(strict=False)
        resolved_target.relative_to(resolved_root)
        return True
    except (OSError, ValueError):
        return False


def generate_autofix_proposals(project_path: str, findings: List[Finding]) -> List[PatchProposal]:
    """Generates safe, deterministic defensive patches (rejecting symlinks and out-of-root paths)."""
    root = Path(project_path).resolve()
    proposals: List[PatchProposal] = []
    handled_files = set()

    # 1. .gitignore missing .env
    for f in findings:
        if f.check in {"missing-gitignore", "env-not-gitignored"}:
            gi = root / ".gitignore"
            if str(gi) in handled_files or not _is_safe_project_file(root, gi):
                continue
            handled_files.add(str(gi))
            old = gi.read_text(encoding="utf-8", errors="ignore") if gi.exists() else ""
            addition = "\n# Added by Seven Tech Amamn\n.env\n.env.*\n"
            new = (old.rstrip("\n") + addition) if old else ".env\n.env.*\n"
            diff = "".join(
                difflib.unified_diff(
                    old.splitlines(keepends=True),
                    new.splitlines(keepends=True),
                    fromfile="a/.gitignore",
                    tofile="b/.gitignore",
                )
            )
            proposals.append(
                PatchProposal(
                    file_path=str(gi),
                    rule=f.check,
                    description="إضافة .env إلى .gitignore لمنع تسرب الأسرار.",
                    diff=diff,
                    new_content=new,
                )
            )

    # 2. .htaccess hardening (Options -Indexes & hidden files block)
    htaccess_targets = {
        f.location
        for f in findings
        if f.check in {"htaccess-directory-listing", "htaccess-hidden-files-not-blocked"}
        and f.location
    }
    for rel in sorted(htaccess_targets):
        ht = root / rel
        if not ht.exists() or str(ht) in handled_files or not _is_safe_project_file(root, ht):
            continue
        handled_files.add(str(ht))
        old = ht.read_text(encoding="utf-8", errors="ignore")
        blocks = []
        if not re.search(r"(?i)Options\s+[^\n]*-Indexes", old):
            blocks.append("Options -Indexes")
        if not re.search(r"(?i)FilesMatch.*\.(env|git|ht)", old):
            blocks.append(
                '<FilesMatch "^\\.">'
                "\n    Require all denied"
                "\n</FilesMatch>"
            )
        if rel == "public/.htaccess" and "X-Content-Type-Options" not in old:
            blocks.append(
                "<IfModule mod_headers.c>\n"
                '    Header always set X-Content-Type-Options "nosniff"\n'
                '    Header always set X-Frame-Options "SAMEORIGIN"\n'
                '    Header always set Referrer-Policy "strict-origin-when-cross-origin"\n'
                "</IfModule>"
            )
        if not blocks:
            continue
        header = "# Security hardening added by Seven Tech Amamn\n" + "\n\n".join(blocks) + "\n\n"
        new = header + old
        diff = "".join(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        proposals.append(
            PatchProposal(
                file_path=str(ht),
                rule="htaccess-hardening",
                description=f"إضافة حماية منع تصفح المجلدات وحجب الملفات المخفية في {rel}.",
                diff=diff,
                new_content=new,
            )
        )

    # 3. Blade POST <form> missing @csrf
    csrf_files = {
        f.location
        for f in findings
        if f.check == "blade-post-form-missing-csrf" and f.location
    }
    for rel in sorted(csrf_files):
        fpath = root / rel
        if not fpath.exists() or str(fpath) in handled_files or not _is_safe_project_file(root, fpath):
            continue
        handled_files.add(str(fpath))
        old = fpath.read_text(encoding="utf-8", errors="ignore")

        def _inject_csrf(match: re.Match) -> str:
            tag = match.group(1)
            after = old[match.end() : match.end() + 400]
            if re.search(r"(@csrf|csrf_field\s*\(|_token)", after):
                return tag
            return f"{tag}\n    @csrf"

        new = POST_FORM_RE.sub(_inject_csrf, old)
        if new == old:
            continue
        diff = "".join(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        proposals.append(
            PatchProposal(
                file_path=str(fpath),
                rule="blade-post-form-missing-csrf",
                description=f"إضافة @csrf داخل نموذج POST في {rel}.",
                diff=diff,
                new_content=new,
            )
        )

    # 4. .env.production APP_DEBUG=true -> false (never touches local dev .env)
    prod_env = root / ".env.production"
    if prod_env.exists() and str(prod_env) not in handled_files and _is_safe_project_file(root, prod_env):
        old = prod_env.read_text(encoding="utf-8", errors="ignore")
        new = re.sub(r"(?im)^APP_DEBUG\s*=\s*true\b", "APP_DEBUG=false", old)
        if new != old:
            handled_files.add(str(prod_env))
            diff = "".join(
                difflib.unified_diff(
                    old.splitlines(keepends=True),
                    new.splitlines(keepends=True),
                    fromfile="a/.env.production",
                    tofile="b/.env.production",
                )
            )
            proposals.append(
                PatchProposal(
                    file_path=str(prod_env),
                    rule="prod-app-debug-true",
                    description="تعطيل APP_DEBUG في .env.production قبل النشر.",
                    diff=diff,
                    new_content=new,
                )
            )

    return proposals


def apply_proposals(
    proposals: List[PatchProposal],
    project_path: str | None = None,
    backup: bool = False,
) -> int:
    applied = 0
    root = Path(project_path).resolve() if project_path else None
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | o_nofollow

    for prop in proposals:
        target = Path(prop.file_path)
        if target.is_symlink():
            raise ValueError(f"مرفوض أمنياً: لا يُسمح بالكتابة على رابط رمزي (symlink): {target}")
        if root is not None and not _is_safe_project_file(root, target):
            raise ValueError(f"مرفوض أمنياً: المسار خارج جذر المشروع أو يحتوي على رابط رمزي: {target}")
        if backup and target.exists():
            bak = target.with_name(target.name + ".amamn.bak")
            if not bak.is_symlink():
                bfd = os.open(str(bak), flags, 0o600)
                with os.fdopen(bfd, "w", encoding="utf-8") as bfh:
                    bfh.write(target.read_text(encoding="utf-8", errors="ignore"))
        # Kernel-enforced O_NOFOLLOW prevents TOCTOU symlink swaps between check and write
        try:
            fd = os.open(str(target), flags, 0o644)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"مرفوض أمنياً (O_NOFOLLOW): تم رصد رابط رمزي عند الكتابة: {target}") from exc
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(prop.new_content)
        applied += 1
    return applied
