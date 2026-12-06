import fnmatch
import os
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding

IGNORED_DIRS: Set[str] = {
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

MAX_FILE_BYTES = 512 * 1024  # 512 KB


@dataclass(frozen=True)
class FileEntry:
    rel_path: str
    abs_path: Path
    ext: str
    size: int


@dataclass
class ScannerResult:
    name: str
    status: str  # ok | error | skipped
    duration_ms: float
    findings_count: int
    error: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)
    coverage: str = "full"  # full | delta | skipped
    reason: Optional[str] = None

    def to_telemetry_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "findings_count": self.findings_count,
            "error": self.error,
            "coverage": self.coverage,
            "reason": self.reason,
        }


SECURITY_CRITICAL_FILES: Set[str] = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.staging",
    ".htaccess",
    ".amamn.yml",
    ".amamn.yaml",
    ".amamn-suppressions.json",
}


def _load_gitignore_rules(root: Path) -> List[Tuple[str, bool, bool]]:
    """Parse root .gitignore into (pattern, dir_only, negated) rules."""
    gi = root / ".gitignore"
    if not gi.exists() or not gi.is_file() or gi.is_symlink():
        return []
    rules: List[Tuple[str, bool, bool]] = []
    try:
        lines = gi.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        line = line.lstrip("/")
        if line:
            rules.append((line, dir_only, negated))
    return rules


def _matches_gitignore(rel_posix: str, is_dir: bool, rules: List[Tuple[str, bool, bool]]) -> bool:
    if not rules:
        return False
    name = rel_posix.rsplit("/", 1)[-1]
    if not is_dir and name in SECURITY_CRITICAL_FILES:
        return False
    ignored = False
    for pattern, dir_only, negated in rules:
        if dir_only and not is_dir:
            continue
        matched = (
            fnmatch.fnmatch(rel_posix, pattern)
            or fnmatch.fnmatch(name, pattern)
            or (is_dir and fnmatch.fnmatch(rel_posix + "/", pattern + "/"))
        )
        if matched:
            ignored = not negated
    return ignored


class ScanContext:
    """Single-walk project file index with symlink protection, .gitignore support, and lazy read caching."""

    def __init__(
        self,
        project_path: str,
        max_file_bytes: int = MAX_FILE_BYTES,
        respect_gitignore: bool = True,
    ) -> None:
        root = Path(project_path).resolve()
        if not root.exists() or not root.is_dir():
            raise ValueError(f"المسار غير موجود أو ليس مجلداً: {project_path}")
        self.root: Path = root
        self.max_file_bytes: int = max_file_bytes
        self.respect_gitignore: bool = respect_gitignore
        self._gitignore_rules = _load_gitignore_rules(root) if respect_gitignore else []
        self.files: List[FileEntry] = []
        self._by_ext: Dict[str, List[FileEntry]] = {}
        self._by_rel: Dict[str, FileEntry] = {}
        self._text_cache: Dict[str, str] = {}
        self._text_cache_lock = threading.RLock()
        self._text_read_locks: Dict[str, Any] = {}
        self._text_reads = 0
        self._text_cache_hits = 0
        self._index()

    def _index(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            kept_dirs: List[str] = []
            for d in dirnames:
                dpath = Path(dirpath) / d
                if d in IGNORED_DIRS or dpath.is_symlink():
                    continue
                rel_d = str(dpath.relative_to(self.root)).replace("\\", "/")
                if self._gitignore_rules and _matches_gitignore(rel_d, True, self._gitignore_rules):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.is_symlink():
                    continue
                rel = str(fpath.relative_to(self.root))
                rel_posix = rel.replace("\\", "/")
                if self._gitignore_rules and _matches_gitignore(rel_posix, False, self._gitignore_rules):
                    continue
                try:
                    st = fpath.stat()
                except OSError:
                    continue
                ext = fpath.suffix.lower()
                entry = FileEntry(rel_path=rel, abs_path=fpath, ext=ext, size=st.st_size)
                self.files.append(entry)
                self._by_ext.setdefault(ext, []).append(entry)
                self._by_rel[rel_posix] = entry

    def get_file(self, rel_path: str) -> Optional[FileEntry]:
        """O(1) symlink-safe lookup of an indexed project file by relative path."""
        return self._by_rel.get(rel_path.replace("\\", "/"))

    def files_with_extensions(self, extensions: Set[str]) -> List[FileEntry]:
        out: List[FileEntry] = []
        for ext in extensions:
            out.extend(self._by_ext.get(ext.lower(), []))
        return out

    def read_text(self, entry: FileEntry) -> Optional[str]:
        if entry.size > self.max_file_bytes:
            return None
        # Scanners may share this snapshot from worker threads. A per-file
        # lock avoids duplicate reads without serialising reads of other files.
        with self._text_cache_lock:
            cached = self._text_cache.get(entry.rel_path)
            if cached is not None:
                self._text_cache_hits += 1
                return cached
            read_lock = self._text_read_locks.setdefault(entry.rel_path, threading.Lock())

        with read_lock:
            with self._text_cache_lock:
                cached = self._text_cache.get(entry.rel_path)
                if cached is not None:
                    self._text_cache_hits += 1
                    return cached
            try:
                text = entry.abs_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return None
            with self._text_cache_lock:
                self._text_cache[entry.rel_path] = text
                self._text_reads += 1
            return text

    def cache_metrics(self) -> Dict[str, int]:
        """Return source-text reuse counters for scan telemetry."""
        with self._text_cache_lock:
            return {
                "workspace_text_reads": self._text_reads,
                "workspace_text_cache_hits": self._text_cache_hits,
            }
