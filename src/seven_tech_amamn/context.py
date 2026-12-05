import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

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

    def to_telemetry_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "findings_count": self.findings_count,
            "error": self.error,
        }


class ScanContext:
    """Single-walk project file index with symlink protection and lazy read caching."""

    def __init__(self, project_path: str, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        root = Path(project_path).resolve()
        if not root.exists() or not root.is_dir():
            raise ValueError(f"المسار غير موجود أو ليس مجلداً: {project_path}")
        self.root: Path = root
        self.max_file_bytes: int = max_file_bytes
        self.files: List[FileEntry] = []
        self._by_ext: Dict[str, List[FileEntry]] = {}
        self._text_cache: Dict[str, str] = {}
        self._index()

    def _index(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in IGNORED_DIRS and not (Path(dirpath) / d).is_symlink()
            ]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.is_symlink():
                    continue
                try:
                    st = fpath.stat()
                except OSError:
                    continue
                rel = str(fpath.relative_to(self.root))
                ext = fpath.suffix.lower()
                entry = FileEntry(rel_path=rel, abs_path=fpath, ext=ext, size=st.st_size)
                self.files.append(entry)
                self._by_ext.setdefault(ext, []).append(entry)

    def files_with_extensions(self, extensions: Set[str]) -> List[FileEntry]:
        out: List[FileEntry] = []
        for ext in extensions:
            out.extend(self._by_ext.get(ext.lower(), []))
        return out

    def read_text(self, entry: FileEntry) -> Optional[str]:
        if entry.size > self.max_file_bytes:
            return None
        cached = self._text_cache.get(entry.rel_path)
        if cached is not None:
            return cached
        try:
            text = entry.abs_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None
        self._text_cache[entry.rel_path] = text
        return text
