import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .benchmark import run_benchmark
from .history_store import DEFAULT_DB_PATH, HistoryStore


def detect_stacks(project_path: str) -> List[str]:
    root = Path(project_path).resolve()
    stacks: List[str] = []
    if (root / "artisan").exists():
        stacks.append("Laravel")
    if (root / "wp-config.php").exists():
        stacks.append("WordPress")
    if (root / "manage.py").exists():
        stacks.append("Django")
    pkg = root / "package.json"
    if pkg.exists():
        txt = pkg.read_text(encoding="utf-8", errors="ignore")
        if '"next"' in txt:
            stacks.append("Next.js")
        if '"express"' in txt:
            stacks.append("Express.js")
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        stacks.append("Python")
    return stacks or ["Generic Web"]


def init_project(project_path: str, with_ci: bool = False) -> Dict[str, Any]:
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"المسار غير موجود أو ليس مجلداً: {project_path}")

    stacks = detect_stacks(project_path)
    created: List[str] = []

    cfg_path = root / ".amamn.yml"
    if not cfg_path.exists():
        cfg_path.write_text(
            "# Seven Tech Amamn — Custom Security Policy Rules\n"
            "rules:\n"
            "  - id: forbid-todo-security\n"
            "    severity: Low\n"
            "    cwe: CWE-710\n"
            "    extensions: [.php, .py, .js, .ts]\n"
            "    pattern: TODO\\s*:\\s*SECURITY\n"
            "    message: توجد ملاحظة أمان مؤجلة (TODO: SECURITY) يجب إنهاؤها قبل النشر.\n"
            "    recommendation: عالج المهمة الأمنية المؤجلة قبل الإطلاق.\n",
            encoding="utf-8",
        )
        created.append(".amamn.yml")

    if with_ci:
        tpl = Path(__file__).resolve().parent.parent.parent / "templates" / "github-pr-gate.yml"
        ci_dir = root / ".github" / "workflows"
        ci_dir.mkdir(parents=True, exist_ok=True)
        ci_target = ci_dir / "amamn-pr-gate.yml"
        if tpl.exists() and not ci_target.exists():
            ci_target.write_text(tpl.read_text(encoding="utf-8"), encoding="utf-8")
            created.append(".github/workflows/amamn-pr-gate.yml")

    return {"project": str(root), "detected_stacks": stacks, "created_files": created}


def run_doctor(check_network: bool = True) -> Dict[str, Any]:
    checks: Dict[str, Any] = {
        "version": __version__,
        "python": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 10),
        "git_available": shutil.which("git") is not None,
        "optional_tree_sitter": False,
    }
    try:
        import importlib.util

        checks["optional_tree_sitter"] = importlib.util.find_spec("tree_sitter") is not None
    except Exception:
        checks["optional_tree_sitter"] = False

    # SQLite history DB check
    try:
        store = HistoryStore()
        checks["sqlite_history_ok"] = True
        checks["sqlite_db_path"] = str(DEFAULT_DB_PATH)
        checks["recorded_scans"] = len(store.list_recent(limit=1000))
    except Exception as exc:
        checks["sqlite_history_ok"] = False
        checks["sqlite_error"] = str(exc)

    # Benchmark self-check
    bench = run_benchmark()
    checks["benchmark_cases"] = bench["total_cases"]
    checks["benchmark_f1"] = bench["f1_score"]
    checks["benchmark_ok"] = bench["f1_score"] == 1.0

    # OSV API connectivity
    if check_network:
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/vulns/GHSA-395f-4hp3-45gv", method="GET")
            with urllib.request.urlopen(req, timeout=5) as resp:
                checks["osv_api_ok"] = 200 <= resp.status < 300
        except (urllib.error.URLError, TimeoutError):
            checks["osv_api_ok"] = False
    else:
        checks["osv_api_ok"] = "skipped"

    checks["overall_healthy"] = bool(
        checks["python_ok"] and checks["sqlite_history_ok"] and checks["benchmark_ok"]
    )
    return checks
