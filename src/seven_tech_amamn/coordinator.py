import hashlib
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from . import __version__
from .context import ScanContext, ScannerResult
from .models import Finding
from .scanners.authz_auditor import audit_authorization
from .scanners.cross_file_taint import scan_cross_file_php_taint
from .scanners.custom_rules import scan_with_custom_rules
from .scanners.frameworks_auditor import audit_multi_frameworks
from .scanners.frontend_auditor import audit_frontend_templates
from .scanners.git_scanner import scan_git_history
from .scanners.http_auditor import audit_http_headers
from .scanners.hygiene_checker import check_project_hygiene
from .scanners.infra_auditor import audit_infra_configs
from .scanners.laravel_auditor import audit_laravel_project
from .scanners.openapi_auditor import audit_openapi_specs
from .scanners.php_taint import scan_php_taint_directory
from .scanners.production_auditor import audit_production_readiness
from .scanners.sast_scanner import SCAN_EXTENSIONS, scan_source_content
from .scanners.sca_scanner import scan_dependencies
from .suppressions import apply_suppressions

FULL_SCAN_TRIGGER_FILES = {
    "composer.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "openapi.json",
    "swagger.json",
    ".amamn.yml",
    ".amamn.yaml",
    ".amamn.json",
}

SEV_SORT = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


@dataclass
class ScanRequest:
    project_path: Optional[str] = None
    target_url: Optional[str] = None
    profile: str = "standard"
    offline: bool = False
    skip_git: bool = False
    strict_sca: bool = False
    strict: bool = False
    changed_ref: Optional[str] = None
    jobs: int = 4
    use_cache: bool = True
    cache_dir: Optional[str] = None
    suppressions_path: Optional[str] = None


@dataclass
class ScanResult:
    findings: List[Finding]
    telemetry: List[ScannerResult]
    metrics: Dict[str, Any]
    suppressed_count: int = 0
    strict_failed: bool = False


def _get_sast_cache_path(cache_dir: Optional[str] = None) -> Path:
    if cache_dir:
        base = Path(cache_dir)
    else:
        xdg = os.environ.get("XDG_CACHE_HOME")
        base = (Path(xdg) if xdg else (Path.home() / ".cache")) / "seven-tech-amamn"
    return base / "sast_file_cache.json"


def _load_sast_cache(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_sast_cache_atomic(path: Path, data: Dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".sast_cache_", suffix=".tmp", dir=str(path.parent))
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    except OSError:
        pass


def plan_changed_files(project_path: str, ref: str) -> Tuple[Optional[Set[str]], str]:
    """
    Returns (changed_rel_paths_or_None_for_full, reason).
    Falls back to full scan if Git fails or if any lockfile/policy/Dockerfile/OpenAPI changed.
    """
    root = Path(project_path).resolve()
    if not (root / ".git").exists():
        return None, "no-git-repo"

    proc = subprocess.run(
        ["git", "diff", "--name-only", "-z", f"{ref}...HEAD"],
        cwd=str(root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None, "git-diff-failed"

    changed = {
        p.decode("utf-8", errors="surrogateescape")
        for p in proc.stdout.split(b"\x00")
        if p
    }
    if any(Path(rel).name in FULL_SCAN_TRIGGER_FILES for rel in changed):
        return None, "trigger-file-changed"
    return changed, "incremental"


def _deterministic_sort(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEV_SORT.get(f.severity, 9),
            f.module,
            f.check,
            f.location or "",
            f.line or 0,
            f.message,
        ),
    )


def _run_isolated(name: str, fn: Callable[[], List[Finding]]) -> ScannerResult:
    t0 = time.perf_counter()
    try:
        items = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        return ScannerResult(name=name, status="ok", duration_ms=dt, findings_count=len(items), findings=items)
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        return ScannerResult(name=name, status="error", duration_ms=dt, findings_count=0, error=str(exc))


def scan(request: ScanRequest) -> ScanResult:
    """Unified public scan facade with ProjectSnapshot, incremental planning, per-file caching & bounded parallelism."""
    total_t0 = time.perf_counter()
    strict_sca = request.strict_sca or request.strict
    telemetry: List[ScannerResult] = []
    all_findings: List[Finding] = []
    metrics: Dict[str, Any] = {
        "mode": "full",
        "files_indexed": 0,
        "files_scanned": 0,
        "cache_hits": 0,
        "cache_misses": 0,
        "total_duration_ms": 0.0,
    }

    # 1. Optional HTTP passive audit
    if request.target_url:
        res = _run_isolated("http", lambda: audit_http_headers(request.target_url))
        if res.status == "error":
            if not request.project_path:
                raise RuntimeError(res.error or "HTTP audit failed")
            res.findings.append(
                Finding(
                    module="http",
                    check="http-target-unreachable",
                    severity="Medium",
                    cwe="CWE-703",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"تعذر إتمام فحص الرابط ({request.target_url}) — تم استكمال فحص الكود المصدري: {res.error}",
                    recommendation="تحقق من صحة الرابط وإمكانية الوصول إليه ثم أعد فحص ترويسات HTTP.",
                    location=request.target_url,
                )
            )
            res.findings_count = len(res.findings)
        telemetry.append(res)
        all_findings.extend(res.findings)

    # 2. ProjectSnapshot + Incremental Plan + Cached SAST + Bounded Parallel Modules
    if request.project_path:
        ctx = ScanContext(request.project_path)
        metrics["files_indexed"] = len(ctx.files)

        changed_set: Optional[Set[str]] = None
        if request.changed_ref:
            changed_set, mode_reason = plan_changed_files(request.project_path, request.changed_ref)
            metrics["mode"] = mode_reason

        def _run_cached_sast() -> List[Finding]:
            cache_path = _get_sast_cache_path(request.cache_dir)
            cache = _load_sast_cache(cache_path) if request.use_cache else {}
            sast_findings: List[Finding] = []
            cache_dirty = False

            for entry in ctx.files_with_extensions(SCAN_EXTENSIONS):
                if changed_set is not None and entry.rel_path not in changed_set:
                    continue
                content = ctx.read_text(entry)
                if content is None:
                    continue
                metrics["files_scanned"] += 1
                digest = hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest()[:24]
                ckey = f"{__version__}:{entry.rel_path}:{digest}"

                if request.use_cache and ckey in cache:
                    metrics["cache_hits"] += 1
                    for raw_f in cache[ckey]:
                        sast_findings.append(Finding(**raw_f))
                else:
                    metrics["cache_misses"] += 1
                    hits = scan_source_content(content, entry.rel_path)
                    sast_findings.extend(hits)
                    if request.use_cache:
                        cache[ckey] = [asdict(h) for h in hits]
                        cache_dirty = True

            if request.use_cache and cache_dirty:
                _save_sast_cache_atomic(cache_path, cache)
            return sast_findings

        plan: List[Tuple[str, Callable[[], List[Finding]]]] = [
            ("sast", _run_cached_sast),
            ("php_taint", lambda: scan_php_taint_directory(request.project_path or "")),
            ("cross_file_taint", lambda: scan_cross_file_php_taint(request.project_path or "")),
            ("laravel", lambda: audit_laravel_project(request.project_path or "")),
            ("frameworks", lambda: audit_multi_frameworks(request.project_path or "")),
            ("authz", lambda: audit_authorization(request.project_path or "")),
            ("frontend", lambda: audit_frontend_templates(request.project_path or "")),
            ("sca", lambda: scan_dependencies(request.project_path or "", offline=request.offline, strict_sca=strict_sca)),
            ("hygiene", lambda: check_project_hygiene(request.project_path or "")),
            ("infra", lambda: audit_infra_configs(request.project_path or "")),
            ("openapi", lambda: audit_openapi_specs(request.project_path or "")),
            ("custom", lambda: scan_with_custom_rules(request.project_path or "")),
        ]
        if request.profile == "production":
            plan.append(("prod", lambda: audit_production_readiness(request.project_path or "")))
        if not request.skip_git:
            plan.append(("git", lambda: scan_git_history(request.project_path or "")))

        workers = max(1, min(8, request.jobs))
        if workers == 1:
            for name, fn in plan:
                res = _run_isolated(name, fn)
                telemetry.append(res)
                all_findings.extend(res.findings)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [(name, pool.submit(_run_isolated, name, fn)) for name, fn in plan]
                for _name, fut in futures:
                    res = fut.result()
                    telemetry.append(res)
                    all_findings.extend(res.findings)

    # 3. Governed Suppressions
    suppressed_count = 0
    policy_warnings: List[Finding] = []
    if request.suppressions_path:
        all_findings, suppressed_count, policy_warnings = apply_suppressions(
            all_findings, request.suppressions_path
        )
        all_findings.extend(policy_warnings)

    all_findings = _deterministic_sort(all_findings)
    metrics["total_duration_ms"] = round((time.perf_counter() - total_t0) * 1000.0, 2)

    strict_failed = False
    if request.strict:
        has_scanner_err = any(t.status == "error" for t in telemetry)
        has_expired_sup = any(w.check == "expired-suppression" for w in policy_warnings)
        strict_failed = has_scanner_err or has_expired_sup

    return ScanResult(
        findings=all_findings,
        telemetry=telemetry,
        metrics=metrics,
        suppressed_count=suppressed_count,
        strict_failed=strict_failed,
    )
