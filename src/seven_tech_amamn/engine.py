import time
from typing import Callable, List, Optional, Tuple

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


def _run_isolated(name: str, fn: Callable[[], List[Finding]]) -> ScannerResult:
    t0 = time.perf_counter()
    try:
        items = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        return ScannerResult(name=name, status="ok", duration_ms=dt, findings_count=len(items), findings=items)
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        return ScannerResult(name=name, status="error", duration_ms=dt, findings_count=0, error=str(exc))


def _scan_sast_with_context(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    for entry in ctx.files_with_extensions(SCAN_EXTENSIONS):
        content = ctx.read_text(entry)
        if content is not None:
            findings.extend(scan_source_content(content, entry.rel_path))
    return findings


def run_audit_with_telemetry(
    target_url: Optional[str] = None,
    project_path: Optional[str] = None,
    offline: bool = False,
    skip_git: bool = False,
    profile: str = "standard",
    strict_sca: bool = False,
) -> Tuple[List[Finding], List[ScannerResult]]:
    """Fault-isolated scanner orchestrator returning (all_findings, per_scanner_telemetry)."""
    results: List[ScannerResult] = []
    all_findings: List[Finding] = []

    if target_url:
        res = _run_isolated("http", lambda: audit_http_headers(target_url))
        if res.status == "error":
            if not project_path:
                raise RuntimeError(res.error or "HTTP audit failed")
            res.findings.append(
                Finding(
                    module="http",
                    check="http-target-unreachable",
                    severity="Medium",
                    cwe="CWE-703",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"تعذر إتمام فحص الرابط ({target_url}) — تم استكمال فحص الكود المصدري: {res.error}",
                    recommendation="تحقق من صحة الرابط وإمكانية الوصول إليه ثم أعد فحص ترويسات HTTP.",
                    location=target_url,
                )
            )
            res.findings_count = len(res.findings)
        results.append(res)
        all_findings.extend(res.findings)

    if project_path:
        ctx = ScanContext(project_path)
        plan: List[Tuple[str, Callable[[], List[Finding]]]] = [
            ("sast", lambda: _scan_sast_with_context(ctx)),
            ("php_taint", lambda: scan_php_taint_directory(project_path)),
            ("cross_file_taint", lambda: scan_cross_file_php_taint(project_path)),
            ("laravel", lambda: audit_laravel_project(project_path)),
            ("frameworks", lambda: audit_multi_frameworks(project_path)),
            ("authz", lambda: audit_authorization(project_path)),
            ("frontend", lambda: audit_frontend_templates(project_path)),
            ("sca", lambda: scan_dependencies(project_path, offline=offline, strict_sca=strict_sca)),
            ("hygiene", lambda: check_project_hygiene(project_path)),
            ("infra", lambda: audit_infra_configs(project_path)),
            ("openapi", lambda: audit_openapi_specs(project_path)),
            ("custom", lambda: scan_with_custom_rules(project_path)),
        ]
        if profile == "production":
            plan.append(("prod", lambda: audit_production_readiness(project_path)))
        if not skip_git:
            plan.append(("git", lambda: scan_git_history(project_path)))

        for name, fn in plan:
            res = _run_isolated(name, fn)
            results.append(res)
            all_findings.extend(res.findings)

    return all_findings, results


def run_all_scanners(
    target_url: Optional[str] = None,
    project_path: Optional[str] = None,
    offline: bool = False,
    skip_git: bool = False,
    profile: str = "standard",
    strict_sca: bool = False,
) -> List[Finding]:
    findings, _ = run_audit_with_telemetry(
        target_url=target_url,
        project_path=project_path,
        offline=offline,
        skip_git=skip_git,
        profile=profile,
        strict_sca=strict_sca,
    )
    return findings
