from typing import List, Optional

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
from .scanners.sast_scanner import scan_source_directory
from .scanners.sca_scanner import scan_dependencies


def run_all_scanners(
    target_url: Optional[str] = None,
    project_path: Optional[str] = None,
    offline: bool = False,
    skip_git: bool = False,
    profile: str = "standard",
    strict_sca: bool = False,
) -> List[Finding]:
    findings: List[Finding] = []
    if target_url:
        try:
            findings.extend(audit_http_headers(target_url))
        except Exception as exc:
            if not project_path:
                raise
            # Partial results: do not abort source-code scan when optional URL fails
            findings.append(
                Finding(
                    module="http",
                    check="http-target-unreachable",
                    severity="Medium",
                    cwe="CWE-703",
                    owasp="A05:2021-Security Misconfiguration",
                    message=f"تعذر إتمام فحص الرابط ({target_url}) — تم استكمال فحص الكود المصدري: {exc}",
                    recommendation="تحقق من صحة الرابط وإمكانية الوصول إليه ثم أعد فحص ترويسات HTTP.",
                    location=target_url,
                )
            )
    if project_path:
        findings.extend(scan_source_directory(project_path))
        findings.extend(scan_php_taint_directory(project_path))
        findings.extend(scan_cross_file_php_taint(project_path))
        findings.extend(audit_laravel_project(project_path))
        findings.extend(audit_multi_frameworks(project_path))
        findings.extend(audit_authorization(project_path))
        findings.extend(audit_frontend_templates(project_path))
        findings.extend(scan_dependencies(project_path, offline=offline, strict_sca=strict_sca))
        findings.extend(check_project_hygiene(project_path))
        findings.extend(audit_infra_configs(project_path))
        findings.extend(audit_openapi_specs(project_path))
        findings.extend(scan_with_custom_rules(project_path))
        if profile == "production":
            findings.extend(audit_production_readiness(project_path))
        if not skip_git:
            findings.extend(scan_git_history(project_path))
    return findings
