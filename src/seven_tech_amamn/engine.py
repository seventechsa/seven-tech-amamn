"""Backward-compatible facade for the unified scan coordinator.

New integrations should use ``coordinator.scan(ScanRequest)`` to access
metrics, suppression accounting, and the release-gate decision. The functions
below preserve the public contracts used by earlier integrations and the UI.
"""

from typing import List, Optional, Tuple

from .context import ScannerResult
from .coordinator import ScanRequest, scan
from .models import Finding


def run_audit_with_telemetry(
    target_url: Optional[str] = None,
    project_path: Optional[str] = None,
    offline: bool = False,
    skip_git: bool = False,
    profile: str = "standard",
    strict_sca: bool = False,
) -> Tuple[List[Finding], List[ScannerResult]]:
    """Return legacy values via the canonical coordinator."""
    result = scan(
        ScanRequest(
            target_url=target_url,
            project_path=project_path,
            offline=offline,
            skip_git=skip_git,
            profile=profile,
            strict_sca=strict_sca,
        )
    )
    return result.findings, result.telemetry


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
