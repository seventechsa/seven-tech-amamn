"""Lightweight STRIDE Threat Model generator bound to live scan findings."""

from pathlib import Path
from typing import Any, Dict, List

from .models import Finding
from .onboarding import detect_stacks

STRIDE_MAP = {
    "Spoofing": ("CWE-287", "CWE-347", "CWE-798", "CWE-295", "CWE-352", "CWE-614"),
    "Tampering": ("CWE-89", "CWE-78", "CWE-79", "CWE-94", "CWE-95", "CWE-502", "CWE-915", "CWE-434", "CWE-829", "CWE-506"),
    "Repudiation": ("CWE-778", "CWE-703"),
    "Information Disclosure": ("CWE-200", "CWE-311", "CWE-319", "CWE-327", "CWE-328", "CWE-530", "CWE-538", "CWE-548", "CWE-22"),
    "Denial of Service": ("CWE-770", "CWE-400", "CWE-1333"),
    "Elevation of Privilege": ("CWE-250", "CWE-284", "CWE-862", "CWE-863", "CWE-489", "CWE-942"),
}


def _classify_stride(cwe: str) -> str:
    for category, cwes in STRIDE_MAP.items():
        if cwe in cwes:
            return category
    return "Tampering"


def generate_threat_model(project_path: str, findings: List[Finding]) -> Dict[str, Any]:
    """Derive project assets, trust boundaries, data flows, and STRIDE risk map from code & findings."""
    root = Path(project_path).resolve()
    stacks = detect_stacks(str(root))

    assets: List[str] = ["Application Source Code & Build Pipeline"]
    trust_boundaries: List[str] = ["Internet / External Client -> Application Edge"]
    data_flows: List[str] = ["External HTTP Request -> Application Router -> Business Logic"]

    if (root / "composer.lock").exists() or (root / "package-lock.json").exists() or (root / "go.mod").exists():
        assets.append("Third-Party Dependencies & Lockfiles")
        trust_boundaries.append("Public Package Registry -> CI/CD Build Environment")
    if (root / "Dockerfile").exists() or (root / "docker-compose.yml").exists():
        assets.append("Container Runtime & Deployment Configuration")
        trust_boundaries.append("Container Boundary -> Host OS / Internal Network")
    if (root / "firestore.rules").exists() or any(root.glob("**/migrations/*.sql")):
        assets.append("Persistent Database / Cloud Data Store")
        data_flows.append("Authenticated Session -> Database / RLS / Security Rules")
    if (root / ".env").exists() or (root / ".env.production").exists():
        assets.append("Runtime Secrets & Environment Credentials")

    stride_buckets: Dict[str, List[Dict[str, Any]]] = {k: [] for k in STRIDE_MAP}
    for f in findings:
        cat = _classify_stride(f.cwe)
        stride_buckets[cat].append(
            {
                "fingerprint": f.fingerprint,
                "check": f.check,
                "severity": f.severity,
                "cwe": f.cwe,
                "location": f.location,
                "line": f.line,
            }
        )

    return {
        "project": root.name,
        "detected_stacks": stacks,
        "assets": assets,
        "trust_boundaries": trust_boundaries,
        "data_flows": data_flows,
        "stride_summary": {k: len(v) for k, v in stride_buckets.items()},
        "stride_findings": stride_buckets,
    }
