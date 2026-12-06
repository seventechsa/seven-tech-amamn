"""Release Evidence Bundle generator & verifier (SHA-256 tamper-evident manifest)."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def create_release_evidence_bundle(
    summary: Dict[str, Any],
    gate_decision: Dict[str, Any],
    coverage_matrix: List[Dict[str, Any]],
    output_path: str,
    release_version: str = "unversioned",
    sbom: Optional[Dict[str, Any]] = None,
    asvs: Optional[Dict[str, Any]] = None,
    release_approval: Optional[Dict[str, Any]] = None,
    vex_applied: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Assemble a self-contained, SHA-256-sealed Release Evidence Bundle."""
    sections: Dict[str, Any] = {
        "summary": {
            "generated_at": summary.get("generated_at"),
            "project_path": summary.get("project_path"),
            "target_url": summary.get("target_url"),
            "security_score": summary.get("security_score"),
            "findings_count": summary.get("findings_count"),
            "by_severity": summary.get("by_severity"),
            "scan_scope": summary.get("scan_scope", "full"),
            "is_partial": summary.get("is_partial", False),
        },
        "gate_decision": gate_decision,
        "coverage_matrix": coverage_matrix,
        "findings": summary.get("findings", []),
        "sbom": sbom,
        "asvs": asvs,
        "vex_applied": vex_applied or [],
        "release_approval": release_approval,
    }

    manifest = {k: _sha256_json(v) for k, v in sections.items()}
    bundle_digest = _sha256_json(manifest)

    bundle = {
        "bundle_format": "seven-tech-amamn-evidence/1.0",
        "tool_version": __version__,
        "release_version": release_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "decision": gate_decision.get("decision", "PASS"),
        "manifest_sha256": manifest,
        "bundle_sha256": bundle_digest,
        "sections": sections,
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    return bundle


def verify_release_evidence_bundle(bundle_path: str) -> Dict[str, Any]:
    """Verify internal SHA-256 manifest and bundle digest for tamper detection."""
    data = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    sections = data.get("sections") or {}
    recorded_manifest = data.get("manifest_sha256") or {}
    recomputed_manifest = {k: _sha256_json(v) for k, v in sections.items()}

    mismatched = [
        k for k in set(recorded_manifest) | set(recomputed_manifest)
        if recorded_manifest.get(k) != recomputed_manifest.get(k)
    ]
    recomputed_bundle = _sha256_json(recomputed_manifest)
    digest_ok = recomputed_bundle == data.get("bundle_sha256") and not mismatched

    return {
        "valid": digest_ok,
        "release_version": data.get("release_version"),
        "decision": data.get("decision"),
        "mismatched_sections": mismatched,
        "bundle_sha256": recomputed_bundle,
    }
