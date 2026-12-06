"""Release Evidence Bundle generator & verifier (SHA-256 tamper-evident manifest + provenance link)."""

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _detect_git_identity(project_path: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not project_path:
        return None, None
    commit = None
    tag = None
    try:
        p1 = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=project_path,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if p1.returncode == 0:
            commit = p1.stdout.strip() or None
        p2 = subprocess.run(
            ["git", "describe", "--tags", "--exact-match"],
            cwd=project_path,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if p2.returncode == 0:
            tag = p2.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return commit, tag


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
    artifact_attestation: Optional[Dict[str, Any]] = None,
    git_commit: Optional[str] = None,
    git_tag: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble a self-contained, SHA-256-sealed Release Evidence Bundle bound to commit/tag & artifact."""
    detected_commit, detected_tag = _detect_git_identity(summary.get("project_path"))
    final_commit = git_commit or detected_commit
    final_tag = git_tag or detected_tag

    sections: Dict[str, Any] = {
        "source_identity": {
            "git_commit": final_commit,
            "git_tag": final_tag,
            "release_version": release_version,
        },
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
        "artifact_attestation": artifact_attestation,
    }

    manifest = {k: _sha256_json(v) for k, v in sections.items()}
    bundle_digest = _sha256_json(manifest)

    bundle = {
        "bundle_format": "seven-tech-amamn-evidence/1.1",
        "tool_version": __version__,
        "release_version": release_version,
        "git_commit": final_commit,
        "git_tag": final_tag,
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
    """Verify internal SHA-256 manifest, bundle digest, and commit-to-artifact provenance match."""
    data = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    sections = data.get("sections") or {}
    recorded_manifest = data.get("manifest_sha256") or {}
    recomputed_manifest = {k: _sha256_json(v) for k, v in sections.items()}

    mismatched = [
        k for k in set(recorded_manifest) | set(recomputed_manifest)
        if recorded_manifest.get(k) != recomputed_manifest.get(k)
    ]
    recomputed_bundle = _sha256_json(recomputed_manifest)

    # Cross-check scanned git_commit against artifact attestation predicate.gitCommit when both exist
    src_commit = (sections.get("source_identity") or {}).get("git_commit") or data.get("git_commit")
    att = sections.get("artifact_attestation") or {}
    att_commit = ((att.get("attestation") or {}).get("predicate") or {}).get("gitCommit")
    provenance_commit_match: Optional[bool] = None
    if src_commit and att_commit:
        provenance_commit_match = src_commit == att_commit

    digest_ok = (
        recomputed_bundle == data.get("bundle_sha256")
        and not mismatched
        and (provenance_commit_match is not False)
    )

    return {
        "valid": digest_ok,
        "release_version": data.get("release_version"),
        "git_commit": src_commit,
        "git_tag": (sections.get("source_identity") or {}).get("git_tag") or data.get("git_tag"),
        "decision": data.get("decision"),
        "provenance_commit_match": provenance_commit_match,
        "mismatched_sections": mismatched,
        "bundle_sha256": recomputed_bundle,
    }
