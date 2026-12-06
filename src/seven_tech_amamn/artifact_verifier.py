"""Artifact Integrity Verifier & Local SLSA-style Provenance Attestation."""

import hashlib
import hmac
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_git_commit(cwd: Optional[str] = None) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def create_artifact_attestation(
    artifact_paths: List[str],
    output_path: str,
    release_version: str = "unversioned",
    builder: str = "seven-tech-amamn",
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a provenance attestation manifest with SHA-256 digests and optional HMAC signature."""
    subjects: List[Dict[str, Any]] = []
    for raw in artifact_paths:
        p = Path(raw).resolve()
        if not p.exists() or not p.is_file() or p.is_symlink():
            raise ValueError(f"Artifact not found or invalid regular file: {raw}")
        subjects.append(
            {
                "name": p.name,
                "path": str(p),
                "size_bytes": p.stat().st_size,
                "digest": {"sha256": _sha256_file(p)},
            }
        )

    payload: Dict[str, Any] = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": subjects,
        "predicate": {
            "releaseVersion": release_version,
            "builder": {"id": builder, "toolVersion": __version__},
            "gitCommit": _detect_git_commit(),
            "builtAt": datetime.now(timezone.utc).isoformat(),
        },
    }

    key = signing_key or os.environ.get("AMAMN_ATTEST_KEY")
    signature: Optional[Dict[str, str]] = None
    if key:
        sig_hex = hmac.new(key.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()
        signature = {"algorithm": "HMAC-SHA256", "value": sig_hex}

    doc = {
        "attestation": payload,
        "payload_sha256": hashlib.sha256(_canonical_bytes(payload)).hexdigest(),
        "signature": signature,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return doc


def verify_artifact_attestation(
    attestation_path: str,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify artifact SHA-256 digests, payload digest, and optional HMAC-SHA256 signature."""
    doc = json.loads(Path(attestation_path).read_text(encoding="utf-8"))
    payload = doc.get("attestation") or {}
    recomputed_payload_hash = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    payload_ok = recomputed_payload_hash == doc.get("payload_sha256")

    sig_info = doc.get("signature")
    key = signing_key or os.environ.get("AMAMN_ATTEST_KEY")
    signature_ok: Optional[bool] = None
    if sig_info and sig_info.get("algorithm") == "HMAC-SHA256":
        if key:
            expected = hmac.new(key.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()
            signature_ok = hmac.compare_digest(expected, str(sig_info.get("value") or ""))
        else:
            signature_ok = False

    mismatches: List[Dict[str, Any]] = []
    verified_count = 0
    for subj in payload.get("subject") or []:
        p = Path(subj["path"])
        expected_sha = (subj.get("digest") or {}).get("sha256")
        if not p.exists() or not p.is_file() or p.is_symlink():
            mismatches.append({"name": subj.get("name"), "reason": "missing_or_symlink"})
            continue
        actual_sha = _sha256_file(p)
        if actual_sha != expected_sha:
            mismatches.append(
                {
                    "name": subj.get("name"),
                    "reason": "sha256_mismatch",
                    "expected": expected_sha,
                    "actual": actual_sha,
                }
            )
        else:
            verified_count += 1

    valid = payload_ok and not mismatches and (signature_ok is not False)
    return {
        "valid": valid,
        "payload_ok": payload_ok,
        "signature_ok": signature_ok,
        "verified_artifacts": verified_count,
        "mismatches": mismatches,
        "release_version": (payload.get("predicate") or {}).get("releaseVersion"),
    }
