"""Versioned, integrity-verified Rule Pack Manager."""

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .scanners.custom_rules import _is_safe_regex


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def export_rule_pack(
    name: str,
    version: str,
    rules: List[Dict[str, Any]],
    output_path: str,
    description: str = "",
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a versioned, SHA-256-sealed (and optionally HMAC-signed) rule pack."""
    for rule in rules:
        pat = rule.get("pattern")
        if not isinstance(pat, str) or not _is_safe_regex(pat):
            raise ValueError(f"Unsafe or invalid regex in rule '{rule.get('id', 'unknown')}'.")

    payload = {
        "pack_format": "seven-tech-amamn-rulepack/1.0",
        "name": name,
        "version": version,
        "description": description,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rules": rules,
    }
    digest = hashlib.sha256(_canonical_bytes(payload)).hexdigest()

    key = signing_key or os.environ.get("AMAMN_RULEPACK_KEY")
    signature = None
    if key:
        sig_hex = hmac.new(key.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()
        signature = {"algorithm": "HMAC-SHA256", "value": sig_hex}

    doc = {"pack": payload, "sha256": digest, "signature": signature}
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return doc


def verify_rule_pack(pack_path: str, signing_key: Optional[str] = None) -> Dict[str, Any]:
    """Verify SHA-256 digest, optional HMAC signature, and ReDoS safety of all rules."""
    doc = json.loads(Path(pack_path).read_text(encoding="utf-8"))
    payload = doc.get("pack") or {}
    recomputed = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    digest_ok = recomputed == doc.get("sha256")

    sig_info = doc.get("signature")
    key = signing_key or os.environ.get("AMAMN_RULEPACK_KEY")
    signature_ok: Optional[bool] = None
    if sig_info and sig_info.get("algorithm") == "HMAC-SHA256":
        if key:
            expected = hmac.new(key.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()
            signature_ok = hmac.compare_digest(expected, str(sig_info.get("value") or ""))
        else:
            signature_ok = False

    unsafe_rules: List[str] = []
    for r in payload.get("rules") or []:
        pat = r.get("pattern")
        if not isinstance(pat, str) or not _is_safe_regex(pat):
            unsafe_rules.append(str(r.get("id", "unknown")))

    valid = digest_ok and not unsafe_rules and (signature_ok is not False)
    return {
        "valid": valid,
        "name": payload.get("name"),
        "version": payload.get("version"),
        "rules_count": len(payload.get("rules") or []),
        "digest_ok": digest_ok,
        "signature_ok": signature_ok,
        "unsafe_rules": unsafe_rules,
    }


def install_rule_pack(
    pack_path: str, project_path: str, signing_key: Optional[str] = None
) -> Dict[str, Any]:
    """Verify a rule pack and merge its rules into .amamn.json in project_path."""
    ver = verify_rule_pack(pack_path, signing_key=signing_key)
    if not ver["valid"]:
        raise ValueError(f"Rule pack verification failed: {ver}")

    doc = json.loads(Path(pack_path).read_text(encoding="utf-8"))
    new_rules = (doc.get("pack") or {}).get("rules") or []

    cfg_path = Path(project_path).resolve() / ".amamn.json"
    existing_rules: List[Dict[str, Any]] = []
    if cfg_path.exists():
        loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        existing_rules = loaded.get("rules") if isinstance(loaded, dict) else loaded

    by_id = {str(r.get("id")): r for r in existing_rules if isinstance(r, dict)}
    for r in new_rules:
        by_id[str(r.get("id"))] = r

    merged = list(by_id.values())
    cfg_path.write_text(json.dumps({"rules": merged}, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"installed_pack": ver["name"], "version": ver["version"], "total_rules": len(merged), "config": str(cfg_path)}
