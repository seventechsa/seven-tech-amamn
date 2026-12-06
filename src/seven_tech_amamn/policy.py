"""Policy-as-Code Release Gate & Built-in Presets."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .context import ScannerResult
from .models import Finding

PRESETS: Dict[str, Dict[str, Any]] = {
    "laravel-release": {
        "name": "laravel-release",
        "description": "Strict pre-release gate for Laravel/PHP production apps",
        "profile": "production",
        "strict": True,
        "strict_sca": True,
        "fail_on": "High",
        "max_critical": 0,
        "max_high": 0,
        "min_score": 85,
        "require_full_coverage": True,
        "forbid_expired_suppressions": True,
        "required_scanners": ["sast", "php_taint", "laravel", "authz", "sca"],
        "require_release_approval": False,
    },
    "agency-report": {
        "name": "agency-report",
        "description": "Client-facing white-label security audit & ASVS report",
        "profile": "production",
        "strict": False,
        "strict_sca": False,
        "fail_on": "Critical",
        "max_critical": 0,
        "min_score": 70,
        "require_full_coverage": False,
        "forbid_expired_suppressions": False,
    },
    "ci-pr": {
        "name": "ci-pr",
        "description": "Fast Pull Request gate blocking Critical/High regressions",
        "profile": "standard",
        "strict": False,
        "strict_sca": True,
        "fail_on": "High",
        "max_critical": 0,
        "max_high": 0,
        "require_full_coverage": False,
        "forbid_expired_suppressions": True,
    },
    "student-learning": {
        "name": "student-learning",
        "description": "Educational mode with non-blocking findings and explanations",
        "profile": "standard",
        "strict": False,
        "strict_sca": False,
        "fail_on": None,
        "require_full_coverage": False,
        "forbid_expired_suppressions": False,
    },
}


def _parse_simple_policy_yaml(text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if v.lower() in ("true", "false"):
            out[k] = v.lower() == "true"
        elif v.isdigit():
            out[k] = int(v)
        elif v.startswith("[") and v.endswith("]"):
            out[k] = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",") if x.strip()]
        else:
            out[k] = v
    return out


def load_policy(
    policy_path: Optional[str] = None,
    preset: Optional[str] = None,
) -> Dict[str, Any]:
    policy: Dict[str, Any] = {
        "name": preset or "default",
        "require_full_coverage": False,
        "forbid_expired_suppressions": False,
    }
    if preset:
        if preset not in PRESETS:
            raise ValueError(f"Unknown preset '{preset}'. Available: {', '.join(sorted(PRESETS))}")
        policy.update(PRESETS[preset])

    if policy_path:
        p = Path(policy_path)
        if not p.exists():
            raise ValueError(f"Policy file not found: {policy_path}")
        raw = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".json":
            loaded = json.loads(raw)
        else:
            loaded = _parse_simple_policy_yaml(raw)
        if isinstance(loaded, dict):
            policy.update(loaded)
    return policy


def evaluate_release_gate(
    findings: List[Finding],
    security_score: int,
    policy: Dict[str, Any],
    telemetry: List[ScannerResult],
    is_partial: bool,
    policy_warnings: Optional[List[Finding]] = None,
    release_approval: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate findings, scanner coverage, and release approvals against Policy-as-Code."""
    reasons: List[str] = []
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1

    if "max_critical" in policy and policy["max_critical"] is not None:
        if counts["Critical"] > int(policy["max_critical"]):
            reasons.append(f"Critical findings ({counts['Critical']}) exceed max_critical ({policy['max_critical']}).")

    if "max_high" in policy and policy["max_high"] is not None:
        if counts["High"] > int(policy["max_high"]):
            reasons.append(f"High findings ({counts['High']}) exceed max_high ({policy['max_high']}).")

    if "max_medium" in policy and policy["max_medium"] is not None:
        if counts["Medium"] > int(policy["max_medium"]):
            reasons.append(f"Medium findings ({counts['Medium']}) exceed max_medium ({policy['max_medium']}).")

    if "min_score" in policy and policy["min_score"] is not None:
        if security_score < int(policy["min_score"]):
            reasons.append(f"Security score ({security_score}) is below min_score ({policy['min_score']}).")

    if policy.get("require_full_coverage") and is_partial:
        reasons.append("Policy requires full coverage, but scan coverage is partial.")

    if policy.get("require_full_coverage") and any(t.status == "error" for t in telemetry):
        reasons.append("One or more scanners failed during execution.")

    required_scanners = list(policy.get("required_scanners") or [])
    if required_scanners:
        telem_map = {t.name: t for t in telemetry}
        for req_name in required_scanners:
            item = telem_map.get(req_name)
            if item is None or item.status != "ok" or item.coverage != "full":
                reasons.append(
                    f"Required scanner '{req_name}' did not complete with full coverage "
                    f"(status={item.status if item else 'missing'}, coverage={item.coverage if item else 'none'})."
                )

    if policy.get("require_release_approval"):
        if not release_approval or str(release_approval.get("decision") or "").upper() != "APPROVED":
            reasons.append("Policy requires human release approval (APPROVED), but none was recorded.")

    if policy.get("forbid_expired_suppressions") and policy_warnings:
        if any(w.check == "expired-suppression" for w in policy_warnings):
            reasons.append("Expired governance suppressions detected.")

    blocked_checks = set(policy.get("blocked_checks") or [])
    if blocked_checks:
        hit_blocked = sorted({f.check for f in findings if f.check in blocked_checks})
        if hit_blocked:
            reasons.append(f"Blocked checks triggered: {', '.join(hit_blocked)}.")

    return {
        "decision": "FAIL" if reasons else "PASS",
        "policy_name": policy.get("name", "default"),
        "reasons": reasons,
        "security_score": security_score,
        "is_partial": is_partial,
        "counts": counts,
        "required_scanners": required_scanners,
        "release_approved": bool(
            release_approval and str(release_approval.get("decision") or "").upper() == "APPROVED"
        ),
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }
