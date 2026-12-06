import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


def compute_finding_fingerprint(
    module: str,
    check: str,
    location: Optional[str],
    line: Optional[int],
    cwe: str,
) -> str:
    """Deterministic, stable fingerprint for triage, baseline, and dedup."""
    raw = f"{module}|{check}|{location or ''}|{line or 0}|{cwe}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


@dataclass
class Finding:
    module: str  # http | sast | sca | hygiene | cloud | supply_chain | api | mobile | ...
    check: str
    severity: str  # Critical | High | Medium | Low | Info
    cwe: str
    owasp: str
    message: str
    recommendation: str
    location: Optional[str] = None
    line: Optional[int] = None
    confidence: str = "high"  # high | medium | low
    evidence: Optional[str] = None
    related_locations: List[Dict[str, Any]] = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = compute_finding_fingerprint(
                self.module, self.check, self.location, self.line, self.cwe
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
