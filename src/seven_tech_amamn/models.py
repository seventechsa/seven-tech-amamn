from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional


@dataclass
class Finding:
    module: str  # http | sast | sca | hygiene
    check: str
    severity: str  # Critical | High | Medium | Low | Info
    cwe: str
    owasp: str
    message: str
    recommendation: str
    location: Optional[str] = None
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
