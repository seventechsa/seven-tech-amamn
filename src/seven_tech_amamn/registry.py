"""Formal Scanner Registry & Coverage Matrix builder."""

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

from .context import ScannerResult


@dataclass(frozen=True)
class ScannerSpec:
    id: str
    category: str
    description: str
    supports_delta: bool = False
    uses_context: bool = True
    default_timeout_s: float = 30.0


class ScannerRegistry:
    """Central metadata registry for all built-in and custom defensive scanners."""

    def __init__(self) -> None:
        self._specs: Dict[str, ScannerSpec] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        defaults = [
            ScannerSpec("http", "network", "Passive HTTP/TLS/CSP/CORS/security.txt auditor", False, False, 15.0),
            ScannerSpec("sast", "code", "Python AST + PHP/JS lexer + entropy secret scanner", True, True, 30.0),
            ScannerSpec("php_taint", "taint", "Intra-procedural PHP taint analyzer", False, True, 30.0),
            ScannerSpec("cross_file_taint", "taint", "Inter-procedural PHP Controller->Service taint analyzer", False, True, 30.0),
            ScannerSpec("laravel", "framework", "Laravel security configuration & upload auditor", False, True, 20.0),
            ScannerSpec("frameworks", "framework", "Next.js, Express, Django & WordPress auditor", False, True, 20.0),
            ScannerSpec("authz", "authz", "Authorization & IDOR control auditor", False, True, 20.0),
            ScannerSpec("frontend", "frontend", "Blade CSRF & external script SRI auditor", False, True, 20.0),
            ScannerSpec("sca", "supply_chain", "OSV.dev multi-ecosystem dependency auditor", False, False, 30.0),
            ScannerSpec("hygiene", "hygiene", "Project hygiene & sensitive file exposure checker", False, False, 15.0),
            ScannerSpec("infra", "iac", "Apache, Docker, Compose, K8s, Terraform & GHA auditor", False, True, 25.0),
            ScannerSpec("cloud_supply", "cloud_supply", "Firebase, Postgres RLS, Nginx, GHA SHA pinning & licenses", False, True, 25.0),
            ScannerSpec("api_mobile_go", "api_mobile_go", "GraphQL, JWT, Go SAST, React/Vue/Angular & AndroidManifest", False, True, 25.0),
            ScannerSpec("openapi", "api", "OpenAPI v2/v3 specification security auditor", False, False, 15.0),
            ScannerSpec("custom", "policy", "Team custom policy rules (.amamn.yml/.json)", False, True, 20.0),
            ScannerSpec("prod", "production", "Production readiness auditor", False, False, 15.0),
            ScannerSpec("git", "secrets", "Git history secret leak guardian", False, False, 30.0),
        ]
        for spec in defaults:
            self.register(spec)

    def register(self, spec: ScannerSpec) -> None:
        self._specs[spec.id] = spec

    def get(self, scanner_id: str) -> Optional[ScannerSpec]:
        return self._specs.get(scanner_id)

    def list_specs(self) -> List[Dict[str, Any]]:
        return [asdict(s) for s in self._specs.values()]

    def build_coverage_matrix(self, telemetry: List[ScannerResult]) -> List[Dict[str, Any]]:
        matrix: List[Dict[str, Any]] = []
        for item in telemetry:
            spec = self._specs.get(item.name)
            matrix.append(
                {
                    "scanner": item.name,
                    "category": spec.category if spec else "custom",
                    "uses_context": spec.uses_context if spec else False,
                    "supports_delta": spec.supports_delta if spec else False,
                    "status": item.status,
                    "coverage": item.coverage,
                    "findings_count": item.findings_count,
                    "duration_ms": round(item.duration_ms, 2),
                    "reason": item.reason or item.error,
                }
            )
        return matrix


DEFAULT_REGISTRY = ScannerRegistry()
