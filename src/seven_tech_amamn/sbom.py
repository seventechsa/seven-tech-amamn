import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .scanners.sca_scanner import collect_dependencies

ECOSYSTEM_PURL_TYPE = {
    "Packagist": "composer",
    "npm": "npm",
    "PyPI": "pypi",
}


def generate_cyclonedx_sbom(project_path: str) -> Dict[str, Any]:
    """Generates a CycloneDX 1.5 JSON Software Bill of Materials (SBOM)."""
    root = Path(project_path).resolve()
    deps = collect_dependencies(str(root))

    components: List[Dict[str, Any]] = []
    for eco, name, version, source_file in deps:
        purl_type = ECOSYSTEM_PURL_TYPE.get(eco, eco.lower())
        purl = f"pkg:{purl_type}/{name}@{version}"
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": purl,
                "properties": [
                    {"name": "amamn:ecosystem", "value": eco},
                    {"name": "amamn:source_manifest", "value": source_file},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "Seven Tech",
                    "name": "seven-tech-amamn",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": root.name,
            },
        },
        "components": components,
    }


def export_sbom(project_path: str, output_path: str) -> Dict[str, Any]:
    sbom = generate_cyclonedx_sbom(project_path)
    Path(output_path).write_text(json.dumps(sbom, ensure_ascii=False, indent=2), encoding="utf-8")
    return sbom
