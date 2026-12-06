import hashlib
import json
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .models import Finding
from .scanners.sca_scanner import OSV_BATCH_URL, collect_dependencies

ECOSYSTEM_PURL_TYPE = {
    "Packagist": "composer",
    "npm": "npm",
    "PyPI": "pypi",
    "Go": "golang",
}


def _manifest_sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def generate_cyclonedx_sbom(project_path: str) -> Dict[str, Any]:
    """Generates a CycloneDX 1.5 JSON Software Bill of Materials (SBOM)."""
    root = Path(project_path).resolve()
    deps = collect_dependencies(str(root))

    manifest_hashes: Dict[str, str] = {}
    components: List[Dict[str, Any]] = []
    for eco, name, version, source_file in deps:
        purl_type = ECOSYSTEM_PURL_TYPE.get(eco, eco.lower())
        purl = f"pkg:{purl_type}/{name}@{version}"
        if source_file not in manifest_hashes:
            manifest_hashes[source_file] = _manifest_sha256(root / source_file)
        comp: Dict[str, Any] = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "properties": [
                {"name": "amamn:ecosystem", "value": eco},
                {"name": "amamn:source_manifest", "value": source_file},
            ],
        }
        if manifest_hashes[source_file]:
            comp["hashes"] = [{"alg": "SHA-256", "content": manifest_hashes[source_file]}]
        components.append(comp)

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


def diff_sboms(old_sbom_path: str, new_sbom_path: str) -> Dict[str, Any]:
    """Compares two CycloneDX SBOM JSON files and returns added, removed, and changed libraries."""
    old_doc = json.loads(Path(old_sbom_path).read_text(encoding="utf-8"))
    new_doc = json.loads(Path(new_sbom_path).read_text(encoding="utf-8"))

    old_map = {
        str(c.get("name")): str(c.get("version") or "")
        for c in (old_doc.get("components") or [])
        if c.get("name")
    }
    new_map = {
        str(c.get("name")): str(c.get("version") or "")
        for c in (new_doc.get("components") or [])
        if c.get("name")
    }

    added = [{"name": k, "version": new_map[k]} for k in sorted(set(new_map) - set(old_map))]
    removed = [{"name": k, "version": old_map[k]} for k in sorted(set(old_map) - set(new_map))]
    changed = [
        {"name": k, "from": old_map[k], "to": new_map[k]}
        for k in sorted(set(old_map) & set(new_map))
        if old_map[k] != new_map[k]
    ]
    return {
        "old_total": len(old_map),
        "new_total": len(new_map),
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


PURL_TO_ECOSYSTEM = {
    "composer": "Packagist",
    "npm": "npm",
    "pypi": "PyPI",
}


def audit_sbom_file(sbom_path: str, offline: bool = False, timeout: int = 10) -> List[Finding]:
    """Audits a previously exported CycloneDX SBOM against OSV.dev to detect newly disclosed CVEs."""
    doc = json.loads(Path(sbom_path).read_text(encoding="utf-8"))
    components = doc.get("components") or []
    queries = []
    meta_list = []

    for comp in components:
        name = comp.get("name")
        version = comp.get("version")
        if not name or not version:
            continue
        eco = None
        for prop in comp.get("properties") or []:
            if prop.get("name") == "amamn:ecosystem":
                eco = prop.get("value")
                break
        if not eco:
            purl = str(comp.get("purl") or "")
            if purl.startswith("pkg:"):
                ptype = purl.split(":", 1)[1].split("/", 1)[0].lower()
                eco = PURL_TO_ECOSYSTEM.get(ptype)
        if eco:
            queries.append({"package": {"ecosystem": eco, "name": name}, "version": version})
            meta_list.append((eco, name, version))

    if not queries or offline:
        return []

    findings: List[Finding] = []
    for idx in range(0, len(queries), 100):
        chunk_q = queries[idx : idx + 100]
        chunk_m = meta_list[idx : idx + 100]
        req = urllib.request.Request(
            OSV_BATCH_URL,
            data=json.dumps({"queries": chunk_q}).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": f"SevenTechAmamn/{__version__}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as err:
            findings.append(
                Finding(
                    module="sca",
                    check="sca-osv-unavailable",
                    severity="High",
                    cwe="CWE-1104",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    message=f"تعذر فحص ملف SBOM عبر OSV.dev: {err}",
                    recommendation="تأكد من اتصال الإنترنت وأعد تشغيل sbom-audit.",
                    location=sbom_path,
                )
            )
            return findings

        for (eco, name, ver), res in zip(chunk_m, body.get("results") or []):
            vulns = res.get("vulns") or []
            if vulns:
                ids = ", ".join(v.get("id", "UNKNOWN") for v in vulns[:5])
                findings.append(
                    Finding(
                        module="sca",
                        check=f"vulnerable-dependency:{name}",
                        severity="High",
                        cwe="CWE-1104",
                        owasp="A06:2021-Vulnerable and Outdated Components",
                        message=f"ثغرة جديدة مرصودة في SBOM للمكتبة {name} ({eco} {ver}): {ids}",
                        recommendation=f"قم بترقية {name} وإعادة بناء الإصدار وتحديث SBOM.",
                        location=sbom_path,
                    )
                )
    return findings
