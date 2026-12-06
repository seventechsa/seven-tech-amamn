import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover (Python 3.10 fallback)
    tomllib = None  # type: ignore[assignment]

from ..models import Finding

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
CACHE_TTL_SECONDS = 24 * 3600
MAX_DETAIL_FETCHES = 40

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
PIN_SPEC_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.\-+]+)")


def get_default_cache_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".cache")
    return base / "seven-tech-amamn" / "osv_cache.json"


def _parse_composer_lock(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    packages: List[Tuple[str, str, str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return packages

    for section in ("packages", "packages-dev"):
        for pkg in data.get(section, []):
            name = pkg.get("name")
            version = (pkg.get("version") or "").lstrip("v")
            if name and version and not version.startswith("dev-"):
                packages.append(("Packagist", name, version, rel_label))
    return packages


def _parse_package_lock(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    packages: List[Tuple[str, str, str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return packages

    if "packages" in data and isinstance(data["packages"], dict):
        for pkg_path, meta in data["packages"].items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            name = meta.get("name")
            if not name and "node_modules/" in pkg_path:
                name = pkg_path.split("node_modules/")[-1]
            if name and version:
                packages.append(("npm", name, version, rel_label))
    elif "dependencies" in data and isinstance(data["dependencies"], dict):
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and meta.get("version"):
                packages.append(("npm", name, meta["version"], rel_label))
    return packages


def _parse_yarn_lock(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    """Parses Yarn v1 & Berry lockfiles."""
    packages: List[Tuple[str, str, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return packages

    current_name: Optional[str] = None
    for raw in lines:
        if not raw or raw.startswith("#"):
            continue
        if not raw[0].isspace() and raw.endswith(":"):
            header = raw[:-1].strip().strip('"').split(",")[0].strip().strip('"')
            # Format: "@scope/pkg@^1.0.0" or "pkg@npm:^1.0.0"
            at_idx = header.find("@", 1)
            current_name = header[:at_idx] if at_idx > 0 else None
        elif current_name and raw.strip().startswith("version"):
            m = re.search(r'version[:\s]+"?([0-9A-Za-z_.\-+]+)"?', raw.strip())
            if m:
                packages.append(("npm", current_name, m.group(1), rel_label))
                current_name = None
    return packages


def _parse_pnpm_lock(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    """Parses pnpm-lock.yaml packages section (v6 & v9 formats)."""
    packages: List[Tuple[str, str, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return packages

    in_packages = False
    for raw in lines:
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        if not raw[0].isspace():
            in_packages = raw.strip() == "packages:"
            continue
        if not in_packages:
            continue
        # Match "  /lodash@4.17.21:" or "  lodash@4.17.21:" or "  '@scope/pkg@1.2.3':"
        m = re.match(r"^\s{2}['\"]?/?(@?[^@:\s'\"]+)@([0-9][0-9A-Za-z_.\-+]*)", raw)
        if m:
            packages.append(("npm", m.group(1), m.group(2), rel_label))
    return packages


def _parse_requirements_txt(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    packages: List[Tuple[str, str, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return packages

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = PIN_SPEC_RE.match(line)
        if match:
            packages.append(("PyPI", match.group(1), match.group(2), rel_label))
    return packages


def _parse_pyproject_toml(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    """Parses pyproject.toml using stdlib tomllib (PEP 621 & Poetry)."""
    packages: List[Tuple[str, str, str, str]] = []
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return packages

    if tomllib is not None:
        try:
            data = tomllib.loads(raw_bytes.decode("utf-8"))
        except Exception:
            return packages

        proj = data.get("project") or {}
        specs: List[str] = list(proj.get("dependencies") or [])
        for group_specs in (proj.get("optional-dependencies") or {}).values():
            if isinstance(group_specs, list):
                specs.extend(group_specs)
        for spec in specs:
            if isinstance(spec, str):
                m = PIN_SPEC_RE.match(spec.strip())
                if m:
                    packages.append(("PyPI", m.group(1), m.group(2), rel_label))

        poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        for name, val in poetry_deps.items():
            if name.lower() == "python":
                continue
            ver_str = val if isinstance(val, str) else (val.get("version") if isinstance(val, dict) else "")
            if isinstance(ver_str, str) and re.match(r"^=?=?[0-9][0-9A-Za-z_.\-+]*$", ver_str.strip()):
                packages.append(("PyPI", name, ver_str.strip().lstrip("="), rel_label))
        return packages

    # Fallback for Python 3.10
    text = raw_bytes.decode("utf-8", errors="ignore")
    for m in re.finditer(r"['\"]([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)['\"]", text):
        packages.append(("PyPI", m.group(1), m.group(2), rel_label))
    return packages


def _parse_toml_lockfile(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    """Parses poetry.lock and uv.lock via stdlib tomllib."""
    packages: List[Tuple[str, str, str, str]] = []
    if tomllib is None:
        return packages
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return packages

    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if name and version:
            packages.append(("PyPI", str(name), str(version), rel_label))
    return packages


def _parse_pipfile_lock(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    packages: List[Tuple[str, str, str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return packages

    for section in ("default", "develop"):
        sec = data.get(section) or {}
        if not isinstance(sec, dict):
            continue
        for name, meta in sec.items():
            if isinstance(meta, dict):
                ver = str(meta.get("version") or "")
                if ver.startswith("=="):
                    packages.append(("PyPI", name, ver[2:], rel_label))
    return packages


def _parse_go_mod(path: Path, rel_label: str) -> List[Tuple[str, str, str, str]]:
    """Parses Go go.mod require entries for OSV.dev ('Go' ecosystem)."""
    packages: List[Tuple[str, str, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return packages

    in_require = False
    for raw in lines:
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require (") or line == "require(":
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
        elif not in_require:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            packages.append(("Go", parts[0], parts[1].lstrip("v"), rel_label))
    return packages


MANIFEST_PARSERS = (
    ("composer.lock", _parse_composer_lock),
    ("package-lock.json", _parse_package_lock),
    ("yarn.lock", _parse_yarn_lock),
    ("pnpm-lock.yaml", _parse_pnpm_lock),
    ("requirements.txt", _parse_requirements_txt),
    ("pyproject.toml", _parse_pyproject_toml),
    ("poetry.lock", _parse_toml_lockfile),
    ("uv.lock", _parse_toml_lockfile),
    ("Pipfile.lock", _parse_pipfile_lock),
    ("go.mod", _parse_go_mod),
)

MONOREPO_ROOTS = ("apps", "packages", "services", "Modules")


def collect_dependencies(project_path: str) -> List[Tuple[str, str, str, str]]:
    root = Path(project_path).resolve()
    deps: List[Tuple[str, str, str, str]] = []

    search_dirs: List[Path] = [root]
    for mono in MONOREPO_ROOTS:
        mono_dir = root / mono
        if mono_dir.exists() and mono_dir.is_dir() and not mono_dir.is_symlink():
            for child in sorted(mono_dir.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    search_dirs.append(child)

    for sdir in search_dirs:
        for fname, parser in MANIFEST_PARSERS:
            fpath = sdir / fname
            if fpath.exists() and fpath.is_file() and not fpath.is_symlink():
                rel_label = str(fpath.relative_to(root))
                deps.extend(parser(fpath, rel_label))

    seen = set()
    unique: List[Tuple[str, str, str, str]] = []
    for item in deps:
        key = (item[0], item[1], item[2])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _load_cache(cache_path: Path) -> Dict[str, Any]:
    if not cache_path.exists():
        return {}
    try:
        return json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache_atomic(cache_path: Path, cache: Dict[str, Any]) -> None:
    """Writes cache atomically with 0600 permissions inside XDG cache dir."""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".osv_cache_", suffix=".tmp", dir=str(cache_path.parent))
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(cache, fh, ensure_ascii=False, indent=2)
            os.replace(tmp_name, cache_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
    except OSError:
        pass


def _map_osv_severity(vuln_detail: Dict[str, Any]) -> str:
    db_sev = (vuln_detail.get("database_specific") or {}).get("severity", "")
    if isinstance(db_sev, str):
        u = db_sev.upper()
        if u == "CRITICAL":
            return "Critical"
        if u == "HIGH":
            return "High"
        if u in {"MODERATE", "MEDIUM"}:
            return "Medium"
        if u == "LOW":
            return "Low"
    return "High"


def _extract_fixed_version(vuln_detail: Dict[str, Any], pkg_name: str) -> Optional[str]:
    fixed_versions: List[str] = []
    for aff in vuln_detail.get("affected", []):
        pkg = (aff.get("package") or {}).get("name", "")
        if pkg and pkg.lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed_versions.append(ev["fixed"])
    return fixed_versions[-1] if fixed_versions else None


def _get_vuln_detail(
    vuln_id: str, cache: Dict[str, Any], fetch_budget: List[int], timeout: int
) -> Dict[str, Any]:
    now = time.time()
    cached = cache.get(vuln_id)
    if cached and (now - cached.get("_ts", 0)) < CACHE_TTL_SECONDS:
        return cached

    if fetch_budget[0] <= 0:
        return {}
    fetch_budget[0] -= 1

    req = urllib.request.Request(
        OSV_VULN_URL.format(vuln_id=vuln_id),
        headers={"User-Agent": "SevenTechAmamn/2.8"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            detail = json.loads(resp.read().decode("utf-8"))
            slim = {
                "_ts": now,
                "id": vuln_id,
                "database_specific": detail.get("database_specific") or {},
                "affected": detail.get("affected") or [],
            }
            cache[vuln_id] = slim
            return slim
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return {}


def scan_dependencies(
    project_path: str,
    offline: bool = False,
    timeout: int = 10,
    cache_file: Optional[str] = None,
    strict_sca: bool = False,
) -> List[Finding]:
    deps = collect_dependencies(project_path)
    findings: List[Finding] = []

    if not deps:
        return findings

    if offline:
        findings.append(
            Finding(
                module="sca",
                check="sca-offline-mode",
                severity="Info",
                cwe="CWE-1104",
                owasp="A06:2021-Vulnerable and Outdated Components",
                message=f"تم اكتشاف {len(deps)} مكتبة محلية، لكن تم تخطي الاستعلام من OSV.dev بسبب الوضع غير المتصل (--offline).",
                recommendation="أعد التشغيل دون --offline للتحقق من الثغرات المعروفة عبر OSV.dev.",
                location=str(Path(project_path).name),
            )
        )
        return findings

    cache_path = Path(cache_file) if cache_file else get_default_cache_path()
    cache = _load_cache(cache_path)
    fetch_budget = [MAX_DETAIL_FETCHES]

    batch_size = 100
    for idx in range(0, len(deps), batch_size):
        chunk = deps[idx : idx + batch_size]
        payload = {
            "queries": [
                {"package": {"ecosystem": eco, "name": name}, "version": ver}
                for eco, name, ver, _ in chunk
            ]
        }
        req = urllib.request.Request(
            OSV_BATCH_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "SevenTechAmamn/2.8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body: Dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as err:
            findings.append(
                Finding(
                    module="sca",
                    check="sca-osv-unavailable",
                    severity="High" if strict_sca else "Info",
                    cwe="CWE-1104",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    message=f"تعذر الاتصال بخدمة OSV.dev لفحص التبعيات: {err}",
                    recommendation="تأكد من اتصال الإنترنت أو شغّل composer audit / npm audit.",
                    location=str(Path(project_path).name),
                )
            )
            return findings

        results = body.get("results", [])
        if len(results) != len(chunk):
            findings.append(
                Finding(
                    module="sca",
                    check="sca-osv-incomplete-response",
                    severity="High" if strict_sca else "Medium",
                    cwe="CWE-1104",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    message=f"استجابة OSV.dev غير مكتملة ({len(results)} من أصل {len(chunk)} مكتبة).",
                    recommendation="أعد تشغيل الفحص أو استخدم composer audit / npm audit للتحقق الكامل.",
                    location=str(Path(project_path).name),
                )
            )
            if len(results) < len(chunk):
                results = list(results) + [{}] * (len(chunk) - len(results))

        for (eco, name, ver, src_file), res in zip(chunk, results):
            vulns = res.get("vulns") or []
            if not vulns:
                continue

            vuln_ids = [v.get("id", "UNKNOWN") for v in vulns]
            top_sev: Optional[str] = None
            fixed_candidates: List[str] = []

            for vid in vuln_ids[:3]:
                detail = _get_vuln_detail(vid, cache, fetch_budget, timeout)
                if detail:
                    sev = _map_osv_severity(detail)
                    if top_sev is None or SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(top_sev, 0):
                        top_sev = sev
                    fx = _extract_fixed_version(detail, name)
                    if fx:
                        fixed_candidates.append(fx)
            if top_sev is None:
                top_sev = "High"

            shown = ", ".join(vuln_ids[:4])
            extra = f" (+{len(vuln_ids) - 4} أخرى)" if len(vuln_ids) > 4 else ""
            if fixed_candidates:
                rec = f"قم بترقية {name} إلى الإصدار {fixed_candidates[-1]} أو أحدث (المصدر: OSV.dev)."
            else:
                rec = f"قم بترقية المكتبة {name} إلى أحدث إصدار آمن وراجع تفاصيل المعرّفات على osv.dev."

            findings.append(
                Finding(
                    module="sca",
                    check=f"vulnerable-dependency:{name}",
                    severity=top_sev,
                    cwe="CWE-1104",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    message=f"المكتبة {name} ({eco} {ver}) لديها {len(vuln_ids)} تنبيه أمني: {shown}{extra}",
                    recommendation=rec,
                    location=src_file,
                )
            )

    _save_cache_atomic(cache_path, cache)
    return findings
