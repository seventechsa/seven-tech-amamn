import json
from pathlib import Path
from typing import Any, Dict, List

from ..models import Finding

CANDIDATE_SPEC_PATHS = (
    "openapi.json",
    "swagger.json",
    "docs/openapi.json",
    "docs/swagger.json",
    "public/openapi.json",
    "public/swagger.json",
    "storage/api-docs/api-docs.json",
)


def audit_openapi_specs(project_path: str) -> List[Finding]:
    """Audits OpenAPI / Swagger JSON specs for missing auth, insecure HTTP servers, and securitySchemes."""
    root = Path(project_path).resolve()
    findings: List[Finding] = []

    for rel in CANDIDATE_SPEC_PATHS:
        spec_file = root / rel
        if not spec_file.exists() or not spec_file.is_file():
            continue
        try:
            doc: Dict[str, Any] = json.loads(spec_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        if "openapi" not in doc and "swagger" not in doc:
            continue

        # 1. Check servers using unencrypted http:// (ignore localhost)
        for srv in doc.get("servers", []) or []:
            url = str(srv.get("url", ""))
            if url.lower().startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                findings.append(
                    Finding(
                        module="openapi",
                        check="openapi-http-server",
                        severity="High",
                        cwe="CWE-319",
                        owasp="A02:2021-Cryptographic Failures",
                        message=f"خادم API غير مشفر (http://) في مواصفات OpenAPI: {url}",
                        recommendation="استخدم https:// لجميع خوادم API في مواصفات OpenAPI.",
                        location=rel,
                    )
                )

        # 2. Check securitySchemes definition
        components = doc.get("components") or {}
        sec_schemes = components.get("securitySchemes") or doc.get("securityDefinitions") or {}
        if not sec_schemes:
            findings.append(
                Finding(
                    module="openapi",
                    check="openapi-missing-security-schemes",
                    severity="Medium",
                    cwe="CWE-306",
                    owasp="A07:2021-Identification and Authentication Failures",
                    message=f"مواصفات API ({rel}) لا تعرّف أي securitySchemes للمصادقة.",
                    recommendation="عرّف آلية المصادقة (مثل Bearer JWT أو OAuth2) داخل components.securitySchemes.",
                    location=rel,
                )
            )

        # 3. Check mutating endpoints lacking global & operation-level security
        has_global_security = bool(doc.get("security"))
        paths = doc.get("paths") or {}
        for path_key, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method in ("post", "put", "patch", "delete"):
                op = path_item.get(method)
                if not isinstance(op, dict):
                    continue
                op_sec = op.get("security")
                if op_sec == [] or (op_sec is None and not has_global_security):
                    findings.append(
                        Finding(
                            module="openapi",
                            check="openapi-unauthenticated-mutation",
                            severity="High",
                            cwe="CWE-306",
                            owasp="A01:2021-Broken Access Control",
                            message=f"نقطة النهاية {method.upper()} {path_key} في {rel} لا تتضمن تعريف مصادقة (security).",
                            recommendation="أضف متطلب security على مستوى العملية أو على المستوى العام للمواصفات.",
                            location=f"{rel} ({method.upper()} {path_key})",
                        )
                    )

    return findings
