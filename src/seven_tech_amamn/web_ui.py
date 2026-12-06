import json
import secrets
import sys
import tempfile
import time
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from .asvs_checklist import evaluate_asvs_checklist
from .autofix import generate_autofix_proposals
from .benchmark import run_benchmark
from .coordinator import ScanRequest, scan
from .history_store import HistoryStore
from .i18n import localize_finding
from .rbac import has_permission
from .registry import DEFAULT_REGISTRY
from .reporting import build_summary, export_html, export_sarif

UI_HTML_PATH = Path(__file__).resolve().parent / "web_ui" / "index.html"
SESSION_STATES: Dict[str, Dict[str, Any]] = {}
AUTHENTICATED_SESSIONS: Dict[str, float] = {}
SESSION_TTL_SECONDS: float = 3600.0  # 1 hour sliding expiry
MAX_AUTH_SESSIONS: int = 128
HISTORY_STORE: Optional[HistoryStore] = None
REQUIRED_API_KEY: Optional[str] = None
BOUND_PORT: int = 8787


def _prune_expired_sessions(now: Optional[float] = None) -> None:
    ts = time.monotonic() if now is None else now
    expired = [sid for sid, seen in AUTHENTICATED_SESSIONS.items() if (ts - seen) > SESSION_TTL_SECONDS]
    for sid in expired:
        AUTHENTICATED_SESSIONS.pop(sid, None)
        SESSION_STATES.pop(sid, None)


def _register_auth_session(sid: str) -> None:
    now = time.monotonic()
    _prune_expired_sessions(now)
    while len(AUTHENTICATED_SESSIONS) >= MAX_AUTH_SESSIONS:
        oldest_sid = min(AUTHENTICATED_SESSIONS, key=AUTHENTICATED_SESSIONS.get)  # type: ignore[arg-type]
        AUTHENTICATED_SESSIONS.pop(oldest_sid, None)
        SESSION_STATES.pop(oldest_sid, None)
    AUTHENTICATED_SESSIONS[sid] = now


def _get_session_state(session_id: str) -> Dict[str, Any]:
    if session_id not in SESSION_STATES:
        if len(SESSION_STATES) > 64:
            SESSION_STATES.pop(next(iter(SESSION_STATES)))
        SESSION_STATES[session_id] = {"summary": None, "findings": [], "project_path": None}
    return SESSION_STATES[session_id]


class AuditorRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _cookie_sid(self) -> Optional[str]:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get("amamn_sid")
        return morsel.value if morsel else None

    def _session_id(self) -> str:
        sid = self._cookie_sid() or self.headers.get("X-Session-Id") or "default"
        return sid[:64]

    def _send_json(
        self,
        payload: Any,
        status: int = HTTPStatus.OK,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_file_bytes(self, content: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(content)

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        allowed = {f"http://127.0.0.1:{BOUND_PORT}", f"http://localhost:{BOUND_PORT}"}
        if origin not in allowed:
            self._send_json({"error": "Forbidden: invalid Origin."}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _is_authenticated(self) -> bool:
        if not REQUIRED_API_KEY:
            return True
        header_key = self.headers.get("X-API-Key") or ""
        if header_key and secrets.compare_digest(header_key, REQUIRED_API_KEY):
            return True
        sid = self._cookie_sid()
        if sid and sid in AUTHENTICATED_SESSIONS:
            now = time.monotonic()
            if (now - AUTHENTICATED_SESSIONS[sid]) <= SESSION_TTL_SECONDS:
                AUTHENTICATED_SESSIONS[sid] = now
                return True
            AUTHENTICATED_SESSIONS.pop(sid, None)
            SESSION_STATES.pop(sid, None)
        return False

    def _check_api_auth(self) -> bool:
        if self._is_authenticated():
            return True
        self._send_json({"error": "Unauthorized: please unlock with the terminal token."}, HTTPStatus.UNAUTHORIZED)
        return False

    def do_GET(self) -> None:
        # Serve static HTML with ZERO embedded secrets/tokens
        if self.path in ("/", "/index.html"):
            if not UI_HTML_PATH.exists():
                self._send_json({"error": "UI file not found."}, HTTPStatus.NOT_FOUND)
                return
            self._send_file_bytes(UI_HTML_PATH.read_bytes(), "text/html; charset=utf-8")
            return

        if self.path == "/api/auth/status":
            self._send_json({"authenticated": self._is_authenticated()})
            return

        if self.path.startswith("/api/") and not self._check_api_auth():
            return

        state = _get_session_state(self._session_id())

        if self.path.startswith("/api/benchmark"):
            self._send_json(run_benchmark())
            return

        if self.path.startswith("/api/history"):
            items = HISTORY_STORE.list_recent(limit=20) if HISTORY_STORE else []
            self._send_json({"items": items})
            return

        if self.path.startswith("/api/portfolio"):
            items = HISTORY_STORE.get_portfolio() if HISTORY_STORE else []
            self._send_json({"projects": items})
            return

        if self.path.startswith("/api/asvs"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            lang = (qs.get("lang") or ["ar"])[0].strip()
            data = evaluate_asvs_checklist(
                state["findings"],
                lang=lang,
                project_path=state.get("project_path"),
            )
            proj = state.get("project_path")
            if proj and HISTORY_STORE:
                signoffs = HISTORY_STORE.get_asvs_signoffs(Path(proj).name)
                for it in data["items"]:
                    if it["id"] in signoffs:
                        it["signed_by"] = signoffs[it["id"]]["signed_by"]
                        it["signed_at"] = signoffs[it["id"]]["signed_at"]
            self._send_json(data)
            return

        if self.path.startswith("/api/findings"):
            if not state["summary"]:
                self._send_json({"findings": []})
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            lang = "en" if (qs.get("lang") or ["ar"])[0].strip().lower() == "en" else "ar"
            out = []
            for item in state["summary"]["findings"]:
                msg_txt, rec_txt = localize_finding(item, lang=lang)
                out.append({**item, "message": msg_txt, "recommendation": rec_txt})
            self._send_json({"findings": out})
            return

        if self.path.startswith("/api/scanners"):
            self._send_json({"scanners": DEFAULT_REGISTRY.list_specs()})
            return

        if self.path.startswith("/api/triage"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            proj = (qs.get("project") or [""])[0].strip() or None
            items = HISTORY_STORE.list_triage(proj) if HISTORY_STORE else []
            self._send_json({"items": items})
            return

        if self.path.startswith("/api/audit-log"):
            items = HISTORY_STORE.list_audit_log(limit=50) if HISTORY_STORE else []
            self._send_json({"items": items})
            return

        if self.path.startswith("/api/fix-preview"):
            proj = state.get("project_path")
            if not proj:
                self._send_json({"proposals": []})
                return
            proposals = generate_autofix_proposals(proj, state["findings"])
            self._send_json(
                {
                    "proposals": [
                        {
                            "file_path": p.file_path,
                            "rule": p.rule,
                            "description": p.description,
                            "diff": p.diff,
                        }
                        for p in proposals
                    ]
                }
            )
            return

        if self.path.startswith("/api/export/json"):
            if not state["summary"]:
                self._send_json({"error": "No scan results to export yet."}, HTTPStatus.BAD_REQUEST)
                return
            raw = json.dumps(state["summary"], ensure_ascii=False, indent=2).encode("utf-8")
            self._send_file_bytes(raw, "application/json; charset=utf-8", "seven-tech-amamn-report.json")
            return

        if self.path.startswith("/api/export/html"):
            if not state["summary"]:
                self._send_json({"error": "No scan results to export yet."}, HTTPStatus.BAD_REQUEST)
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            company = (qs.get("company") or ["Seven Tech Amamn"])[0].strip() or "Seven Tech Amamn"
            proj_name = (qs.get("project") or [""])[0].strip() or None
            lang = (qs.get("lang") or ["ar"])[0].strip()
            if lang not in {"ar", "en"}:
                lang = "ar"
            asvs_data = evaluate_asvs_checklist(
                state["findings"], lang=lang, project_path=state.get("project_path")
            )
            proj = state.get("project_path")
            if proj and HISTORY_STORE:
                signoffs = HISTORY_STORE.get_asvs_signoffs(Path(proj).name)
                for it in asvs_data["items"]:
                    if it["id"] in signoffs:
                        it["signed_by"] = signoffs[it["id"]]["signed_by"]
            with tempfile.NamedTemporaryFile(suffix=".html", delete=True) as tmp:
                export_html(
                    state["summary"],
                    tmp.name,
                    company_name=company,
                    lang=lang,
                    project_name=proj_name,
                    asvs=asvs_data,
                )
                data = Path(tmp.name).read_bytes()
            self._send_file_bytes(data, "text/html; charset=utf-8", "seven-tech-amamn-report.html")
            return

        if self.path.startswith("/api/export/sarif"):
            if not state["summary"]:
                self._send_json({"error": "No scan results to export yet."}, HTTPStatus.BAD_REQUEST)
                return
            with tempfile.NamedTemporaryFile(suffix=".sarif", delete=True) as tmp:
                export_sarif(
                    state["findings"],
                    tmp.name,
                    scan_scope=state["summary"].get("scan_scope", "full"),
                    is_partial=bool(state["summary"].get("is_partial")),
                    base_ref=state["summary"].get("base_ref"),
                )
                data = Path(tmp.name).read_bytes()
            self._send_file_bytes(data, "application/sarif+json; charset=utf-8", "seven-tech-amamn-report.sarif")
            return

        self._send_json({"error": "Not found."}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        if not self._check_origin():
            return

        # Login endpoint: exchanges terminal token for an HttpOnly SameSite=Strict session cookie
        if self.path == "/api/auth/login":
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                self._send_json({"error": "Invalid login request."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON."}, HTTPStatus.BAD_REQUEST)
                return
            candidate = str(body.get("token") or "")
            if not REQUIRED_API_KEY or secrets.compare_digest(candidate, REQUIRED_API_KEY):
                sid = secrets.token_urlsafe(24)
                _register_auth_session(sid)
                self._send_json(
                    {"authenticated": True},
                    HTTPStatus.OK,
                    extra_headers={
                        "Set-Cookie": f"amamn_sid={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={int(SESSION_TTL_SECONDS)}"
                    },
                )
                return
            self._send_json({"error": "Invalid token."}, HTTPStatus.UNAUTHORIZED)
            return

        if self.path.startswith("/api/") and not self._check_api_auth():
            return

        state = _get_session_state(self._session_id())

        if self.path == "/api/asvs/signoff":
            role = (self.headers.get("X-Role") or "admin").strip().lower()
            if not has_permission(role, "asvs:signoff"):
                self._send_json({"error": "Forbidden: role cannot sign off ASVS."}, HTTPStatus.FORBIDDEN)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            proj = state.get("project_path")
            asvs_id = (body.get("asvs_id") or "").strip()
            signed_by = (body.get("signed_by") or "Reviewer").strip()
            if not proj or not asvs_id or not HISTORY_STORE:
                self._send_json({"error": "Run a scan and specify an ASVS item first."}, HTTPStatus.BAD_REQUEST)
                return
            HISTORY_STORE.save_asvs_signoff(Path(proj).name, asvs_id, signed_by, body.get("note", ""))
            HISTORY_STORE.log_audit_event(signed_by, "asvs_signoff", f"{Path(proj).name}:{asvs_id}")
            self._send_json({"ok": True, "asvs_id": asvs_id, "signed_by": signed_by})
            return

        if self.path == "/api/triage":
            role = (self.headers.get("X-Role") or "admin").strip().lower()
            if not has_permission(role, "triage:edit"):
                self._send_json({"error": "Forbidden: role cannot edit triage."}, HTTPStatus.FORBIDDEN)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            fp = (body.get("fingerprint") or "").strip()
            if not fp or not HISTORY_STORE:
                self._send_json({"error": "fingerprint is required."}, HTTPStatus.BAD_REQUEST)
                return
            rec = HISTORY_STORE.upsert_triage(
                fingerprint=fp,
                project_label=(body.get("project_label") or "default").strip(),
                owner=(body.get("owner") or "").strip(),
                status=(body.get("status") or "open").strip(),
                sla_due=(body.get("sla_due") or "").strip(),
                note=(body.get("note") or "").strip(),
                actor=(body.get("actor") or role).strip(),
            )
            self._send_json(rec)
            return

        if self.path == "/api/release/approve":
            role = (self.headers.get("X-Role") or "admin").strip().lower()
            if not has_permission(role, "release:approve"):
                self._send_json({"error": "Forbidden: role cannot approve releases."}, HTTPStatus.FORBIDDEN)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            proj = (body.get("project_label") or "").strip()
            rel_ver = (body.get("release_version") or "").strip()
            by = (body.get("approved_by") or "ReleaseManager").strip()
            if not proj or not rel_ver or not HISTORY_STORE:
                self._send_json({"error": "project_label and release_version are required."}, HTTPStatus.BAD_REQUEST)
                return
            rec = HISTORY_STORE.save_release_approval(
                proj, rel_ver, by, (body.get("decision") or "APPROVED").strip(), (body.get("note") or "").strip()
            )
            self._send_json(rec)
            return

        if self.path != "/api/audit":
            self._send_json({"error": "Not found."}, HTTPStatus.NOT_FOUND)
            return

        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 64 * 1024:
            self._send_json({"error": "Invalid request."}, HTTPStatus.BAD_REQUEST)
            return

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON payload."}, HTTPStatus.BAD_REQUEST)
            return

        target_url = (body.get("url") or "").strip() or None
        project_path = (body.get("path") or "").strip() or None
        offline = bool(body.get("offline", False))
        skip_git = bool(body.get("skip_git", False))
        profile = "production" if body.get("production_profile") else "standard"
        lang = "en" if str(body.get("lang", "ar")).lower() == "en" else "ar"

        if not target_url and not project_path:
            self._send_json(
                {"error": "Please provide a local project path or target URL."},
                HTTPStatus.BAD_REQUEST,
            )
            return

        try:
            scan_res = scan(
                ScanRequest(
                    target_url=target_url,
                    project_path=project_path,
                    offline=offline,
                    skip_git=skip_git,
                    profile=profile,
                )
            )
            findings = scan_res.findings
            summary = build_summary(
                target_url,
                project_path,
                findings,
                scanner_telemetry=[item.to_telemetry_dict() for item in scan_res.telemetry],
                scan_scope=scan_res.scope,
                is_partial=scan_res.is_partial,
                base_ref=scan_res.base_ref,
            )
            state["summary"] = summary
            state["findings"] = findings
            state["project_path"] = project_path
            if HISTORY_STORE and not scan_res.is_partial:
                HISTORY_STORE.record_scan(summary)
            response_summary = dict(summary)
            if lang == "en":
                localized = []
                for item in summary["findings"]:
                    msg_en, rec_en = localize_finding(item, lang="en")
                    localized.append({**item, "message": msg_en, "recommendation": rec_en})
                response_summary["findings"] = localized
            self._send_json(response_summary)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)


def run_web_ui(port: int = 8787, db_path: Optional[str] = None, api_key: Optional[str] = None) -> None:
    global HISTORY_STORE, REQUIRED_API_KEY, BOUND_PORT
    HISTORY_STORE = HistoryStore(db_path=db_path)
    REQUIRED_API_KEY = api_key or secrets.token_urlsafe(24)
    BOUND_PORT = port
    server = ThreadingHTTPServer(("127.0.0.1", port), AuditorRequestHandler)
    print(f"Seven Tech Amamn UI running at http://127.0.0.1:{port}", flush=True)
    print(f"Dashboard Access Token: {REQUIRED_API_KEY}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
        sys.exit(0)
