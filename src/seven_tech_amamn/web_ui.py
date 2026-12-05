import json
import sys
import tempfile
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from .asvs_checklist import evaluate_asvs_checklist
from .autofix import generate_autofix_proposals
from .benchmark import run_benchmark
from .engine import run_all_scanners
from .history_store import HistoryStore
from .i18n import localize_finding
from .reporting import build_summary, export_html, export_sarif

UI_HTML_PATH = Path(__file__).resolve().parent / "web_ui" / "index.html"
LAST_SCAN_STATE: Dict[str, Any] = {"summary": None, "findings": [], "project_path": None}
HISTORY_STORE: Optional[HistoryStore] = None
REQUIRED_API_KEY: Optional[str] = None


class AuditorRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file_bytes(self, content: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(content)

    def _check_api_auth(self) -> bool:
        if not REQUIRED_API_KEY:
            return True
        if self.headers.get("X-API-Key") != REQUIRED_API_KEY:
            self._send_json({"error": "غير مصرح: مفتاح X-API-Key غير صحيح أو مفقود."}, HTTPStatus.UNAUTHORIZED)
            return False
        return True

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            if not UI_HTML_PATH.exists():
                self._send_json({"error": "ملف الواجهة غير موجود."}, HTTPStatus.NOT_FOUND)
                return
            self._send_file_bytes(UI_HTML_PATH.read_bytes(), "text/html; charset=utf-8")
            return

        if self.path.startswith("/api/") and not self._check_api_auth():
            return

        if self.path == "/api/benchmark":
            self._send_json(run_benchmark())
            return

        if self.path == "/api/history":
            items = HISTORY_STORE.list_recent(limit=20) if HISTORY_STORE else []
            self._send_json({"items": items})
            return

        if self.path == "/api/portfolio":
            items = HISTORY_STORE.get_portfolio() if HISTORY_STORE else []
            self._send_json({"projects": items})
            return

        if self.path.startswith("/api/asvs"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            lang = (qs.get("lang") or ["ar"])[0].strip()
            data = evaluate_asvs_checklist(LAST_SCAN_STATE["findings"], lang=lang)
            proj = LAST_SCAN_STATE.get("project_path")
            if proj and HISTORY_STORE:
                signoffs = HISTORY_STORE.get_asvs_signoffs(Path(proj).name)
                for it in data["items"]:
                    if it["id"] in signoffs:
                        it["signed_by"] = signoffs[it["id"]]["signed_by"]
                        it["signed_at"] = signoffs[it["id"]]["signed_at"]
            self._send_json(data)
            return

        if self.path.startswith("/api/findings"):
            if not LAST_SCAN_STATE["summary"]:
                self._send_json({"findings": []})
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            lang = "en" if (qs.get("lang") or ["ar"])[0].strip().lower() == "en" else "ar"
            out = []
            for item in LAST_SCAN_STATE["summary"]["findings"]:
                msg_txt, rec_txt = localize_finding(item, lang=lang)
                out.append({**item, "message": msg_txt, "recommendation": rec_txt})
            self._send_json({"findings": out})
            return

        if self.path == "/api/fix-preview":
            proj = LAST_SCAN_STATE.get("project_path")
            if not proj:
                self._send_json({"proposals": []})
                return
            proposals = generate_autofix_proposals(proj, LAST_SCAN_STATE["findings"])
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

        if self.path == "/api/export/json":
            if not LAST_SCAN_STATE["summary"]:
                self._send_json({"error": "لا توجد نتائج فحص لتصديرها بعد."}, HTTPStatus.BAD_REQUEST)
                return
            raw = json.dumps(LAST_SCAN_STATE["summary"], ensure_ascii=False, indent=2).encode("utf-8")
            self._send_file_bytes(raw, "application/json; charset=utf-8", "seven-tech-amamn-report.json")
            return

        if self.path.startswith("/api/export/html"):
            if not LAST_SCAN_STATE["summary"]:
                self._send_json({"error": "لا توجد نتائج فحص لتصديرها بعد."}, HTTPStatus.BAD_REQUEST)
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            company = (qs.get("company") or ["Seven Tech Amamn"])[0].strip() or "Seven Tech Amamn"
            proj_name = (qs.get("project") or [""])[0].strip() or None
            lang = (qs.get("lang") or ["ar"])[0].strip()
            if lang not in {"ar", "en"}:
                lang = "ar"
            asvs_data = evaluate_asvs_checklist(LAST_SCAN_STATE["findings"], lang=lang)
            proj = LAST_SCAN_STATE.get("project_path")
            if proj and HISTORY_STORE:
                signoffs = HISTORY_STORE.get_asvs_signoffs(Path(proj).name)
                for it in asvs_data["items"]:
                    if it["id"] in signoffs:
                        it["signed_by"] = signoffs[it["id"]]["signed_by"]
            with tempfile.NamedTemporaryFile(suffix=".html", delete=True) as tmp:
                export_html(
                    LAST_SCAN_STATE["summary"],
                    tmp.name,
                    company_name=company,
                    lang=lang,
                    project_name=proj_name,
                    asvs=asvs_data,
                )
                data = Path(tmp.name).read_bytes()
            self._send_file_bytes(data, "text/html; charset=utf-8", "seven-tech-amamn-report.html")
            return

        if self.path == "/api/export/sarif":
            if not LAST_SCAN_STATE["summary"]:
                self._send_json({"error": "لا توجد نتائج فحص لتصديرها بعد."}, HTTPStatus.BAD_REQUEST)
                return
            with tempfile.NamedTemporaryFile(suffix=".sarif", delete=True) as tmp:
                export_sarif(LAST_SCAN_STATE["findings"], tmp.name)
                data = Path(tmp.name).read_bytes()
            self._send_file_bytes(data, "application/sarif+json; charset=utf-8", "seven-tech-amamn-report.sarif")
            return

        self._send_json({"error": "المسار غير موجود."}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        if self.path.startswith("/api/") and not self._check_api_auth():
            return

        if self.path == "/api/asvs/signoff":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            proj = LAST_SCAN_STATE.get("project_path")
            asvs_id = (body.get("asvs_id") or "").strip()
            signed_by = (body.get("signed_by") or "Reviewer").strip()
            if not proj or not asvs_id or not HISTORY_STORE:
                self._send_json({"error": "يرجى تشغيل الفحص وتحديد البند أولاً."}, HTTPStatus.BAD_REQUEST)
                return
            HISTORY_STORE.save_asvs_signoff(Path(proj).name, asvs_id, signed_by, body.get("note", ""))
            self._send_json({"ok": True, "asvs_id": asvs_id, "signed_by": signed_by})
            return

        if self.path != "/api/audit":
            self._send_json({"error": "المسار غير موجود."}, HTTPStatus.NOT_FOUND)
            return

        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 64 * 1024:
            self._send_json({"error": "طلب غير صالح."}, HTTPStatus.BAD_REQUEST)
            return

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"error": "صيغة JSON غير صالحة."}, HTTPStatus.BAD_REQUEST)
            return

        target_url = (body.get("url") or "").strip() or None
        project_path = (body.get("path") or "").strip() or None
        offline = bool(body.get("offline", False))
        skip_git = bool(body.get("skip_git", False))
        profile = "production" if body.get("production_profile") else "standard"
        lang = "en" if str(body.get("lang", "ar")).lower() == "en" else "ar"

        if not target_url and not project_path:
            self._send_json(
                {"error": "يرجى إدخال مسار مشروع محلي أو رابط  واحد على الأقل."},
                HTTPStatus.BAD_REQUEST,
            )
            return

        try:
            findings = run_all_scanners(
                target_url=target_url,
                project_path=project_path,
                offline=offline,
                skip_git=skip_git,
                profile=profile,
            )
            summary = build_summary(target_url, project_path, findings)
            LAST_SCAN_STATE["summary"] = summary
            LAST_SCAN_STATE["findings"] = findings
            LAST_SCAN_STATE["project_path"] = project_path
            if HISTORY_STORE:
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
    global HISTORY_STORE, REQUIRED_API_KEY
    HISTORY_STORE = HistoryStore(db_path=db_path)
    REQUIRED_API_KEY = api_key
    server = ThreadingHTTPServer(("127.0.0.1", port), AuditorRequestHandler)
    print(f"Seven Tech Amamn UI running at http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
        sys.exit(0)
