"""A small web page: upload what was collected, read the result, record a human decision."""

from __future__ import annotations

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import __version__, auth
from .ai import AIAdapter
from .archives import UploadRejected
from .bundle import BundleService
from .config import Settings
from .html_report import page, render
from .review import DECISIONS, ReviewRejected, effective_review, record_review
from .storage import EvidenceStore

UPLOAD = """<h1>KeyNonce Guard</h1>
<p>Nộp những gì thu được từ hệ thống đang chạy. Không cần đủ: một PCAP, một log hay một chứng chỉ
cũng được. Kết quả ghi rõ phần nào không kiểm được.</p>
<form class='card' method='post' action='/scan' enctype='multipart/form-data'>
<p>PCAP, TLS key log, log (CloudTrail, Key Vault, GCP, auditd, Sysmon), telemetry, chứng chỉ, kho
khóa, cấu hình TLS/SSH, SBOM, hoặc một tệp .zip gộp chung.</p>
<input type='file' name='files' multiple required> <button>Phân tích</button></form>
"""
REVIEW_FORM = ("<form method='post' action='/review/{id}'><input type='hidden' name='back' "
               "value='BACK'><select name='decision'>"
               + "".join(f"<option>{d}</option>" for d in DECISIONS)
               + "</select> <input name='reviewer' placeholder='Người duyệt' required> "
               "<input name='reason' placeholder='Lý do' required> <input type='date' "
               "name='expires_at' title='Hạn, khi chấp nhận rủi ro'> <button>Ghi</button></form>")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = EvidenceStore(settings.db_path)
    scanner = BundleService(settings, store)
    ai = AIAdapter(settings)
    app = FastAPI(title="KeyNonce Guard", version=__version__)

    @app.middleware("http")
    async def require_token(request: Request, call_next):
        path = request.url.path
        if settings.api_token and path != "/health":
            presented = auth.presented_token(
                {k.lower(): v for k, v in request.headers.items()}, dict(request.cookies))
            if not auth.token_matches(settings.api_token, presented):
                return JSONResponse({"detail": "Cần API token (Authorization: Bearer …)"},
                                    status_code=401)
        # a browser form of another site must not be able to write
        origin = request.headers.get("origin")
        if request.method == "POST" and origin and origin.split("//")[-1] != request.headers.get(
                "host"):
            return JSONResponse({"detail": "Khác nguồn"}, status_code=403)
        return await call_next(request)

    async def read(files: list[UploadFile]) -> list[tuple[str, bytes]]:
        items, remaining = [], settings.max_capture_bytes
        if len(files) > settings.max_capture_files:
            raise HTTPException(400, "Quá nhiều tệp")
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(400, "Tổng dung lượng vượt giới hạn")
            items.append((upload.filename or "upload", content))
        return items

    def load(bundle_id: str) -> dict:
        result = store.get_bundle(bundle_id)
        if result is None:
            raise HTTPException(404, "Không có kết quả này")
        for finding in result["findings"]:  # reviews made after the scan
            finding["review"] = effective_review(
                store.evidence_for_finding(finding["finding_id"]))
        return result

    def scan(items: list[tuple[str, bytes]]) -> dict:
        try:
            return scanner.scan_uploads(items).as_dict()
        except UploadRejected as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        return page("KeyNonce Guard", UPLOAD)

    @app.post("/scan")
    async def scan_form(files: list[UploadFile] = File(...)) -> Response:  # noqa: B008
        result = scan(await read(files))
        return RedirectResponse(f"/result/{result['bundle_id']}", status_code=303)

    @app.get("/result/{bundle_id}", response_class=HTMLResponse)
    def result_page(bundle_id: str) -> str:
        result = load(bundle_id)
        return render(result, REVIEW_FORM.replace("BACK", result["bundle_id"]))

    @app.post("/api/v1/scans", status_code=201)
    async def create_scan(files: list[UploadFile] = File(...)) -> dict:  # noqa: B008
        return scan(await read(files))

    @app.get("/api/v1/scans/{bundle_id}")
    def get_scan(bundle_id: str) -> dict:
        return load(bundle_id)

    @app.post("/review/{finding_id}")
    def review(finding_id: str, decision: str = Form(...), reviewer: str = Form(...),
               reason: str = Form(...), expires_at: str = Form(""),
               back: str = Form(...)) -> Response:
        try:
            record_review(store, finding_id, decision, reviewer, reason, expires_at or None)
        except KeyError as exc:
            raise HTTPException(404, "Không có phát hiện này") from exc
        except ReviewRejected as exc:
            raise HTTPException(400, str(exc)) from exc
        return RedirectResponse(f"/result/{load(back)['bundle_id']}", status_code=303)

    @app.post("/api/v1/findings/{finding_id}/explain")
    async def explain(finding_id: str) -> dict:
        finding = store.get_finding(finding_id)
        if finding is None:
            raise HTTPException(404, "Không có phát hiện này")
        out = await ai.explain(finding, store.evidence_for_finding(finding_id))
        return {"provider": out.provider, "fallback_reason": out.fallback_reason,
                "explanation": out.explanation.model_dump(mode="json")}

    return app
