from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates

from .ai import AIAdapter
from .capture.ingest import CaptureRejected
from .capture.service import CaptureScanService
from .config import Settings
from .harness import FixtureHarness, FixtureRejected
from .ingest import UploadRejected
from .intel import enrich
from .report import ReportError, build_report, render_html, to_sarif
from .retest import RetestRejected, RetestService
from .rules import public_rule_catalog
from .service import ScanService
from .storage import EvidenceStore
from .telemetry import TelemetryRejected, TelemetryScanService
from .verification import VerificationRejected, VerificationService


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    package_dir = Path(__file__).resolve().parent
    project_root = package_dir.parents[1]
    manifest_candidates = [
        Path.cwd() / "corpus" / "fixtures" / "manifest.json",
        project_root / "corpus" / "fixtures" / "manifest.json",
        package_dir / "resources" / "fixture_manifest.json",
    ]
    manifest_path = next((path for path in manifest_candidates if path.is_file()), None)
    if manifest_path is None:
        raise RuntimeError("fixture manifest not found")
    templates = Jinja2Templates(directory=package_dir / "templates")
    store = EvidenceStore(settings.db_path)
    service = ScanService(settings, store)
    harness = FixtureHarness(manifest_path)
    ai = AIAdapter(settings)
    verifier = VerificationService(store, harness)
    telemetry = TelemetryScanService(store)
    retest = RetestService(store, service)
    captures = CaptureScanService(settings, store)

    app = FastAPI(title="KeyNonce Guard", version="0.1.0")
    app.state.settings = settings
    app.state.store = store
    app.state.scan_service = service
    app.state.harness = harness
    app.state.ai = ai
    app.state.verifier = verifier
    app.state.telemetry = telemetry
    app.state.retest = retest
    app.state.captures = captures

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": app.version}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        return templates.TemplateResponse(
            request,
            "index.html",
            {"rules": public_rule_catalog(), "ai_enabled": settings.ai_enabled},
        )

    @app.post("/api/v1/scans", status_code=201)
    async def create_scan(file: UploadFile = File(...)) -> dict:  # noqa: B008
        content = await file.read(settings.max_upload_bytes + 1)
        try:
            result = service.scan_upload(file.filename or "upload", content)
        except UploadRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "findings": [item.model_dump(mode="json") for item in result.findings],
            "parse_errors": result.parse_errors,
        }

    @app.post("/api/v1/telemetry/scans", status_code=201)
    async def create_telemetry_scan(file: UploadFile = File(...)) -> dict:  # noqa: B008
        content = await file.read(20 * 1024 * 1024 + 1)
        try:
            result = telemetry.scan_jsonl(content, file.filename or "telemetry.jsonl")
        except TelemetryRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "event_count": result.event_count,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    @app.post("/api/v1/captures/scans", status_code=201)
    async def create_capture_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
    ) -> dict:
        if len(files) > settings.max_capture_files + 2:
            raise HTTPException(status_code=400, detail="Số tệp capture vượt giới hạn")
        items: list[tuple[str, bytes]] = []
        remaining = settings.max_capture_bytes
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng capture vượt giới hạn")
            items.append((upload.filename or "capture.pcap", content))
        try:
            result = captures.scan_uploads(items)
        except (CaptureRejected, UploadRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "stats": result.stats.as_dict(),
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    demo_dir = next((p for p in (Path.cwd() / "corpus" / "pcap" / "demo",
                                 project_root / "corpus" / "pcap" / "demo") if p.is_dir()), None)
    evidence_dir = next((p for p in (Path.cwd() / "docs" / "evidence",
                                     project_root / "docs" / "evidence") if p.is_dir()), None)
    demo_bundles = {"vulnerable-system", "hardened-system"}

    @app.get("/api/v1/scans")
    def list_scans(limit: int = 50) -> list[dict]:
        return store.list_scans(limit)

    @app.get("/api/v1/demo")
    def list_demo() -> dict:
        available = sorted(n for n in demo_bundles
                           if demo_dir is not None and (demo_dir / f"{n}.zip").is_file())
        return {"bundles": available}

    @app.post("/api/v1/demo/{bundle}", status_code=201)
    def run_demo(bundle: str) -> dict:
        # Allowlisted, project-owned bundles only: the client never supplies a path.
        if bundle not in demo_bundles or demo_dir is None:
            raise HTTPException(status_code=404, detail="Không có bundle demo này")
        path = demo_dir / f"{bundle}.zip"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Không có bundle demo này")
        result = captures.scan_uploads([(path.name, path.read_bytes())])
        return {
            "summary": result.summary.model_dump(mode="json"),
            "stats": result.stats.as_dict(),
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    @app.get("/api/v1/evaluation")
    def evaluation() -> dict:
        names = {"source": "corpus-evaluation.json", "capture": "capture-evaluation.json",
                 "ai_harness": "ai-harness-report.json"}
        out: dict[str, object] = {}
        for key, name in names.items():
            path = evidence_dir / name if evidence_dir else None
            if path and path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                data.pop("cases", None)
                out[key] = data
        return out

    @app.get("/api/v1/scans/{scan_id}/report")
    def scan_report(scan_id: str, format: str = "json"):
        if format not in ("json", "html", "sarif"):
            raise HTTPException(status_code=400, detail="format phải là json, html hoặc sarif")
        try:
            report = build_report(store, scan_id, settings)
        except ReportError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        safe_id = "".join(c for c in scan_id if c.isalnum() or c == "-")[:40]
        if format == "html":
            return HTMLResponse(render_html(report), headers={
                "Content-Disposition": f'inline; filename="report-{safe_id}.html"'})
        if format == "sarif":
            return Response(json.dumps(to_sarif(report), indent=2, ensure_ascii=False),
                            media_type="application/sarif+json", headers={
                                "Content-Disposition":
                                f'attachment; filename="report-{safe_id}.sarif"'})
        return JSONResponse(json.loads(json.dumps(report, default=str)))

    @app.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict:
        result = store.get_scan(scan_id)
        if not result:
            raise HTTPException(status_code=404, detail="Không tìm thấy scan")
        summary, findings = result
        return {"summary": summary, "findings": findings,
                "metadata": store.get_scan_metadata(scan_id)}

    @app.get("/api/v1/findings/{finding_id}")
    def get_finding(finding_id: str) -> dict:
        finding = store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Không tìm thấy finding")
        return {"finding": finding, "evidence": store.evidence_for_finding(finding_id),
                "enrichment": enrich(finding),
                "ai_explanation": store.ai_explanation(finding_id)}

    @app.get("/api/v1/rules")
    def get_rules() -> list[dict[str, str | None]]:
        return public_rule_catalog()

    @app.post("/api/v1/fixtures/runs")
    def run_fixture(payload: dict[str, object]) -> dict:
        fixture_id = str(payload.get("fixture_id", ""))
        repeats = int(payload.get("repeats", 3))
        try:
            result = harness.run(fixture_id, repeats=repeats)
        except (FixtureRejected, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        store.save_test_run(result["test_run_id"], fixture_id, result["status"], result)
        return result

    @app.post("/api/v1/findings/{finding_id}/verify")
    def verify_finding(finding_id: str, payload: dict[str, object]) -> dict:
        try:
            return verifier.verify_finding(
                finding_id,
                str(payload.get("fixture_id", "")),
                int(payload.get("repeats", 3)),
            )
        except (VerificationRejected, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/findings/{finding_id}/retest")
    async def retest_finding(
        finding_id: str,
        file: UploadFile = File(...),  # noqa: B008
    ) -> dict:
        content = await file.read(settings.max_upload_bytes + 1)
        try:
            return retest.retest_upload(finding_id, file.filename or "upload", content)
        except (RetestRejected, UploadRejected, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/evidence/integrity")
    def evidence_integrity() -> dict[str, object]:
        return store.verify_evidence_integrity()

    @app.post("/api/v1/findings/{finding_id}/explain")
    async def explain_finding(finding_id: str) -> dict:
        finding = store.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Không tìm thấy finding")
        evidence = store.evidence_for_finding(finding_id)
        result = await ai.explain(finding, evidence)
        store.save_ai_explanation(
            finding_id, result.explanation.model_dump_json(), result.validated
        )
        return {
            "provider": result.provider,
            "validated": result.validated,
            "fallback_reason": result.fallback_reason,
            "explanation": result.explanation,
        }

    return app


app = create_app()


def main() -> None:
    import uvicorn

    uvicorn.run("keynonce_guard.app:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
