from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates

from . import auth
from .ai import AIAdapter
from .assessment import CONTROLS, AssessmentService
from .assessment_html import render_html as render_assessment
from .capture.ingest import CaptureRejected
from .capture.service import CaptureScanService
from .config import Settings
from .config_scan import ConfigRejected, ConfigScanService
from .deps.service import DependencyRejected, DependencyScanService
from .harness import FixtureHarness, FixtureRejected
from .hunt.service import HuntRejected, HuntScanService
from .ingest import UploadRejected
from .intel import enrich
from .keylifecycle import KeyInventoryRejected, KeyLifecycleService
from .posture.service import PostureScanService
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
    assessments = AssessmentService(settings, store)
    example_dir = next((p for p in (Path.cwd() / "examples" / "assessment",
                                    project_root / "examples" / "assessment") if p.is_dir()),
                       project_root / "examples" / "assessment")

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

    @app.middleware("http")
    async def require_token(request: Request, call_next):
        if settings.api_token and auth.needs_token(request.url.path):
            presented = auth.presented_token(
                {k.lower(): v for k, v in request.headers.items()}, dict(request.cookies))
            if not auth.token_matches(settings.api_token, presented):
                return JSONResponse({"detail": "Cần API token (header Authorization: Bearer …)"},
                                    status_code=401)
        return await call_next(request)

    @app.post("/api/v1/session")
    def open_session(payload: dict[str, object], request: Request) -> Response:
        """Browser login: exchange the token for an HttpOnly, SameSite=Strict cookie."""
        token = str(payload.get("token", ""))
        if not settings.api_token:
            return JSONResponse({"auth": "disabled"})
        if not auth.token_matches(settings.api_token, token):
            raise HTTPException(status_code=401, detail="Token không đúng")
        response = JSONResponse({"auth": "ok"})
        response.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https", max_age=8 * 3600)
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": app.version}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        return templates.TemplateResponse(
            request,
            "index.html",
            {"rules": public_rule_catalog(), "ai_enabled": settings.ai_enabled,
             "controls": [c for c in CONTROLS if c.provide]},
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

    @app.post("/api/v1/config/scans", status_code=201)
    async def create_config_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
    ) -> dict:
        if len(files) > 200:
            raise HTTPException(status_code=400, detail="Tối đa 200 file cấu hình")
        items: list[tuple[str, bytes]] = []
        remaining = 20 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng vượt 20 MiB")
            items.append((upload.filename or "config.conf", content))
        try:
            result = ConfigScanService(settings, store).scan_uploads(items)
        except (ConfigRejected, UploadRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "recognized": result.recognized,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    @app.post("/api/v1/posture/scans", status_code=201)
    async def create_posture_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
    ) -> dict:
        if len(files) > 500:
            raise HTTPException(status_code=400, detail="Tối đa 500 tệp hạ tầng hoặc chứng chỉ")
        items: list[tuple[str, bytes]] = []
        remaining = 50 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng vượt 50 MiB")
            items.append((upload.filename or "main.tf", content))
        try:
            result = PostureScanService(settings, store).scan_uploads(items)
        except UploadRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "recognized": result.recognized,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    @app.post("/api/v1/keys/scans", status_code=201)
    async def create_key_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
    ) -> dict:
        if len(files) > 50:
            raise HTTPException(status_code=400, detail="Tối đa 50 file inventory khóa")
        items: list[tuple[str, bytes]] = []
        remaining = 20 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng vượt 20 MiB")
            items.append((upload.filename or "keys.json", content))
        try:
            result = KeyLifecycleService(settings, store).scan_uploads(items)
        except (KeyInventoryRejected, UploadRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "keys": result.inventory,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    @app.post("/api/v1/sbom/scans", status_code=201)
    async def create_sbom_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
    ) -> dict:
        if len(files) > 50:
            raise HTTPException(status_code=400, detail="Tối đa 50 file SBOM/lockfile")
        items: list[tuple[str, bytes]] = []
        remaining = 20 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng vượt 20 MiB")
            items.append((upload.filename or "sbom.json", content))
        try:
            result = DependencyScanService(settings, store).scan_uploads(items)
        except (DependencyRejected, UploadRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "dependencies": result.info,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    async def _read_package(files: list[UploadFile]) -> list[tuple[str, bytes]]:
        from .bundle import MAX_FILES

        if len(files) > MAX_FILES:
            raise HTTPException(status_code=400, detail=f"Tối đa {MAX_FILES} tệp")
        items: list[tuple[str, bytes]] = []
        remaining = settings.max_capture_bytes + 70 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng bundle vượt giới hạn")
            items.append((upload.filename or "upload.bin", content))
        return items

    def _assess(items: list[tuple[str, bytes]], previous: str | None) -> dict:
        try:
            return assessments.run(items, previous or None)
        except UploadRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/assessments", status_code=201)
    async def create_assessment(
        files: list[UploadFile] = File(...),  # noqa: B008
        previous: str | None = Form(None),
    ) -> dict:
        """One release package in, one gate with evidence per requirement out."""
        return _assess(await _read_package(files), previous)

    @app.get("/api/v1/assessments")
    def list_assessments(limit: int = 50) -> list[dict]:
        return store.list_assessments(limit)

    @app.get("/api/v1/assessments/{assessment_id}")
    def get_assessment(assessment_id: str, format: str = "json"):
        if format not in ("json", "html"):
            raise HTTPException(status_code=400, detail="format phải là json hoặc html")
        try:
            body = assessments.report(assessment_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Không tìm thấy lần đánh giá") from exc
        if format == "html":
            return HTMLResponse(render_assessment(body))
        return JSONResponse(json.loads(json.dumps(body, default=str)))

    @app.post("/api/v1/assessments/{assessment_id}/signoff", status_code=201)
    async def sign_assessment(assessment_id: str, request: Request) -> dict:
        try:
            data = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="JSON không hợp lệ") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="JSON không hợp lệ")
        try:
            return assessments.sign(assessment_id, *(str(data.get(k) or "") for k in (
                "decision", "reviewer", "reason")))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Không tìm thấy lần đánh giá") from exc
        except UploadRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/assessments/examples/{version}", status_code=201)
    def run_example(version: str, previous: str | None = None) -> dict:
        # Allowlisted, project-owned packages only: the client never supplies a path.
        path = example_dir / f"release-{version}.zip"
        if version not in ("1.4.0", "1.4.1") or not path.is_file():
            raise HTTPException(status_code=404, detail="Không có gói ví dụ này")
        return _assess([(path.name, path.read_bytes())], previous)

    @app.post("/api/v1/bundles", status_code=201)
    async def create_bundle(
        files: list[UploadFile] = File(...),  # noqa: B008
        baseline: UploadFile | None = File(None),  # noqa: B008
    ) -> dict:
        """PCAPs + audit logs + SBOM in one upload; each part becomes its own scan."""
        from .bundle import BundleService

        items = await _read_package(files)
        baseline_data = await baseline.read(1024 * 1024 + 1) if baseline else None
        try:
            result = BundleService(settings, store, captures).scan_uploads(
                items, baseline_data or None)
        except UploadRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return result.as_dict()

    @app.post("/api/v1/hunt/scans", status_code=201)
    async def create_hunt_scan(
        files: list[UploadFile] = File(...),  # noqa: B008
        baseline: UploadFile | None = File(None),  # noqa: B008
    ) -> dict:
        if len(files) > 50:
            raise HTTPException(status_code=400, detail="Tối đa 50 file log")
        items: list[tuple[str, bytes]] = []
        remaining = 50 * 1024 * 1024
        for upload in files:
            content = await upload.read(remaining + 1)
            remaining -= len(content)
            if remaining < 0:
                raise HTTPException(status_code=400, detail="Tổng dung lượng vượt 50 MiB")
            items.append((upload.filename or "audit.json", content))
        baseline_data = await baseline.read(1024 * 1024 + 1) if baseline else None
        try:
            result = HuntScanService(store).scan_uploads(items, baseline_data or None)
        except (HuntRejected, UploadRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "summary": result.summary.model_dump(mode="json"),
            "hunt": result.info,
            "findings": [item.model_dump(mode="json") for item in result.findings],
        }

    def _server_scope():
        from .probe.scope import ScopeError, load_scope

        if settings.scope_file is None:
            raise HTTPException(status_code=403, detail=(
                "Probe qua web bị tắt: người vận hành cần đặt KNG_SCOPE_FILE trỏ tới scope.yaml "
                "đã được phê duyệt trên máy chủ."))
        try:
            return load_scope(settings.scope_file)
        except (OSError, ScopeError) as exc:
            raise HTTPException(status_code=403, detail=f"Scope không hợp lệ: {exc}") from exc

    @app.get("/api/v1/probe/scope")
    def probe_scope() -> dict:
        scope = _server_scope()
        return {**scope.public(), "expired": scope.expired()}

    @app.post("/api/v1/probe", status_code=201)
    def run_probe(payload: dict[str, object] | None = None) -> dict:
        from .probe.scope import ScopeError
        from .probe.service import ProbeService

        scope = _server_scope()
        wanted = (payload or {}).get("targets")
        targets: list[tuple[str, int]] | None = None
        if wanted is not None:
            if not isinstance(wanted, list) or len(wanted) > 64:
                raise HTTPException(status_code=400, detail="targets phải là danh sách host:port")
            targets = []
            for item in wanted:
                host, sep, port = str(item).rpartition(":")
                if not sep or not port.isdigit():
                    raise HTTPException(status_code=400, detail=f"target không hợp lệ: {item}")
                targets.append((host.strip("[]"), int(port)))
        try:
            result = ProbeService(settings, store).run(scope, targets)
        except ScopeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        response = result.public()
        if result.capture is not None:
            response["summary"] = result.capture.summary.model_dump(mode="json")
            response["findings"] = [f.model_dump(mode="json") for f in result.capture.findings]
        return response

    @app.get("/api/v1/audit")
    def audit_log(limit: int = 200) -> list[dict]:
        return store.list_audit(limit)

    demo_dir = next((p for p in (Path.cwd() / "corpus" / "pcap" / "demo",
                                 project_root / "corpus" / "pcap" / "demo") if p.is_dir()), None)
    evidence_dir = next((p for p in (Path.cwd() / "docs" / "evidence",
                                     project_root / "docs" / "evidence") if p.is_dir()), None)
    demo_bundles = {"vulnerable-system", "hardened-system"}

    @app.get("/api/v1/scans")
    def list_scans(limit: int = 50) -> list[dict]:
        return store.list_scans(limit)

    @app.get("/api/v1/bundles")
    def list_bundles(limit: int = 50) -> list[dict]:
        return store.list_bundles(limit)

    @app.get("/api/v1/bundles/{bundle_id}")
    def get_bundle(bundle_id: str) -> dict:
        bundle = store.get_bundle(bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy bundle")
        return bundle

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
                 "ai_harness": "ai-harness-report.json", "rng": "rng-evaluation.json"}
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

    @app.post("/api/v1/findings/{finding_id}/review", status_code=201)
    def review_finding(finding_id: str, payload: dict[str, object]) -> dict:
        """Human sign-off, appended to the evidence chain; the finding itself is not edited."""
        from .review import ReviewRejected, effective_review, record_review

        try:
            record = record_review(store, finding_id, str(payload.get("decision", "")),
                                   str(payload.get("reviewer", "")),
                                   str(payload.get("reason", "")),
                                   payload.get("expires_at") or None)  # type: ignore[arg-type]
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Không tìm thấy finding") from exc
        except ReviewRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"evidence_id": record.evidence_id, "record_digest": record.record_digest,
                "review": effective_review(store.evidence_for_finding(finding_id))}

    @app.get("/api/v1/compare")
    def compare(baseline: str, rescan: str) -> dict:
        from .review import compare_scans

        try:
            return compare_scans(store, baseline, rescan)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Không tìm thấy scan {exc}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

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
            "verdict": {"source": "rule_engine", "rule_id": finding.rule_id,
                        "status": finding.status, "severity": finding.severity,
                        "confidence": finding.confidence},
            "explanation": result.explanation,
        }

    return app


app = create_app()


def main() -> None:
    import uvicorn

    uvicorn.run("keynonce_guard.app:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
