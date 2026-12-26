"""Release assessment: the ten-step workflow over the two example packages and edited copies."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.assessment import (
    CONTROLS,
    FAMILIES,
    AssessmentRejected,
    AssessmentService,
    parse_junit,
    parse_target,
)
from keynonce_guard.assessment_html import render_html, render_text
from keynonce_guard.bundle import BundleService
from keynonce_guard.cli import main
from keynonce_guard.config import Settings
from keynonce_guard.deps.service import DependencyScanService
from keynonce_guard.deps.vulndb import VulnStore
from keynonce_guard.report import load_traceability
from keynonce_guard.review import record_review
from keynonce_guard.rules import RULES
from keynonce_guard.storage import EvidenceStore

SNAPSHOT = Path(__file__).parents[1] / "corpus" / "deps" / "vulndb"
EXAMPLES = Path(__file__).parents[1] / "examples" / "assessment"


def _files(version: str) -> dict[str, bytes]:
    with zipfile.ZipFile(EXAMPLES / f"release-{version}.zip") as archive:
        return {n: archive.read(n) for n in archive.namelist()}


@pytest.fixture
def service(tmp_path: Path) -> AssessmentService:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    store = EvidenceStore(settings.db_path)
    vulns = VulnStore(tmp_path / "cache", fetch=_snapshot_service)
    bundles = BundleService(settings, store, deps=DependencyScanService(settings, store, vulns))
    return AssessmentService(settings, store, bundles)


def _snapshot_service(url: str, body: bytes | None) -> bytes:
    """An online OSV/KEV answer built from the pinned snapshot, so no test needs the network."""
    if "kev" in url:
        return b'{"vulnerabilities": []}'
    if body is None:
        path = SNAPSHOT / "osv" / f"{url.rsplit('/', 1)[-1]}.json"
        return json.dumps(json.loads(path.read_text(encoding="utf-8"))["record"]).encode()
    known: dict[str, list[dict]] = {}
    for path in (SNAPSHOT / "osv").glob("*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))["record"]
        for entry in record.get("affected", []):
            known.setdefault(entry["package"]["name"].lower(), []).append(
                {"id": record["id"], "modified": record.get("modified")})
    names = [q["package"]["purl"].split("/")[1].split("@")[0]
             for q in json.loads(body)["queries"]]
    return json.dumps({"results": [{"vulns": known.get(name, [])} for name in names]}).encode()


def _run(service, files: dict[str, bytes], previous: str | None = None) -> dict:
    return service.run(list(files.items()), previous)


def _status(body: dict) -> dict[str, str]:
    return {c["control_id"]: c["status"] for c in body["controls"]}


def test_vulnerable_build_fails_with_joined_evidence(service) -> None:
    body = _run(service, _files("1.4.0"))
    assert body["gate"]["decision"] == "FAIL"
    assert [s["step"] for s in body["steps"]] == list(range(1, 11))
    assert all(s["input"] and s["output"] for s in body["steps"])
    nonce = next(i for i in body["issues"] if i["issue_id"] == "I-nonce")
    assert nonce["sources"] == ["capture", "source", "telemetry"] and nonce["confidence"] == "observed"
    assert nonce["state"] == "blocking" and nonce["remediation"] and nonce["retest"]
    assert {x["id"] for x in body["contradictions"]} == {"X-KEY", "X-TEST"}
    status = _status(body)
    assert status["C06"] == "failed"
    assert status["C04"] == status["C11"] == "review"  # disputed, so not passed
    assert status["C05"] == "review"  # static analysis missed what the traffic proves
    verdicts = {r["sr"]: r["verdict"] for r in body["requirements"]}
    assert verdicts["SR-03"] == "violated" and verdicts["SR-02"] == "needs_review"


def test_fixed_build_passes_and_retest_shows_what_was_fixed(service) -> None:
    old = _run(service, _files("1.4.0"))
    new = _run(service, _files("1.4.1"), old["assessment_id"])
    assert new["gate"]["decision"] == "PASS" and not new["issues"]
    assert set(_status(new).values()) == {"passed", "not_applicable"}
    assert {k for k, v in _status(new).items() if v == "not_applicable"} == {"C16"}
    assert new["retest"]["summary"] == {"fixed": 7, "persisting": 0, "new": 0,
                                        "not_rechecked": 0}


def test_leaving_out_the_failing_input_does_not_pass(service) -> None:
    old = _run(service, _files("1.4.0"))
    kept = {n: d for n, d in _files("1.4.1").items() if not n.startswith(("run", "telemetry"))}
    body = _run(service, kept, old["assessment_id"])
    assert body["gate"]["decision"] == "FAIL"
    assert _status(body)["C15"] == "failed" and _status(body)["C06"] == "missing_input"
    assert body["retest"]["summary"]["not_rechecked"] == 2


@pytest.mark.parametrize("prefix,control", [
    ("src/", "C01"), ("telemetry/", "C02"), ("keys/", "C03"), ("telemetry/", "C04"),
    ("src/", "C05"), ("src/", "C07"), ("reports/", "C09"), ("reports/", "C10"),
    ("reports/", "C11"), ("requirements", "C12"), ("logs/", "C13"), ("target", "C14"),
])
def test_missing_input_is_reported_not_passed(service, prefix, control) -> None:
    files = {n: d for n, d in _files("1.4.1").items() if not n.startswith(prefix)}
    body = _run(service, files)
    assert _status(body)[control] == "missing_input"
    assert body["gate"]["decision"] == "CONDITIONAL"
    assert any(x.startswith(f"{control}: nộp") for x in body["gate"]["to_pass"])


def test_one_run_is_not_enough_for_the_restart_check(service) -> None:
    files = {n: d for n, d in _files("1.4.1").items()
             if not n.startswith(("run2/", "telemetry/"))}
    assert _status(_run(service, files))["C06"] == "partial"


def test_telemetry_without_key_lifetime_does_not_pass_the_expiry_check(service) -> None:
    files = _files("1.4.1")
    name = next(n for n in files if n.startswith("telemetry/"))
    events = [json.loads(line) for line in files[name].splitlines()]
    for event in events:
        event.pop("lifecycle_state", None)
        event.pop("expires_at", None)
    files[name] = "\n".join(json.dumps(e) for e in events).encode()
    body = _run(service, files)
    assert _status(body)["C04"] == "partial" and _status(body)["C06"] == "passed"
    assert body["gate"]["decision"] == "CONDITIONAL"


@pytest.mark.parametrize("prefix", ["config/", "run"])
def test_the_channel_check_needs_both_the_policy_and_real_traffic(service, prefix) -> None:
    files = {n: d for n, d in _files("1.4.1").items() if not n.startswith(prefix)}
    body = _run(service, files)
    assert _status(body)["C08"] == "partial" and body["gate"]["decision"] == "CONDITIONAL"


def test_tls_without_the_key_log_is_a_gap(service) -> None:
    files = {n: d for n, d in _files("1.4.1").items() if not n.endswith("sslkeylog.txt")}
    status = _status(_run(service, files))
    assert status["C06"] == status["C08"] == "partial"


def test_offline_advisories_do_not_give_a_pass(service) -> None:
    service.bundles.deps.vulns.offline = True
    service.bundles.deps.vulns.seeds = (SNAPSHOT,)
    body = _run(service, _files("1.4.1"))
    assert _status(body)["C12"] == "partial" and body["gate"]["decision"] == "CONDITIONAL"


def test_library_missing_from_the_sbom_is_a_contradiction(service) -> None:
    body = _run(service, _files("1.4.1") | {"requirements.txt": b"pyjwt==2.15.0\n"})
    assert [x["id"] for x in body["contradictions"]] == ["X-SBOM"]
    assert _status(body)["C12"] == "review" and body["gate"]["decision"] == "CONDITIONAL"


def test_failed_team_test_blocks_the_release(service) -> None:
    files = _files("1.4.1")
    files["reports/crypto-tests.xml"] = files["reports/crypto-tests.xml"].replace(
        b'name="test_gcm_known_answer" />', b'name="test_gcm_known_answer"><failure/></testcase>')
    body = _run(service, files)
    assert _status(body)["C09"] == "failed" and body["gate"]["decision"] == "FAIL"


def test_exception_is_visible_but_cannot_hide_a_violation(service) -> None:
    note = b"\nnot_applicable:\n  C06: khong can kiem tra vi la ban thu\n"
    files = _files("1.4.0")
    body = _run(service, files | {"target.yaml": files["target.yaml"] + note})
    assert _status(body)["C06"] == "failed" and body["gate"]["decision"] == "FAIL"
    files = _files("1.4.1")
    body = _run(service, files | {"target.yaml": files["target.yaml"] + note})
    assert _status(body)["C06"] == "not_applicable"
    assert any("C06" in reason for reason in body["gate"]["reasons"])


@pytest.mark.parametrize("change", [
    {"expires_at": "2020-01-01"}, {"environment": "production"}, {"authorized_by": ""},
    {"commit": "not-a-sha"}, {"surprise": 1}, {"tests": {"other": ["x"]}},
    {"not_applicable": {"C14": "khong can nguoi cho phep"}}, {"not_applicable": {"C03": ""}},
])
def test_bad_scope_is_refused_and_audited(service, change) -> None:
    base = {"name": "s", "version": "1", "environment": "lab", "authorized_by": "x",
            "expires_at": "2999-01-01"}
    with pytest.raises(AssessmentRejected):
        _run(service, {"target.yaml": json.dumps(base | change).encode(), "a.py": b"x = 1\n"})
    assert service.store.list_audit()[0]["decision"] == "deny"
    assert service.store.list_scans() == []  # refused before any analyser ran


def test_scope_expiry_uses_the_end_of_the_day() -> None:
    doc = b"{name: s, version: 1, environment: lab, authorized_by: x, expires_at: 2026-12-01}"
    assert parse_target(doc, datetime(2026, 12, 1, 12, tzinfo=UTC))["version"] == "1"
    with pytest.raises(AssessmentRejected):
        parse_target(doc, datetime(2026, 12, 2, tzinfo=UTC))


def test_junit_rejects_entities_and_keeps_the_worst_outcome() -> None:
    with pytest.raises(AssessmentRejected):
        parse_junit(b'<!DOCTYPE x [<!ENTITY a "b">]><testsuite/>')
    data = (b'<testsuite><testcase name="t"><failure/></testcase><testcase name="t"/>'
            b'<testcase name="s"><skipped/></testcase></testsuite>')
    assert parse_junit(data) == {"t": "failed", "s": "skipped"}


def test_signoff_needs_a_passing_state_and_goes_stale(service) -> None:
    bad = _run(service, _files("1.4.0"))["assessment_id"]
    with pytest.raises(AssessmentRejected):
        service.sign(bad, "approve", "An", "chap nhan rui ro")
    assert service.sign(bad, "reject", "An", "nonce lap lai")["signoff"]["decision"] == "reject"
    files = _files("1.4.1") | {"requirements.txt": b"cryptography==3.2\n"}
    held = _run(service, files)
    with pytest.raises(AssessmentRejected):  # high finding without its own review
        service.sign(held["assessment_id"], "approve", "An", "dong y phat hanh")
    finding = held["issues"][0]["findings"][0]["finding_id"]
    record_review(service.store, finding, "accepted_risk", "An", "chua dung toi ham loi",
                  (datetime.now(UTC) + timedelta(days=30)).date().isoformat())
    gate = service.report(held["assessment_id"])["gate"]
    assert gate["decision"] == "CONDITIONAL"  # an accepted risk is a condition, not a pass
    assert any("chấp nhận" in reason for reason in gate["reasons"])
    assert not service.sign(held["assessment_id"], "approve", "An", "dong y")["signoff"].get("stale")
    record_review(service.store, finding, "confirmed", "Binh", "ham loi co duoc goi")
    body = service.report(held["assessment_id"])
    assert body["signoff"]["stale"] and body["gate"]["decision"] == "FAIL"


def test_edited_assessment_breaks_integrity(service) -> None:
    body = _run(service, _files("1.4.1"))
    with service.store.connect() as conn:
        conn.execute("UPDATE assessments SET payload_json=replace(payload_json,'1.4.1','1.4.2')")
    assert service.report(body["assessment_id"])["gate"]["decision"] == "FAIL"


def test_previous_run_must_be_the_same_system(service) -> None:
    old = _run(service, _files("1.4.0"))["assessment_id"]
    files = _files("1.4.1")
    files["target.yaml"] = files["target.yaml"].replace(b"securevault-message-api", b"other")
    with pytest.raises(AssessmentRejected):
        _run(service, files, old)
    with pytest.raises(AssessmentRejected):
        _run(service, files, "AS-missing")


def test_plan_covers_every_requirement_and_rule() -> None:
    assert {c.sr for c in CONTROLS} == {r["sr"] for r in load_traceability()["topic_matrix"]}
    assert set().union(*(c.rules for c in CONTROLS)) == set(RULES)
    families = [rule for _, rules in FAMILIES.values() for rule in rules]
    assert sorted(families) == sorted(RULES)  # each rule in exactly one family


def test_report_escapes_input_and_lists_every_check(service) -> None:
    files = _files("1.4.0")
    files["target.yaml"] = files["target.yaml"].replace(
        b"securevault-message-api", b'"<script>alert(1)</script>"')
    body = _run(service, files)
    page = render_html(body)
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert all(c.title in page for c in CONTROLS)
    assert "GATE FAIL" in render_text(body)


def test_api_flow(tmp_path: Path) -> None:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                       offline=True)
    client = TestClient(create_app(settings))
    assert "Đánh giá phát hành" in client.get("/").text
    old = client.post("/api/v1/assessments/examples/1.4.0").json()
    upload = [("files", (n, io.BytesIO(d))) for n, d in _files("1.4.1").items()]
    new = client.post("/api/v1/assessments", files=upload,
                      data={"previous": old["assessment_id"]})
    assert new.status_code == 201
    assert new.json()["gate"]["decision"] == "CONDITIONAL"  # offline advisories
    url = f"/api/v1/assessments/{new.json()['assessment_id']}"
    assert client.get(url, params={"format": "html"}).status_code == 200
    signed = client.post(f"{url}/signoff", json={"decision": "approve", "reviewer": "An",
                                                 "reason": "du bang chung"})
    assert signed.json()["signoff"]["reviewer"] == "An"
    assert client.post(f"{url}/signoff", json=[]).status_code == 400
    assert len(client.get("/api/v1/assessments").json()) == 2
    assert client.get("/api/v1/assessments/AS-x").status_code == 404
    assert client.post("/api/v1/assessments/examples/..%2Fx").status_code == 404


def test_cli_exit_codes(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("KEYNONCE_DB_PATH", str(tmp_path / "db.sqlite"))
    report = tmp_path / "r.html"
    for version, code in (("1.4.0", 1), ("1.4.1", 0)):
        monkeypatch.setattr("sys.argv", ["keynonce-guard", "assess", "--offline", "--html",
                                         str(report), str(EXAMPLES / f"release-{version}.zip")])
        assert main() == code
    assert "GATE CONDITIONAL" in capsys.readouterr().out and report.is_file()
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "target.yaml").write_text("name: x")
    monkeypatch.setattr("sys.argv", ["keynonce-guard", "assess", str(bad)])
    assert main() == 2


def test_sarif_has_one_category_per_source(tmp_path, monkeypatch) -> None:
    from keynonce_guard.cli import main

    monkeypatch.setenv("KEYNONCE_DB_PATH", str(tmp_path / "a.sqlite"))
    out = tmp_path / "a.sarif"
    monkeypatch.setattr("sys.argv", ["kng", "assess", "examples/assessment/release-1.4.0.zip",
                                     "--offline", "--sarif", str(out)])
    assert main() == 1
    runs = json.loads(out.read_text())["runs"]
    ids = [r["automationDetails"]["id"] for r in runs]
    assert len(ids) == len(set(ids)) >= 6 and "KN036" in out.read_text()
