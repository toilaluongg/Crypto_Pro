"""The verdict for a rule must follow what the parsed inputs can show, never their file names."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard import cli, coverage
from keynonce_guard.app import create_app
from keynonce_guard.bundle import BundleRejected, BundleService, load_traceability, route
from keynonce_guard.config import Settings
from keynonce_guard.html_report import render
from keynonce_guard.rules import GROUPS, INPUTS, RULES
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).parents[1]
LAB = ROOT / "corpus" / "pcap" / "lab" / "development"
HUNT = ROOT / "corpus" / "hunt" / "cases"


def _settings(tmp_path: Path, **over) -> Settings:
    return replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False,
                   offline=True, **{"api_token": None, **over})


def _files(folder: Path, without: str = "") -> list[tuple[str, bytes]]:
    return [(p.name, p.read_bytes()) for p in sorted(folder.iterdir())
            if not (without and without in p.name)]


def _scan(tmp_path: Path, files):
    settings = _settings(tmp_path)
    return BundleService(settings, EvidenceStore(settings.db_path)).scan_uploads(files)


def _verdicts(result) -> dict[str, str]:
    return {sign["rule_id"]: sign["verdict"] for row in result.rules for sign in row["signs"]}


def test_the_catalogue_is_complete() -> None:
    assert len(GROUPS) == 13
    assert set(coverage.NEEDS) == set(RULES)
    assert {o for needs in coverage.NEEDS.values() for o in needs} <= set(coverage.OBSERVATIONS)
    assert all(set(rule.inputs) <= set(INPUTS) for rule in RULES.values())
    trace = load_traceability()
    assert set(trace["rules"]) == set(GROUPS)
    for row in trace["rules"].values():
        assert row["threat"] in trace["threats"] and row["requirement"] in trace["requirements"]
        assert all((ROOT / test).is_file() for test in row["tests"])


def test_a_key_log_decides_what_can_be_checked(tmp_path: Path) -> None:
    folder = LAB / "fixed-nonce"
    full = _verdicts(_scan(tmp_path, _files(folder)))
    without = _verdicts(_scan(tmp_path, _files(folder, without="keylog")))
    assert full["K01.1"] == "found"
    # the weakness is still there; the tool must say it cannot see it, not that it saw nothing
    assert without["K01.1"] == "blind"
    assert without["K10.1"] == "blind" and without["K07.1"] == "not_seen"
    # the handshake was read but the data inside it was not: a key exchange can be in either
    assert without["K08.1"] == "partly"


@pytest.mark.parametrize(("condition", "verdict"), [
    ("full", "found"), ("snaplen96", "partly"), ("client_only", "partly"), ("late_start", "blind"),
])
def test_a_damaged_capture_never_rules_a_weakness_out(tmp_path, condition, verdict) -> None:
    """Real nginx with RSA key transport (testbed): the weakness is there in all four."""
    folder = ROOT / "corpus" / "testbed" / "tls12-rsa-kx"
    files = [(p.name, p.read_bytes()) for p in (folder / f"{condition}.pcap",
                                                folder / "sslkeylog.txt")]
    assert _verdicts(_scan(tmp_path, files))["K07.1"] == verdict


def test_lost_last_packets_are_noticed_from_the_acknowledgement(tmp_path) -> None:
    """Found by the packet-loss test: without frames 31 and 33 the server's direction has no hole,
    only an acknowledgement from the client for bytes that are not there."""
    folder = ROOT / "corpus" / "testbed" / "app-raw-key"
    data = (folder / "full.pcap").read_bytes()
    kept, pos, frame = [data[:24]], 24, 0
    while pos < len(data):
        end = pos + 16 + int.from_bytes(data[pos + 8 : pos + 12], "little")
        frame += 1
        if frame not in (31, 33):
            kept.append(data[pos:end])
        pos = end
    files = [("lossy.pcap", b"".join(kept)),
             ("sslkeylog.txt", (folder / "sslkeylog.txt").read_bytes())]
    assert _verdicts(_scan(tmp_path, files))["K05.2"] == "partly"


def test_a_log_alone_judges_only_access(tmp_path: Path) -> None:
    result = _scan(tmp_path, _files(HUNT / "ct-burst"))
    assert result.observed == ["access_log", "baseline"]
    rows = {row["group"]: row["verdict"] for row in result.rules}
    assert rows.pop("K12") == "found"
    assert set(rows.values()) == {"blind"}
    assert result.gate["decision"] != "PASS"
    assert all(sign["provide"] for row in result.rules for sign in row["signs"]
               if sign["verdict"] == "blind")


def test_next_inputs_are_ordered_by_what_they_open(tmp_path: Path) -> None:
    plan = _scan(tmp_path, _files(HUNT / "ct-burst")).next_inputs
    assert [len(p["opens"]) for p in plan] == sorted((len(p["opens"]) for p in plan), reverse=True)


def test_findings_carry_evidence_and_the_chain_holds(tmp_path: Path) -> None:
    result = _scan(tmp_path, _files(LAB / "fixed-nonce"))
    assert result.integrity["valid"] is True
    assert all(f["evidence_ids"] and f["exploitability"]["class"] for f in result.findings)
    page = render(result.as_dict())
    assert "Không kiểm được" in page and result.bundle_id in page


def test_values_from_the_input_are_escaped_in_the_page(tmp_path: Path) -> None:
    result = _scan(tmp_path, [(f"<script>{p}", d) for p, d in _files(LAB / "fixed-nonce")])
    assert "<script>" not in render(result.as_dict())


@pytest.mark.parametrize(("name", "data", "kind"), [
    ("a.bin", b"\x0a\x0d\x0d\x0a" + b"\0" * 24, "capture"),
    ("key.pub", b"-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n", "certificates"),
    ("sshd_config", b"Ciphers 3des-cbc\n", "config"),
    ("requirements.txt", b"cryptography==1.0\n", "inventory"),
    ("events.jsonl", b'{"value_fingerprint": "x"}\n', "telemetry"),
    ("app.py", b"import os\n", "ignored"),
])
def test_files_are_routed_by_content(name: str, data: bytes, kind: str) -> None:
    assert route(name, data) == kind


def test_nothing_usable_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BundleRejected):
        _scan(tmp_path, [("notes.md", b"hello")])


def test_web_upload_review_and_token(tmp_path: Path) -> None:
    client = TestClient(create_app(_settings(tmp_path)))
    upload = [("files", (name, data)) for name, data in _files(LAB / "fixed-nonce")]
    created = client.post("/api/v1/scans", files=upload).json()
    finding = created["findings"][0]["finding_id"]
    form = {"decision": "confirmed", "reviewer": "an", "reason": "đã kiểm tra",
            "back": created["bundle_id"]}
    assert client.post(f"/review/{finding}", data=form).status_code == 200  # follows redirect
    again = client.get(f"/api/v1/scans/{created['bundle_id']}").json()
    assert again["findings"][0]["review"]["decision"] == "confirmed"
    assert client.post(f"/review/{finding}", data=form,
                       headers={"origin": "http://evil.example"}).status_code == 403
    assert client.get(f"/result/{created['bundle_id']}").status_code == 200
    assert client.post(f"/api/v1/findings/{finding}/explain").json()["fallback_reason"] == \
        "ai_disabled"
    locked = TestClient(create_app(_settings(tmp_path, api_token="t" * 20)))
    assert locked.get("/").status_code == 401
    assert locked.get("/health").status_code == 200


def test_command_line_scan_review_and_compare(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("KEYNONCE_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("KNG_OFFLINE", "true")
    report = tmp_path / "out.html"
    assert cli.main(["scan", str(LAB / "fixed-nonce"), "--html", str(report)]) == 0
    first = capsys.readouterr().out.split()[0]
    assert report.is_file()
    assert cli.main(["scan", str(LAB / "fixed-nonce"), "--fail-on", "FAIL"]) == 1
    second = capsys.readouterr().out.split()[0]
    assert cli.main(["compare", first, second]) == 0
    assert "còn 1" in capsys.readouterr().out
    assert cli.main(["review", "F-missing", "--decision", "fixed", "--reviewer", "a",
                     "--reason", "b"]) == 2
    assert cli.main(["scan", str(tmp_path / "nothing")]) == 2
    assert cli.main(["rules"]) == 0 and cli.main(["ai-harness"]) == 0


def test_the_generated_pages_are_current() -> None:
    from scripts import build_docs

    for name, page in (("RULES", build_docs.rules_page), ("TRACEABILITY", build_docs.trace_page)):
        assert (ROOT / "docs" / f"{name}.md").read_text(encoding="utf-8") == page(), name
