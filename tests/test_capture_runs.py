"""Many files are not many runs: run assignment, duplicates and per-run attribution."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from keynonce_guard.capture.ingest import CaptureRejected
from keynonce_guard.capture.runs import assign_runs, parse_runs_manifest
from keynonce_guard.capture.service import CaptureScanService
from keynonce_guard.config import Settings
from keynonce_guard.report import build_report, render_html
from keynonce_guard.storage import EvidenceStore

PCAP = Path(__file__).parents[1] / "corpus" / "pcap" / "lab" / "development"


def _read(case: str, name: str) -> bytes:
    return (PCAP / case / name).read_bytes()


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buf.getvalue()


def _service(tmp_path: Path) -> tuple[CaptureScanService, EvidenceStore, Settings]:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)
    store = EvidenceStore(settings.db_path)
    return CaptureScanService(settings, store), store, settings


def test_three_run_folders_with_two_captures_each(tmp_path: Path) -> None:
    rsa, tls13 = "tls12-static-rsa", "hardened-tls13"
    bundle = _zip({
        "evidence/run1/01-key-exchange.pcapng": _read(rsa, "01-key-exchange.pcapng"),
        "evidence/run1/02-encrypt-decrypt.pcapng": _read(rsa, "02-encrypt-decrypt.pcapng"),
        "evidence/run2/03-kms-store-key.pcapng": _read(rsa, "03-kms-store-key.pcapng"),
        "evidence/run2/04-encrypt-decrypt-later.pcapng": _read(rsa,
                                                               "04-encrypt-decrypt-later.pcapng"),
        # same file names as run1, different program state: must stay separate
        "evidence/run3/01-key-exchange.pcapng": _read(tls13, "01-key-exchange.pcapng"),
        "evidence/run3/02-encrypt-decrypt.pcapng": _read(tls13, "02-encrypt-decrypt.pcapng"),
    })
    service, store, settings = _service(tmp_path)
    result = service.scan_uploads([("bundle.zip", bundle)])
    runs = result.stats.runs
    assert result.stats.files == 6
    assert runs["run_count"] == 3 and runs["run_count_status"] == "identified"
    assert runs["methods"] == ["directory"]
    assert {r: len(v["files"]) for r, v in runs["runs"].items()} == {"run1": 2, "run2": 2,
                                                                     "run3": 2}
    assert all(v["packets"] > 0 for v in runs["runs"].values())
    kn010 = [f for f in result.findings if f.rule_id == "KN010"]
    assert kn010 and all(set(f.evidence["runs"]) <= {"run1", "run2"} for f in kn010)
    assert runs["runs"]["run3"]["finding_ids"] == []
    report = build_report(store, result.summary.scan_id, settings)
    assert report["findings"][0]["runs"]
    assert not any("Chưa xác định được lần chạy" in x for x in report["limitations"])
    assert "Lần chạy (3, identified)" in render_html(report)


def test_loose_files_do_not_claim_a_run_count(tmp_path: Path) -> None:
    case = "tls12-static-rsa"
    service, store, settings = _service(tmp_path)
    result = service.scan_uploads([(n, _read(case, n)) for n in (
        "01-key-exchange.pcapng", "02-encrypt-decrypt.pcapng")])
    runs = result.stats.runs
    assert runs["run_count"] == 0 and runs["run_count_status"] == "unknown"
    assert len(runs["unassigned_files"]) == 2
    assert all(f.evidence["runs"] == [] for f in result.findings)
    report = build_report(store, result.summary.scan_id, settings)
    assert any("Chưa xác định được lần chạy" in x for x in report["limitations"])


def test_duplicate_content_is_skipped_and_not_double_counted(tmp_path: Path) -> None:
    case = "tls12-gcm-counter-nonce"
    data = _read(case, "01-kms-tls12-session.pcapng")
    other = _read(case, "02-kms-tls12-session.pcapng")
    service, _, _ = _service(tmp_path)
    unique = service.scan_uploads([("bundle.zip", _zip({"run1/session.pcapng": data,
                                                        "run2/other.pcapng": other}))])
    result = service.scan_uploads([("bundle.zip", _zip({
        "run1/session.pcapng": data, "run2/session.pcapng": data, "run2/other.pcapng": other}))])
    assert result.stats.files == 2
    assert result.stats.runs["duplicate_files"] == {"run2/session.pcapng": "run1/session.pcapng"}
    assert sorted(f.rule_id for f in result.findings) == sorted(f.rule_id
                                                               for f in unique.findings)
    assert result.stats.packets == unique.stats.packets
    assert any("trùng nội dung" in w for w in result.stats.warnings)


def test_manifest_and_file_name_tokens(tmp_path: Path) -> None:
    case = "tls12-static-rsa"
    manifest = json.dumps({"runs": {"build-7-a": ["01-key-exchange.pcapng"],
                                    "build-7-b": ["02-encrypt-decrypt.pcapng"]}}).encode()
    service, _, _ = _service(tmp_path)
    result = service.scan_uploads([
        ("01-key-exchange.pcapng", _read(case, "01-key-exchange.pcapng")),
        ("02-encrypt-decrypt.pcapng", _read(case, "02-encrypt-decrypt.pcapng")),
        ("runs.json", manifest)])
    assert set(result.stats.runs["runs"]) == {"build-7-a", "build-7-b"}
    assert result.stats.runs["methods"] == ["manifest"]
    runs, method = assign_runs(["capture_run-2_client.pcapng", "lan3.pcap", "server.pcapng",
                                "runner.pcap"])
    assert runs == {"capture_run-2_client.pcapng": "run-2", "lan3.pcap": "run-3",
                    "server.pcapng": None, "runner.pcap": None}
    assert method["server.pcapng"] == "unassigned"


@pytest.mark.parametrize("payload", [b"{", b'{"runs": []}', b'{"runs": {"../x": ["a.pcap"]}}',
                                     b'{"runs": {"a": ["x.pcap"], "b": ["x.pcap"]}}'])
def test_bad_run_manifest_is_rejected(payload: bytes, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        parse_runs_manifest(payload)
    service, _, _ = _service(tmp_path)
    with pytest.raises(CaptureRejected):
        service.scan_uploads([("a.pcapng", _read("tls12-static-rsa", "01-key-exchange.pcapng")),
                              ("runs.json", payload)])


def test_files_beyond_the_listed_occurrences_are_kept() -> None:
    from keynonce_guard.capture.detectors import MAX_OCCURRENCES, FindingBuilder
    from keynonce_guard.models import FindingStatus

    builder = FindingBuilder()
    group = builder.group("KN018", "k", FindingStatus.DYNAMIC_CONFIRMED)
    for run in ("run1/a.pcap", "run2/a.pcap"):
        for frame in range(MAX_OCCURRENCES + 1):
            group.add(run, frame, "flow")
    evidence = builder.findings("CS-1")[0].evidence
    assert len(evidence["occurrences"]) == MAX_OCCURRENCES
    assert evidence["files"] == ["run1/a.pcap", "run2/a.pcap"] and evidence["cross_file"]
