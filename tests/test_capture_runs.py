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


