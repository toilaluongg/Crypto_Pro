"""Failure paths of the AI adapter and the untrusted upload loaders."""
from __future__ import annotations

import asyncio
import io
import json
import stat
import zipfile
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from keynonce_guard import ai as ai_module
from keynonce_guard.ai import AIAdapter
from keynonce_guard.capture.ingest import (
    MAX_KEYLOG_BYTES,
    MAX_TOPOLOGY_BYTES,
    PCAPNG_MAGIC,
    CaptureRejected,
    load_capture_uploads,
)
from keynonce_guard.config import Settings
from keynonce_guard.ingest import UploadRejected, load_upload
from keynonce_guard.models import (
    Confidence,
    EvidenceRecord,
    Finding,
    FindingStatus,
    Location,
    Severity,
)

SECRET_SOURCE = "API_KEY = 'source-canary-do-not-send'"


def _settings(**changes) -> Settings:
    base = replace(Settings.from_env(), db_path=Path("unused.sqlite"), ai_enabled=True,
                   ai_api_key="test-key-not-real", ai_model="test-model",
                   ai_base_url="https://ai.invalid/v1")
    return replace(base, **changes)


def _finding() -> tuple[Finding, list[EvidenceRecord]]:
    finding = Finding(scan_id="S-1", rule_id="KN001", category="nonce", cwe_id="CWE-323",
                      severity=Severity.HIGH, confidence=Confidence.HIGH,
                      status=FindingStatus.STATIC_SUSPICION,
                      location=Location(path="app.py", line=3, column=0),
                      evidence={"snippet": SECRET_SOURCE}, recommendation="Dùng nonce ngẫu nhiên.")
    evidence = [EvidenceRecord(run_id="S-1", target_digest="sha256:00", tool_id="static",
                               tool_version="1", rule_id="KN001",
                               observed={"reason_codes": ["constant_nonce"]})]
    return finding, evidence


def _explanation(finding: Finding, evidence_ids: list[str], **changes) -> str:
    body = {"finding_id": finding.finding_id, "summary": "Nonce cố định.",
            "observed_evidence": ["x"], "evidence_ids": evidence_ids,
            "risk_context": "Lặp nonce.", "recommendation": "Sinh nonce mới.",
            "limitations": "Chỉ dựa trên evidence."}
    body.update(changes)
    return json.dumps(body)


def _serve(monkeypatch: pytest.MonkeyPatch, replies: list) -> list[dict]:
    """Route the adapter's HTTP client to canned replies; return the requests it sent."""
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        reply = replies[min(len(sent) - 1, len(replies) - 1)]
        if isinstance(reply, int):
            return httpx.Response(reply)
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})

    real = httpx.AsyncClient
    monkeypatch.setattr(ai_module.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return sent


def _explain(settings: Settings):
    finding, evidence = _finding()
    return finding, evidence, asyncio.run(AIAdapter(settings).explain(finding, evidence))


@pytest.mark.parametrize(("changes", "reason"), [
    ({"ai_enabled": False}, "ai_disabled"),
    ({"ai_api_key": ""}, "ai_not_configured"),
    ({"ai_model": ""}, "ai_not_configured"),
])
def test_ai_disabled_or_unconfigured_uses_deterministic_fallback(changes, reason) -> None:
    finding, evidence, result = _explain(_settings(**changes))
    assert result.provider == "deterministic-fallback" and result.fallback_reason == reason
    assert result.explanation.evidence_ids == [e.evidence_id for e in evidence]
    assert result.explanation.recommendation == finding.recommendation


def test_ai_valid_answer_is_accepted_and_payload_has_no_raw_source(
        monkeypatch: pytest.MonkeyPatch) -> None:
    finding, evidence = _finding()
    sent = _serve(monkeypatch, [_explanation(finding, [evidence[0].evidence_id])])
    result = asyncio.run(AIAdapter(_settings()).explain(finding, evidence))
    assert result.provider == "openai-compatible" and result.validated
    assert len(sent) == 1 and "source-canary" not in json.dumps(sent)
    assert sent[0]["temperature"] == 0


@pytest.mark.parametrize(("reply", "error"), [
    (500, "HTTPStatusError"),
    ("not json", "ValidationError"),
    ("{}", "ValidationError"),
    ("unknown-evidence", "AIValidationError"),
    ("wrong-finding", "AIValidationError"),
    ("invented-cve", "AIValidationError"),
    ("no-evidence", "AIValidationError"),
])
def test_ai_bad_answers_retry_once_then_fall_back(monkeypatch: pytest.MonkeyPatch,
                                                  reply, error) -> None:
    finding, evidence = _finding()
    ev_id = evidence[0].evidence_id
    canned = {"unknown-evidence": _explanation(finding, ["EV-made-up"]),
              "wrong-finding": _explanation(finding, [ev_id], finding_id="F-other"),
              "invented-cve": _explanation(finding, [ev_id], summary="Xem CVE-2099-0001."),
              "no-evidence": _explanation(finding, [])}.get(reply, reply)
    sent = _serve(monkeypatch, [canned])
    result = asyncio.run(AIAdapter(_settings()).explain(finding, evidence))
    assert result.provider == "deterministic-fallback"
    assert result.fallback_reason == f"validation_failed:{error}"
    assert len(sent) == 2 and error in sent[1]["messages"][1]["content"]
    assert result.explanation.recommendation == finding.recommendation


def test_ai_recovers_when_retry_is_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    finding, evidence = _finding()
    _serve(monkeypatch, [503, _explanation(finding, [evidence[0].evidence_id])])
    result = asyncio.run(AIAdapter(_settings()).explain(finding, evidence))
    assert result.provider == "openai-compatible"


# ------------------------------------------------------------------ source uploads
def _zip(entries: list[tuple[str, bytes]], symlink: str | None = None,
         stored: bool = False) -> bytes:
    buffer = io.BytesIO()
    method = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(buffer, "w", method) as archive:
        archive.writestr(zipfile.ZipInfo("pkg/"), b"")
        for name, data in entries:
            archive.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, b"/etc/passwd")
    return buffer.getvalue()


@pytest.mark.parametrize(("name", "content", "message"), [
    ("a.py", b"x" * (64 * 1024 * 1024 + 1), "64 MB"),
    ("a.txt", b"x", ".js, .ts hoặc .zip"),
    ("../a.py", b"x = 1", "không an toàn"),
    ("/abs/a.py", b"x = 1", "không an toàn"),
    ("C:/a.py", b"x = 1", "tuyệt đối"),
    ("a.py", b"x\x00", "NUL"),
    ("a.py", "x = 'é'".encode("latin-1"), "UTF-8"),
    ("a.zip", b"not a zip", "ZIP không hợp lệ"),
    ("a.zip", _zip([("pkg/readme.md", b"#")]), "không chứa tệp .py"),
    ("a.zip", _zip([("pkg/a.py", b"x=1")], symlink="pkg/link.py"), "symlink"),
    ("a.zip", _zip([("pkg/inner.zip", b"PK")]), "lồng"),
    ("a.zip", _zip([("pkg/bomb.py", b"#" * 300_000)]), "nén bất thường"),
])
def test_source_upload_rejections(name, content, message) -> None:
    with pytest.raises(UploadRejected, match=message):
        load_upload(name, content, _settings())


def test_source_zip_limits_on_file_count_and_unpacked_size() -> None:
    many = _zip([(f"pkg/m{i}.py", b"x = 1\n") for i in range(4)])
    with pytest.raises(UploadRejected, match="Số tệp nguồn"):
        load_upload("a.zip", many, _settings(max_python_files=3))
    big = _zip([("pkg/a.py", b"x = 1\n" * 50), ("pkg/b.py", b"y = 2\n" * 50)], stored=True)
    with pytest.raises(UploadRejected, match="sau giải nén"):
        load_upload("a.zip", big, _settings(max_unpacked_bytes=400))
    files = load_upload("a.zip", _zip([("pkg/ok.py", b"x = 1\n"), ("pkg/n.md", b"#")]),
                        _settings())
    assert [f.path for f in files] == ["pkg/ok.py"]


# ------------------------------------------------------------------ capture uploads
PCAPNG = PCAPNG_MAGIC + b"\x00" * 28


@pytest.mark.parametrize(("items", "message"), [
    ([], "ít nhất một"),
    ([("a.exe", b"MZ")], "không được hỗ trợ"),
    ([("a.pcap", PCAPNG), ("a.pcap", PCAPNG + b"1")], "trùng"),
    ([("a.pcap", b"GIF89a")], "không phải pcap"),
    ([("sslkeylog.txt", b"CLIENT_RANDOM a b")], "không chứa tệp pcap"),
    ([("a.pcap", PCAPNG), ("sslkeylog.txt", b"x" * (MAX_KEYLOG_BYTES + 1))], "Key log"),
    ([("a.pcap", PCAPNG), ("topology.json", b"{" * (MAX_TOPOLOGY_BYTES + 1))], "vượt giới hạn"),
    ([("a.pcap", PCAPNG), ("topology.json", b"not json")], "không hợp lệ"),
    ([("a.pcap", PCAPNG), ("topology.json", b"[]")], "object 'hosts'"),
    ([("a.pcap", PCAPNG), ("runs.json", b"[1]")], "runs.json cần dạng"),
    ([("b.zip", b"nope")], "ZIP không hợp lệ"),
    ([("b.zip", _zip([("c/a.pcap", PCAPNG)], symlink="c/l.pcap"))], "symlink"),
    ([("b.zip", _zip([("c/x.zip", b"PK")]))], "lồng"),
    ([("b.zip", _zip([("c/a.pcap", b"\x0a\x0d\x0d\x0a" + b"\x00" * 300_000)]))], "nén bất thường"),
])
def test_capture_upload_rejections(items, message) -> None:
    with pytest.raises(CaptureRejected, match=message):
        load_capture_uploads(items, _settings())


def test_capture_limits_duplicates_and_topology_filtering() -> None:
    with pytest.raises(CaptureRejected, match="Tổng dung lượng"):
        load_capture_uploads([("a.pcap", PCAPNG)], _settings(max_capture_bytes=8))
    two = [("a.pcap", PCAPNG), ("b.pcap", PCAPNG + b"2")]
    with pytest.raises(CaptureRejected, match="Số tệp capture"):
        load_capture_uploads(two, _settings(max_capture_files=1))
    topology = json.dumps({"hosts": {"10.0.0.1": "kms", "10.0.0.2": 5,
                                     "10.0.0.3": "x" * 41}}).encode()
    bundle = load_capture_uploads(
        [("a.pcap", PCAPNG), ("copy.pcap", PCAPNG), ("topology.json", topology),
         ("b.zip", _zip([("c/b.pcap", PCAPNG + b"b"), ("c/notes.md", b"#")]))], _settings())
    assert [f.path for f in bundle.files] == ["a.pcap", "c/b.pcap"]
    assert bundle.duplicates == {"copy.pcap": "a.pcap"}
    assert bundle.topology == {"10.0.0.1": "kms"}
