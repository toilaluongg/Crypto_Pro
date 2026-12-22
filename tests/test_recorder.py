"""The recorder on a running AEAD: a reset counter is found, and nothing secret is written."""
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from keynonce_guard.recorder import NonceRecorder
from keynonce_guard.storage import EvidenceStore
from keynonce_guard.telemetry import TelemetryScanService

MONITOR = b"monitoring-key-for-tests-only-32b"


def _service_run(path, key: bytes, start: int) -> None:
    aead = NonceRecorder(path, "vault", monitoring_key=MONITOR).wrap(AESGCM(key), "key-2026")
    for count in range(start, start + 5):
        nonce = count.to_bytes(12, "big")
        assert aead.decrypt(nonce, aead.encrypt(nonce, b"hello", b"aad"), b"aad") == b"hello"


@pytest.mark.parametrize(("second_start", "expected"), [(0, {"KN026"}), (5, set())])
def test_recorded_restart(tmp_path, second_start: int, expected: set[str]) -> None:
    path, key = tmp_path / "telemetry.jsonl", AESGCM.generate_key(256)
    _service_run(path, key, 0)
    _service_run(path, key, second_start)
    content = path.read_bytes()
    result = TelemetryScanService(EvidenceStore(tmp_path / "db.sqlite")).scan_jsonl(content)
    assert result.event_count == 10
    assert {f.rule_id for f in result.findings} == expected
    for secret in (key, key.hex().encode(), b"hello", (3).to_bytes(12, "big").hex().encode(),
                   b"key-2026", MONITOR):
        assert secret not in content


def test_short_monitoring_key_is_refused_and_a_write_error_is_counted(tmp_path) -> None:
    with pytest.raises(ValueError):
        NonceRecorder(tmp_path / "t.jsonl", "vault", monitoring_key=b"short")
    recorder = NonceRecorder(tmp_path / "missing" / "t.jsonl", "vault", monitoring_key=MONITOR)
    recorder.wrap(AESGCM(bytes(32)), "k").encrypt(bytes(12), b"x")
    assert recorder.dropped == 1
