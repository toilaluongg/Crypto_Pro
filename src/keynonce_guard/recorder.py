"""Record nonce use of a running service as telemetry that `assess` and `telemetry-scan` read.

Standard library only, so this one file can also be copied into the service:

    recorder = NonceRecorder("telemetry.jsonl", component="payment-api")
    aead = recorder.wrap(AESGCM(key), key_id="kms-key-2026")
    aead.encrypt(nonce, data, aad)      # works as before, plus one JSON line

The nonce is written only as HMAC-SHA256 under KNG_TELEMETRY_KEY, a separate monitoring key of at
least 32 bytes. Use the same one for every run and worker, or repeats will not match. The key, the
plaintext and the raw nonce are never written. A full disk does not stop the service: the event is
dropped and counted in `dropped`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

PROFILES = {"AESGCM": "AES-GCM", "ChaCha20Poly1305": "ChaCha20-Poly1305", "AESCCM": "AES-CCM",
            "AESGCMSIV": "AES-GCM-SIV", "AESOCB3": "AES-OCB3"}


class NonceRecorder:
    def __init__(self, path: str | os.PathLike[str], component: str, *,
                 monitoring_key: bytes | None = None, device: str | None = None,
                 provider: str = "unknown") -> None:
        key = monitoring_key or os.environ.get("KNG_TELEMETRY_KEY", "").encode()
        if len(key) < 32:
            raise ValueError("KNG_TELEMETRY_KEY phải có ít nhất 32 byte")
        self._key = key
        self.path = os.fspath(path)
        self.component, self.provider = component, provider
        self.device = device or socket.gethostname() or "device"
        self.boot_id = uuid4().hex  # one value per service start; forked workers share it
        self.dropped = 0

    def wrap(self, aead: Any, key_id: str, *, profile: str | None = None,
             expires_at: datetime | None = None) -> _RecordedAead:
        name = profile or PROFILES.get(type(aead).__name__, type(aead).__name__)
        return _RecordedAead(self, aead, key_id, name, expires_at)

    def record(self, operation: str, nonce: bytes, key_id: str, profile: str,
               expires_at: datetime | None = None) -> None:
        event = {
            "event_id": uuid4().hex, "timestamp": datetime.now(UTC).isoformat(),
            "component_id": self.component, "device_id": self.device, "boot_id": self.boot_id,
            "worker_id": f"pid-{os.getpid()}", "operation": operation, "material_type": "nonce",
            "algorithm_profile": profile, "generator_provider": self.provider,
            "key_id_hash": "sha256:" + hashlib.sha256(key_id.encode()).hexdigest(),
            "value_fingerprint": "hmac-sha256:" + hmac.new(
                self._key, bytes(nonce), hashlib.sha256).hexdigest(),
            "value_bits": len(nonce) * 8,
        }
        if expires_at is not None:
            event["expires_at"] = expires_at.isoformat()
        line = (json.dumps(event, sort_keys=True) + "\n").encode()
        try:  # one O_APPEND write per event: lines of several workers do not mix
            handle = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(handle, line)
            finally:
                os.close(handle)
        except OSError:
            self.dropped += 1


class _RecordedAead:
    def __init__(self, recorder: NonceRecorder, aead: Any, key_id: str, profile: str,
                 expires_at: datetime | None) -> None:
        self._recorder, self._aead = recorder, aead
        self._about = (key_id, profile, expires_at)

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None = None) -> bytes:
        sealed = self._aead.encrypt(nonce, data, associated_data)
        self._recorder.record("encrypt", nonce, *self._about)
        return sealed

    def __getattr__(self, name: str) -> Any:
        return getattr(self._aead, name)
