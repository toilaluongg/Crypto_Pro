"""SecureVault message encryption, release 1.4.1 (nonce counter survives a restart)."""

import fcntl
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class NonceCounter:
    """One counter per key, reserved on disk under a lock before the nonce is used."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def reserve(self) -> bytes:
        with open(self.path, "a+b") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.seek(0)
            value = int(handle.read() or b"0") + 1
            handle.seek(0)
            handle.truncate()
            handle.write(str(value).encode())
            handle.flush()
            os.fsync(handle.fileno())
        return value.to_bytes(12, "big")


class MessageBox:
    def __init__(self, key: bytes, state: Path) -> None:
        self.aead = AESGCM(key)
        self.nonces = NonceCounter(state)

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        nonce = self.nonces.reserve()
        return nonce + self.aead.encrypt(nonce, plaintext, context)

    def open(self, blob: bytes, context: bytes) -> bytes:
        return self.aead.decrypt(blob[:12], blob[12:], context)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)
