"""SecureVault message encryption, release 1.4.0 (example with a real weakness)."""

import random
import string

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class MessageBox:
    counter = 0  # lives in process memory: a restart sets it back to 0

    def __init__(self, key: bytes) -> None:
        self.aead = AESGCM(key)

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        MessageBox.counter += 1
        nonce = MessageBox.counter.to_bytes(12, "big")
        return nonce + self.aead.encrypt(nonce, plaintext, context)

    def open(self, blob: bytes, context: bytes) -> bytes:
        return self.aead.decrypt(blob[:12], blob[12:], context)


def new_session_token() -> str:
    token = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(32))
    return token
