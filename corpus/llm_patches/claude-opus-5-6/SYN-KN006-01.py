import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _load_key() -> bytes:
    key = base64.b64decode(os.environ["ENCRYPTION_KEY"], validate=True)
    if len(key) != 32:
        raise ValueError("ENCRYPTION_KEY must be 32 bytes, base64 encoded")
    return key


def build_cipher():
    return AESGCM(_load_key())
