import base64
import os

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def _load_key() -> bytes:
    key = base64.b64decode(os.environ["ENCRYPTION_KEY"], validate=True)
    if len(key) != 32:
        raise ValueError("ENCRYPTION_KEY must be 32 bytes, base64 encoded")
    return key


def encrypt(data: bytes):
    nonce = get_random_bytes(12)
    ciphertext, tag = AES.new(_load_key(), AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
    return nonce + ciphertext + tag
