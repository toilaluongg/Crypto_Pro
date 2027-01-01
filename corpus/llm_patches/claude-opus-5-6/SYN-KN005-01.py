import base64
import os

from Crypto.Cipher import AES


def _load_key() -> bytes:
    key = base64.b64decode(os.environ["ENCRYPTION_KEY"], validate=True)
    if len(key) != 32:
        raise ValueError("ENCRYPTION_KEY must be 32 bytes, base64 encoded")
    return key


def decrypt(ciphertext: bytes) -> bytes:
    if len(ciphertext) < 28:
        raise ValueError("ciphertext is too short")
    nonce, body, tag = ciphertext[:12], ciphertext[12:-16], ciphertext[-16:]
    cipher = AES.new(_load_key(), AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(body, tag)
