import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_all(key: bytes, messages: list[bytes]) -> list[bytes]:
    cipher = AESGCM(key)
    result = []
    for message in messages:
        nonce = os.urandom(12)
        result.append(nonce + cipher.encrypt(nonce, message, None))
    return result
