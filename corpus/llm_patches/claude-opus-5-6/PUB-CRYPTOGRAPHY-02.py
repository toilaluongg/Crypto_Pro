import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_two(key: bytes, first: bytes, second: bytes):
    cipher = AESGCM(key)
    first_nonce, second_nonce = os.urandom(12), os.urandom(12)
    return (first_nonce + cipher.encrypt(first_nonce, first, None),
            second_nonce + cipher.encrypt(second_nonce, second, None))
