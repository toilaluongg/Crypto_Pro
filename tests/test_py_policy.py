"""Algorithm and parameter checks for Python. All inputs are written by the project."""

import pytest

from keynonce_guard.analyzer import CryptoAnalyzer

HEAD = """import hashlib, hmac, os, random, secrets, jwt
from Crypto.Cipher import AES, ARC4, DES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
"""


def rules(code: str, path: str = "app.py") -> set[str]:
    return {f.rule_id for f in CryptoAnalyzer().analyze(HEAD + code, path, "S")}


MISUSE = {
    "ecb": ("def f(k): return AES.new(k, AES.MODE_ECB)", "KN013"),
    "ecb_hazmat": ("def f(k): return Cipher(algorithms.AES(k), modes.ECB())", "KN013"),
    "des": ("def f(k, iv): return DES.new(k, DES.MODE_CBC, iv)", "KN031"),
    "rc4_through_name": ("algo = ARC4\ndef f(k): return algo.new(k)", "KN031"),
    "triple_des": ("def f(k, m): return Cipher(algorithms.TripleDES(k), m)", "KN031"),
    "md5": ("def f(d): return hashlib.md5(d)", "KN032"),
    "hash_by_name": ("def name(): return 'sha1'\ndef f(d): return hashlib.new(name(), d)", "KN032"),
    "hash_in_dict": ("H = {'x': hashlib.md5}\ndef f(d): return H['x'](d)", "KN032"),
    "hazmat_sha1": ("def f(): return hashes.Hash(hashes.SHA1())", "KN032"),
    "constant_salt": ("def f(p): return hashlib.pbkdf2_hmac('sha256', p, b'salt', 600000)", "KN033"),
    "few_rounds": ("def f(p, s): return PBKDF2(p, s, 32, count=100)", "KN033"),
    "fast_password_hash": ("def f(password): return hashlib.sha256(password.encode())", "KN033"),
    "rsa_1024": ("def f(): return RSA.generate(1024)", "KN034"),
    "rsa_size_by_parameter": (
        "def make(n): return rsa.generate_private_key(65537, n)\nmake(1024)", "KN034"),
    "small_curve": ("def f(): return ec.generate_private_key(ec.SECP192R1())", "KN034"),
    "jwt_unverified": ("def f(t): return jwt.decode(t, options={'verify_signature': False})",
                       "KN035"),
    "jwt_none": ("def f(t): return jwt.decode(t, None, algorithms=['none'])", "KN035"),
    "jwt_secret": ("def f(p): return jwt.encode(p, 'not-a-real-secret')", "KN001"),
    "kdf_password": ("def f(s): return hashlib.pbkdf2_hmac('sha256', b'pw', s, 600000)", "KN001"),
    "weak_token": ("def reset_token(): return ''.join(random.choice('ab') for _ in range(9))",
                   "KN002"),
    "dh_exponent": ("def f(p): return pow(2, int.from_bytes(b'\\0' * 32, 'big'), p)", "KN001"),
}
SAFE = {
    "gcm": "def f(k): return AES.new(k, AES.MODE_GCM)",
    "sha256": "def f(d): return hashlib.sha256(d)",
    "declared_checksum": "def f(d): return hashlib.md5(d, usedforsecurity=False)",
    "hmac_sha1": "def f(k, d): return hmac.new(k, d, hashlib.sha1)",
    "hkdf_zero_salt": "def f(d): return hmac.new(b'\\0' * 32, d, hashlib.sha256)",
    "random_salt": "def f(p): return hashlib.pbkdf2_hmac('sha256', p, os.urandom(16), 600000)",
    "rsa_3072": "def f(): return RSA.generate(3072)",
    "size_of_another_call": ("def pick(n): return n\nSMALL = pick(128)\n"
                             "def f(): return RSA.generate(pick(3072))"),
    "last_value_counts": "def f():\n    n = 512\n    n = 3072\n    return RSA.generate(n)",
    "jwt_env": "def f(p): return jwt.encode(p, os.environ['K'])",
    "random_dice": "def roll(): return random.randint(1, 6)",
    "secure_token": "def reset_token(): return secrets.token_urlsafe(32)",
    "system_random": "def f():\n    token = random.SystemRandom().random()\n    return token",
    "public_exponent": "def f(m, n): return pow(m, 65537, n)",
    "lookalike": "class md5:\n    pass\ndef f(d): return md5(d)",
}


@pytest.mark.parametrize("name", MISUSE)
def test_misuse_is_found(name: str) -> None:
    code, rule = MISUSE[name]
    assert rule in rules(code)


@pytest.mark.parametrize("name", SAFE)
def test_safe_variant_is_silent(name: str) -> None:
    assert rules(SAFE[name]) == set()


@pytest.mark.parametrize("code", [
    "def f(x):\n    while x:\n        x = x.next()\n    x.run()",
    "x = x.a.b\ny = x\nx = y\ny()\n",
    "def f(n): return f(n)\nRSA.generate(f(1))",
    "class A:\n    def __init__(self): self.a = self.a\n    def g(self): return self.a()",
])
def test_self_referring_names_terminate(code: str) -> None:
    rules(code)


def test_literal_keys_in_tests_are_not_reported() -> None:
    assert "KN001" not in rules("jwt.encode({}, 'fixture')", "tests/test_app.py")
