"""KN036: nonce counters that a restart or a second worker resets, and look-alikes that are fine."""
import pytest

from keynonce_guard.analyzer import CryptoAnalyzer

HEAD = """import os, itertools, struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import AES
"""

RESET = {
    "class_attribute": """
class Box:
    counter = 0
    def __init__(self, key): self.aead = AESGCM(key)
    def seal(self, p):
        Box.counter += 1
        nonce = Box.counter.to_bytes(12, "big")
        return nonce + self.aead.encrypt(nonce, p, None)
""",
    "module_global": """
N = 0
def seal(key, p):
    global N
    N += 1
    return AESGCM(key).encrypt(struct.pack(">IQ", 0, N), p, None)
""",
    "object_counter_with_key_from_environment": """
class Box:
    def __init__(self):
        self.aead = AESGCM(bytes.fromhex(os.environ["KEY"]))
        self.n = 0
    def _next(self):
        self.n = self.n + 1
        return self.n.to_bytes(12, "big")
    def seal(self, p):
        return self.aead.encrypt(self._next(), p, None)
""",
    "itertools_and_key_file": """
class Box:
    def __init__(self, path):
        self.key = Path(path).read_bytes()
        self.ids = itertools.count(1)
    def seal(self, p):
        return AES.new(self.key, AES.MODE_GCM, nonce=next(self.ids).to_bytes(12, "big")).encrypt(p)
""",
}

FINE = {
    "session_protocol_key_given_by_the_handshake": """
class Session:
    def __init__(self, key):
        self.aead = AESGCM(key)
        self.seq = 0
    def seal(self, p):
        self.seq += 1
        return self.aead.encrypt(self.seq.to_bytes(12, "big"), p, None)
""",
    "fresh_key_per_process": """
KEY = AESGCM.generate_key(256)
N = 0
def seal(p):
    global N
    N += 1
    return AESGCM(KEY).encrypt(N.to_bytes(12, "big"), p, None)
""",
    "counter_loaded_from_disk": """
class Box:
    counter = 0
    def __init__(self, key, state):
        self.aead = AESGCM(key)
        Box.counter = int(Path(state).read_text())
    def seal(self, p):
        Box.counter += 1
        return self.aead.encrypt(Box.counter.to_bytes(12, "big"), p, None)
""",
    "random_prefix": """
class Box:
    counter = 0
    def __init__(self, key):
        self.aead = AESGCM(key)
        self.prefix = os.urandom(8)
    def seal(self, p):
        Box.counter += 1
        return self.aead.encrypt(self.prefix + Box.counter.to_bytes(4, "big"), p, None)
""",
    "counter_not_used_as_nonce": """
class Box:
    sealed = 0
    def __init__(self, key): self.aead = AESGCM(key)
    def seal(self, p):
        Box.sealed += 1
        return self.aead.encrypt(os.urandom(12), p, str(Box.sealed).encode())
""",
}


def rules(code: str, path: str = "app.py") -> set[str]:
    return {f.rule_id for f in CryptoAnalyzer().analyze(HEAD + code, path, "S-1")}


@pytest.mark.parametrize("name", RESET)
def test_counter_that_a_restart_resets(name: str) -> None:
    assert "KN036" in rules(RESET[name])


@pytest.mark.parametrize("name", FINE)
def test_safe_or_unknown_counters_are_silent(name: str) -> None:
    assert "KN036" not in rules(FINE[name])
