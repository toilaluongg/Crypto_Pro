"""Flows the analyzer missed on packages it had not seen: bodies of `with` and `match`, MAC keys,
imports relative to the package, functions that promise a fresh value, and fixed bytes given to a
key-like or nonce-like name. Every flaw has look-alikes that must stay silent.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from textwrap import dedent

import pytest

from keynonce_guard.analyzer import CryptoAnalyzer
from keynonce_guard.config import Settings
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

HEAD = """
import hashlib, hmac, os, sys
import jwt
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac as mac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
"""
FIXED = "b'\\x00' * 32"

FLAWS = {
    "inside_with": ("KN003", "NONCE_CONSTANT", """
        def f(k, d, path):
            nonce = b'\\x00' * 12
            with open(path, 'wb') as out:
                out.write(AESGCM(k).encrypt(nonce, d, None))"""),
    "inside_async_with": ("KN003", "NONCE_CONSTANT", """
        async def f(k, d, lock):
            async with lock:
                return AESGCM(k).encrypt(b'\\x00' * 12, d, None)"""),
    "returned_from_with": ("KN001", "KEY_STATIC_VALUE", """
        def load(lock):
            with lock:
                return b'\\x01' * 32
        def f(d, lock):
            return AESGCM(load(lock)).encrypt(os.urandom(12), d, None)"""),
    "inside_match": ("KN003", "NONCE_CONSTANT", """
        def f(k, d, mode):
            match mode:
                case 'fast':
                    nonce = b'\\x00' * 12
                case _:
                    nonce = os.urandom(12)
            return AESGCM(k).encrypt(nonce, d, None)"""),
    "hmac_module_key": ("KN001", "KEY_STATIC_VALUE", """
        SIGNING = b'0123456789abcdef0123456789abcdef'
        def sign(body):
            return hmac.new(SIGNING, body, hashlib.sha256).digest()"""),
    "hmac_wrapper": ("KN001", "KEY_STATIC_VALUE", """
        def tag(k, body):
            h = mac.HMAC(k, hashes.SHA256())
            h.update(body)
            return h.finalize()
        def f(body):
            return tag(b'\\x00' * 32, body)"""),
    "hmac_key_from_constructor": ("KN001", "KEY_STATIC_VALUE", """
        class Signer:
            def __init__(self, k):
                self._k = k
            def sign(self, body):
                return hmac.new(self._k, body, hashlib.sha256).digest()
        signer = Signer(b'\\x00' * 32)"""),
    "wrapped_key": ("KN001", "KEY_STATIC_VALUE", """
        def f(kek):
            return aes_key_wrap(kek, b'\\x00' * 32)"""),
    "generator_method": ("KN003", "GENERATOR_RETURNS_FIXED_VALUE", """
        class Alg:
            def generate_nonce(self):
                return b'\\x00' * self.nonce_len"""),
    "generator_on_one_path": ("KN003", "GENERATOR_RETURNS_FIXED_VALUE", """
        def generate_iv(seed=None):
            if seed:
                return derive(seed)
            return bytes(16)"""),
    "generator_of_a_pair": ("KN001", "GENERATOR_RETURNS_FIXED_VALUE", """
        def _generate_key_and_iv(size):
            _key = b'\\x00' * size
            _iv = os.urandom(12)
            return _key, _iv"""),
    "random_helper": ("KN002", "GENERATOR_RETURNS_FIXED_VALUE", """
        def random_bytes(n):
            return b'\\x00' * n"""),
    "key_given_to_another_library": ("KN001", "KEY_LITERAL_ASSIGNED", """
        def f(message, recipient, session_key=None):
            if not session_key:
                session_key = b'\\x00' * 32
            return recipient.encrypt(message, session_key)"""),
    "nonce_given_to_another_library": ("KN003", "NONCE_LITERAL_ASSIGNED", """
        def f(self, data, wire_iv=None):
            if wire_iv is None:
                wire_iv = b'\\x00' * self.size
            return self.factory(wire_iv).protect(data)"""),
    "missing_key_replaced_in_init": ("KN001", "KEY_LITERAL_ASSIGNED", """
        class Key:
            def __init__(self, params):
                super().__init__(params)
                if self.alg == 1:
                    if not self._key:
                        self._key = b'\\x00' * 16
                elif self.alg == 2:
                    if not self._key:
                        self._key = os.urandom(32)"""),
    "check_whose_failure_nobody_sees": ("KN005", "AUTH_FAILURE_CONTINUES", """
        def check(public, sig, data):
            try:
                public.verify(sig, data)
            except InvalidSignature:
                print('bad signature')"""),
    "plaintext_used_after_a_failed_check": ("KN005", "AUTH_FAILURE_CONTINUES", """
        def f(k, nonce, data):
            plain = data
            try:
                plain = AESGCM(k).decrypt(nonce, data, None)
            except InvalidTag:
                print('bad tag')
            return plain"""),
    "claims_read_without_any_check": ("KN035", "TOKEN_SIGNATURE_NOT_VERIFIED", """
        def f(token):
            log(token)
            return jwt.decode(token, options={'verify_signature': False})"""),
    "path_that_returns_before_the_next_assignment": ("KN001", "KEY_LITERAL_ASSIGNED", """
        def get_key(tree, need):
            if need:
                key = b'\\x00' * 32
                store(tree, key)
                return key, tree
            key = decrypt(tree)
            return key, tree"""),
    "fixed_keyword_argument": ("KN001", "KEY_LITERAL_ASSIGNED", """
        class Secret:
            @classmethod
            def generate(cls, size):
                return cls(key_material=b'\\x00' * size)"""),
}

SAFE = {
    "inside_with": """
        def f(k, d, path):
            nonce = b'\\x00' * 12
            with open(path, 'wb') as out:
                nonce = os.urandom(12)
                out.write(AESGCM(k).encrypt(nonce, d, None))""",
    "name_bound_by_with": """
        def f(d, vault):
            k = b''
            with vault.open() as k:
                return AESGCM(k).encrypt(os.urandom(12), d, None)""",
    "every_match_case_is_fresh": """
        def f(k, d, mode):
            match mode:
                case 'a':
                    nonce = os.urandom(12)
                case _:
                    nonce = os.urandom(12)
            return AESGCM(k).encrypt(nonce, d, None)""",
    "hkdf_extract_zero_salt": """
        def extract(salt, ikm):
            return hmac.new(salt or b'\\x00' * 32, ikm, hashlib.sha256).digest()""",
    "bip32_label": """
        def master(seed):
            return hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()""",
    "label_over_a_token": """
        def secret(token):
            return hmac.new(b'WebAppData', token.encode(), hashlib.sha256).digest()""",
    "label_from_a_helper": """
        LABELS = {}
        def label(curve):
            if curve == 'p256':
                return b'Nist256p1 seed'
            return b'Bitcoin seed'
        def f(curve, data):
            return hmac.new(label(curve), data, hashlib.sha512).digest()""",
    "text_of_a_protocol": """
        CLIENT = b'Tor safe cookie authentication controller-to-server hash'
        def tag(k, body):
            return hmac.new(k, body, hashlib.sha256).digest()
        def f(cookie):
            return tag(CLIENT, cookie)""",
    "rfc6979_first_step": """
        def pick_k(digest, private_bytes):
            v = b'\\x01' * 32
            k = b'\\x00' * 32
            return hmac.new(k, v + private_bytes + digest, hashlib.sha256).digest()""",
    "hmac_key_from_caller": """
        def sign(k, body):
            return hmac.new(k, body, hashlib.sha256).digest()""",
    "key_is_wiped": """
        def close(key):
            key = b'\\x00' * len(key)
            del key""",
    "placeholder_set_in_init": """
        class Session:
            def __init__(self):
                self.session_key = b'\\x00' * 32
            def start(self, secret):
                self.session_key = derive(secret)""",
    "cache_key": """
        def make_key(user):
            return 'user:all'""",
    "reserved_iv_block": """
        def split(data):
            iv = data[:16]
            return iv""",
    "generator_is_random": """
        def generate_nonce(n):
            return os.urandom(n)""",
    "dry_run": """
        def make(dry_run):
            if dry_run:
                mac_key = bytes(32)
            else:
                mac_key = os.urandom(32)
            return aes_key_wrap(load(), mac_key)""",
    "generator_in_a_mock": """
        class MockCipher:
            def generate_nonce(self):
                return b'\\x00' * 12""",
    "header_name": """
        def f(parser):
            return parser.header(key=b'content-encoding')""",
    "schema_entry": """
        def make_checkpoint_key():
            return b'v1:checkpoint-hashes-list'""",
    "tls13_early_secret": """
        def schedule(size):
            secret = b'\\0' * size
            return expand(secret)""",
    "test_function_next_to_the_code": """
        def test_roundtrip():
            assert cipher.enc(key=b'A' * 16, iv=b'A' * 16)""",
    "decrypted_file_written_inside_the_try": """
        def f(k, nonce, data, path):
            try:
                plain = AESGCM(k).decrypt(nonce, data, None)
                with open(path, 'wb') as out:
                    out.write(plain)
            except InvalidTag:
                print('wrong password')""",
    "handler_leaves_the_program": """
        def f(k, nonce, data):
            try:
                plain = AESGCM(k).decrypt(nonce, data, None)
            except InvalidTag:
                print('wrong password')
                sys.exit(1)
            use(plain)""",
    "handler_clears_the_result": """
        def f(k, nonce, data):
            try:
                plain = AESGCM(k).decrypt(nonce, data, None)
                good = True
            except InvalidTag:
                plain = ''
                good = False
            return report(plain, good)""",
    "claims_read_after_the_check": """
        def f(token, k):
            verifier.decode_complete(token, key=k, algorithms=['X'])
            return jwt.decode(token, options={'verify_signature': False})""",
    "name_of_a_setting": """
        KEY = 'openai-api-base'""",
    "trying_keys_on_a_received_message": """
        def open_box(k, iv, data):
            return AESGCM(k).decrypt(iv, data, None)
        def jwe_decrypt(k, iv, data):
            return Cipher(algorithms.AES(k), modes.GCM(iv)).decryptor().update(data)
        def crack(words, iv, data):
            for word in words:
                jwe_decrypt(derive(word), iv, data)""",
    "hkdf_extract_with_bytes": """
        def derive(secret):
            return hmac.digest(bytes(32), secret, 'sha256')""",
    "replaced_before_use": """
        def f(source, api):
            key = b'\\x00' * 32
            key = source.read(32)
            return api.protect(key)""",
}


# NT2205 review list: algorithm confusion and short GCM tags
FLAWS.update({
    "jwt_hmac_next_to_rsa": ("KN035", "TOKEN_ALGORITHM_CONFUSION", """
        def f(token, public_pem):
            return jwt.decode(token, public_pem, algorithms=['RS256', 'HS256'])"""),
    "gcm_tag_of_four_bytes": ("KN005", "GCM_TAG_TOO_SHORT", """
        def f(k, nonce, tag, d):
            box = Cipher(algorithms.AES(k), modes.GCM(nonce, tag, min_tag_length=4)).decryptor()
            return box.update(d) + box.finalize()"""),
})
SAFE.update({
    "jwt_one_family": """
        def f(token, public_pem):
            return jwt.decode(token, public_pem, algorithms=['RS256', 'ES256'])""",
    "gcm_full_tag": """
        def f(k, nonce, tag, d):
            box = Cipher(algorithms.AES(k), modes.GCM(nonce, tag)).decryptor()
            return box.update(d) + box.finalize()""",
    "gcm_tag_length_unknown": """
        def f(k, nonce, tag, d, n):
            box = Cipher(algorithms.AES(k), modes.GCM(nonce, tag, min_tag_length=n)).decryptor()
            return box.update(d) + box.finalize()""",
})


def _found(source: str, path: str = "app.py") -> list[tuple[str, str]]:
    return [(f.rule_id, reason) for f in CryptoAnalyzer().analyze(HEAD + dedent(source) + "\n",
                                                                  path, "scan")
            for reason in f.evidence.get("reason_codes", [])]


@pytest.mark.parametrize("name", sorted(FLAWS))
def test_flaw_is_found_under_one_reason(name: str) -> None:
    rule, reason, source = FLAWS[name]
    assert set(_found(source)) == {(rule, reason)}


@pytest.mark.parametrize("name", sorted(SAFE))
def test_look_alike_is_silent(name: str) -> None:
    assert _found(SAFE[name]) == []


@pytest.mark.parametrize("name", ["generator_method", "random_helper",
                                  "key_given_to_another_library", "fixed_keyword_argument"])
def test_name_based_checks_skip_test_code(name: str) -> None:
    assert _found(FLAWS[name][2], "tests/test_app.py") == []


def _scan(tmp_path: Path, files: dict[str, str]) -> set[tuple[str, str, int]]:
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)
    report = ScanService(settings, EvidenceStore(settings.db_path)).scan_sources(
        [SourceFile(p, dedent(t).lstrip()) for p, t in files.items()])
    return {(f.rule_id, f.location.path, f.location.line) for f in report.findings}


def test_modules_imported_relative_to_the_package(tmp_path: Path) -> None:
    core = """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        DEFAULT = b'0123456789abcdef0123456789abcdef'
        def seal(k, nonce, d):
            return AESGCM(k).encrypt(nonce, d, None)
    """
    found = _scan(tmp_path, {
        "pkg/__init__.py": "", "pkg/sub/__init__.py": "", "pkg/_core.py": core,
        "pkg/a.py": """
            import os
            from . import _core
            def f(k, d):
                return _core.seal(k, bytes(12), d)
            def g(d):
                return _core.seal(_core.DEFAULT, os.urandom(12), d)
            def h(k, d):
                return _core.seal(k, os.urandom(12), d)
        """,
        "pkg/sub/b.py": """
            from .. import _core as core
            def f(k, d):
                return core.seal(k, bytes(12), d)
        """,
        "other/c.py": """
            from . import _core
            def f(k, d):
                return _core.seal(k, bytes(12), d)
        """})
    assert ("KN003", "pkg/a.py", 4) in found
    assert ("KN001", "pkg/a.py", 6) in found
    assert ("KN003", "pkg/sub/b.py", 3) in found
    assert not {f for f in found if f[1] == "other/c.py" or f[1:] == ("pkg/a.py", 8)}


FIXED_KEY = 'K = "Zk3-supersecret-value"\n'


@pytest.mark.parametrize(("bad", "good"), [
    (("from jwt import encode\nclass P:\n    def __init__(self, v, key='Zk3supersecret'):\n"
     "        self.key = key\n    def enc(self, p, key=None):\n        key = key or self.key\n"
     "        return encode(p, key, 'HS256')\n"),
     ("from jwt import encode\nclass P:\n    def __init__(self, v, key):\n"
     "        self.key = key\n    def enc(self, p, key=None):\n        key = key or self.key\n"
     "        return encode(p, key, 'HS256')\n")),
    ("import pyotp\ndef code():\n    return pyotp.TOTP('JBSWY3DPEHPK3PXP').now()\n",
     "import pyotp\ndef code(user):\n    return pyotp.TOTP(user.secret).now()\n"),
    (("from cryptography.hazmat.primitives.twofactor.totp import TOTP\ndef f(h):\n"
     "    return TOTP(b'\\0' * 20, 6, h, 30)\n"),
     ("import os\nfrom cryptography.hazmat.primitives.twofactor.totp import TOTP\ndef f(h):\n"
     "    return TOTP(os.urandom(20), 6, h, 30)\n")),
    (("def seal(data):\n    key = b'\\x13\\x37secret'\n"
     "    return bytes(a ^ b for a, b in zip(data, key))\n"),
     "def seal(data, key):\n    return bytes(a ^ b for a, b in zip(data, key))\n"),
    (("KEY = b'k3yk3y'\ndef seal(data):\n"
     "    return bytes(data[i] ^ KEY[i % len(KEY)] for i in range(len(data)))\n"),
     ("def seal(data, mask):\n    MASK = b'abcd'\n"
     "    return bytes(data[i] ^ MASK[i % 4] for i in range(len(data)))\n")),
    (("from dataclasses import dataclass, field\n@dataclass\nclass Box:\n"
     "    gcm_nonce: bytes = field(default_factory=lambda: b'\\0' * 12)\n"),
     ("import os\nfrom dataclasses import dataclass, field\n@dataclass\nclass Box:\n"
     "    gcm_nonce: bytes = field(default_factory=lambda: os.urandom(12))\n")),
    (("class F:\n    def go(self, key, name):\n        iv = b'\\0' * 16\n"
     "        kind = self.CIPHERS[name]\n        return kind.new(key, kind.MODE_CBC, iv)\n"),
     ("import os\nclass F:\n    def go(self, key, name):\n        iv = os.urandom(16)\n"
     "        kind = self.CIPHERS[name]\n        return kind.new(key, kind.MODE_CBC, iv)\n")),
    ("def key_bytes_generator():\n    return b'\\0' * 32\n",
     "import os\ndef key_bytes_generator():\n    return os.urandom(32)\n"),
])
def test_patterns_found_in_the_eighth_set(bad: str, good: str) -> None:
    def rules(source: str) -> set[str]:
        found = CryptoAnalyzer().analyze(source, "app.py", "s")
        lines = [(f.rule_id, f.location.line) for f in found]
        assert len(lines) == len(set(lines))
        return {f.rule_id for f in found} & {"KN001", "KN003"}

    assert rules(bad)
    assert not rules(good)


def test_token_key_from_another_file(tmp_path: Path) -> None:
    found = _scan(tmp_path, {"settings.py": FIXED_KEY, "app.py": """
        import jwt
        from settings import K
        def enc(p):
            return jwt.encode(p, K, 'HS256')
        """})
    assert ("KN001", "app.py") in {f[:2] for f in found}
