"""Flaws that sit on one of several paths, and look-alikes that must stay silent.

The cases come from reading what the analyzer missed or wrongly reported on the development packages
of `docs/evidence/unseen-packages.json`; the code here is written for the test.
"""
from __future__ import annotations

from textwrap import dedent

import pytest

from keynonce_guard.analyzer import CryptoAnalyzer

HEAD = """
import binascii, functools, hashlib, os, random
import bcrypt
from Crypto.Cipher import AES
from Crypto.Util import Counter
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
"""
FLASK = "import os\nfrom flask import Flask\napp = Flask(__name__)\n"

FLAWS = {
    "bad_tag_in_a_loop_then_the_data_is_returned": ("KN005", """
        def read(keys, nonce, data):
            for key in keys:
                try:
                    plain = AESGCM(key).decrypt(nonce, data, None)
                except InvalidTag:
                    pass
                data = data[1:]
            return data"""),
    "nonce_or_constant": ("KN003", """
        def f(k, d, iv=None):
            iv = iv or b'\\x00' * 12
            return AESGCM(k).encrypt(iv, d, None)"""),
    "key_conditional_expression": ("KN001", """
        def f(k, d):
            return AESGCM(k if k else b'0123456789abcdef').encrypt(os.urandom(12), d, None)"""),
    "nonce_constant_in_first_branch": ("KN003", """
        def f(k, d, debug):
            if debug:
                iv = b'0123456789ab'
            else:
                iv = os.urandom(12)
            return AESGCM(k).encrypt(iv, d, None)"""),
    "attribute_set_in_two_branches": ("KN001", """
        class Box:
            def __init__(self, key=None):
                if not key:
                    self.key = b'\\x00' * 32
                else:
                    self.key = load(key)
            def seal(self, d):
                return AESGCM(self.key).encrypt(os.urandom(12), d, None)"""),
    "cipher_class_chosen_in_a_branch": ("KN003", """
        def f(k, d, ccm):
            if ccm:
                cipher = AESCCM
            else:
                cipher = AESGCM
            return cipher(k).encrypt(b'\\x00' * 12, d, None)"""),
    "helper_returns_parameter_or_constant": ("KN003", """
        def pick(iv):
            if iv:
                return iv
            return b'\\x00' * 12
        def f(k, d):
            return AESGCM(k).encrypt(pick(None), d, None)"""),
    "algorithm_chosen_at_runtime_key": ("KN001", """
        def f(suite, d):
            return Cipher(suite.algorithm(b'\\x00' * 32), suite.mode(os.urandom(16)))"""),
    "algorithm_chosen_at_runtime_iv": ("KN003", """
        def f(suite, k, d):
            iv = b'\\x00' * 16
            return Cipher(suite.algorithm(k), suite.mode(iv) if suite.mode else None)"""),
    "counter_object_with_constant_start": ("KN003", """
        def f(k, d):
            iv = int.from_bytes(b'\\x07' * 16, 'big')
            ctr = Counter.new(128, initial_value=iv)
            return AES.new(k, AES.MODE_CTR, counter=ctr).encrypt(d)"""),
    "dict_returned_by_a_factory": ("KN001", """
        def wrap(k):
            cek = b'\\x00' * 32
            return {'ek': k, 'cek': cek}
        def f(k, d):
            made = wrap(k)
            return AESGCM(made['cek']).encrypt(os.urandom(12), d, None)"""),
    "random_default_is_drawn_only_once": ("KN003", """
        def seal(k, d, nonce=os.urandom(12)):
            return AESGCM(k).encrypt(nonce, d, None)"""),
    "nonce_from_random_enters_a_hash": ("KN002", """
        def challenge():
            nonce = str(random.random())
            return hashlib.sha256(nonce.encode()).digest()"""),
    "helper_given_a_constant_secret": ("KN001", """
        def to_bytes(s):
            return s.encode()
        def sign(m):
            return hmac.new(to_bytes('fixed-signing-key'), m, 'sha256').digest()"""),
    "optional_nonce_given_as_a_constant": ("KN003", """
        def seal(k, d, iv=None):
            if iv is None:
                iv = os.urandom(12)
            return AESGCM(k).encrypt(iv, d, None)
        def f(k, d):
            return seal(k, d, b'\\x00' * 12)"""),
    "constant_replaced_only_when_given": ("KN003", """
        def f(k, d, given=None):
            iv = b'\\x00' * 12
            if given:
                iv = given
            return AESGCM(k).encrypt(iv, d, None)"""),
    "constant_kept_when_a_lookup_succeeds": ("KN001", """
        def f(sizes, name, d):
            try:
                key = b'\\x00' * sizes[name]
            except KeyError:
                key = os.urandom(32)
            return AESGCM(key).encrypt(os.urandom(12), d, None)"""),
    "attribute_fallback_used_in_the_constructor": ("KN001", """
        class Box:
            def __init__(self, params, alg):
                self._key = params.get('k')
                if alg == 1:
                    if not self._key:
                        self._key = b'\\x00' * 16
                elif alg == 2:
                    if not self._key:
                        self._key = os.urandom(32)
                self._cipher = AESGCM(self._key)"""),
    "attribute_fallback_used_in_a_method": ("KN001", """
        class Box:
            def __init__(self, params):
                self._key = params.get('k')
                if not self._key:
                    self._key = b'\\x00' * 32
            def seal(self, d):
                return AESGCM(self._key).encrypt(os.urandom(12), d, None)"""),
    "environment_default_as_key": ("KN001", """
        def f(d):
            k = os.environ.get('APP_KEY', '0123456789abcdef').encode()
            return AESGCM(k).encrypt(os.urandom(12), d, None)"""),
}

SAFE = {
    "signature_in_the_next_record": """
        def verify(key, records, digest):
            offset = 0
            while offset < len(records):
                try:
                    key.verify(records[offset], digest)
                    return 'ok'
                except InvalidSignature:
                    pass
                offset += 1
            return 'invalid'""",
    "int_from_bytes_is_not_a_method_of_the_project": """
        class Point:
            def from_bytes(self, data, order):
                return AESGCM(data).encrypt(os.urandom(12), order, None)
        def f(kdf):
            raw = bytearray(32)
            raw[0] = 1
            return int.from_bytes(bytes(32), 'big')""",
    "password_digest_only_enters_a_mac": """
        def sign(key, issued, password):
            digest = hashlib.sha256(password).hexdigest()
            return hmac.new(key, f'{issued}:{digest}'.encode(), hashlib.sha256).hexdigest()""",
    "nonce_or_random": """
        def f(k, d, iv=None):
            iv = iv or os.urandom(12)
            return AESGCM(k).encrypt(iv, d, None)""",
    "branches_both_random": """
        def f(k, d, long):
            if long:
                iv = os.urandom(12)
            else:
                iv = AES.get_random_bytes(12)
            return AESGCM(k).encrypt(iv, d, None)""",
    "constant_in_a_branch_that_is_overwritten": """
        def f(k, d, debug):
            iv = b'0123456789ab'
            if debug:
                iv = os.urandom(12)
            else:
                iv = os.urandom(12)
            return AESGCM(k).encrypt(iv, d, None)""",
    "placeholder_marked_as_missing": """
        def f(d, key=None):
            ready = True
            if key is None:
                ready = False
                key = b'\\x00' * 32
            return AESGCM(key).encrypt(os.urandom(12), d, None)""",
    "buffer_filled_from_the_key": """
        def expand(key):
            out = bytearray(b'\\x00' * 32)
            for i in range(32):
                out[i] = key[i] >> 1
            return out
        def f(k, d):
            return AESGCM(expand(k)).encrypt(os.urandom(12), d, None)""",
    "cipher_without_iv": """
        def f(suite, k, d):
            return Cipher(suite.algorithm(k), suite.mode(b''))""",
    "library_probe": """
        try:
            AES.new(b'abcdefghijklmnop')
        except TypeError:
            OLD = True""",
    "counter_from_random": """
        def f(k, d):
            ctr = Counter.new(128, initial_value=int.from_bytes(os.urandom(16), 'big'))
            return AES.new(k, AES.MODE_CTR, counter=ctr).encrypt(d)""",
    "retry_with_the_previous_key": """
        def f(keys, body, load):
            try:
                chunk = load(keys, body, previous=False)
            except InvalidSignature:
                chunk = load(keys, body, previous=True)
            return chunk""",
    "text_decoding_error": """
        def f(k, d):
            try:
                text = AES.new(k, AES.MODE_CTR, nonce=d[:8]).decrypt(d[8:]).decode('utf-8')
            except (UnicodeDecodeError, ValueError):
                text = ''
            return text""",
    "helper_also_used_for_a_constant": """
        def to_bytes(s):
            return s.encode()
        def sign(secret, m):
            return to_bytes('!') + hmac.new(to_bytes(secret), m, 'sha256').digest()""",
    "next_key_tried_when_the_tag_fails": """
        def open_any(keys, n, c):
            for k in keys:
                try:
                    return AESGCM(k).decrypt(n, c, None)
                except InvalidTag:
                    print('next')
                    continue
            raise ValueError""",
    "slots_tried_in_turn": """
        def master(slots, n, c):
            found = None
            for k in slots:
                try:
                    found = AESGCM(k).decrypt(n, c, None)
                except InvalidTag:
                    pass
            if found is None:
                raise ValueError
            return found""",
    "transaction_nonce_only_has_to_differ": """
        def send(client, tx):
            nonce = random.randint(0, 2**64 - 1)
            return client.submit(tx, nonce)""",
    "support_probe_drops_the_encryptor": """
        def supported(algorithm, size):
            try:
                Cipher(algorithm(b' ' * size), modes.CTR(b' ' * 16)).encryptor()
            except UnsupportedAlgorithm:
                return False
            return True""",
    "support_probe_drops_the_cipher": """
        def supported():
            try:
                AESCCM(b'x' * 16, 8)
            except ValueError:
                return False
            return True""",
    "key_not_set_yet": """
        class Box:
            def __init__(self):
                self.key = b''
            def seal(self, d):
                return AESGCM(self.key).encrypt(os.urandom(12), d, None)""",
    "secret_defaults_to_empty": """
        class Client:
            def __init__(self, secret=''):
                self.secret = secret
            def sign(self, m):
                return hmac.new(bytes(self.secret, encoding='utf8'), m, 'sha256').digest()""",
    "type_alias_named_key": """
        KEY: TypeAlias = 'str | int'""",
    "optional_nonce_left_out": """
        def seal(k, d, iv=None):
            if iv is None:
                iv = os.urandom(12)
            return AESGCM(k).encrypt(iv, d, None)
        def f(k, d):
            return seal(k, d) + seal(k, d, None)""",
    "constant_of_the_other_branch": """
        def f(k, d, probe):
            if probe:
                iv = b'\\x00' * 12
                print(iv)
            else:
                iv = os.urandom(12)
                return AESGCM(k).encrypt(iv, d, None)""",
    "placeholder_replaced_by_a_method": """
        class Box:
            def __init__(self):
                self._key = b'\\x00' * 32
                self.load()
                self._cipher = AESGCM(self._key)
            def load(self):
                self._key = os.urandom(32)""",
    "handler_calls_a_method_that_raises": """
        class Box:
            def _fail(self, error):
                print(error)
                raise ValueError
            def open(self, c, n, d):
                try:
                    out = c.decrypt(n, d, None)
                except InvalidSignature as error:
                    self._fail(error)
                return out""",
    "handler_records_the_failure": """
        def check(key, sig, data):
            failed = False
            try:
                key.verify(sig, data)
            except InvalidSignature:
                print('bad')
                failed = True
            return not failed""",
    "verifier_returns_true_else_false": """
        def check(key, sig, data):
            try:
                key.verify(sig, data)
                return True
            except InvalidSignature:
                print('bad')
            return False""",
    "received_iv_tried_for_each_entry": """
        def decrypt_entries(keys, blob):
            iv = blob[:16]
            for k in keys:
                Cipher(algorithms.AES(k), modes.CTR(iv)).decryptor()""",
    "password_shortened_before_bcrypt": """
        def f(password, salt):
            password = binascii.hexlify(hashlib.sha256(password).digest())
            return bcrypt.hashpw(password, salt)""",
    "random_device_id_in_a_token_request": """
        def f(post):
            access_token = post(headers={'DEVICE-ID': ''.join(random.choices('0123456789', k=32))})
            return access_token""",
}


def _rules(source: str, path: str = "app.py") -> set[str]:
    return {f.rule_id for f in CryptoAnalyzer().analyze(source, path, "scan")}


@pytest.mark.parametrize("name", sorted(FLAWS))
def test_flaw_on_one_path_is_found(name: str) -> None:
    rule, body = FLAWS[name]
    assert rule in _rules(HEAD + dedent(body) + "\n")


@pytest.mark.parametrize("name", sorted(SAFE))
def test_look_alike_is_silent(name: str) -> None:
    assert not _rules(HEAD + dedent(SAFE[name]) + "\n") & {"KN001", "KN002", "KN003", "KN005",
                                                             "KN033"}


@pytest.mark.parametrize(("line", "path", "found"), [
    ("app.secret_key = os.environ.get('SECRET_KEY', 'Secret Key')", "app.py", True),
    ("app.config['SECRET_KEY'] = 'dev'", "app.py", True),
    ("app.secret_key = os.environ['SECRET_KEY']", "app.py", False),
    ("app.secret_key = os.environ.get('SECRET_KEY', '')", "app.py", False),
    ("app.secret_key = os.urandom(32)", "app.py", False),
    ("app.secret_key = 'x'", "tests/test_app.py", False),
])
def test_flask_session_key(line: str, path: str, found: bool) -> None:
    assert ("KN001" in _rules(FLASK + line + "\n", path)) is found
