"""Source-analysis matrix for KN004/KN006 and nonce/key flow across functions, classes and files.

Each case states what the analyzer must report (rule, reason). Known limits are strict xfails, so
they turn into failures (and get promoted to normal cases) the day the analyzer learns them.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from keynonce_guard.analyzer import CryptoAnalyzer
from keynonce_guard.config import Settings
from keynonce_guard.ingest import SourceFile
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

AEAD = "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
PYCRYPTO = "import os\nfrom Crypto.Cipher import AES\n"
ZERO = "b'\\x00' * 12"

SINGLE_FILE = {
    # ---- KN006 lifecycle / purpose
    "module_literal_key": (AEAD + "KEY = b'0123456789abcdef0123456789abcdef'\n",
                           {("KN006", "MODULE_LEVEL_KEY")}),
    "module_key_from_env_needs_review": (AEAD + "KEY = bytes.fromhex(os.environ['K'])\n",
                                         {("KN006", "MODULE_LEVEL_KEY")}),
    "module_key_os_urandom": (AEAD + "KEY = os.urandom(32)\n", set()),
    "module_key_generate_key": (AEAD + "KEY = AESGCM.generate_key(bit_length=256)\n", set()),
    "function_literal_key_is_kn001_not_kn006": (
        AEAD + "def f(d):\n    key = b'0123456789abcdef0123456789abcdef'\n"
               "    return AESGCM(key).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "same_key_encrypt_and_sign_one_function": (
        PYCRYPTO + "def f(d, key):\n"
                   "    c = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n    c.encrypt(d)\n"
                   "    s = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n    s.sign(d)\n",
        {("KN006", "KEY_MULTI_PURPOSE")}),
    "same_module_key_encrypt_and_sign_in_two_functions": (
        PYCRYPTO + "KEY = os.urandom(32)\n"
                   "def enc(d):\n    c = AES.new(KEY, AES.MODE_GCM, nonce=os.urandom(12))\n"
                   "    c.encrypt(d)\n"
                   "def sig(d):\n    s = AES.new(KEY, AES.MODE_GCM, nonce=os.urandom(12))\n"
                   "    s.sign(d)\n",
        {("KN006", "KEY_MULTI_PURPOSE")}),
    "different_argument_keys_are_not_multi_purpose": (
        PYCRYPTO + "def f(d, enc_key, sig_key):\n"
                   "    c = AES.new(enc_key, AES.MODE_GCM, nonce=os.urandom(12))\n    c.encrypt(d)\n"
                   "    s = AES.new(sig_key, AES.MODE_GCM, nonce=os.urandom(12))\n    s.sign(d)\n",
        set()),
    "same_param_name_in_two_functions_is_two_keys": (
        PYCRYPTO + "def g(d, key):\n    c = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n"
                   "    c.encrypt(d)\n"
                   "def h(d, key):\n    s = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))\n"
                   "    s.sign(d)\n",
        set()),
    # ---- nonce flow (KN003); KN004 needs runtime evidence and is never claimed from source
    "constant_nonce_inline": (AEAD + f"def f(k, d):\n    return AESGCM(k).encrypt({ZERO}, d, None)\n",
                              {("KN003", "NONCE_CONSTANT")}),
    "module_constant_nonce": (AEAD + f"NONCE = {ZERO}\n"
                                     "def f(k, d):\n    return AESGCM(k).encrypt(NONCE, d, None)\n",
                              {("KN003", "NONCE_CONSTANT")}),
    "constant_nonce_default_argument": (
        AEAD + f"def f(k, d, nonce={ZERO}):\n    return AESGCM(k).encrypt(nonce, d, None)\n",
        {("KN003", "NONCE_CONSTANT_DEFAULT_ARGUMENT")}),
    "none_default_argument_is_not_constant": (
        AEAD + "def f(k, d, nonce=None):\n    nonce = nonce or os.urandom(12)\n"
               "    return AESGCM(k).encrypt(nonce, d, None)\n", set()),
    "helper_returning_constant_nonce": (
        AEAD + f"def make_nonce():\n    return {ZERO}\n"
               "def f(k, d):\n    return AESGCM(k).encrypt(make_nonce(), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "helper_of_helper_returning_constant_nonce": (
        AEAD + f"def raw():\n    return {ZERO}\ndef make_nonce():\n    return raw()\n"
               "def f(k, d):\n    return AESGCM(k).encrypt(make_nonce(), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "helper_returning_urandom": (
        AEAD + "def make_nonce():\n    return os.urandom(12)\n"
               "def f(k, d):\n    return AESGCM(k).encrypt(make_nonce(), d, None)\n", set()),
    "helper_with_mixed_returns_is_unknown": (
        AEAD + f"def make_nonce(debug):\n    if debug:\n        return {ZERO}\n"
               "    return os.urandom(12)\n"
               "def f(k, d):\n    return AESGCM(k).encrypt(make_nonce(False), d, None)\n", set()),
    "wrapper_called_with_constant_nonce": (
        AEAD + "def seal(k, nonce, d):\n    return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def f(k, d):\n    return seal(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "wrapper_called_with_keyword_constant_nonce": (
        AEAD + "def seal(k, nonce, d):\n    return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def f(k, d):\n    return seal(k, d=d, nonce={ZERO})\n",
        {("KN003", "NONCE_CONSTANT")}),
    "wrapper_of_wrapper_called_with_constant_nonce": (
        AEAD + "def seal(k, nonce, d):\n    return AESGCM(k).encrypt(nonce, d, None)\n"
               "def seal2(k, n, d):\n    return seal(k, n, d)\n"
               f"def f(k, d):\n    return seal2(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "wrapper_called_with_fresh_nonce": (
        AEAD + "def seal(k, nonce, d):\n    return AESGCM(k).encrypt(nonce, d, None)\n"
               "def f(k, d):\n    return seal(k, os.urandom(12), d)\n", set()),
    "wrapper_called_with_constant_key": (
        AEAD + "def seal(key, d):\n    return AESGCM(key).encrypt(os.urandom(12), d, None)\n"
               "def f(d):\n    return seal(b'0123456789abcdef0123456789abcdef', d)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "user_function_named_encrypt_does_not_hijack_chained_call": (
        AEAD + "def encrypt(key, data):\n    nonce = os.urandom(12)\n"
               "    return AESGCM(key).encrypt(nonce, data, None)\n", set()),
    "loop_invariant_nonce": (AEAD + "def f(k, items):\n    n = os.urandom(12)\n"
                                    "    for d in items:\n        AESGCM(k).encrypt(n, d, None)\n",
                             {("KN003", "NONCE_LOOP_INVARIANT")}),
    "fresh_nonce_per_iteration": (AEAD + "def f(k, items):\n    for d in items:\n"
                                         "        n = os.urandom(12)\n"
                                         "        AESGCM(k).encrypt(n, d, None)\n", set()),
    "counter_nonce_needs_runtime_evidence": (
        AEAD + "COUNTER = 0\ndef f(k, d):\n    global COUNTER\n    COUNTER += 1\n"
               "    return AESGCM(k).encrypt(COUNTER.to_bytes(12, 'big'), d, None)\n", set()),
    # ---- KN005 handler: only crypto failures (found on real libraries, see repo benchmark)
    "valueerror_around_non_crypto_code_is_not_kn005": (
        ("import json\ndef enc(p):\n    try:\n        p = json.dumps(p).encode()\n"
         "    except ValueError:\n        pass\n    return p\n"), set()),
    "valueerror_key_loading_fallback_is_not_kn005": (
        ("from cryptography.hazmat.primitives.serialization import load_pem_public_key\n"
         "def load(k):\n    try:\n        k = load_pem_public_key(k)\n    except ValueError:\n"
         "        k = None\n    return k\n"), set()),
    "pycryptodome_mac_failure_swallowed": (
        ("from Crypto.Cipher import AES\ndef dec(key, n, c, t):\n    pt = None\n"
         "    cipher = AES.new(key, AES.MODE_GCM, nonce=n)\n    try:\n"
         "        pt = cipher.decrypt_and_verify(c, t)\n    except ValueError:\n"
         "        print('bad tag')\n    return pt\n"),
        {("KN005", "AUTH_FAILURE_CONTINUES")}),
    "verifier_returning_false_is_fail_closed": (
        ("from cryptography.exceptions import InvalidSignature\ndef ok(h, sig):\n    try:\n"
         "        h.verify(sig)\n        verified = True\n    except InvalidSignature:\n"
         "        verified = False\n    return verified\n"), set()),
    "invalidtag_retry_with_previous_key_is_fail_closed": (
        AEAD + "from cryptography.exceptions import InvalidTag\n"
               "def dec(cur, old, n, c):\n    try:\n        return AESGCM(cur).decrypt(n, c, None)\n"
               "    except InvalidTag:\n        pt = AESGCM(old).decrypt(n, c, None)\n    return pt\n",
        set()),
    "invalidtag_swallowed": (
        AEAD + "from cryptography.exceptions import InvalidTag\n"
               "def dec(k, n, c):\n    pt = b''\n    try:\n        pt = AESGCM(k).decrypt(n, c, None)\n"
               "    except InvalidTag:\n        pass\n    return pt\n",
        {("KN005", "AUTH_FAILURE_CONTINUES")}),
    # ---- cryptography hazmat API (Cipher/algorithms/modes), as used by real libraries
    "hazmat_cbc_constant_iv": (
        ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
         "def f(k, d):\n    iv = bytes(16)\n"
         "    return Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "hazmat_gcm_random_iv": (
        ("import os\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
         "def f(k):\n    return Cipher(algorithms.AES(k), modes.GCM(os.urandom(12))).encryptor()\n"),
        set()),
    "hazmat_iv_copied_from_message_is_not_constant": (
        ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
         "def f(k, msg):\n    iv = bytes(msg[1])\n"
         "    return Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()\n"), set()),
    "hazmat_constant_key": (
        ("import os\nfrom cryptography.hazmat.primitives.ciphers import Cipher\n"
         "from cryptography.hazmat.primitives.ciphers.algorithms import AES\n"
         "from cryptography.hazmat.primitives.ciphers.modes import GCM\n"
         "def f():\n    return Cipher(AES(b'0123456789abcdef'), GCM(os.urandom(12))).encryptor()\n"),
        {("KN001", "KEY_STATIC_VALUE")}),
    # ---- classes (methods were not analysed before)
    "method_with_constant_nonce": (
        AEAD + f"class Vault:\n    def seal(self, k, d):\n"
               f"        return AESGCM(k).encrypt({ZERO}, d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "method_wrapper_called_via_self": (
        AEAD + "class Vault:\n    def _seal(self, k, nonce, d):\n"
               "        return AESGCM(k).encrypt(nonce, d, None)\n"
               f"    def seal(self, k, d):\n        return self._seal(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}),
}

KNOWN_LIMITS = {
    "iv_from_inherited_method": (
        AEAD + "class Base:\n    def generate_iv(self):\n        return b'\\x00' * 12\n"
               "class Enc(Base):\n    def seal(self, k, d):\n"
               "        return AESGCM(k).encrypt(self.generate_iv(), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}, "methods inherited from a base class are not resolved"),
    "wrapper_method_called_through_instance": (
        AEAD + "class Vault:\n    def wrap(self, k, nonce, d):\n"
               "        return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def use(v, k, d):\n    return v.wrap(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}, "receiver type of `v` is not inferred"),
    "time_derived_nonce_through_int_and_to_bytes": (
        AEAD + "import time\ndef f(k, d):\n"
               "    return AESGCM(k).encrypt(int(time.time()).to_bytes(12, 'big'), d, None)\n",
        {("KN002", "NONCE_WEAK_SOURCE")}, "provenance is not propagated through int()/to_bytes"),
}


def _observed(source: str) -> set[tuple[str, str]]:
    return {(f.rule_id, reason) for f in CryptoAnalyzer().analyze(source, "case.py", "S-matrix")
            for reason in f.evidence.get("reason_codes", [])}


@pytest.mark.parametrize("name", sorted(SINGLE_FILE))
def test_single_file_matrix(name: str) -> None:
    source, expected = SINGLE_FILE[name]
    observed = _observed(source)
    assert observed == expected
    assert all(rule != "KN004" for rule, _ in observed)  # reuse is only claimed from runtime data


@pytest.mark.parametrize("name", sorted(KNOWN_LIMITS))
def test_known_limits(name: str) -> None:
    source, expected, why = KNOWN_LIMITS[name]
    if _observed(source) != expected:
        pytest.xfail(why)
    pytest.fail(f"{name} is now detected; move it to SINGLE_FILE")


def _scan(tmp_path: Path, files: dict[str, str]):
    settings = replace(Settings.from_env(), db_path=tmp_path / "db.sqlite", ai_enabled=False)
    service = ScanService(settings, EvidenceStore(settings.db_path))
    return service.scan_sources([SourceFile(p, t) for p, t in files.items()]).findings


CONFIG = (f"KEY = b'0123456789abcdef0123456789abcdef'\nNONCE = {ZERO}\n"
          f"def fresh():\n    return {ZERO}\n")
UTILS = AEAD + "def seal(key, nonce, data):\n    return AESGCM(key).encrypt(nonce, data, None)\n"


def test_cross_file_constants_helpers_and_wrappers(tmp_path: Path) -> None:
    app = ("from .config import KEY, NONCE, fresh\nfrom pkg.crypto_utils import seal\n" + AEAD
           + "def a(d):\n    return AESGCM(KEY).encrypt(NONCE, d, None)\n"
             "def b(d, k):\n    return seal(k, fresh(), d)\n")
    findings = _scan(tmp_path, {"pkg/config.py": CONFIG, "pkg/crypto_utils.py": UTILS,
                                "pkg/app.py": app})
    by_place = {(f.location.path, f.location.line, f.rule_id): f.evidence for f in findings}
    assert by_place[("pkg/config.py", 1, "KN006")]["reason_codes"] == ["MODULE_LEVEL_KEY"]
    assert by_place[("pkg/app.py", 6, "KN001")]["defined_in"] == "pkg.config.KEY"
    assert by_place[("pkg/app.py", 6, "KN003")]["defined_in"] == "pkg.config.NONCE"
    wrapper = by_place[("pkg/app.py", 8, "KN003")]
    assert wrapper["via_function"] == "seal" and wrapper["returned_by"] == "fresh"


def test_cross_file_module_import_and_multi_purpose(tmp_path: Path) -> None:
    keys = PYCRYPTO + "SHARED = os.urandom(32)\n"
    enc = ("from keys import SHARED\n" + PYCRYPTO
           + "def e(d):\n    c = AES.new(SHARED, AES.MODE_GCM, nonce=os.urandom(12))\n"
             "    c.encrypt(d)\n")
    sig = ("from keys import SHARED\n" + PYCRYPTO
           + "def s(d):\n    x = AES.new(SHARED, AES.MODE_GCM, nonce=os.urandom(12))\n"
             "    x.sign(d)\n")
    findings = _scan(tmp_path, {"keys.py": keys, "enc.py": enc, "sig.py": sig})
    multi = [f for f in findings if "KEY_MULTI_PURPOSE" in f.evidence.get("reason_codes", [])]
    assert len(multi) == 1 and multi[0].evidence["key_identity"] == "keys.SHARED"


def test_cross_file_unrelated_names_do_not_link(tmp_path: Path) -> None:
    other = "NONCE = os.urandom(12)\nimport os\n"
    app = (AEAD + "from other import NONCE\n"
           "def a(k, d):\n    return AESGCM(k).encrypt(NONCE, d, None)\n")
    assert not [f for f in _scan(tmp_path, {"other.py": other, "app.py": app})
                if f.rule_id == "KN003"]
    lone = AEAD + "from missing_module import NONCE\n" \
                  "def a(k, d):\n    return AESGCM(k).encrypt(NONCE, d, None)\n"
    assert _scan(tmp_path, {"app.py": lone}) == []
