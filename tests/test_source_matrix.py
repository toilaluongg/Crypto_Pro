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
    # ---- constructor parameter stored in self.<attr>, used as key/nonce in another method
    "constructor_key_attr_used_in_method": (
        AEAD + "class Box:\n    def __init__(self, key):\n        self._key = key\n"
               "    def seal(self, d):\n        return AESGCM(self._key).encrypt(os.urandom(12), d, None)\n"
               "def main(d):\n    return Box(b'\\x00' * 32).seal(d)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "constructor_nonce_attr_keyword_argument": (
        AEAD + "class Ctr:\n    def __init__(self, key, nonce):\n        self.key = key\n"
               "        self.nonce = nonce\n"
               "    def seal(self, d):\n        return AESGCM(self.key).encrypt(self.nonce, d, None)\n"
               "def main(d):\n    return Ctr(os.urandom(32), nonce=b'\\x00' * 12).seal(d)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "constructor_attr_in_base_class_method": (
        AEAD + "class Base:\n    def seal(self, d):\n"
               "        return AESGCM(self._key).encrypt(os.urandom(12), d, None)\n"
               "class Sub(Base):\n    def __init__(self, key):\n        self._key = key\n"
               "def main(d):\n    return Sub(b'\\x00' * 32).seal(d)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "constructor_random_key_is_clean": (
        AEAD + "class Box:\n    def __init__(self, key):\n        self._key = key\n"
               "    def seal(self, d):\n        return AESGCM(self._key).encrypt(os.urandom(12), d, None)\n"
               "def main(d):\n    return Box(AESGCM.generate_key(bit_length=256)).seal(d)\n",
        set()),
    "constructor_attr_never_reaches_a_sink": (
        AEAD + "import hashlib\nclass Tag:\n    def __init__(self, label):\n        self.label = label\n"
               "    def digest(self):\n        return hashlib.sha256(self.label).digest()\n"
               "def main():\n    return Tag(b'\\x00' * 32).digest()\n",
        set()),
    # ---- tuple returns / unpacking
    "key_returned_in_tuple_from_factory": (
        AEAD + "def get_cek():\n    return b'\\x00' * 32, b'wrapped'\n"
               "def seal(d):\n    cek, wrapped = get_cek()\n"
               "    return AESGCM(cek).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "tuple_literal_unpacking_constant_nonce": (
        AEAD + "def f(k, d):\n    nonce, aad = b'\\x00' * 12, b'h'\n"
               "    return AESGCM(k).encrypt(nonce, d, aad)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "unknown_unpacking_resets_stale_constant": (
        AEAD + "def f(k, d, src):\n    nonce = b'\\x00' * 12\n    nonce, aad = src()\n"
               "    return AESGCM(k).encrypt(nonce, d, aad)\n",
        set()),
    "tuple_returns_of_different_length_are_not_joined": (
        AEAD + "def g(x):\n    if x:\n        return b'\\x00' * 12, b'a'\n"
               "    return b'\\x00' * 12, b'a', b'b'\n"
               "def f(k, d, x):\n    nonce, *rest = g(x)\n"
               "    return AESGCM(k).encrypt(nonce, d, None)\n",
        set()),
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
    "global_counter_nonce_needs_review": (
        AEAD + "COUNTER = 0\ndef f(k, d):\n    global COUNTER\n    COUNTER += 1\n"
               "    return AESGCM(k).encrypt(COUNTER.to_bytes(12, 'big'), d, None)\n", {("KN036", "NONCE_COUNTER_NOT_PERSISTED")}),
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
    # ---- classes: inheritance, attributes, receiver types, class-hierarchy dispatch
    "iv_from_inherited_method": (
        AEAD + "class Base:\n    def generate_iv(self):\n        return b'\\x00' * 12\n"
               "class Enc(Base):\n    def seal(self, k, d):\n"
               "        return AESGCM(k).encrypt(self.generate_iv(), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "wrapper_method_called_through_instance": (
        AEAD + "class Vault:\n    def wrap(self, k, nonce, d):\n"
               "        return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def use(v, k, d):\n    return v.wrap(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "wrapper_through_constructed_instance": (
        AEAD + "class Vault:\n    def wrap(self, k, nonce, d):\n"
               "        return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def use(k, d):\n    v = Vault()\n    return v.wrap(k, {ZERO}, d)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "key_in_self_attribute": (
        AEAD + "class Box:\n    def __init__(self):\n"
               "        self.key = b'0123456789abcdef0123456789abcdef'\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self.key).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "key_attribute_from_parameter_is_fine": (
        AEAD + "class Box:\n    def __init__(self, key):\n        self.key = key\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self.key).encrypt(os.urandom(12), d, None)\n", set()),
    "attribute_reassigned_to_random_is_unknown": (
        AEAD + "class Box:\n    key = b'0123456789abcdef0123456789abcdef'\n"
               "    def rotate(self):\n        self.key = AESGCM.generate_key(256)\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self.key).encrypt(os.urandom(12), d, None)\n", set()),
    "aead_object_in_attribute_fixed_nonce": (
        AEAD + "class Box:\n    def __init__(self, key):\n        self._aead = AESGCM(key)\n"
               f"    def seal(self, d):\n        return self._aead.encrypt({ZERO}, d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "inherited_class_attribute_iv": (
        AEAD + f"class Base:\n    IV = {ZERO}\n"
               "class Enc(Base):\n    def seal(self, k, d):\n"
               "        return AESGCM(k).encrypt(self.IV, d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "abstract_method_is_not_a_constant_source": (
        AEAD + "class Base:\n    def generate_iv(self):\n        raise NotImplementedError\n"
               "class Enc(Base):\n    def generate_iv(self):\n        return os.urandom(12)\n"
               "    def seal(self, k, d):\n"
               "        return AESGCM(k).encrypt(self.generate_iv(), d, None)\n", set()),
    "dispatch_needs_matching_arity": (
        AEAD + "class Vault:\n    def wrap(self, k, nonce, d):\n"
               "        return AESGCM(k).encrypt(nonce, d, None)\n"
               f"def use(v, k, d):\n    return v.wrap(k, {ZERO})\n", set()),
    "dispatch_needs_agreeing_returns": (
        AEAD + f"class A:\n    def iv(self):\n        return {ZERO}\n"
               "class B:\n    def iv(self):\n        return os.urandom(12)\n"
               "def use(x, k, d):\n    return AESGCM(k).encrypt(x.iv(), d, None)\n", set()),
    # ---- AEAD/stream APIs beyond AESGCM (lengths from each library's documentation)
    "aesccm_fixed_nonce": (
        ("from cryptography.hazmat.primitives.ciphers.aead import AESCCM\n"
        "def f(k, d):\n    return AESCCM(k).encrypt(b'\\x00' * 13, d, None)\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "aesgcmsiv_short_constant_nonce": (
        ("from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV\n"
        "def f(k, d):\n    return AESGCMSIV(k).encrypt(b'\\x00' * 8, d, None)\n"),
        {("KN003", "NONCE_CONSTANT"), ("KN008", "NONCE_LENGTH")}),
    "aessiv_is_deterministic_by_design": (
        ("from cryptography.hazmat.primitives.ciphers.aead import AESSIV\n"
        "def f(k, d):\n    return AESSIV(k).encrypt(d, [b'\\x00' * 16])\n"), set()),
    "nacl_secretbox_fixed_nonce": (
        ("from nacl.secret import SecretBox\n"
        "def f(k, d):\n    return SecretBox(k).encrypt(d, b'\\x00' * 24)\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "nacl_secretbox_default_random_nonce": (
        ("from nacl.secret import SecretBox\n"
        "def f(k, d):\n    box = SecretBox(k)\n    return box.encrypt(d)\n"), set()),
    "nacl_secretbox_static_key_short_nonce": (
        ("import nacl.secret\n"
        "def f(d):\n    box = nacl.secret.SecretBox(b'k' * 32)\n"
        "    return box.encrypt(d, nonce=b'\\x01' * 12)\n"),
        {("KN001", "KEY_STATIC_VALUE"), ("KN003", "NONCE_CONSTANT"), ("KN008", "NONCE_LENGTH")}),
    "nacl_box_fixed_nonce": (
        ("from nacl.public import Box\n"
        "def f(sk, pk, d):\n    return Box(sk, pk).encrypt(d, b'\\x00' * 24)\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "user_class_named_box_is_not_nacl": (
        ("class Box:\n    def __init__(self, a, b):\n        pass\n"
        "    def encrypt(self, d, tag):\n        return d\n"
        "def f(d):\n    return Box(1, 2).encrypt(d, b'\\x00' * 24)\n"), set()),
    "pycryptodome_chacha_keyword_key_and_nonce": (
        ("from Crypto.Cipher import ChaCha20_Poly1305\n"
        "def f(d):\n    c = ChaCha20_Poly1305.new(key=b'k' * 32, nonce=b'\\x00' * 12)\n"
        "    return c.encrypt_and_digest(d)\n"),
        {("KN001", "KEY_STATIC_VALUE"), ("KN003", "NONCE_CONSTANT")}),
    "pycryptodome_salsa20_wrong_nonce_length": (
        ("import os\nfrom Crypto.Cipher import Salsa20\n"
        "def f(k, d):\n    return Salsa20.new(key=k, nonce=os.urandom(12)).encrypt(d)\n"),
        {("KN008", "NONCE_LENGTH")}),
    # ---- containers and key-sized literals
    "key_stored_in_dict_on_object": (
        AEAD + "class JWK:\n    def __init__(self):\n        self._key = {}\n"
               "    def generate(self):\n        self._key['k'] = b'0123456789abcdef0123456789abcdef'\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self._key['k']).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "dict_attribute_replaced_from_parameter_is_unknown": (
        AEAD + "class JWK:\n    def __init__(self, jwk):\n        self._key = jwk\n"
               "    def generate(self):\n        self._key['k'] = b'0123456789abcdef0123456789abcdef'\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self._key['k']).encrypt(os.urandom(12), d, None)\n", set()),
    "dict_attribute_updated_is_unknown": (
        AEAD + "class JWK:\n    def __init__(self):\n        self._key = {'k': b'0' * 32}\n"
               "    def load(self, data):\n        self._key.update(data)\n"
               "    def seal(self, d):\n"
               "        return AESGCM(self._key['k']).encrypt(os.urandom(12), d, None)\n", set()),
    "local_dict_item_constant_nonce": (
        AEAD + f"def f(k, d):\n    cfg = {{'iv': {ZERO}, 'mode': 'gcm'}}\n"
               "    return AESGCM(k).encrypt(cfg['iv'], d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "local_dict_item_overwritten_by_random": (
        AEAD + f"def f(k, d):\n    cfg = {{'iv': {ZERO}}}\n    cfg['iv'] = os.urandom(12)\n"
               "    return AESGCM(k).encrypt(cfg['iv'], d, None)\n", set()),
    "local_dict_updated_is_unknown": (
        AEAD + f"def f(k, d, extra):\n    cfg = {{'iv': {ZERO}}}\n    cfg.update(extra)\n"
               "    return AESGCM(k).encrypt(cfg['iv'], d, None)\n", set()),
    "receiver_from_registry_lookup_with_other_impls": (
        AEAD + "class A:\n    def iv(self):\n        return b'\\x00' * 12\n"
               "class B:\n    def iv(self):\n        return os.urandom(12)\n"
               "REG = {'a': A(), 'b': B()}\n"
               "def use(k, d):\n    return AESGCM(k).encrypt(REG['a'].iv(), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "registry_entry_with_random_iv_is_fine": (
        AEAD + "class A:\n    def iv(self):\n        return b'\\x00' * 12\n"
               "class B:\n    def iv(self):\n        return os.urandom(12)\n"
               "REG = {'a': A(), 'b': B()}\n"
               "def use(k, d):\n    return AESGCM(k).encrypt(REG['b'].iv(), d, None)\n", set()),
    "key_sized_literal_named_key_not_reaching_a_sink": (
        ("def generate(params):\n    key = b'0123456789abcdef0123456789abcdef'\n"
        "    params['k'] = key.hex()\n    return params\n"),
        {("KN001", "KEY_LITERAL_ASSIGNED")}),
    "key_literal_reaching_sink_is_reported_once": (
        AEAD + "def f(d):\n    key = b'0123456789abcdef'\n"
               "    return AESGCM(key).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "public_key_bytes_and_odd_sizes_are_not_keys": (
        ("def f():\n    public_key = b'0123456789abcdef0123456789abcdef'\n"
        "    key = b'not-a-key-size'\n    label = b'0123456789abcdef'\n"
        "    return public_key, key, label\n"), set()),
    # ---- encodings, slices, Fernet, libsodium bindings, hazmat mode at the Cipher call
    "key_through_encoding_round_trip": (
        AEAD + "import base64\ndef make():\n"
               "    return base64.b64encode(b'0123456789abcdef0123456789abcdef')\n"
               "def seal(d):\n    k = base64.b64decode(make())\n"
               "    return AESGCM(k).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "sliced_constant_key": (
        AEAD + "MATERIAL = b'0123456789abcdef0123456789abcdef0123456789abcdef'\n"
               "def seal(d):\n    return AESGCM(MATERIAL[:32]).encrypt(os.urandom(12), d, None)\n",
        {("KN001", "KEY_STATIC_VALUE")}),
    "fernet_hardcoded_key": (
        ("from cryptography.fernet import Fernet\n"
        "def f(d):\n    return Fernet(b'ZmRmZmRmZmRmZmRmZmRmZmRmZmRmZmRmZmRmZmRmZmQ=').encrypt(d)\n"),
        {("KN001", "KEY_STATIC_VALUE")}),
    "fernet_generated_key_is_fine": (
        ("from cryptography.fernet import Fernet\n"
        "def f(d):\n    return Fernet(Fernet.generate_key()).encrypt(d)\n"), set()),
    "nacl_binding_secretbox_fixed_nonce": (
        ("import nacl.bindings\n"
        "def f(m, k):\n    return nacl.bindings.crypto_secretbox(m, b'\\x00' * 24, k)\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "nacl_binding_chacha_wrong_length_random": (
        ("import os\nfrom nacl.bindings import crypto_aead_chacha20poly1305_ietf_encrypt as enc\n"
        "def f(m, k):\n    return enc(m, None, os.urandom(24), k)\n"),
        {("KN008", "NONCE_LENGTH")}),
    "hazmat_mode_object_only_probed_is_fine": (
        ("from cryptography.hazmat.primitives.ciphers.modes import CBC\n"
        "def supported(backend, algorithm):\n"
        "    return backend.cipher_supported(algorithm, CBC(b'\\x00' * algorithm.block_size))\n"),
        set()),
    "hazmat_mode_variable_reaching_cipher": (
        ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "def f(k, d):\n    mode = modes.CBC(b'\\x00' * 16)\n"
        "    return Cipher(algorithms.AES(k), mode).encryptor().update(d)\n"),
        {("KN003", "NONCE_CONSTANT")}),
    "dispatch_through_member_receiver": (
        AEAD + "class Fer:\n    def _parts(self, d, iv):\n"
               "        return AESGCM(b'k' * 0 + bytes(os.urandom(32))).encrypt(iv, d, None)\n"
               "class Multi:\n    def __init__(self, items):\n        self._items = items\n"
               f"    def rotate(self, d):\n        return self._items[0]._parts(d, {ZERO})\n",
        {("KN003", "NONCE_CONSTANT")}),
    # ---- provenance through numeric conversions
    "time_derived_nonce_through_int_and_to_bytes": (
        AEAD + "import time\ndef f(k, d):\n"
               "    return AESGCM(k).encrypt(int(time.time()).to_bytes(12, 'big'), d, None)\n",
        {("KN002", "NONCE_WEAK_SOURCE")}),
    "time_nonce_through_struct_pack": (
        AEAD + "import struct, time\ndef f(k, d):\n"
               "    n = struct.pack('>QI', int(time.time()), 0)\n"
               "    return AESGCM(k).encrypt(n, d, None)\n",
        {("KN002", "NONCE_WEAK_SOURCE")}),
    "constant_int_to_bytes_nonce": (
        AEAD + "def f(k, d):\n    return AESGCM(k).encrypt((0).to_bytes(12, 'big'), d, None)\n",
        {("KN003", "NONCE_CONSTANT")}),
    "incremented_counter_to_bytes_is_fine": (
        AEAD + "def f(k, items):\n    counter = 0\n    out = []\n    for d in items:\n"
               "        counter += 1\n"
               "        out.append(AESGCM(k).encrypt(counter.to_bytes(12, 'big'), d, None))\n"
               "    return out\n", set()),
}

KNOWN_LIMITS = {
    "mode_chosen_at_runtime": (
        ("from cryptography.hazmat.primitives.ciphers import Cipher\n"
        "def f(algorithm, k, d):\n"
        "    c = Cipher(algorithm.encryption_algorithm(k), algorithm.encryption_mode(b'\\x00' * 12))\n"
        "    return c.encryptor().update(d)\n"),
        {("KN003", "NONCE_CONSTANT")}, "algorithm/mode objects chosen at runtime have no static sink"),
    "key_through_functools_partial": (
        AEAD + "import functools\n"
               "def f(d):\n    enc = functools.partial(AESGCM(b'\\x00' * 32).encrypt, b'\\x00' * 12)\n"
               "    return enc(d, None)\n",
        {("KN003", "NONCE_CONSTANT")}, "arguments bound through functools.partial are not modelled"),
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


def test_cross_file_inheritance_and_class_hierarchy_dispatch(tmp_path: Path) -> None:
    """Mirrors authlib's JWE layout: base class in one module re-exported by the package, the
    implementations in another, and the caller reaching them through an untyped registry value."""
    models = ("class EncAlgorithm:\n    def generate_iv(self):\n        return b'\\x00' * 12\n"
              "    def encrypt(self, msg, aad, iv, key):\n        raise NotImplementedError\n")
    init = "from .models import EncAlgorithm\n"
    encs = (AEAD + "from ..base import EncAlgorithm\n"
            "class GCMEnc(EncAlgorithm):\n    def encrypt(self, msg, aad, iv, key):\n"
            "        return AESGCM(key).encrypt(iv, msg, aad)\n"
            "    def seal(self, key, msg):\n"
            "        return AESGCM(key).encrypt(self.generate_iv(), msg, None)\n")
    jwe = ("def serialize(registry, name, msg, aad, key):\n    enc = registry[name]\n"
           "    iv = enc.generate_iv()\n    return enc.encrypt(msg, aad, iv, key)\n")
    findings = _scan(tmp_path, {"pkg/base/models.py": models, "pkg/base/__init__.py": init,
                                "pkg/algs/encs.py": encs, "pkg/jwe.py": jwe})
    by_place = {(f.location.path, f.location.line, f.rule_id): f.evidence for f in findings}
    inherited = by_place[("pkg/algs/encs.py", 8, "KN003")]
    assert inherited["returned_by"] == "EncAlgorithm.generate_iv"  # resolved via the package
    dispatched = by_place[("pkg/jwe.py", 4, "KN003")]
    assert dispatched["dispatch"] == "class_hierarchy"
    assert dispatched["via_function"] == "encrypt" and dispatched["returned_by"] == "generate_iv"
    assert {k[2] for k in by_place} == {"KN003"}


def test_literal_key_heuristic_is_medium_confidence_and_skips_test_files() -> None:
    source = "def make():\n    key = b'0123456789abcdef0123456789abcdef'\n    return key.hex()\n"
    [finding] = CryptoAnalyzer().analyze(source, "pkg/keys.py", "S-h")
    assert finding.confidence.value == "medium"
    assert finding.evidence["heuristic"] and finding.evidence["byte_length"] == 32
    for path in ("tests/test_keys.py", "pkg/tests/vectors.py", "conftest.py", "keys_test.py"):
        assert CryptoAnalyzer().analyze(source, path, "S-h") == []
