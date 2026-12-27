"""Mistakes that take two statements to see. Every flaw has look-alikes that must stay silent."""

from __future__ import annotations

import ast
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from textwrap import dedent

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from keynonce_guard import misuse, py_logic, py_protocol
from keynonce_guard.config import Settings
from keynonce_guard.exploitability import BY_LOGIC, BY_MISUSE, assess
from keynonce_guard.ingest import SourceFile
from keynonce_guard.models import FindingStatus
from keynonce_guard.posture import pki
from keynonce_guard.service import ScanService
from keynonce_guard.source_facts import code_role
from keynonce_guard.storage import EvidenceStore

NOW = datetime(2026, 7, 21, tzinfo=UTC)
PY = """
import hashlib, hmac, os, random, secrets, struct
import jwt
from Crypto.Cipher import AES
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
"""
CBC = """d = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor()
    p = d.update(ct) + d.finalize()"""
FINAL = "c = e.update(m) + e.finalize()\n    return c + hmac.new(mk, c, 'sha256').digest()"

# name: (rule, reason, code with the mistake, codes that look alike and are right)
PYTHON = {
    "two_messages": ("KN004", "NONCE_REUSED_IN_FUNCTION", """
def f(key, a, b):
    n = os.urandom(12)
    g = AESGCM(key)
    return n, g.encrypt(n, a, None), g.encrypt(n, b, None)
""", ["""
def f(key, a, b):
    g = AESGCM(key)
    n = os.urandom(12)
    x = n + g.encrypt(n, a, None)
    n = os.urandom(12)
    return x + n + g.encrypt(n, b, None)
""", """
def f(k1, k2, a, b):
    n = os.urandom(12)
    return AESGCM(k1).encrypt(n, a, None), AESGCM(k2).encrypt(n, b, None)
""", """
def f(key, a, short):
    n = os.urandom(12)
    g = AESGCM(key)
    if short:
        return n, g.encrypt(n, a[:16], None)
    return n, g.encrypt(n, a, None)
""", """
def f(key, a, aad):
    n = os.urandom(12)
    g = AESGCM(key)
    if aad:
        c = g.encrypt(n, a, aad)
    else:
        c = g.encrypt(n, a, None)
    return n + c
""", """
def f(key, a):
    n = os.urandom(12)
    g = AESGCM(key)
    c = g.encrypt(n, a, None)
    assert g.decrypt(n, c, None) == a
    return n + c
""", """
def f(key, a, b):
    n = os.urandom(12)
    g = AESGCMSIV(key)
    return n, g.encrypt(n, a, None), g.encrypt(n, b, None)
"""]),
    "two_ciphers": ("KN004", "NONCE_REUSED_IN_FUNCTION", """
def f(key, a, b):
    n = os.urandom(12)
    x = AES.new(key, AES.MODE_GCM, nonce=n).encrypt_and_digest(a)
    y = AES.new(key, AES.MODE_GCM, nonce=n).encrypt_and_digest(b)
    return n, x, y
""", ["""
def f(key, a, b):
    n = os.urandom(12)
    c = AES.new(key, AES.MODE_GCM, nonce=n)
    return n, c.encrypt(a), c.encrypt(b), c.digest()
""", """
def f(key, a):
    n = os.urandom(12)
    x, tag = AES.new(key, AES.MODE_GCM, nonce=n).encrypt_and_digest(a)
    AES.new(key, AES.MODE_GCM, nonce=n).decrypt_and_verify(x, tag)
    return n, x, tag
"""]),
    "every_item": ("KN004", "NONCE_REUSED_FOR_EVERY_ITEM", """
def f(key, items):
    n = os.urandom(12)
    g = AESGCM(key)
    return n, [g.encrypt(n, m, None) for m in items]
""", ["""
def f(key, items):
    g = AESGCM(key)
    return [(n, g.encrypt(n, m, None)) for n, m in ((os.urandom(12), i) for i in items)]
""", """
def f(keys, m):
    n = os.urandom(12)
    return n, [AESGCM(key).encrypt(n, m, None) for key in keys]
"""]),
    "per_process": ("KN004", "NONCE_FIXED_PER_PROCESS", """
NONCE = os.urandom(12)
def f(key, m):
    return NONCE + AESGCM(key).encrypt(NONCE, m, None)
""", ["""
NONCE = os.urandom(12)
def f(key, m, NONCE):
    return NONCE + AESGCM(key).encrypt(NONCE, m, None)
"""]),
    "per_object": ("KN004", "NONCE_FIXED_PER_OBJECT", """
class Box:
    def __init__(self, key):
        self.g, self.n = AESGCM(key), None
        self.nonce = os.urandom(12)
    def seal(self, m):
        return self.nonce + self.g.encrypt(self.nonce, m, None)
""", ["""
class Box:
    def __init__(self, key):
        self.g = AESGCM(key)
        self.nonce = os.urandom(12)
    def seal(self, m):
        self.nonce = os.urandom(12)
        return self.nonce + self.g.encrypt(self.nonce, m, None)
""", """
class Box:
    def __init__(self, key):
        self.g = AESGCM(key)
        self.nonce = os.urandom(12)
    def open(self, c):
        return self.g.decrypt(self.nonce, c, None)
"""]),
    "elgamal": ("KN004", "ELGAMAL_EPHEMERAL_REUSED", """
def f(msgs, p, g, y):
    k = secrets.randbelow(p - 2) + 1
    return pow(g, k, p), [m * pow(y, k, p) % p for m in msgs]
""", ["""
def f(msgs, p, g, y):
    out = []
    for m in msgs:
        k = secrets.randbelow(p - 2) + 1
        out.append((pow(g, k, p), m * pow(y, k, p) % p))
    return out
""", """
def f(m, p, g, y):
    k = secrets.randbelow(p - 2) + 1
    return pow(g, k, p), m * pow(y, k, p) % p
"""]),
    "one_k": ("KN007", "SIGNATURE_K_REUSED", """
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
k = secrets.randbelow(N - 1) + 1
def sign(d, z, r):
    return pow(k, -1, N) * (z + r * d) % N
""", ["""
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
def sign(d, z, r):
    k = secrets.randbelow(N - 1) + 1
    return pow(k, -1, N) * (z + r * d) % N
""", """
def sign_all(d, zs, n, G):
    out = []
    for z in zs:
        k = secrets.randbelow(n - 1) + 1
        r = (k * G).x % n
        out.append((r, pow(k, -1, n) * (z + r * d) % n))
    return out
"""]),
    "k_before_the_loop": ("KN007", "SIGNATURE_K_REUSED", """
def sign_all(d, zs, r, n):
    k = secrets.randbelow(n - 1) + 1
    kinv = pow(k, -1, n)
    return [kinv * (z + r * d) % n for z in zs]
""", []),
    "ciphertext_returned": ("KN005", "UNVERIFIED_DATA_RETURNED", """
def f(key, n, ct):
    try:
        return AESGCM(key).decrypt(n, ct, None)
    except InvalidTag:
        return ct
""", ["""
def f(key, n, ct):
    try:
        return AESGCM(key).decrypt(n, ct, None)
    except InvalidTag:
        return None
""", """
def f(key, n, ct, default):
    try:
        return AESGCM(key).decrypt(n, ct, None)
    except InvalidTag:
        return default
"""]),
    "no_finalize": ("KN005", "DECRYPT_WITHOUT_FINALIZE", """
def f(key, n, ct):
    d = Cipher(algorithms.AES(key), modes.GCM(n)).decryptor()
    return d.update(ct)
""", ["""
def f(key, n, tag, ct):
    d = Cipher(algorithms.AES(key), modes.GCM(n, tag)).decryptor()
    return d.update(ct) + d.finalize()
""", """
def f(key, n, chunks):
    d = Cipher(algorithms.AES(key), modes.GCM(n)).decryptor()
    first = d.update(next(chunks))
    return first, Reader(d, chunks)
""", """
def f(key, n, ct):
    d = Cipher(algorithms.AES(key), modes.CTR(n)).decryptor()
    return d.update(ct)
"""]),
    "inline_decrypt": ("KN005", "DECRYPT_WITHOUT_VERIFY", """
def f(key, n, ct):
    return AES.new(key, AES.MODE_GCM, nonce=n).decrypt(ct)
""", ["""
def f(key, n, ct, tag):
    return AES.new(key, AES.MODE_GCM, nonce=n).decrypt_and_verify(ct, tag)
""", """
def f(key, n, ct):
    return AES.new(key, AES.MODE_CTR, nonce=n).decrypt(ct)
"""]),
    "short_tag": ("KN005", "GCM_TAG_TOO_SHORT", """
def f(key, m):
    n = os.urandom(12)
    return n, AES.new(key, AES.MODE_GCM, nonce=n, mac_len=4).encrypt_and_digest(m)
""", ["""
def f(key, m):
    n = os.urandom(12)
    return n, AES.new(key, AES.MODE_GCM, nonce=n, mac_len=16).encrypt_and_digest(m)
"""]),
    "iv_is_key": ("KN003", "IV_TAKEN_FROM_KEY", f"""
def f(key, mk, m):
    e = Cipher(algorithms.AES(key), modes.CBC(key[:16])).encryptor()
    {FINAL}
""", [f"""
def f(secret, mk, m):
    e = Cipher(algorithms.AES(secret[:32]), modes.CBC(secret[32:48])).encryptor()
    {FINAL}
"""]),
    "iv_chained": ("KN008", "IV_IS_PREVIOUS_CIPHERTEXT", """
class S:
    def send(self, m):
        e = Cipher(algorithms.AES(self.key), modes.CBC(self.last)).encryptor()
        c = e.update(m) + e.finalize()
        self.last = c[-16:]
        return c + hmac.new(self.mk, c, 'sha256').digest()
""", ["""
class S:
    def read(self, c):
        d = Cipher(algorithms.AES(self.key), modes.CBC(self.last)).decryptor()
        m = d.update(c) + d.finalize()
        self.last = c[-16:]
        return m if hmac.compare_digest(self.tag, self.mac(c)) else None
"""]),
    "iv_counter": ("KN008", "IV_FROM_COUNTER", f"""
def f(key, mk, m, counter):
    e = Cipher(algorithms.AES(key), modes.CBC(counter.to_bytes(16, 'big'))).encryptor()
    {FINAL}
""", [f"""
def f(key, mk, m, counter):
    e = Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, 'big'))).encryptor()
    {FINAL}
""", f"""
def f(key, mk, m):
    number = secrets.randbits(128)
    e = Cipher(algorithms.AES(key), modes.CBC(number.to_bytes(16, 'big'))).encryptor()
    {FINAL}
"""]),
    "token_picks": ("KN035", "TOKEN_ALGORITHM_FROM_TOKEN", """
def f(token, key):
    header = jwt.get_unverified_header(token)
    return jwt.decode(token, key, algorithms=[header['alg']])
""", ["""
def f(token, key):
    alg = jwt.get_unverified_header(token)['alg']
    if alg not in ('RS256', 'ES256'):
        raise ValueError(alg)
    return jwt.decode(token, key, algorithms=[alg])
""", """
def f(token, keys):
    kid = jwt.get_unverified_header(token)['kid']
    return jwt.decode(token, keys[kid], algorithms=['RS256'])
""", """
def f(token, issuers):
    issuer = issuers[jwt.get_unverified_header(token)['iss']]
    return jwt.decode(token, issuer.key, algorithms=[m.value for m in issuer.methods])
"""]),
    "secret_first": ("KN043", "HASH_OF_SECRET_AND_MESSAGE", """
def f(secret, m):
    h = hashlib.sha256()
    h.update(secret)
    h.update(m)
    return h.hexdigest()
""", ["""
def f(secret, m):
    h = hashlib.sha256()
    h.update(m)
    h.update(secret)
    return h.hexdigest()
""", """
def f(secret, m):
    h = hashlib.sha256()
    h.update(secret)
    h.update(m)
    h.update(secret)
    return h.hexdigest()
""", """
def f(secret, m):
    h = hashlib.sha3_256()
    h.update(secret)
    h.update(m)
    return h.hexdigest()
""", """
def f(items):
    h = hashlib.sha256()
    for key, value in items:
        h.update(key)
        h.update(value)
    return h.hexdigest()
""", """
def derive_key(shared_secret, info):
    h = hashlib.sha256()
    h.update(shared_secret)
    h.update(info)
    return h.digest()
"""]),
    "ecdh_as_key": ("KN033", "SHARED_SECRET_USED_AS_KEY", """
def f(sk, peer, m):
    shared = sk.exchange(ec.ECDH(), peer)
    n = os.urandom(12)
    return n + AESGCM(shared[:32]).encrypt(n, m, None)
""", ["""
def f(sk, peer, m):
    shared = sk.exchange(ec.ECDH(), peer)
    key = HKDF(hashes.SHA256(), 32, None, b'app').derive(shared)
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, m, None)
""", """
def f(sk, peer, m):
    key = sk.exchange(ec.ECDH(), peer)
    key = HKDF(hashes.SHA256(), 32, None, b'app').derive(key)
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, m, None)
""", """
def f(bank, m):
    key = bank.exchange_rate_key(m)
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, m, None)
"""]),
    "one_pad": ("KN004", "PAD_REUSED_IN_FUNCTION", """
def f(a, b):
    pad = os.urandom(64)
    return bytes(x ^ y for x, y in zip(a, pad)), bytes(x ^ y for x, y in zip(b, pad))
""", ["""
def f(a):
    pad = os.urandom(64)
    c = bytes(x ^ y for x, y in zip(a, pad))
    assert bytes(x ^ y for x, y in zip(c, pad)) == a
    return pad, c
""", """
def split(secret):
    one, two = os.urandom(32), os.urandom(32)
    return one, two, xor(xor(secret, one), two)
""", """
def f(a, b):
    p, q = os.urandom(64), os.urandom(64)
    return xor(a, p), xor(b, q)
""", """
def f(state, a, b):
    mask = hashlib.sha256(state).digest()
    return xor(a, mask), xor(b, mask)
"""]),
    "one_pad_for_all": ("KN004", "PAD_REUSED_IN_FUNCTION", """
def f(messages):
    pad = os.urandom(64)
    return pad, [xor(m, pad) for m in messages]
""", ["""
def f(m, pads):
    return [xor(m, pad) for pad in pads]
"""]),
    "padding_answer": ("KN014", "PADDING_ERROR_TOLD_APART", f"""
def f(ek, mk, iv, ct, tag):
    {CBC}
    try:
        u = padding.PKCS7(128).unpadder()
        m = u.update(p) + u.finalize()
    except ValueError:
        return 'bad padding', 400
    if not hmac.compare_digest(hmac.new(mk, ct, 'sha256').digest(), tag):
        return 'bad mac', 403
    return m
""", [f"""
def f(ek, mk, iv, ct, tag):
    if not hmac.compare_digest(hmac.new(mk, iv + ct, 'sha256').digest(), tag):
        return 'bad mac', 403
    {CBC}
    try:
        u = padding.PKCS7(128).unpadder()
        return u.update(p) + u.finalize()
    except ValueError:
        return 'bad padding', 400
""", f"""
def f(ek, mk, iv, ct, tag):
    check_mac(mk, iv + ct, tag)
    {CBC}
    p = p[:-p[-1]]
    user, given = p.split(b'|')
    return hmac.compare_digest(lookup_digest(user), given)
"""]),
    "padding_first": ("KN044", "PADDING_BEFORE_MAC_CHECK", f"""
def f(ek, mk, iv, ct, tag):
    {CBC}
    p = p[:-p[-1]]
    if not hmac.compare_digest(hmac.new(mk, p, 'sha256').digest(), tag):
        raise ValueError('bad')
    return p
""", [f"""
def f(ek, iv, ct, password):
    {CBC}
    p = p[:-p[-1]]
    if not hmac.compare_digest(p, password):
        raise ValueError('wrong password')
    return p
""", """
def f(ek, mk, iv, ct, tag):
    d = Cipher(algorithms.AES(ek), modes.CTR(iv)).decryptor()
    p = d.update(ct) + d.finalize()
    p = p[:-p[-1]]
    if not hmac.compare_digest(hmac.new(mk, p, 'sha256').digest(), tag):
        raise ValueError('bad')
    return p
"""]),
    "dh_unchecked": ("KN012", "DH_PUBLIC_VALUE_UNCHECKED", """
class Party:
    def __init__(self, p, g):
        self.p, self.x = p, secrets.randbelow(p - 2) + 1
        self.y = pow(g, self.x, self.p)
    def shared(self, peer_public):
        return pow(peer_public, self.x, self.p)
""", ["""
def f(peer_public, p, g):
    if not 1 < peer_public < p - 1:
        raise ValueError(peer_public)
    x = secrets.randbelow(p - 2) + 1
    return pow(g, x, p), pow(peer_public, x, p)
""", """
def f(peer_public, p, g):
    validate(peer_public)
    x = secrets.randbelow(p - 2) + 1
    return pow(g, x, p), pow(peer_public, x, p)
""", """
def encrypt(m, public, p, g):
    k = secrets.randbelow(p - 2) + 1
    s = pow(public, k, p)
    return pow(g, k, p), m * s % p
""", """
def rsa(public, d, n):
    return pow(public, d, n)
"""]),
}

NODE = "const crypto = require('crypto'); const jwt = require('jsonwebtoken');\n"
SEAL = "Buffer.concat([c.update(m), c.final(), c.getAuthTag()])"
JAVA = """import javax.crypto.*; import javax.crypto.spec.*; import java.security.*; import java.util.*;
public class A {{ {0} }}"""
JAVA_IV = "byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);"
JAVA_C = 'Cipher {0} = Cipher.getInstance("AES/GCM/NoPadding");'
JAVA_INIT = "{0}.init(Cipher.ENCRYPT_MODE, k, new GCMParameterSpec(128, iv));"
OTHER = {
    "js_two": ("a.js", "KN004", "NONCE_REUSED_IN_FUNCTION", f"""{NODE}
exports.f = (key, a, b) => {{
  const iv = crypto.randomBytes(12);
  const c1 = crypto.createCipheriv('aes-256-gcm', key, iv);
  const c2 = crypto.createCipheriv('aes-256-gcm', key, iv);
  return [iv, c1.update(a), c1.final(), c1.getAuthTag(), c2.update(b), c2.final(), c2.getAuthTag()];
}};""", [f"""{NODE}
exports.f = (key, a, b) => {{
  let iv = crypto.randomBytes(12);
  const c1 = crypto.createCipheriv('aes-256-gcm', key, iv);
  const x = Buffer.concat([iv, c1.update(a), c1.final(), c1.getAuthTag()]);
  iv = crypto.randomBytes(12);
  const c2 = crypto.createCipheriv('aes-256-gcm', key, iv);
  return [x, iv, c2.update(b), c2.final(), c2.getAuthTag()];
}};""", f"""{NODE}
exports.f = (key, a, b) => {{
  const iv = Buffer.alloc(12); crypto.randomFillSync(iv);
  const c1 = crypto.createCipheriv('aes-256-gcm', key, iv);
  const x = Buffer.concat([iv, c1.update(a), c1.final(), c1.getAuthTag()]);
  increment(iv);
  const c2 = crypto.createCipheriv('aes-256-gcm', key, iv);
  return [x, c2.update(b), c2.final(), c2.getAuthTag()];
}};""", f"""{NODE}
exports.f = (key, m, aad) => {{
  const iv = crypto.randomBytes(12);
  let c;
  if (aad) {{ c = crypto.createCipheriv('aes-256-gcm', key, iv); c.setAAD(aad); }}
  else {{ c = crypto.createCipheriv('aes-256-gcm', key, iv); }}
  return [iv, {SEAL}];
}};"""]),
    "js_loop": ("a.js", "KN004", "NONCE_REUSED_IN_FUNCTION", f"""{NODE}
exports.f = (key, items) => {{ const out = [], iv = crypto.randomBytes(12);
  for (const m of items) {{ const c = crypto.createCipheriv('aes-256-gcm', key, iv); out.push({SEAL}); }}
  return [iv, out]; }};""", [f"""{NODE}
// AES key wrap, RFC 3394: every block runs from an all-zero IV by design
exports.f = (key, R) => {{ const iv = Buffer.alloc(16); let A = R[0];
  for (let i = 1; i < R.length; i++) {{ const c = crypto.createCipheriv('aes-128-cbc', key, iv);
    A = c.update(Buffer.concat([A.slice(0, 8), R[i]])); }}
  return A; }};""", f"""{NODE}
exports.f = (key, items) => {{ const out = [];
  for (const m of items) {{ const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv); out.push(iv, {SEAL}); }}
  return out; }};"""]),
    "js_each": ("a.ts", "KN004", "NONCE_REUSED_IN_FUNCTION", f"""{NODE}
export function f(key: Buffer, items: Buffer[]) {{
  const iv = crypto.randomBytes(12);
  return items.map((m) => {{ const c = crypto.createCipheriv('aes-256-gcm', key, iv); return {SEAL}; }});
}}""", [f"""{NODE}
export function f(key: Buffer, items: Buffer[]) {{
  return items.map((m) => {{
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv); return [iv, {SEAL}]; }});
}}""", f"""{NODE}
export function f(keys: Buffer[], m: Buffer) {{
  const iv = crypto.randomBytes(12);
  return keys.map((key) => {{ const c = crypto.createCipheriv('aes-256-gcm', key, iv); return {SEAL}; }});
}}"""]),
    "js_token_picks": ("a.js", "KN035", "TOKEN_ALGORITHM_FROM_TOKEN", f"""{NODE}
exports.f = (t, k) => {{ const d = jwt.decode(t, {{ complete: true }});
  return jwt.verify(t, k, {{ algorithms: [d.header.alg] }}); }};""", [f"""{NODE}
exports.f = (t, k) => jwt.verify(t, k, {{ algorithms: ['RS256'] }});"""]),
    "js_secret_first": ("a.js", "KN043", "HASH_OF_SECRET_AND_MESSAGE", f"""{NODE}
exports.f = (secret, m) => crypto.createHash('sha256').update(secret).update(m).digest('hex');
""", [f"""{NODE}
exports.f = (secret, m) => crypto.createHmac('sha256', secret).update(m).digest('hex');
""", f"""{NODE}
exports.f = (secret, m) => crypto.createHash('sha256').update(m).update(secret).digest('hex');
"""]),
    "js_ciphertext_returned": ("a.js", "KN005", "UNVERIFIED_DATA_RETURNED", f"""{NODE}
exports.f = (key, iv, ct, tag) => {{ try {{ const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag); return Buffer.concat([d.update(ct), d.final()]); }} catch (e) {{ return ct; }} }};
""", [f"""{NODE}
exports.f = (key, iv, ct, tag) => {{ try {{ const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag); return Buffer.concat([d.update(ct), d.final()]); }} catch (e) {{ return null; }} }};
"""]),
    "js_ecdh_as_key": ("a.js", "KN033", "SHARED_SECRET_USED_AS_KEY", f"""{NODE}
exports.f = (ec, peer, m) => {{ const s = ec.computeSecret(peer).slice(0, 32);
  const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', s, iv);
  return [iv, {SEAL}]; }};""", [f"""{NODE}
exports.f = (ec, peer, m) => {{ const s = crypto.hkdfSync('sha256', ec.computeSecret(peer), '', 'app', 32);
  const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', s, iv);
  return [iv, {SEAL}]; }};"""]),
    "java_per_process": ("A.java", "KN004", "NONCE_FIXED_PER_PROCESS", JAVA.format(f"""
  static final byte[] iv = new byte[12]; static {{ new SecureRandom().nextBytes(iv); }}
  byte[] f(SecretKey k, byte[] a) throws Exception {{
    {JAVA_C.format("c")} {JAVA_INIT.format("c")} return c.doFinal(a); }}"""), [JAVA.format(f"""
  static final byte[] iv = new byte[12]; static {{ new SecureRandom().nextBytes(iv); }}
  byte[] f(SecretKey k, byte[] a, byte[] iv) throws Exception {{
    {JAVA_C.format("c")} {JAVA_INIT.format("c")} return c.doFinal(a); }}""")]),
    "java_per_object": ("A.java", "KN004", "NONCE_FIXED_PER_OBJECT", JAVA.format(f"""
  final byte[] iv = new byte[12]; A() {{ new SecureRandom().nextBytes(iv); }}
  public byte[] f(SecretKey k, byte[] a) throws Exception {{
    {JAVA_C.format("c")} {JAVA_INIT.format("c")} return c.doFinal(a); }}"""), [JAVA.format(f"""
  byte[] iv = new byte[12]; A() {{ new SecureRandom().nextBytes(iv); }}
  public byte[] f(SecretKey k, byte[] a) throws Exception {{ new SecureRandom().nextBytes(iv);
    {JAVA_C.format("c")} {JAVA_INIT.format("c")} return c.doFinal(a); }}"""), JAVA.format(f"""
  byte[] iv = new byte[12]; A() {{ new SecureRandom().nextBytes(iv); }}
  void next() {{ increment(iv); }}
  public byte[] f(SecretKey k, byte[] a) throws Exception {{ next();
    {JAVA_C.format("c")} {JAVA_INIT.format("c")} return c.doFinal(a); }}""")]),
    "java_ciphertext_returned": ("A.java", "KN005", "UNVERIFIED_DATA_RETURNED", JAVA.format(f"""
  byte[] f(SecretKey k, byte[] iv, byte[] ct) throws Exception {{ try {{
    {JAVA_C.format("c")} c.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));
    return c.doFinal(ct); }} catch (AEADBadTagException e) {{ return ct; }} }}"""), [JAVA.format(f"""
  byte[] f(SecretKey k, byte[] iv, byte[] ct) throws Exception {{ try {{
    {JAVA_C.format("c")} c.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));
    return c.doFinal(ct); }} catch (AEADBadTagException e) {{ return null; }} }}""")]),
    "java_ecdh_as_key": ("A.java", "KN033", "SHARED_SECRET_USED_AS_KEY", JAVA.format("""
  Key f(PrivateKey a, PublicKey b) throws Exception { KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(a); ka.doPhase(b, true); byte[] s = ka.generateSecret(); return new SecretKeySpec(s, 0, 16, "AES"); }"""),
        [JAVA.format("""
  Key f(PrivateKey a, PublicKey b) throws Exception { KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(a); ka.doPhase(b, true); byte[] s = MessageDigest.getInstance("SHA-256").digest(ka.generateSecret());
    return new SecretKeySpec(s, "AES"); }"""), JAVA.format("""
  Key f(PrivateKey a, PublicKey b) throws Exception { KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(a); ka.doPhase(b, true); return new SecretKeySpec(ka.generateSecret(), "HmacSHA256"); }"""),
         JAVA.format("""
  Key f(char[] p, byte[] salt) throws Exception { SecretKeyFactory k = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    return new SecretKeySpec(k.generateSecret(new PBEKeySpec(p, salt, 600000, 256)).getEncoded(), "AES"); }""")]),
    "java_two": ("A.java", "KN004", "NONCE_REUSED_IN_FUNCTION", JAVA.format(f"""
  byte[][] f(SecretKey k, byte[] a, byte[] b) throws Exception {{
    {JAVA_IV} {JAVA_C.format("c")} {JAVA_INIT.format("c")} byte[] x = c.doFinal(a);
    {JAVA_C.format("d")} {JAVA_INIT.format("d")} return new byte[][]{{iv, x, d.doFinal(b)}}; }}"""), [
        JAVA.format(f"""
  byte[][] f(SecretKey k, byte[] a, byte[] b) throws Exception {{
    {JAVA_IV} {JAVA_C.format("c")} {JAVA_INIT.format("c")} byte[] x = c.doFinal(a); byte[] i1 = iv.clone();
    new SecureRandom().nextBytes(iv);
    {JAVA_C.format("d")} {JAVA_INIT.format("d")} return new byte[][]{{i1, x, iv, d.doFinal(b)}}; }}"""),
        JAVA.format(f"""
  byte[] f(SecretKey k, byte[] a) throws Exception {{
    {JAVA_IV} {JAVA_C.format("c")} {JAVA_INIT.format("c")} byte[] x = c.doFinal(a);
    {JAVA_C.format("d")} d.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, iv));
    return d.doFinal(x); }}""")]),
    "java_loop": ("A.java", "KN004", "NONCE_REUSED_IN_FUNCTION", JAVA.format(f"""
  void f(SecretKey k, List<byte[]> all, List<byte[]> out) throws Exception {{
    {JAVA_IV} {JAVA_C.format("c")}
    for (byte[] m : all) {{ {JAVA_INIT.format("c")} out.add(c.doFinal(m)); }} }}"""), [JAVA.format(f"""
  void f(SecretKey k, List<byte[]> all, List<byte[]> out) throws Exception {{
    {JAVA_C.format("c")}
    for (byte[] m : all) {{ {JAVA_IV} {JAVA_INIT.format("c")} out.add(iv); out.add(c.doFinal(m)); }} }}""")]),
    "java_iv_is_key": ("A.java", "KN003", "IV_TAKEN_FROM_KEY", JAVA.format("""
  byte[] f(byte[] key, byte[] m) throws Exception {
    Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(key));
    return c.doFinal(m); }"""), [JAVA.format("""
  byte[] f(byte[] key, byte[] iv, byte[] m) throws Exception {
    Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
    return c.doFinal(m); }""")]),
    "java_secret_first": ("A.java", "KN043", "HASH_OF_SECRET_AND_MESSAGE", JAVA.format("""
  byte[] f(byte[] secret, byte[] m) throws Exception {
    MessageDigest d = MessageDigest.getInstance("SHA-256"); d.update(secret); return d.digest(m); }"""),
        [JAVA.format("""
  byte[] f(byte[] salt, byte[] m) throws Exception {
    MessageDigest d = MessageDigest.getInstance("SHA-256"); d.update(salt); return d.digest(m); }""")]),
}
CASES = {**{n: ("a.py", r, c, PY + dedent(bad), [PY + dedent(g) for g in good])
            for n, (r, c, bad, good) in PYTHON.items()}, **OTHER}


@pytest.fixture(name="scan")
def _scan(tmp_path: Path):
    settings = Settings(tmp_path / "db.sqlite", False, "", "", "", 1)
    service = ScanService(settings, EvidenceStore(settings.db_path))

    def run(path: str, text: str) -> list:
        result = service.scan_sources([SourceFile(path, text)])
        assert not result.parse_errors, result.parse_errors
        return result.findings
    return run


@pytest.mark.parametrize("name", CASES)
def test_mistake_is_found_and_look_alikes_are_silent(name: str, scan) -> None:
    path, rule, reason, bad, good = CASES[name]
    hits = [f for f in scan(path, bad) if (f.rule_id, f.evidence["reason_codes"]) == (rule, [reason])]
    assert len(hits) == 1
    assert assess(rule, hits[0].evidence)["class"] == "unproven"
    if reason != "GCM_TAG_TOO_SHORT" and rule not in ("KN043",) and reason != "DECRYPT_WITHOUT_VERIFY":
        assert reason in BY_LOGIC and hits[0].status == FindingStatus.NEEDS_REVIEW
    new = set(BY_LOGIC) | {reason}
    for text in good:
        noise = [(f.rule_id, f.evidence["reason_codes"], f.location.line) for f in scan(path, text)
                 if new & set(f.evidence["reason_codes"])]
        assert not noise, text


def test_every_reason_of_the_logic_checks_asks_its_own_question() -> None:
    names = {n.value for module in (py_logic, py_protocol) for n in ast.walk(
        ast.parse(Path(module.__file__).read_text(encoding="utf-8"))) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and re.fullmatch(r"[A-Z]+(?:_[A-Z]+){2,}", n.value)}
    reasons = {n for n in names if not n.startswith("MODE_")} - {"DECRYPT_WITHOUT_VERIFY"}  # KN005's
    assert len(reasons) >= 17
    assert reasons | misuse.TO_REVIEW == set(BY_LOGIC)
    assert not set(BY_LOGIC) & set(BY_MISUSE)


@pytest.mark.parametrize(("path", "code"), [
    ("a.py", """from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
def f(k, n, m): return Cipher(algorithms.ChaCha20(k, n), mode=None).encryptor().update(m)
"""),
    ("a.js", f"{NODE}exports.f = (k, iv, m) => crypto.createCipheriv('chacha20', k, iv).update(m);"),
    ("A.java", JAVA.format('Object f() throws Exception { return Cipher.getInstance("ChaCha20"); }')),
])
def test_a_stream_cipher_without_its_tag(path: str, code: str, scan) -> None:
    assert "KN044" in {f.rule_id for f in scan(path, code)}
    with_tag = code.replace("ChaCha20", "ChaCha20Poly1305").replace("'chacha20'", "'chacha20-poly1305'")
    assert "KN044" not in {f.rule_id for f in scan(path, with_tag)}


# found by planting flaws in real packages: each of these was silent once
SHAPES = {
    "joserfc_takes_none": ("a.py", "TOKEN_ALGORITHM_FROM_TOKEN", """
from joserfc import jws, jwt
from joserfc.jwk import RSAKey
def f(token, pem):
    seen = jws.extract_compact(token.encode())
    return jwt.decode(token, RSAKey.import_key(pem), algorithms=[seen.headers()["alg"]])
"""),
    "iv_read_as_bytes": ("A.java", "NONCE_REUSED_IN_FUNCTION", """
import javax.crypto.*; import javax.crypto.spec.*;
class A {
  static byte[][] f(SecretKeySpec key, String iv, byte[] a, byte[] b) throws Exception {
    Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv.getBytes()));
    byte[] x = c.doFinal(a);
    Cipher d = Cipher.getInstance("AES/CTR/NoPadding");
    d.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv.getBytes()));
    return new byte[][] {x, d.doFinal(b)};
  }
}
"""),
    "default_list_is_not_a_check": ("a.py", "TOKEN_ALGORITHM_FROM_TOKEN", PY + """
def f(token, key, algorithms=None):
    if algorithms is None:
        algorithms = ["RS256"]
    return jwt.decode(token, key, algorithms=[jwt.get_unverified_header(token)["alg"]])
"""),
    "update_before_the_try": ("a.js", "UNVERIFIED_DATA_RETURNED", """
const { createDecipheriv } = require('crypto');
function open(key, iv, sealed, tag) {
  const d = createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  const head = d.update(sealed);
  try { return Buffer.concat([head, d.final()]); } catch (e) { return sealed; }
}
"""),
    "both_in_one_try": ("a.py", "NONCE_REUSED_IN_FUNCTION", PY + """
def f(key, a, b):
    try:
        n = os.urandom(12)
        x = AESGCM(key).encrypt(n, a, None)
        return n, x, AESGCM(key).encrypt(n, b, None)
    except ValueError:
        return None
"""),
    "class_unknown": ("a.py", "NONCE_REUSED_IN_FUNCTION", PY + """
class V:
    def f(self, ref, a, b, aad):
        n = secrets.token_bytes(12)
        return n, self.keys[ref].encrypt(n, a, aad), self.keys[ref].encrypt(n, b, aad)
"""),
    "typed_name": ("a.py", "DECRYPT_WITHOUT_FINALIZE", PY + """
def f(key, n, ct, aad):
    d: object = Cipher(algorithms.AES(key), modes.GCM(n)).decryptor()
    d.authenticate_additional_data(aad)
    return d.update(ct)
"""),
    "one_algorithm_refused": ("a.py", "TOKEN_ALGORITHM_FROM_TOKEN", PY + """
def f(token, key):
    header = jwt.get_unverified_header(token)
    if header['alg'] == 'HS256':
        raise ValueError('HS256')
    return jwt.decode(token, key, algorithms=[header['alg']])
"""),
    "keyword_after_positional": ("a.py", "TOKEN_ALGORITHM_FROM_TOKEN", PY + """
def f(token, key, verify):
    return jwt.decode(token, key, verify, algorithms=[jwt.get_unverified_header(token)['alg']])
"""),
    "secret_used_to_open": ("a.py", "SHARED_SECRET_USED_AS_KEY", PY + """
def f(sk, peer, n, ct):
    return AESGCM(sk.exchange(ec.ECDH(), peer)).decrypt(n, ct, None)
"""),
    "tag_set_before_try": ("a.js", "UNVERIFIED_DATA_RETURNED", f"""{NODE}
exports.f = (key, iv, ct, tag) => {{ const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag); try {{ return Buffer.concat([d.update(ct), d.final()]); }} catch {{ return ct; }} }};"""),
    "iv_in_a_field": ("a.js", "NONCE_REUSED_IN_FUNCTION", f"""{NODE}
class B {{ seal(a, m) {{ this.iv = crypto.randomBytes(12);
  const x = crypto.createCipheriv('aes-256-gcm', this.key, this.iv).update(a);
  const c = crypto.createCipheriv('aes-256-gcm', this.key, this.iv); return [x, {SEAL}]; }} }}
module.exports = B;"""),
    "iv_from_the_caller": ("a.js", "NONCE_REUSED_IN_FUNCTION", f"""{NODE}
exports.f = function (values, key, iv) {{ const out = [];
  for (const m of values) {{ note(m); const c = crypto.createCipheriv('aes-256-gcm', key, iv); out.push({SEAL}); }}
  return out; }};"""),
    "spec_in_a_field": ("A.java", "NONCE_REUSED_IN_FUNCTION", JAVA.format(f"""
  GCMParameterSpec spec;
  byte[][] f(SecretKey k, byte[] a, byte[] b) throws Exception {{
    {JAVA_C.format("c")} c.init(Cipher.ENCRYPT_MODE, k, spec); byte[] x = c.doFinal(a);
    {JAVA_C.format("d")} d.init(Cipher.ENCRYPT_MODE, k, spec); return new byte[][]{{x, d.doFinal(b)}}; }}""")),
}
QUIET = {
    "checked_by_the_outer_function": ("a.py", PY + """
def f(token, key):
    alg = jwt.get_unverified_header(token)["alg"]
    if alg not in ("RS256", "ES256"):
        raise ValueError(alg)
    def read(k):
        return jwt.decode(token, k, algorithms=[alg])
    return read(key)
"""),
    "parsed_public_key": ("a.py", PY + """
def f(token, entry):
    alg = jwt.get_unverified_header(token)["alg"]
    key = jwt.algorithms.RSAAlgorithm.from_jwk(entry)
    return jwt.decode(token, key, algorithms=[alg])
"""),
    "fallback_in_the_handler": ("a.py", PY + """
def f(key, a):
    n = os.urandom(12)
    try:
        return n + AESGCM(key).encrypt(n, a, None)
    except TypeError:
        return n + AESGCM(key).encrypt(n, a.encode(), None)
"""),
    "public_key_wrap": ("a.py", PY + """
def f(one, two, pad):
    k = os.urandom(32)
    return one.encrypt(k, pad), two.encrypt(k, pad)
"""),
    "field_refilled_by_a_method": ("a.js", f"""{NODE}
class B {{ seal(a, m) {{ this.rotate(); const x = crypto.createCipheriv('aes-256-gcm', this.key, this.iv).update(a);
  this.rotate(); const c = crypto.createCipheriv('aes-256-gcm', this.key, this.iv); return [x, {SEAL}]; }}
  rotate() {{ this.iv = crypto.randomBytes(12); }} }}
module.exports = B;"""),
    "rsa_parameters": ("A.java", JAVA.format("""
  byte[][] f(PublicKey k, OAEPParameterSpec spec, byte[] a, byte[] b) throws Exception {
    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    c.init(Cipher.ENCRYPT_MODE, k, spec); byte[] x = c.doFinal(a);
    c.init(Cipher.ENCRYPT_MODE, k, spec); return new byte[][]{x, c.doFinal(b)}; }""")),
}


@pytest.mark.parametrize("name", SHAPES)
def test_shapes_met_in_real_code(name: str, scan) -> None:
    path, reason, code = SHAPES[name]
    assert reason in {r for f in scan(path, code) for r in f.evidence["reason_codes"]}


@pytest.mark.parametrize("name", QUIET)
def test_shapes_that_are_not_mistakes(name: str, scan) -> None:
    path, code = QUIET[name]
    assert not {r for f in scan(path, code) for r in f.evidence["reason_codes"]} & set(BY_LOGIC)


@pytest.mark.parametrize(("path", "code"), [
    ("a.js", """const crypto = require('crypto');
function accept(req) {
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    return null;
  }
  return crypto
    .createHash('sha1').update(key + WS_GUID).digest('base64');
}
"""),
    ("a.py", """import hashlib
class Store:
    def __init__(self, name, master_key):
        self._encryption_key = hashlib.sha256(master_key + name.encode()).digest()
"""),
])
def test_a_hash_that_is_not_a_mac(path: str, code: str, scan) -> None:
    assert "HASH_OF_SECRET_AND_MESSAGE" not in {
        r for f in scan(path, code) for r in f.evidence["reason_codes"]}


def test_a_message_format_that_takes_the_iv_from_the_key(scan) -> None:
    code = PY + "def seal(key, m):\n    return AES.new(key, AES.MODE_CBC, key[:16]).encrypt(m)\n"
    for path, label in (("wechat/crypto.py", "informational"), ("vault/crypto.py", "unproven")):
        found = [f for f in scan(path, code) if "IV_TAKEN_FROM_KEY" in f.evidence["reason_codes"]]
        assert [assess(f.rule_id, f.evidence)["class"] for f in found] == [label]


@pytest.mark.parametrize("way", ["ENCRYPT", "DECRYPT"])
def test_java_iv_from_the_key_is_asked_of_the_encrypting_side(way: str, scan) -> None:
    found = scan("A.java", """
import javax.crypto.*; import javax.crypto.spec.*;
class A {
  byte[] f(byte[] k, byte[] m) throws Exception {
    Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
    SecretKeySpec s = new SecretKeySpec(k, "AES");
    IvParameterSpec v = new IvParameterSpec(k);
    c.init(Cipher.WAY_MODE, s, v);
    return c.doFinal(m);
  }
}
""".replace("WAY", way))
    assert ("IV_TAKEN_FROM_KEY" in {r for f in found for r in f.evidence["reason_codes"]}) \
        == (way == "ENCRYPT")


@pytest.mark.parametrize(("path", "role"), [
    ("test.js", "test"), ("lib/seal.test.ts", "test"), ("lib/seal.spec.mjs", "test"),
    ("lib/latest.js", "product"), ("contest.js", "product"), ("lib/inspect.js", "product")])
def test_role_of_a_javascript_test_file(path: str, role: str) -> None:
    assert code_role(path) == role


# ---------------------------------------------------------------- certificates and RSA keys
def _cert(subject: str, key, issuer: str, signer, *, ca: bool = False, pathlen: int | None = None,
          usage=None) -> x509.Certificate:
    def name(text: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    builder = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=60))
               .add_extension(x509.BasicConstraints(ca, pathlen), critical=True))
    if usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False).add_extension(
            x509.SubjectAlternativeName([x509.DNSName("a.example")]), critical=False)
    return builder.sign(signer, hashes.SHA256())


def _reasons(**files) -> set[tuple[str, str]]:
    blobs = [(f"{n}.pem", c.public_bytes(ser.Encoding.PEM)) for n, c in files.items()]
    return {(r.path, r.reason) for r in pki.audit(blobs, NOW)}


def test_chain_length_missing_issuer_and_purpose() -> None:
    root, inter, sub, leaf = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
    server, client = ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH
    a = _cert("root", root, "root", root, ca=True)
    b = _cert("int", inter, "root", root, ca=True, pathlen=0)
    c = _cert("sub", sub, "int", inter, ca=True)
    good = _cert("leaf", leaf, "int", inter, usage=server)
    assert _reasons(a=a, b=b, server=good) == set()
    assert _reasons(server=good) == set()  # a leaf alone says nothing about its chain
    assert _reasons(a=a, server=good) == {("server.pem", "CERT_ISSUER_MISSING")}
    assert _reasons(a=a, b=b, c=c) == {("c.pem", "CERT_PATH_LENGTH_EXCEEDED")}
    wide = _cert("int", inter, "root", root, ca=True, pathlen=1)
    assert _reasons(a=a, b=wide, c=c) == set()
    # cross-signed: one of the two ways up has room, so the CA works
    assert _reasons(a=a, b=b, b2=wide, c=c) == set()
    wrong = _cert("leaf", leaf, "int", inter, usage=client)
    assert _reasons(a=a, b=b, server=wrong) == {("server.pem", "CERT_PURPOSE_DOES_NOT_MATCH_USE")}
    assert _reasons(a=a, b=b, client=wrong) == set()
    assert _reasons(a=a, b=b, client=good) == {("client.pem", "CERT_PURPOSE_DOES_NOT_MATCH_USE")}


def test_two_exponents_over_one_modulus() -> None:
    n = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n

    def pem(e: int) -> bytes:
        return rsa.RSAPublicNumbers(e, n).public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
    both = pki.audit([("a.pem", pem(65537)), ("b.pem", pem(65539))], NOW)
    assert {(r.path, r.reason) for r in both} == {("a.pem", "RSA_MODULUS_SHARED"),
                                                  ("b.pem", "RSA_MODULUS_SHARED")}
    # the same key handed in twice is one key
    assert pki.audit([("a.pem", pem(65537)), ("copy.pem", pem(65537))], NOW) == []
