"""JavaScript/TypeScript analyzer: project-written cases (no third-party code is copied here)."""

from __future__ import annotations

import io
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.app import create_app
from keynonce_guard.cli import evaluate_corpus
from keynonce_guard.config import Settings
from keynonce_guard.exploitability import assess
from keynonce_guard.js.analyzer import JsAnalyzer
from keynonce_guard.js.facts import code_role
from keynonce_guard.js.values import combine

CRYPTO = 'const crypto = require("crypto");\n'
CJS = 'const CryptoJS = require("crypto-js");\n'
JWT = 'const jwt = require("jsonwebtoken");\n'


def analyze(files: dict[str, str]):
    result = JsAnalyzer().analyze(list(files.items()), "S-t", 1_000_000)
    assert not result.syntax_errors and not result.incomplete
    return result.findings


def scan(source: str, name: str = "app.js") -> list[tuple[str, str]]:
    return [(f.rule_id, f.evidence["reason_codes"][0]) for f in analyze({name: source})]


def enc(key: str = "key", iv: str = "crypto.randomBytes(12)", mode: str = "aes-256-gcm") -> str:
    return CRYPTO + f"""exports.run = function (text, key, raw) {{
  const c = crypto.createCipheriv("{mode}", {key}, {iv});
  return c.update(text, "utf8", "hex") + c.final("hex"); }};"""


MISUSE = {
    "literal_key": (enc('"0123456789abcdef0123456789abcdef"'), "KN001"),
    "buffer_key": (enc('Buffer.from("00112233445566778899aabbccddeeff", "hex")'), "KN001"),
    "hashed_literal": (enc('crypto.createHash("sha256").update("pw").digest()'), "KN001"),
    "scrypt_literal": (enc('crypto.scryptSync("pw", raw, 32)'), "KN001"),
    "zero_key": (enc("Buffer.alloc(32)"), "KN001"),
    "fallback_key": (enc('(process.env.KEY || "0123456789abcdef0123456789abcdef")'), "KN001"),
    "random_key": (enc("Buffer.from(String(Math.random()))"), "KN002"),
    "time_iv": (enc(iv="Buffer.from(String(Date.now()))"), "KN002"),
    "zero_nonce": (enc(iv="Buffer.alloc(12)"), "KN003"),
    "literal_iv": (enc(iv='"1234567890123456"', mode="aes-256-cbc"), "KN003"),
    "iv_from_environment": (enc(iv="process.env.IV"), "KN003"),
    "iv_is_part_of_key": (enc(iv="key.slice(0, 16)", mode="aes-256-cbc"), "KN003"),
    "short_nonce": (enc(iv="crypto.randomBytes(8)"), "KN008"),
    "ecb": (enc(iv="null", mode="aes-128-ecb"), "KN013"),
    "des": (enc(iv="crypto.randomBytes(8)", mode="des-cbc"), "KN031"),
    "old_api": (CRYPTO + 'exports.f = (t, p) => crypto.createCipher("aes192", p).update(t);',
                "KN033"),
    "few_rounds": (CRYPTO + 'exports.f = (p, s) => crypto.pbkdf2Sync(p, s, 100, 32, "sha256");',
                   "KN033"),
    "fixed_salt": (CRYPTO + 'exports.f = (p) => crypto.scryptSync(p, "salt", 32);', "KN033"),
    "password_sha256": (CRYPTO + 'function hashPassword(password) { return crypto.createHash("sha256")'
                        '.update(password).digest("hex"); } exports.h = hashPassword;', "KN033"),
    "md5": (CRYPTO + 'exports.f = (x) => crypto.createHash("md5").update(x).digest("hex");',
            "KN032"),
    "short_rsa": (CRYPTO + 'exports.f = () => crypto.generateKeyPairSync("rsa", '
                  '{ modulusLength: 1024 });', "KN034"),
    "hmac_literal": (CRYPTO + 'exports.f = (b) => crypto.createHmac("sha256", "s3cret").update(b);',
                     "KN001"),
    "no_tag_check": (CRYPTO + 'exports.f = (k, n, d) => { const x = crypto.createDecipheriv('
                     '"aes-256-gcm", k, n); return x.update(d); };', "KN005"),
    "jwt_literal": (JWT + 'exports.f = (u) => jwt.sign({ u }, "shhhh");', "KN001"),
    "jwt_none": (JWT + 'exports.f = (t, k) => jwt.verify(t, k, { algorithms: ["none"] });', "KN035"),
    "jwt_only_decoded": (JWT + 'exports.f = (req, res, next) => { req.user = jwt.decode('
                         'req.headers.authorization); next(); };', "KN035"),
    "jose_literal": (('import { SignJWT } from "jose"; const k = new TextEncoder().encode("abc-def");'
                     'export const f = (p) => new SignJWT(p).setProtectedHeader({ alg: "HS256" })'
                     '.sign(k);'), "KN001"),
    "session_secret": (('const session = require("express-session"); const app = require("express")();'
                       'app.use(session({ secret: "keyboard cat" }));'), "KN001"),
    "fastify_secret": (('import jwt from "@fastify/jwt"; export default (app) => '
                       'app.register(jwt, { secret: "supersecret" });'), "KN001"),
    "cryptojs_key": (CJS + 'exports.f = (t) => CryptoJS.AES.encrypt(t, "my key").toString();',
                     "KN001"),
    "cryptojs_iv": (CJS + 'exports.f = (t, k) => CryptoJS.AES.encrypt(t, CryptoJS.enc.Hex.parse(k), '
                    '{ iv: CryptoJS.enc.Utf8.parse("0000000000000000") });', "KN003"),
    "cryptojs_ecb": (CJS + 'exports.f = (t, k) => CryptoJS.AES.encrypt(t, k, '
                     '{ mode: CryptoJS.mode.ECB });', "KN013"),
    "webcrypto_iv": (('export async function f(k, d) { return crypto.subtle.encrypt('
                     '{ name: "AES-GCM", iv: new Uint8Array(12) }, k, d); }'), "KN003"),
    "webcrypto_key": (('export async function f() { return crypto.subtle.importKey("raw", '
                      'new TextEncoder().encode("0123456789abcdef"), "AES-GCM", false, ["encrypt"]);'
                      ' }'), "KN001"),
    "webcrypto_rounds": (('export const f = (k, salt) => crypto.subtle.deriveBits({ name: "PBKDF2", '
                         'salt, iterations: 10, hash: "SHA-256" }, k, 256);'), "KN033"),
    "forge_iv": (('const forge = require("node-forge"); exports.f = (k, t) => { const c = '
                 'forge.cipher.createCipher("AES-CBC", k); c.start({ iv: "0000000000000000" }); };'),
                 "KN003"),
    "noble_nonce": (('import { gcm } from "@noble/ciphers/aes.js"; export const f = (m, k) => '
                    'gcm(k, new Uint8Array(12)).encrypt(m);'), "KN003"),
    "noble_key": (('import { xchacha20poly1305 as c } from "@noble/ciphers/chacha.js"; '
                  'import { randomBytes } from "@noble/ciphers/utils.js"; export const f = (m) => '
                  'c(new Uint8Array(32).fill(7), randomBytes(24)).encrypt(m);'), "KN001"),
    "noble_salt": (('import { pbkdf2 } from "@noble/hashes/pbkdf2.js"; import { sha256 } from '
                   '"@noble/hashes/sha2.js"; export const f = (pw) => pbkdf2(sha256, pw, "salt", '
                   '{ c: 600000, dkLen: 32 });'), "KN033"),
    "unknown_size": (CRYPTO + """exports.make = ({ ivLength } = {}) => ({ async seal(t, k) {
  const iv = new Uint8Array(ivLength ?? 12);
  return crypto.createCipheriv("aes-256-gcm", k, iv).update(t); } });""", "KN003"),
    "unused_default_secret": (('const DEFAULT_SECRET = "s3cr3t-Rq7-orders-2024"; module.exports = '
                              '{ secret: process.env.JWT_SECRET || DEFAULT_SECRET };'), "KN006"),
    "nacl_nonce": (('const nacl = require("tweetnacl"); exports.f = (m, k) => '
                   'nacl.secretbox(m, new Uint8Array(24), k);'), "KN003"),
    "token_from_random": (('exports.resetToken = function () { const resetToken = '
                          'Math.random().toString(36).slice(2); return resetToken; };'), "KN002"),
    "token_loop": (('function generateToken(n) { let s = ""; const a = "abcdef"; for (let i = 0; i < n;'
                   ' i++) { s += a.charAt(Math.floor(Math.random() * a.length)); } return s; }'
                   'exports.t = generateToken;'), "KN002"),
}

SAFE = {
    "random_nonce": enc(),
    "given_key": enc("Buffer.from(raw)"),
    "environment_key": enc('Buffer.from(process.env.KEY, "hex")'),
    "required_environment": CRYPTO + """if (!process.env.KEY) throw new Error("KEY");
const K = process.env.KEY || "0123456789abcdef0123456789abcdef";
exports.f = (t) => { const c = crypto.createCipheriv("aes-256-gcm", K, crypto.randomBytes(12));
  return c.update(t); };""",
    "decrypt_with_stored_iv": CRYPTO + """exports.f = (k, d, tag) => {
  const x = crypto.createDecipheriv("aes-256-gcm", k, d.subarray(0, 12)); x.setAuthTag(tag);
  return Buffer.concat([x.update(d.subarray(12)), x.final()]); };""",
    "filled_in_place": CRYPTO + """exports.f = (t, k) => { const iv = Buffer.alloc(12);
  crypto.randomFillSync(iv); return crypto.createCipheriv("aes-256-gcm", k, iv).update(t); };""",
    "filled_by_view": """export async function f(k, d) { const iv = new Uint8Array(16);
  crypto.getRandomValues(iv.subarray(0, 8));
  return crypto.subtle.encrypt({ name: "AES-CTR", counter: iv, length: 64 }, k, d); }""",
    "filled_by_a_chosen_implementation": """const w = typeof globalThis !== "undefined"
  ? globalThis.crypto : undefined;
if (!w || typeof w.getRandomValues !== "function") throw new Error("no WebCrypto");
function random(n) { const a = new Uint8Array(n); w.getRandomValues(a); return a; }
export async function f(k, d) { return w.subtle.encrypt({ name: "AES-CBC", iv: random(16) }, k, d); }
""",
    "length_or_nonce": """export async function f(k, d, { nonce = 12 } = {}) {
  const iv = typeof nonce === "number" ? crypto.getRandomValues(new Uint8Array(nonce)) : nonce;
  return crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, d); }""",
    "hmac_with_a_label": CRYPTO + """const LABEL = Buffer.from("example.org/keys/v1");
exports.master = (seed) => crypto.createHmac("sha512", "Bitcoin seed").update(seed).digest();
exports.child = (secret) => crypto.createHmac("sha256", LABEL).update(secret).digest();""",
    "copy_of_unknown_bytes": CRYPTO + """exports.f = (t, k, given) => crypto.createCipheriv(
  "aes-256-gcm", k, new Uint8Array(given)).update(t);""",
    "managed_nonce": """import { managedNonce } from "@noble/ciphers/utils.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
export const f = (k, m) => managedNonce(xchacha20poly1305)(k).encrypt(m);""",
    "filled_in_a_callback": CRYPTO + """function concat(list) {
  const out = new Uint8Array(48); let at = 0;
  list.forEach((part) => { out.set(part, at); at += part.length; }); return out; }
exports.f = (t, secret, salt) => crypto.createCipheriv("aes-256-gcm", concat([secret, salt]),
  crypto.randomBytes(12)).update(t);""",
    "filled_by_unknown_code": CRYPTO + """const { fill } = require("other-package");
exports.f = (t, k) => { const iv = Buffer.alloc(12); fill(iv);
  return crypto.createCipheriv("aes-256-gcm", k, iv).update(t); };""",
    "counter_nonce": CRYPTO + """class Box { constructor(key) { this.key = key; this.n = 0; }
  seal(t) { const iv = Buffer.alloc(12); iv.writeUInt32BE(this.n++, 8);
    return crypto.createCipheriv("aes-256-gcm", this.key, iv).update(t); } }
module.exports = Box;""",
    "key_with_prefix": CRYPTO + """exports.f = (t, raw) => { const k = Buffer.concat([
  Buffer.from("prefix"), raw]); return crypto.createCipheriv("aes-256-gcm", k,
  crypto.randomBytes(12)).update(t); };""",
    "jwt_from_environment": JWT + "exports.f = (u) => jwt.sign({ u }, process.env.JWT_SECRET);",
    "jwt_public_key": JWT + 'const K = "-----BEGIN PUBLIC KEY-----\\nabc\\n-----END PUBLIC KEY-----";'
                      'exports.f = (t) => jwt.verify(t, K, { algorithms: ["RS256"] });',
    "jwt_decode_then_verify": JWT + """exports.f = (req, keys) => {
  const { kid } = jwt.decode(req.headers.authorization, { complete: true }).header;
  return jwt.verify(req.headers.authorization, keys[kid]); };""",
    "jitter": "exports.f = (n) => 1000 * 2 ** n + Math.random() * 100;",
    "token_count": "exports.f = () => { const tokenCount = Math.random() * 10; return tokenCount; };",
    "exchange_nonce": "exports.f = () => { const nonce = Date.now(); return nonce; };",
    "strong_token": CRYPTO + 'exports.f = () => { const token = crypto.randomBytes(32).toString("hex");'
                    " return token; };",
    "enough_rounds": CRYPTO + 'exports.f = (p) => crypto.pbkdf2Sync(p, crypto.randomBytes(16), '
                     '600000, 32, "sha256");',
    "public_webcrypto_key": 'const P = new Uint8Array([4, 1, 2, 3]); export const f = () => '
                            'crypto.subtle.importKey("raw", P, { name: "ECDH" }, false, []);',
    "local_function_of_that_name": 'function createCipheriv(a, b, c) { return b; } '
                                   'exports.f = () => createCipheriv("aes", "key", "iv");',
    "label": 'exports.PRIVATE_KEY = "app_private_key"; const JWT_SECRET = "jwt_secret_name";'
             + CRYPTO.replace("const", "var"),
}


@pytest.mark.parametrize("name", MISUSE)
def test_misuse_is_reported(name: str) -> None:
    source, rule = MISUSE[name]
    assert rule in [r for r, _ in scan(source, "app.mjs")]


@pytest.mark.parametrize("name", SAFE)
def test_safe_code_is_quiet(name: str) -> None:
    assert scan(SAFE[name]) == []


FLOWS = {
    "wrapper": {"a.js": CRYPTO + """function wrap(t, k, iv) { return crypto.createCipheriv(
  "aes-256-gcm", k, iv).update(t); }
exports.f = (t, k) => wrap(t, k, Buffer.from("000000000000"));"""},
    "alias": {"a.js": CRYPTO + """const make = crypto.createCipheriv; const { createCipheriv: other } =
  require("node:crypto"); exports.f = (t, k) => make("aes-256-gcm", k, Buffer.alloc(12)).update(t);"""},
    "commonjs": {"lib/iv.js": 'module.exports = { IV: "000000000000" };',
                 "a.js": CRYPTO + """const { IV } = require("./lib/iv");
exports.f = (t, k) => crypto.createCipheriv("aes-256-gcm", k, IV).update(t);"""},
    "modules": {"src/iv.ts": 'export const IV: string = "000000000000"; export default IV;',
                "src/index.ts": 'export * from "./iv";',
                "src/a.ts": """import * as crypto from "node:crypto"; import { IV as fixed } from "./index";
export function f(t: string, k: Buffer): Buffer {
  return crypto.createCipheriv("aes-256-gcm", k, fixed as string).update(t); }"""},
    "compiled_typescript": {"dist/a.js": """"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const crypto_1 = require("crypto"); const iv_1 = require("./iv");
exports.f = (t, k) => (0, crypto_1.createCipheriv)("aes-256-gcm", k, iv_1.IV).update(t);""",
                            "dist/iv.js": 'exports.IV = Buffer.alloc(12);'},
    "awaited_compiled_call": {"dist/a.js": """"use strict";
const b_1 = require("./b"); const iv = Buffer.alloc(12);
exports.f = async (t, k) => { const out = await (0, b_1.seal)(t, k, iv); return await (out); };""",
                              "dist/b.js": """const crypto_1 = require("crypto");
exports.seal = async (t, k, iv) => crypto_1.createCipheriv("aes-256-gcm", k, iv).update(t);"""},
    "class_field": {"a.ts": """import crypto from "crypto";
export class Box { private readonly iv = Buffer.from("000000000000");
  seal(t: string, k: Buffer) { return crypto.createCipheriv("aes-256-gcm", k, this.iv).update(t); } }"""},
    "callback": {"a.js": CRYPTO + """const IV = "000000000000";
exports.f = (t, p, s, done) => crypto.scrypt(p, s, 32, (err, k) => { if (err) return done(err);
  done(null, crypto.createCipheriv("aes-256-gcm", k, IV).update(t)); });"""},
    "promise": {"a.js": CRYPTO + """exports.f = async (t, load) => { const k = await load();
  return load().then(() => crypto.createCipheriv("aes-256-gcm", k, "000000000000").update(t)); };"""},
    "options_object": {"a.js": CRYPTO + """const settings = { algorithm: "aes-256-gcm", iv: "000000000000" };
exports.f = (t, k, { algorithm, iv } = settings) => crypto.createCipheriv(algorithm, k, iv).update(t);"""},
    "prototype": {"a.js": CRYPTO + """function Box(k) { this.k = k; this.iv = "000000000000"; }
Box.prototype.seal = function (t) { return crypto.createCipheriv("aes-256-gcm", this.k, this.iv)
  .update(t); }; exports.f = (t, k) => new Box(k).seal(t);"""},
}


@pytest.mark.parametrize("name", FLOWS)
def test_values_are_followed(name: str) -> None:
    findings = analyze(FLOWS[name])
    assert [f.rule_id for f in findings] == ["KN003"]
    assert findings[0].evidence["language"] == "javascript"


def test_nonce_made_when_the_module_loads_is_repeated() -> None:
    source = CRYPTO + """const IV = crypto.randomBytes(12);
exports.f = (t, k) => crypto.createCipheriv("aes-256-gcm", k, IV).update(t);"""
    assert scan(source) == [("KN003", "NONCE_MADE_ONCE_PER_PROCESS")]


def test_value_that_only_a_test_hands_over_belongs_to_the_test() -> None:
    files = {"src/a.js": CRYPTO + """exports.f = (t, k) => crypto.createCipheriv("aes-256-gcm", k,
  crypto.randomBytes(12)).update(t);""",
             "test/a.test.js": 'const { f } = require("../src/a"); f("x", "0123456789abcdef");'}
    findings = analyze(files)
    assert [(f.rule_id, f.evidence["facts"]["code"]) for f in findings] == [("KN001", "test")]


def test_wrapper_finding_names_the_caller() -> None:
    finding = analyze(FLOWS["wrapper"])[0]
    assert finding.evidence["called_from"] == ["a.js:4"]


@pytest.mark.parametrize(("path", "role"), [
    ("src/a.test.ts", "test"), ("src/__tests__/a.js", "test"), ("a.spec.js", "test"),
    ("examples/a.js", "example"), ("scripts/a.js", "tooling"), ("src/latest.js", "product"),
    ("node_modules/x/a.js", "vendored"), ("src/contest.ts", "product")])
def test_role_of_a_file(path: str, role: str) -> None:
    assert code_role(path, "", "") == role


def test_files_that_are_not_read_are_counted() -> None:
    long = "var a=1;" * 2000
    files = [("node_modules/x/index.js", "1"), ("src/a.ts", "export const a = 1;"),
             ("dist/a.js", "exports.a = 1;"), ("app.min.js", "1"), ("vendor.js", long),
             ("a.d.ts", "export declare const a: number;")]
    result = JsAnalyzer().analyze(files, "S-t", 1_000_000)
    assert result.analyzed == ["src/a.ts"]
    assert result.skipped == {"vendored": 1, "built": 1, "minified": 2, "declarations": 1}


def test_broken_file_is_reported_and_the_rest_is_read() -> None:
    files = [("bad.js", "function ( {"), ("ok.js", MISUSE["literal_key"][0])]
    result = JsAnalyzer().analyze(files, "S-t", 1_000_000)
    assert [p for p, _ in result.syntax_errors] == ["bad.js"]
    assert [f.rule_id for f in result.findings] == ["KN001"]


def test_deep_nesting_does_not_stop_the_scan() -> None:
    deep = CRYPTO + "exports.f = () => crypto.createHash(" + "(" * 3000 + '"md5"' + ")" * 3000 + ");"
    files = [("deep.js", deep), ("ok.js", MISUSE["literal_key"][0])]
    result = JsAnalyzer().analyze(files, "S-t", 1_000_000)
    assert "ok.js" in {f.location.path for f in result.findings}


def test_work_is_bounded_and_unfinished_parts_are_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("keynonce_guard.js.interpreter.STEPS_PER_ROOT", 5)
    result = JsAnalyzer().analyze([("a.js", MISUSE["literal_key"][0])], "S-t", 1_000_000)
    assert result.incomplete == ["a.js:run"]


def test_node_budget() -> None:
    files = [("test/a.js", "let a = 1;"), ("a.js", "let a = 1;" * 50), ("b.js", "let a = 1;")]
    result = JsAnalyzer().analyze(files, "S-t", 100)
    assert result.analyzed == ["a.js"] and result.unread == ["b.js", "test/a.js"]


def test_secrets_of_the_code_stay_out_of_the_evidence() -> None:
    for source, _ in MISUSE.values():
        for finding in analyze({"a.mjs": source}):
            shown = str(finding.evidence)
            assert "0123456789abcdef" not in shown and "keyboard cat" not in shown


ORDERS = Path(__file__).parent.parent / "examples" / "node"


def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(replace(Settings.from_env(), db_path=tmp_path / "d.sqlite")))


def test_corpus_has_the_expected_findings() -> None:
    result = evaluate_corpus(Path(__file__).parent.parent / "corpus" / "js")
    assert [c for c in result["cases"] if not c["passed"]] == []


def test_node_service_upload_retest_and_evidence(tmp_path: Path) -> None:
    api = client(tmp_path)
    weak, fixed = ((ORDERS / f"orders-service-{v}.zip").read_bytes() for v in ("1.0.0", "1.1.0"))
    data = api.post("/api/v1/scans", files={"file": ("o.zip", weak)}).json()
    assert data["summary"]["analyzer_version"] == JsAnalyzer.version
    nonce = next(f for f in data["findings"] if f["rule_id"] == "KN003")
    assert nonce["location"]["path"] == "orders-service/src/cards.js"
    detail = api.get(f"/api/v1/findings/{nonce['finding_id']}").json()
    assert "node-crypto-analyzer" in str(detail)
    retest = api.post(f"/api/v1/findings/{nonce['finding_id']}/retest",
                      files={"file": ("o.zip", fixed)}).json()
    assert retest["finding"]["status"] == "fixed"
    assert api.post("/api/v1/scans", files={"file": ("o.zip", fixed)}).json()["findings"] == []
    assert api.get("/api/v1/evidence/integrity").json()["valid"] is True


def test_installed_packages_are_not_scanned_and_the_report_says_so(tmp_path: Path) -> None:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as archive:
        archive.writestr("app/index.js", MISUSE["ecb"][0])
        archive.writestr("app/node_modules/x/index.js", MISUSE["literal_key"][0])
        archive.writestr("app/tool.py", "import random\n")
    api = client(tmp_path)
    data = api.post("/api/v1/scans", files={"file": ("a.zip", blob.getvalue())}).json()
    assert [f["rule_id"] for f in data["findings"]] == ["KN013"]
    report = api.get(f"/api/v1/scans/{data['summary']['scan_id']}/report?format=json").json()
    assert "1 trong node_modules" in str(report)


def test_source_finding_is_never_confirmed_on_its_own() -> None:
    for source, _ in MISUSE.values():
        for finding in analyze({"a.mjs": source}):
            assert assess(finding.rule_id, finding.evidence)["class"] != "exploitable"


def test_wording_of_the_decision_fits_javascript() -> None:
    finding = analyze({"a.js": MISUSE["token_from_random"][0]})[0]
    assert "Python" not in str(assess(finding.rule_id, finding.evidence))


# ---------------------------------------------------------------- causes found by blind round JS-1
SEAL = ('const seal = (k, t, iv) => crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, t);\n')
USE = "export const run = (k, t, s) => seal(k, t, make(s));"
FILLED = {
    "counter": "function make(n) { const b = new Uint8Array(12);"
               " new DataView(b.buffer).setUint32(8, n); return b; }",
    "counter_from_random": "let sent = crypto.randomInt(9); function make() { const n = sent; sent += 1;"
                         " const b = new Uint8Array(12);"
                         " new DataView(b.buffer).setBigUint64(4, BigInt(n)); return b; }",
    "base64": "function make(s) { const t = atob(s); const b = new Uint8Array(t.length);"
              " for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i); return b; }",
    "base32": "function make(s) { const b = new Uint8Array(new ArrayBuffer(Math.floor(s.length * 5 / 8)));"
              " let bits = 0, v = 0, i = 0; for (const c of s) { v = (v << 5) | T[c]; bits += 5;"
              " if (bits >= 8) { b[i] = (v >>> (bits - 8)) & 255; i += 1; bits -= 8; } }"
              " return b.subarray(0, i); }",
    "empty_input": "function make(s) { if (!s.length) return new Uint8Array();"
                   " return decode(s).slice(0, 12); }",
    "copy": "const make = (b) => new Uint8Array(b.buffer.slice(b.byteOffset,"
            " b.byteOffset + b.byteLength));",
    "decrypted": "const make = (s) => new Uint8Array(unwrap({ iv: s.subarray(1, 1 + IV_BYTES) },"
                 " s.subarray(1 + IV_BYTES)));",
}
STILL_FIXED = {
    "zeros": "const make = () => new Uint8Array(12);",
    "zeros_filled": "function make() { const b = new Uint8Array(12); b.fill(0); return b; }",
    "sevens": "const make = () => new Uint8Array(12).fill(7);",
    "one_byte": "function make() { const b = new Uint8Array(12); b[0] = 1; return b; }",
    "written_number": "function make() { const b = new Uint8Array(12);"
                      " new DataView(b.buffer).setUint32(0, 1); return b; }",
    "positions": "function make() { const b = new Uint8Array(12);"
                 " for (let i = 0; i < 12; i++) b[i] = i; return b; }",
}


@pytest.mark.parametrize("name", FILLED)
def test_a_buffer_that_is_filled_later_is_not_a_constant(name: str) -> None:
    assert scan(SEAL + FILLED[name] + USE, "a.mjs") == []


@pytest.mark.parametrize("name", STILL_FIXED)
def test_a_buffer_with_the_same_bytes_every_time_is_reported(name: str) -> None:
    assert scan(SEAL + STILL_FIXED[name] + USE, "a.mjs") == [("KN003", "NONCE_CONSTANT")]


def test_a_key_wiped_after_use_is_not_a_zero_key() -> None:
    assert scan(CRYPTO + """function open(o) { const seed = Buffer.from(o.seed);
      try { return crypto.createCipheriv("aes-256-gcm", seed, crypto.randomBytes(12)); }
      finally { seed.fill(0); } }
      exports.f = (o) => { const k = Buffer.alloc(32); k.set(o.key); const c = open({ seed: k });
        k.fill(0); return c; };""") == []


COMPILED = {
    "typescript": """exports.f = function (k, t) { return __awaiter(this, void 0, void 0, function () {
      var iv, key, c; return __generator(this, function (_a) { switch (_a.label) {
      case 0: iv = IV; return [4 /*yield*/, load(k)];
      case 1: key = _a.sent(); return [4 /*yield*/, crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv }, key, t)];
      case 2: c = _a.sent(); return [2 /*return*/, c]; } }); }); };""",
    "babel": """exports.f = function () { var _r = _asyncToGenerator(_regenerator().m(function _c(k, t) {
      var iv, key; return _regenerator().w(function (_context) { while (1) switch (_context.n) {
      case 0: _context.n = 1; return IV;
      case 1: iv = _context.v; if (t) { _context.n = 2; break; } throw new Error("empty");
      case 2: _context.n = 3; return load(k);
      case 3: key = _context.v; _context.n = 4;
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, t);
      case 4: return _context.a(2, _context.v); } }, _c); }));
      return function f(_x, _y) { return _r.apply(this, arguments); }; }();""",
}


@pytest.mark.parametrize("name", COMPILED)
def test_async_code_compiled_for_old_engines_is_followed(name: str) -> None:
    bad, good = "new Uint8Array(12)", "crypto.getRandomValues(new Uint8Array(12))"
    assert scan(COMPILED[name].replace("IV", bad, 1)) == [("KN003", "NONCE_CONSTANT")]
    assert scan(COMPILED[name].replace("IV", good, 1)) == []


def test_a_fresh_key_is_seen_through_compiled_code() -> None:
    finding = analyze({"a.js": """exports.f = function (t) {
      return __awaiter(this, void 0, void 0, function () { var key;
      return __generator(this, function (_a) { switch (_a.label) {
      case 0: return [4, crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"])];
      case 1: key = _a.sent(); return [2, crypto.subtle.encrypt(
        { name: "AES-GCM", iv: new Uint8Array(12) }, key, t)]; } }); }); };"""})[0]
    assert assess(finding.rule_id, finding.evidence)["class"] == "informational"


BUILDING_BLOCKS = {
    "extract": """const hmac = (k, d) => crypto.createHmac("sha256", k).update(d).digest();
      const hkdfExtract = (d) => hmac("Example salt text", d); exports.f = hkdfExtract;""",
    "cmac": """function aesEncryptBlock(k, b) { const c = crypto.createCipheriv("aes-128-ecb", k, null);
      return c.update(b); } exports.f = aesEncryptBlock;""",
    "path": """function cachePath(id) { return "/tmp/" +
      crypto.createHmac("sha256", "cache-directory").update(id).digest("hex"); }
      exports.f = cachePath;""",
    "probe": """function isSupported() { return !!crypto.createCipheriv("aes-128-gcm",
      Buffer.alloc(16), Buffer.alloc(12)); } exports.f = isSupported;""",
    "prehash": """function prehash(password) { return crypto.createHash("sha256").update(password)
      .digest("base64"); } exports.f = (p) => bcrypt.hash(prehash(p), 12);""",
    "stream_without_tag": """exports.f = (k, iv, d) =>
      crypto.createDecipheriv("chacha20", k, iv).update(d);""",
    "public_dev_key": 'exports.DEV_SECRET_KEY = "f00dfeed1234f00dfeed1234";',
}


@pytest.mark.parametrize("name", BUILDING_BLOCKS)
def test_correct_building_blocks_are_not_reported(name: str) -> None:
    assert scan(CRYPTO + BUILDING_BLOCKS[name]) == []


@pytest.mark.parametrize("source", [
    'exports.sign = (d) => crypto.createHmac("sha256", "cache-directory").update(d).digest("hex");',
    'exports.f = (k, d) => crypto.createCipheriv("aes-128-ecb", k, null).update(d);',
    'exports.f = (k, iv, d) => crypto.createDecipheriv("chacha20-poly1305", k, iv).update(d);',
    'exports.SECRET_KEY = "f00dfeed1234f00dfeed1234";',
])
def test_the_same_calls_elsewhere_are_reported(source: str) -> None:
    assert len(scan(CRYPTO + source)) == 1


def test_packages_that_stand_in_for_node_modules() -> None:
    assert scan('const { Buffer } = require("safe-buffer"); const createHmac = require("create-hmac");'
                'exports.f = (d) => createHmac("sha256", Buffer.from("0123456789abcdef")).update(d);'
                ) == [("KN001", "KEY_CONSTANT")]
    assert scan('import CryptoES from "crypto-es"; export const f = (d, k) => CryptoES.AES.encrypt('
                'd, k, { iv: CryptoES.enc.Hex.parse("00000000000000000000000000000000") });', "a.mjs"
                ) == [("KN003", "IV_CONSTANT")]


def test_a_program_started_at_the_top_does_not_hide_what_follows() -> None:
    work = "".join(f"x = step(x, {i});\n" for i in range(400))
    source = (f"{CRYPTO}function step(x, n) {{ if (x) {{ x = other(n); }} else {{ x = n; }} return x; }}"
              f"function main(x) {{ {work} {work} }} main(process.argv);\n"
              'const KEY = "0123456789abcdef0123456789abcdef";\n'
              'exports.f = (t) => crypto.createCipheriv("aes-256-gcm", KEY,'
              " crypto.randomBytes(12)).update(t);")
    result = JsAnalyzer().analyze([("a.js", source)], "S-t", 1_000_000)
    assert result.incomplete
    assert [f.rule_id for f in result.findings] == ["KN001"]


def test_time_joined_with_random_is_named_by_the_random_part() -> None:
    source = ('exports.newSessionId = () => { const sessionId = Date.now().toString(36) + "-" +'
              ' Math.random().toString(16).slice(2, 8); return sessionId; };')
    assert {reason for _, reason in scan(source)} == {"SECURITY_VALUE_FROM_PRNG"}


def test_values_held_under_different_kinds_of_names_can_be_joined() -> None:
    parts = [frozenset({("e", "env:KEY"), ("e", ("once", 7))}), frozenset({("e", ("once", 8))})]
    assert all(atom[0] == "e" for atom in combine(parts))


@pytest.mark.parametrize("line", [
    "exports.f = (o) => { this.token = o.token || RANDOM; return this.token; };",
    "exports.login = () => { const state = RANDOM; return AUTHORIZE + '?state=' + state; };",
    "exports.pkce = () => { const codeVerifier = RANDOM; return codeVerifier; };",
])
def test_login_values_from_math_random_are_reported(line: str) -> None:
    head = 'const AUTHORIZE = "https://id.example/oauth/authorize"; const crypto = require("crypto");\n'
    weak, strong = "Math.random().toString(36)", 'crypto.randomBytes(16).toString("hex")'
    assert scan(head + line.replace("RANDOM", weak)) == [("KN002", "SECURITY_VALUE_FROM_PRNG")]
    assert scan(head + line.replace("RANDOM", strong)) == []


def test_state_of_something_else_is_not_a_secret() -> None:
    assert scan("exports.f = () => { const state = Math.random(); return state; };") == []


def test_fixed_text_copied_byte_by_byte_is_still_fixed() -> None:
    assert scan(CRYPTO + """function bytes(s) { const out = new Array(); let n = 0;
      while (n < s.length) { out[n] = s.charCodeAt(n); n++; } return new Uint8Array(out); }
      const SALT = bytes("a salt that is part of the program");
      exports.f = (password) => crypto.pbkdf2Sync(password, SALT, 200000, 32, "sha256");"""
                ) == [("KN033", "SALT_CONSTANT")]


# ------------------------------------------------------------------ causes found by blind round JS-2
QUIET = {
    "nonces cut from a pool of random bytes": """const pool = Buffer.allocUnsafeSlow(1200); let at = 1200;
      function next() { if (at >= 1200) { crypto.randomFillSync(pool); at = 0; }
        const out = Buffer.allocUnsafe(12); pool.copy(out, 0, at, at + 12); at += 12; return out; }
      exports.f = (key, t) => { const iv = next();
        const c = crypto.createCipheriv("aes-256-gcm", key, iv); return [iv, c.update(t)]; };""",
    "an entry of published test vectors":
        'exports.V = { cases: [{ name: "plain", secret: "whsec_9f8a7d6c5b4e3f2a1b0c" }] };',
    "the salt of a stored hash": """const DUMMY = "scrypt$c2FsdHNhbHRzYWx0$aGFzaGhhc2g";
      const check = (pw, hash) => crypto.scryptSync(pw, Buffer.from(hash.split("$")[1], "base64"), 64);
      exports.login = (user, pw) => check(pw, user ? user.hash : DUMMY);""",
    "the time step that a check returns": """function verifyTotp(code, at) {
        const step = Math.floor((at ?? Date.now()) / 30000); return step; }
      exports.f = (code) => { const step = verifyTotp(code); return step; };""",
    "a count that the server sends": """exports.f = (pw, salt, reply, two, cb) => {
        let rounds = 0; if (two) { rounds = reply[2].readUInt32BE(); }
        crypto.pbkdf2(pw, salt, rounds, 32, "sha256", cb); };""",
    "a buffer padded after its content": """function fit(b, n) { const out = new Uint8Array(n);
        out.set(b, 0); out.fill(0x36, b.length); return out; }
      exports.f = (key, iv, t) => crypto.createCipheriv("aes-256-cbc", key, fit(iv, 16)).update(t);""",
    "a benchmark": """function seal(pw, t) { const key = crypto.scryptSync(pw, crypto.randomBytes(16), 32);
        return crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12)).update(t); }
      exports.benchmarkSeal = () => seal("password one", "data");""",
}


@pytest.mark.parametrize("name", QUIET)
def test_what_round_two_reported_by_mistake(name: str) -> None:
    assert scan(CRYPTO + QUIET[name]) == []


@pytest.mark.parametrize(("source", "found"), [
    ('exports.S = { webhook: { name: "plain", secret: "whsec_9f8a7d6c5b4e3f2a1b0c" } };',
     ("KN006", "SECRET_KEY")),
    ("""const SALT = "c2FsdHNhbHRzYWx0"; exports.f = (pw) =>
        crypto.scryptSync(pw, Buffer.from(SALT, "base64"), 64);""", ("KN033", "SALT_CONSTANT")),
    ("""exports.f = (pw, salt, cb) => { let rounds = 500;
        crypto.pbkdf2(pw, salt, rounds, 32, "sha256", cb); };""", ("KN033", "ITERATIONS_TOO_LOW")),
    ("""exports.f = (key, t) => { const iv = new Uint8Array(16); iv.fill(0x36);
        return crypto.createCipheriv("aes-256-cbc", key, iv).update(t); };""",
     ("KN003", "IV_CONSTANT")),
    ("""const { getCrypto } = require("./platform"); exports.f = (k, b) =>
        getCrypto().subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, k, b);""",
     ("KN003", "NONCE_CONSTANT")),
    ("""const { XChaCha20Poly1305 } = require("@stablelib/xchacha20poly1305");
        exports.f = (k, b) => new XChaCha20Poly1305(k).seal(new Uint8Array(24), b);""",
     ("KN003", "NONCE_CONSTANT")),
    ('exports.f = (kms) => { const dek = String(Math.random()); return kms.wrap(dek); };',
     ("KN002", "SECURITY_VALUE_FROM_PRNG")),
])
def test_the_near_twins_are_still_reported(source: str, found: tuple[str, str]) -> None:
    assert found in scan(CRYPTO + source)


WITH_K = """const iv = crypto.randomBytes(12); const c = crypto.createCipheriv("aes-256-gcm", k, iv);
  return [iv, c.update(t)]; };"""


@pytest.mark.parametrize("key", [
    'crypto.createHash("sha256").update(password).digest()',
    'crypto.createHash("sha256").update(String(password)).digest("base64").substr(0, 32)',
    'Buffer.from(crypto.createHash("sha256").update(password).digest("hex"), "hex")',
])
def test_a_key_that_is_one_fast_hash_of_the_password(key: str) -> None:
    assert ("KN033", "KEY_FROM_PASSWORD_WITHOUT_SALT") in scan(
        f"{CRYPTO}exports.f = (t, password) => {{ const k = {key}; {WITH_K}")


@pytest.mark.parametrize("key", [
    'crypto.createHash("sha256").update(secret).digest()',  # may be 32 random bytes
    'crypto.createHash("sha256").update(salt).update(password).digest()',
    'crypto.createHash("sha256").update(salt + password).digest()',
    'crypto.scryptSync(password, salt, 32)',
])
def test_other_keys_are_left_alone(key: str) -> None:
    assert scan(f"{CRYPTO}exports.f = (t, password, secret, salt) => {{ const k = {key}; {WITH_K}") == []


def test_a_salt_made_from_the_password_itself() -> None:
    assert ("KN033", "KEY_FROM_PASSWORD_WITHOUT_SALT") in scan(
        CRYPTO + """exports.f = (password) => {
          const s = crypto.createHash("sha256").update(password).digest();
          return crypto.pbkdf2Sync(password, s, 600000, 32, "sha256"); };""")


def test_key_bytes_from_math_random_but_not_a_list_key() -> None:
    made = "Buffer.from(Array.from({ length: 32 }, () => Math.floor(Math.random() * 256)))"
    assert scan(f"{CRYPTO}exports.f = () => {{ const key = {made}; return key; }};") \
        == [("KN002", "SECURITY_VALUE_FROM_PRNG")]
    assert scan(CRYPTO + "exports.f = () => { const key = Math.random().toString(36); return key; };") == []


def test_the_settings_of_a_node_project_are_not_a_log() -> None:
    from keynonce_guard.bundle import route
    assert route("app/package.json", b'{"name": "app", "dependencies": {"express": "^4"}}') == "ignored"
    assert route("app/package-lock.json", b"{}") == "inventory"


def test_algorithm_confusion_and_short_gcm_tags() -> None:
    jwt = 'const jwt = require("jsonwebtoken");\n'
    confused = jwt + 'exports.v = (t, pem) => jwt.verify(t, pem, { algorithms: ["RS256", "HS256"] });'
    assert ("KN035", "TOKEN_ALGORITHM_CONFUSION") in scan(confused)
    assert ("KN035", "TOKEN_ALGORITHM_CONFUSION") not in scan(confused.replace('"HS256"', '"ES256"'))
    short = CRYPTO + """exports.run = function (text, key) {
  const c = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12), { authTagLength: 4 });
  return c.update(text, "utf8", "hex") + c.final("hex"); };"""
    assert ("KN005", "GCM_TAG_TOO_SHORT") in scan(short)
    assert ("KN005", "GCM_TAG_TOO_SHORT") not in scan(short.replace("authTagLength: 4", "authTagLength: 16"))
