"""JavaScript: weak values that are stored first and used in another call, and keys that leave the
code. Every shape comes with the version that must stay silent."""

from __future__ import annotations

import pytest

from keynonce_guard.exploitability import INFORMATIONAL, assess
from keynonce_guard.js.analyzer import JsAnalyzer
from keynonce_guard.report import also_in

HEAD = 'const crypto = require("crypto"); const fs = require("fs"); const P = "/var/app/key";\n'
ZERO, FRESH = "Buffer.alloc(32)", "crypto.randomBytes(32)"


def analyze(files: dict[str, str]):
    result = JsAnalyzer().analyze(list(files.items()), "S-t", 1_000_000)
    assert not result.syntax_errors and not result.incomplete
    return result.findings


def scan(source: str) -> list[tuple[str, str]]:
    return [(f.rule_id, f.evidence["reason_codes"][0]) for f in analyze({"src/a.js": HEAD + source})]


def seal(key: str) -> str:
    return f"""const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv("aes-256-gcm", {key}, iv);
      return Buffer.concat([iv, c.update(d), c.final(), c.getAuthTag()]);"""


# KEY is the place where the key is made
USED = {
    "file_made_when_missing": "function key() { if (!fs.existsSync(P)) { const k = KEY;"
                              " fs.writeFileSync(P, k); return k; } return fs.readFileSync(P); }\n"
                              f"exports.run = (d) => {{ {seal('key()')} }};",
    "file_as_text": 'exports.init = () => fs.writeFileSync(P, KEY.toString("hex"));\n'
                    'const load = () => Buffer.from(fs.readFileSync(P, "utf8"), "hex");\n'
                    f"exports.run = (d) => {{ {seal('load()')} }};",
    "file_as_json": 'function load() { fs.writeFileSync(P, JSON.stringify({ v: 1,'
                    ' key: KEY.toString("base64") })); return JSON.parse(fs.readFileSync(P, "utf8")); }\n'
                    'exports.run = (d) => { const conf = load();'
                    f" {seal('Buffer.from(conf.key, `base64`)')} }};",
    "static_cache": "class Keys { static key = null; static get() { if (!Keys.key) Keys.key = KEY;"
                    f" return Keys.key; }} }}\nexports.run = (d) => {{ {seal('Keys.get()')} }};",
    "field_set_later": f"module.exports = class {{ async init() {{ this.k = KEY; }}\n"
                       f"  run(d) {{ {seal('this.k')} }} }};",
    "variable_set_later": "let key = null; exports.init = () => { key = KEY; };\n"
                          f"exports.run = (d) => {{ {seal('key')} }};",
    "map": "const keys = new Map(); function of(id) { if (!keys.has(id)) keys.set(id, KEY);"
           f" return keys.get(id); }}\nexports.run = (id, d) => {{ {seal('of(id)')} }};",
    "map_in_a_field": "module.exports = class { constructor() { this.keys = new Map(); }\n"
                      "  add(id) { this.keys.set(id, KEY); }\n"
                      f"  run(id, d) {{ {seal('this.keys.get(id)')} }} }};",
    "object_by_id": "const keys = {}; function of(id) { if (!keys[id]) keys[id] = KEY;"
                    f" return keys[id]; }}\nexports.run = (id, d) => {{ {seal('of(id)')} }};",
    "table_of_functions": f"const ops = {{ seal(d, k) {{ {seal('k')} }}, open(d) {{ return d; }} }};\n"
                          "exports.run = (op, d) => ops[op](d, KEY);",
}


@pytest.mark.parametrize("name", USED)
def test_a_stored_key_is_followed_to_the_cipher(name: str) -> None:
    assert scan(USED[name].replace("KEY", ZERO)) == [("KN001", "KEY_CONSTANT")]
    assert scan(USED[name].replace("KEY", FRESH)) == []


BASE32 = """const ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function encode(bytes) { let bits = 0, value = 0, out = "";
  for (const b of bytes) { value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += ABC[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += ABC[(value << (5 - bits)) & 31];
  return out; }
"""
LEAVES = {
    "own_base32": BASE32 + "exports.generateTotpSecret = () => encode(KEY);",
    "base32_of_a_package": 'const b32 = require("hi-base32");\n'
                           'exports.generateSecret = () => b32.encode(KEY).replace(/=/g, "");',
    "returned": 'exports.generateKey = () => KEY.toString("hex");',
    "returned_secret": 'function createSecret() { return "s_" + KEY.toString("base64"); }',
    "written": 'exports.init = () => { const k = KEY; fs.writeFileSync("/etc/app/master.key", k); };',
    "stored": "exports.make = async (db) => { const encryptionKey = KEY;"
              " await db.insert({ encryptionKey }); };",
}


@pytest.mark.parametrize("name", LEAVES)
def test_a_key_that_is_only_handed_out_is_a_question(name: str) -> None:
    found = analyze({"src/a.js": HEAD + LEAVES[name].replace("KEY", ZERO)})
    assert [(f.rule_id, f.evidence["reason_codes"][0]) for f in found] == [("KN001", "KEY_CONSTANT")]
    assert assess("KN001", found[0].evidence)["class"] == "unproven"
    assert scan(LEAVES[name].replace("KEY", FRESH)) == []


QUIET = {
    # one write that is not fixed is the one that matters: zeros are often a wiped or empty key
    "wiped": "let key = null; exports.set = (k) => { key = k; };"
             f" exports.wipe = () => {{ key = {ZERO}; }};\nexports.run = (d) => {{ {seal('key')} }};",
    "filled_by_another_method": f"module.exports = class {{ constructor() {{ this.k = {ZERO}; }}\n"
                                "  async init() { crypto.randomFillSync(this.k); }\n"
                                f"  run(d) {{ {seal('this.k')} }} }};",
    "filled_after_it_was_stored": f"let key = null; exports.init = () => {{ const b = {ZERO}; key = b;"
                                  " crypto.randomFillSync(b); };\n"
                                  f"exports.run = (d) => {{ {seal('key')} }};",
    "map_with_other_keys": "const keys = new Map(); exports.add = (id, k) => keys.set(id, k);\n"
                           f"exports.drop = (id) => keys.set(id, {ZERO});\n"
                           f"exports.run = (id, d) => {{ {seal('keys.get(id)')} }};",
    "file_from_the_environment": "exports.init = () => fs.writeFileSync(P, process.env.KEY);\n"
                                 f"exports.reset = () => fs.writeFileSync(P, {ZERO});\n"
                                 f"exports.run = (d) => {{ {seal('fs.readFileSync(P)')} }};",
    "another_file": f'exports.init = () => fs.writeFileSync("/tmp/pad", {ZERO});\n'
                    f"exports.run = (d) => {{ {seal('fs.readFileSync(P)')} }};",
    # names with the word key that hold no key bytes
    "flags": "module.exports = { requiresApiKey: true, secretKey: 5, getKey() { return 1; } };",
    "zero_key_by_name": f"exports.zeroKey = () => {ZERO}; exports.getEmptyKey = () => {ZERO};",
    "public_key": f"exports.generate = () => ({{ publicKey: {ZERO} }});",
}


@pytest.mark.parametrize("name", QUIET)
def test_no_finding_when_the_value_may_be_another(name: str) -> None:
    assert scan(QUIET[name]) == []


def counted(key: str, *, owner: str = "module", last: str = "") -> str:
    body = """const iv = Buffer.alloc(12); iv.writeUInt32BE(COUNT++, 8);
      const c = crypto.createCipheriv("aes-256-gcm", KEY, iv);
      return [c.update(d), c.final(), c.getAuthTag()];"""
    if owner == "module":
        return f"let sent = 0; const stored = {key};\n{last}\nexports.run = (d, given) => {{" \
            + body.replace("COUNT", "sent").replace("KEY", "stored" if key != "given" else "given") \
            .replace("const stored = given;", "") + " };"
    return f"module.exports = class {{ constructor(given) {{ this.sent = 0; this.k = {key}; }}\n{last}\n" \
        "  run(d) {" + body.replace("COUNT", "this.sent").replace("KEY", "this.k") + " } };"


@pytest.mark.parametrize("source", [
    counted('Buffer.from(process.env.KEY, "hex")'), counted("fs.readFileSync(P)"),
    counted('Buffer.from(process.env.KEY, "hex")', owner="object"),
    counted("fs.readFileSync(P)", owner="object"),
    counted("fs.readFileSync(P)").replace("iv.writeUInt32BE(sent++, 8);",
                                          "sent += 1; new DataView(iv.buffer).setUint32(8, sent);"),
])
def test_a_counter_in_memory_with_a_key_that_outlives_it(source: str) -> None:
    assert scan(source) == [("KN036", "NONCE_COUNTER_NOT_PERSISTED")]


@pytest.mark.parametrize("source", [
    counted("given", owner="object"),  # one key per session, as TLS and SSH do
    counted(FRESH), counted(FRESH, owner="object"),
    counted("fs.readFileSync(P)", last='sent = Number(fs.readFileSync("/var/app/counter"));'),
    counted("fs.readFileSync(P)", owner="object", last="  load(n) { this.sent = n; }"),
])
def test_a_counter_that_starts_over_with_its_key(source: str) -> None:
    assert scan(source) == []


COUNT = """let sent = 0;
const nonce = () => { const b = Buffer.alloc(12); b.writeUInt32BE(++sent, 8); return b; };
function lock(d, key) { const c = crypto.createCipheriv("aes-256-gcm", key, nonce());
  return [c.update(d), c.final(), c.getAuthTag()]; }
"""


@pytest.mark.parametrize(("source", "reported"), [
    ("exports.run = (d, key) => lock(d, key);", True),
    ("exports.run = (d, pass) => lock(d, crypto.createHash('sha256').update(pass).digest());", True),
    # another key for each message, so it does not matter that the counter starts over
    (("exports.run = (d, pass) => { const salt = crypto.randomBytes(16);"
     " return [salt, lock(d, crypto.scryptSync(pass, salt, 32))]; };"), False),
    ("exports.run = async (d, kms) => { const { key } = await kms.dataKey(); return lock(d, key); };",
     False),
])
def test_a_counter_of_the_module_with_a_key_of_the_caller(source: str, reported: bool) -> None:
    assert scan(COUNT + source) == [("KN036", "NONCE_COUNTER_NOT_PERSISTED")] * reported


def test_one_mistake_in_two_module_formats_is_shown_once() -> None:
    code = HEAD + f"exports.run = (d) => {{ {seal(ZERO)} }};"
    found = analyze({"dist/cjs/box.cjs": code, "dist/esm/box.js": '"use strict";\n' + code})
    assert [f.location.path for f in found] == ["dist/cjs/box.cjs"]
    assert found[0].evidence["also_in"] == ["dist/esm/box.js:4"]
    assert also_in(found[0].evidence) == ["dist/esm/box.js:4"]
    # two programs, not two builds of one
    assert len(analyze({"client/box.js": code, "server/box.js": code})) == 2


def test_a_secret_that_is_passed_on_is_shown_where_it_is_written() -> None:
    found = analyze({"src/a.js": """const crypto = require("crypto");
const CLIENT_SECRET = "a81bc81b0dead4e5abff90865d1e13b1";
const conf = { client_secret: CLIENT_SECRET };
const more = { clientSecret: CLIENT_SECRET };
exports.id = () => crypto.randomBytes(8);"""})
    assert [(f.rule_id, f.location.line) for f in found] == [("KN006", 2)]
    assert found[0].evidence["facts"]["passed_to"] == ["src/a.js:3", "src/a.js:4"]


def test_an_id_that_groups_log_lines_is_no_session() -> None:
    code = """const crypto = require("crypto"); class C { constructor() {
      this.sessionId = "s-" + Math.random().toString(36); } } module.exports = C;"""
    (logger,), (login,) = analyze({"src/client-logger.js": code}), analyze({"src/login.js": code})
    assert assess("KN002", logger.evidence)["class"] == INFORMATIONAL
    assert assess("KN002", login.evidence)["class"] == "unproven"


def test_the_salt_of_bip39_is_set_by_the_standard() -> None:
    seed = 'exports.seed = (words, pass) => crypto.pbkdf2Sync(words, "SALT" + "", ROUNDS, 64, "sha512");'
    assert scan(seed.replace("SALT", "mnemonic").replace("ROUNDS", "2048")) == []
    assert ("KN033", "SALT_CONSTANT") in scan(seed.replace("SALT", "app").replace("ROUNDS", "2048"))


def test_a_default_that_the_code_refuses_in_production_is_a_question() -> None:
    code = """const crypto = require("crypto");
const SECRET = process.env.APP_SECRET || (process.env.NODE_ENV === "production"
  ? (() => { throw new Error("APP_SECRET is missing"); })() : "dev-only-a81bc81b0dead4e5");
exports.sign = (d) => crypto.createHmac("sha256", SECRET).update(d).digest("hex");"""
    (found,) = analyze({"src/a.js": code})
    assert found.evidence["facts"]["stated"] == "refused_in_production"
    assert assess("KN001", found.evidence)["class"] == "unproven"


def test_a_mac_key_of_zeros() -> None:
    mac = 'exports.NAME = (d, ARG) => { const k = Buffer.alloc(32);' \
          ' return crypto.createHmac("sha256", k).update(d).digest("hex"); };'
    assert scan(mac.replace("NAME", "sign").replace("ARG", "x")) == [("KN001", "KEY_CONSTANT")]
    assert scan(mac.replace("NAME", "extract").replace("ARG", "salt")) == []  # RFC 5869 without a salt
    equal = """exports.same = (a, b) => { const k = Buffer.alloc(32);
      const [x, y] = [a, b].map((v) => crypto.createHmac("sha256", k).update(v).digest());
      return crypto.timingSafeEqual(x, y); };"""
    assert scan(equal) == []


def test_the_first_key_of_an_hmac_drbg_is_fixed_by_the_standard() -> None:
    drbg = """class G { constructor(data) { this.k = Buffer.alloc(32); this.v = Buffer.alloc(32, 1);
      this.k = crypto.createHmac("sha256", this.k).update(this.v).update(data).digest(); } }
      exports.make = (data) => new G(data);"""
    assert scan(drbg) == []
    assert scan(drbg.replace("this.k = crypto", "this.t = crypto")) == [("KN001", "KEY_CONSTANT")]
