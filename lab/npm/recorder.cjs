// Loaded before the package. Notes which key, nonce and salt reach node:crypto and WebCrypto, as
// HMACs under a key of this lab run; the values themselves are never written.
"use strict";
const crypto = require("node:crypto"), fs = require("node:fs"), { syncBuiltinESMExports } = require("node:module");
const labKey = Buffer.from(process.argv[2], "hex"), out = fs.openSync("/tmp/events.jsonl", "a");
const hmac = crypto.createHmac.bind(crypto), pure = { ...crypto };
const bytes = (v) => typeof v === "string" ? Buffer.from(v) : v instanceof ArrayBuffer ? Buffer.from(v)
  : ArrayBuffer.isView(v) ? Buffer.from(v.buffer, v.byteOffset, v.byteLength)
  : v && typeof v.export === "function" ? v.export() : null;
const mark = (v) => { const b = bytes(v); return b && b.length
  ? "hmac-sha256:" + hmac("sha256", labKey).update(b).digest("hex") : null; };
const lab = globalThis.__lab = { call: null, mark, pure };
function where() {
  const old = Error.stackTraceLimit; Error.stackTraceLimit = 40;
  const lines = (new Error().stack || "").split("\n"); Error.stackTraceLimit = old;
  return lines.map((l) => /\/app\/node_modules\/(.+?):(\d+):\d+\)?$/.exec(l)).filter(Boolean)
    .map((m) => [m[1], Number(m[2])]);
}
let written = 0;
function note(does, algorithm, key, nonce, extra) {
  if (written++ > 20000 || !lab.call) return;
  fs.writeSync(out, JSON.stringify({ ...lab.call, does, algorithm: String(algorithm).slice(0, 60),
    key: mark(key), nonce: mark(nonce), length: bytes(nonce)?.length ?? 0, at: where(), ...extra }) + "\n");
}
const wrap = (home, name, before) => { const real = home[name];
  if (typeof real !== "function") return;
  Object.defineProperty(home, name, { configurable: true, writable: true, enumerable: true,
    value: function (...a) { try { before(a); } catch { /* never disturbs the package */ }
      return Reflect.apply(real, this, a); } }); };
wrap(crypto, "createCipheriv", (a) => note("encrypt", a[0], a[1], a[2]));
wrap(crypto, "createHmac", (a) => note("sign", a[0], a[1], null));
for (const name of ["scrypt", "scryptSync", "pbkdf2", "pbkdf2Sync"])
  wrap(crypto, name, (a) => note("derive", name, a[0], a[1]));
const names = new WeakMap(), subtle = crypto.webcrypto.subtle, proto = Object.getPrototypeOf(subtle);
const importKey = proto.importKey;
Object.defineProperty(proto, "importKey", { configurable: true, writable: true,
  value: async function (format, data, ...rest) {
    try { note("import", rest[0]?.name ?? rest[0], format === "jwk" ? String(data?.k ?? "") : data, null); } catch { /* same */ }
    const key = await Reflect.apply(importKey, this, [format, data, ...rest]);
    names.set(key, format === "jwk" ? Buffer.from(String(data?.k ?? ""), "base64url") : bytes(data));
    return key; } });
wrap(proto, "encrypt", (a) => note("encrypt", a[0]?.name, names.get(a[1]), a[0]?.iv ?? a[0]?.counter));
wrap(proto, "deriveBits", (a) => note("derive", a[0]?.name, names.get(a[1]), a[0]?.salt));
wrap(proto, "deriveKey", (a) => note("derive", a[0]?.name, names.get(a[1]), a[0]?.salt));
syncBuiltinESMExports();
