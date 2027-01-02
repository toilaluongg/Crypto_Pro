// Calls what a package exports, the way a program would: encrypts two messages under one secret,
// then one under another secret. argv: lab key, package name, number of this process.
import { createRequire } from "node:module";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [, , , name, run] = process.argv, lab = globalThis.__lab, { pure } = lab;
const WANTED = /encrypt|^enc$|seal|cipher|protect|conceal|lock|wrap|hash|derive|store|^set$|save|key|password|salt|kdf|scrypt|digest|credential|token/i;
const MAKES = /^(?:create|make|build|new|init|get|use|with|open|load|configure|setup)|factory|default|client|service|vault|plugin/i;
const AVOID = /decrypt|unseal|decipher|unprotect|unlock|unwrap|verify|compare|is[A-Z]/;
const made = (label, size = 32) => pure.createHmac("sha512", process.argv[2]).update(label).digest().subarray(0, size);
const forms = (label) => { const b = made(label); return {
  bytes: b, hex: b.toString("hex"), base64: b.toString("base64"), url: b.toString("base64url"),
  text: b.toString("hex").slice(0, 32), phrase: "lab " + b.toString("base64url").slice(0, 20) }; };
const secrets = [forms("one"), forms("two")], messages = ["first lab message " + run, "second lab message " + run];
const given = [...secrets.flatMap(Object.values), ...messages].map(lab.mark);
process.stdout.write(JSON.stringify({ given }) + "\n");
process.on("uncaughtException", () => {}); process.on("unhandledRejection", () => {});
for (const m of ["log", "error", "warn", "info", "debug"]) console[m] = () => {};
const quick = (v) => Promise.race([Promise.resolve(v), new Promise((r, no) => setTimeout(no, 3000, new Error("slow")).unref())]);
const named = (s) => ({ key: s, secret: s, password: s, passphrase: s, secretKey: s, encryptionKey: s, masterKey: s });
const SHAPES = [["message, secret", (m, s) => [m, s]], ["secret, message", (m, s) => [s, m]],
  ["message, {secret}", (m, s) => [m, named(s)]], ["{message, secret}", (m, s) => [{ ...named(s),
    data: m, text: m, plaintext: m, message: m, value: m, payload: m }]], ["{message}, secret", (m, s) => [{ value: m, data: m }, s]],
  ["message", (m) => [m]], ["secret", (m, s) => [s]], ["message, name, secret", (m, s) => [m, "lab", s]],
  ["secret, message, {}", (m, s) => [s, m, {}]], ["{secret}, message", (m, s) => [named(s), m]],
  ["message, secret, name", (m, s) => [m, s, "lab"]]];
const started = Date.now(), late = () => Date.now() - started > 45000;
process.exit = () => { throw new Error("exit"); };
let calls = 0, group = 0, loaded = false, reached = 0;
async function attempt(fn, self, shape, form) {
  const id = ++group; let good = 0;
  for (const [who, what] of [[0, 0], [0, 1], [1, 0]]) {
    lab.call = { run: Number(run), group: id, secret: who, message: what, call: ++calls };
    try { await quick(fn.apply(self, shape(form === "bytes*" ? Buffer.from(messages[what]) : messages[what],
      secrets[who][form === "bytes*" ? "bytes" : form]))); good++; } catch { if (!what && !who) break; }
    await new Promise((r) => setImmediate(r));
  }
  lab.call = null; reached += good === 3; return good === 3;
}
async function tryAll(fn, self) {
  let worked = false;
  for (const [, shape] of SHAPES) for (const form of ["bytes", "hex", "text", "base64", "phrase", "url", "bytes*"]) {
    if (late()) return worked;
    if (await attempt(fn, self, shape, form)) { worked = true; break; }
  }
  return worked;
}
const own = (o) => { const all = new Set(); for (let p = o; p && p !== Object.prototype && p !== Function.prototype; p = Object.getPrototypeOf(p))
  for (const n of Object.getOwnPropertyNames(p)) all.add(n); return [...all].filter((n) => n !== "constructor"); };
const seen = new Set();
async function visit(value, label, depth) {
  if (value === null || !["object", "function"].includes(typeof value) || seen.has(value) || depth > 3 || late()) return;
  seen.add(value);
  if (typeof value === "function" && WANTED.test(label) && !AVOID.test(label) && !/^class\b/.test(Function.prototype.toString.call(value)))
    await tryAll(value, undefined);
  if (typeof value === "function" && depth < 3 && (depth === 0 || MAKES.test(label)) && !/^class\b/.test(Function.prototype.toString.call(value)))
    for (const form of ["bytes", "hex", "text", "phrase"]) for (const build of [(s) => [named(s)], (s) => [s], () => []]) {
      let made; try { made = await quick(value(...build(secrets[0][form]))); } catch { continue; }
      if (made && typeof made === "object" && !ArrayBuffer.isView(made)) await visit(made, "made", depth + 1);
      else if (typeof made === "function") await tryAll(made, undefined);
    }
  if (typeof value === "function" && value.prototype && own(value.prototype).some((n) => WANTED.test(n)))
    for (const build of [(s) => [s], (s) => [named(s)], () => []]) for (const form of build.length ? ["bytes", "hex", "text", "base64", "phrase"] : ["bytes"]) {
      const objects = []; try { for (const s of secrets) objects.push(new value(...build(s[form]))); } catch { continue; }
      let worked = false;
      for (const n of own(objects[0]).filter((x) => WANTED.test(x) && !AVOID.test(x) && typeof objects[0][x] === "function")) {
        const id = ++group; let good = 0;
        for (const [who, what] of [[0, 0], [0, 1], [1, 0]]) {
          lab.call = { run: Number(run), group: id, secret: who, message: what, call: ++calls };
          try { await quick(objects[who][n](messages[what])); good++; } catch { break; }
          await new Promise((r) => setImmediate(r)); }
        lab.call = null; reached += good === 3; worked ||= good === 3 || await tryAll(objects[0][n], objects[0]);
      }
      if (worked) return;
    }
  for (const n of own(value).slice(0, 300)) { let inner; try { inner = value[n]; } catch { continue; } await visit(inner, n, depth + 1); }
}
const failed = [], home = "/app/node_modules/" + name, require = createRequire("/app/x.js");
function* files(folder, depth = 0) { let list = []; try { list = readdirSync(folder).sort(); } catch { return; }
  for (const n of list) { const path = folder + "/" + n; let about; try { about = statSync(path); } catch { continue; }
    if (about.isDirectory()) { if (n !== "node_modules" && depth < 6) yield* files(path, depth + 1); }
    else if (/\.[cm]?js$/.test(n) && about.size < 2e6 && !/(?:test|spec|example|bench)/i.test(path.slice(home.length))) yield path; } }
async function load(ways) {
  for (const way of ways) { try { return [await quick(way())]; } catch (e) { failed.push(String(e?.code || e?.name)); } }
}
const main = await load([() => import(name), () => require(name)]);
if (main) { loaded = true; await visit(main[0], name, 0); }
let opened = 0;  // then the files that use a cipher, also when the package has no entry point
for (const path of files(home)) {
  if (late() || opened >= 25) break;
  if (!/createCipheriv|\bsubtle\b|scrypt|pbkdf2/i.test(readFileSync(path, "utf8"))) continue;
  opened++; const module = await load([() => import(pathToFileURL(path).href), () => require(path)]);
  if (module) { loaded = true; await visit(module[0], "file", 0); }
}
process.stdout.write(JSON.stringify({ loaded, failed, calls, reached }) + "\n");
process.reallyExit(0);
