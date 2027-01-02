"""Measurements of the JavaScript/TypeScript analyzer on packages that were never run.

  scan DIR OUT      findings of every package folder in DIR, with the decision for each
  sites DIR OUT     places where the code takes secure random bytes, to label before any result
  mutants DIR OUT   recall: replaces each site, one at a time, by zeros, by Math.random or by a
                    counter in memory (--how), scans
                    the package again and records whether a new key/nonce/token finding appears

The packages are parsed only; nothing in them is installed, imported or run.
Usage: python -I scripts/evaluate_js.py mutants DIR OUT.json [--labels LABELS.json]
"""
from __future__ import annotations

import argparse
import json
import random
import time
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

from keynonce_guard.exploitability import assess
from keynonce_guard.ingest import INSTALLED, JS_SUFFIXES
from keynonce_guard.js.analyzer import JsAnalyzer
from keynonce_guard.js.facts import code_role
from keynonce_guard.js.program import Program, text, walk

RULES = {"KN001", "KN002", "KN003", "KN006", "KN008", "KN033", "KN036"}
MAX_NODES = 6_000_000
# a nonce that counts from zero in memory; how long the key lives is a label, not part of the edit
COUNTER = """
let kngSent = 0;
function kngCount(b) {
  kngSent += 1;
  new DataView(b.buffer, b.byteOffset).setUint32(b.length - 4, kngSent);
  return b;
}
"""
ZERO_HEX = '"' + "00" * 16 + '"'


def load(folder: Path) -> dict[str, str]:
    out = {}
    for path in sorted(folder.rglob("*")):
        name = path.relative_to(folder).as_posix().removeprefix("package/")
        if path.is_file() and path.suffix.lower() in JS_SUFFIXES and not INSTALLED.search(name) \
                and path.stat().st_size < 1_000_000:
            out[name] = path.read_bytes().decode("utf-8", "replace")
    return out


def sites(files: dict[str, str]) -> list[dict]:
    """Calls that hand out secure random bytes in the files that the analyzer reads."""
    program, found = Program(), []
    for path, source in program.choose(list(files.items())):
        program.add(path, source)
        if code_role(path, "", "") != "product":
            continue
        for node in walk(program.modules[path].root):
            if node.type != "call_expression":
                continue
            callee, arguments = (node.child_by_field_name(n) for n in ("function", "arguments"))
            name = text(callee).split(".")[-1]
            args = [a for a in arguments.named_children if a.type != "comment"] \
                if arguments is not None else []
            if len(args) != 1 or args[0].type == "spread_element":
                continue
            word_array = name == "random" and "WordArray" in text(callee)
            if name in ("randomBytes", "getRandomValues", "randomFillSync") or word_array:
                found.append({"path": path, "start": node.start_byte, "end": node.end_byte,
                              "line": node.start_point[0] + 1, "kind": name,
                              "size": text(args[0]), "prefix": text(callee).split(".lib.")[0]})
    return found


def changed(source: str, site: dict, how: str) -> str:
    kind, size = site["kind"], site["size"]
    if kind == "random":
        new = f"{site['prefix']}.enc.Hex.parse({ZERO_HEX})" if how == "zeros" else \
            f"{site['prefix']}.enc.Utf8.parse(String(Math.random()))"
    elif kind == "randomBytes":
        new = f"Buffer.alloc({size})" if how == "zeros" else \
            f"Buffer.from(Array.from({{ length: {size} }}, () => Math.floor(Math.random() * 256)))"
    else:
        new = f"({size})" if how == "zeros" else \
            f"({size}).map(() => Math.floor(Math.random() * 256))"
    helper = ""
    if how == "counter":
        buffer = f"Buffer.alloc({size})" if kind == "randomBytes" else size
        new, helper = f"kngCount({buffer})", COUNTER
    raw = source.encode()
    return (raw[:site["start"]] + new.encode() + raw[site["end"]:]).decode("utf-8", "replace") + helper


def scan(files: dict[str, str]):
    return JsAnalyzer().analyze(list(files.items()), "S-eval", MAX_NODES)


def keys(result: object) -> set[tuple]:
    return {(f.rule_id, f.location.path, f.location.line, f.evidence["reason_codes"][0])
            for f in result.findings if f.rule_id in RULES}


@lru_cache(maxsize=1)
def baseline(folder: str) -> tuple[dict[str, str], frozenset]:
    files = load(Path(folder))
    return files, frozenset(keys(scan(files)))


def run_mutant(job: tuple[str, dict, str]) -> dict:
    folder, site, how = job
    files, before = baseline(folder)
    after = scan({**files, site["path"]: changed(files[site["path"]], site, how)})
    new = {k for k in keys(after) - before if how != "counter" or k[0] == "KN036"}
    return {"package": Path(folder).name, "path": site["path"], "line": site["line"], "how": how,
            "detected": bool(new), "new": sorted(f"{r} {w} {p}:{n}" for r, p, n, w in new),
            "incomplete": len(after.incomplete)}


def run_scan(folder: str) -> dict:
    files, started = load(Path(folder)), time.perf_counter()
    try:
        result = scan(files)
    except Exception as exc:  # noqa: BLE001 - a crash is a result of the measurement
        return {"package": Path(folder).name, "error": f"{type(exc).__name__}: {exc}"[:200]}
    rows = []
    for f in result.findings:
        decision = assess(f.rule_id, f.evidence)
        rows.append({"rule": f.rule_id, "reason": f.evidence["reason_codes"][0],
                     "path": f.location.path, "line": f.location.line,
                     "code": f.evidence["facts"]["code"], "api": f.evidence["api"],
                     "called_from": f.evidence.get("called_from"), "class": decision["class"],
                     "why": decision.get("basis") or decision.get("question")})
    return {"package": Path(folder).name, "files": len(files), "read": len(result.analyzed),
            "skipped": result.skipped, "syntax_errors": len(result.syntax_errors),
            "incomplete": len(result.incomplete), "not_followed": result.without_calls,
            "unread": len(result.unread), "seconds": round(time.perf_counter() - started, 2),
            "findings": rows}


def context(source: str, line: int, around: int = 8) -> str:
    return "\n".join(x[:200] for x in source.splitlines()[max(0, line - around - 1):line + around])


def drawn(folder: str, files: dict[str, str], limit: int, seed: int) -> list[dict]:
    found = sites(files)
    if limit and len(found) > limit:
        chosen = random.Random(f"{seed}:{Path(folder).name}").sample(range(len(found)), limit)
        found = [found[i] for i in sorted(chosen)]
    return found


def list_sites(job: tuple[str, int, int]) -> list[dict]:
    folder, limit, seed = job
    files = load(Path(folder))
    return [{"package": Path(folder).name, **{k: s[k] for k in ("path", "line", "start", "kind")},
             "context": context(files[s["path"]], s["line"])} for s in drawn(folder, files, limit, seed)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scan", "sites", "mutants"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--per-package", type=int, default=0, help="sites drawn from a package")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--how", nargs="+", choices=("zeros", "math_random", "counter"),
                        default=["zeros", "math_random"])
    parser.add_argument("--labels", type=Path,
                        help='mutants: {"package:path:start": "key|nonce|token|salt|other"}')
    args = parser.parse_args()
    folders = [str(p) for p in sorted(args.folder.iterdir()) if p.is_dir()]
    with ProcessPoolExecutor(args.jobs) as pool:
        if args.mode == "scan":
            rows = list(pool.map(run_scan, folders))
        elif args.mode == "sites":
            rows = [s for found in pool.map(
                list_sites, [(f, args.per_package, args.seed) for f in folders]) for s in found]
        else:
            labels = json.loads(args.labels.read_text("utf-8")) if args.labels else {}
            jobs = [(f, s, how) for f in folders
                    for s in drawn(f, load(Path(f)), args.per_package, args.seed)
                    if not labels or f"{Path(f).name}:{s['path']}:{s['start']}" in labels
                    for how in args.how
                    if how != "counter" or s["kind"] != "random"]
            rows = list(pool.map(run_mutant, jobs, chunksize=2))
            for row, (f, s, _) in zip(rows, jobs, strict=True):
                row["label"] = labels.get(f"{Path(f).name}:{s['path']}:{s['start']}")
    args.out.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(len(rows), "rows;", len(folders), "packages")
    if args.mode == "mutants":
        for how in args.how:
            part = [r for r in rows if r["how"] == how]
            print(how, sum(r["detected"] for r in part), "/", len(part))


if __name__ == "__main__":
    main()
