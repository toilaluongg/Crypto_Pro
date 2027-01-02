"""Measurements of the Java analyzer on libraries that were never run.

  scan DIR OUT      findings of every library folder in DIR, with the decision for each
  sites DIR OUT     places where the code takes secure random bytes, to label before any result
  mutants DIR OUT   recall: changes each site, one at a time, scans the library again and records
                    whether a new key/nonce/salt finding appears. zeros: the call that fills the
                    array is left out. random: java.util.Random fills it instead.

The libraries are parsed only; nothing in them is built or run.
Usage: python -I scripts/evaluate_java_blind.py mutants DIR OUT.json [--labels LABELS.json]
"""
from __future__ import annotations

import argparse
import json
import random
import time
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

from tree_sitter import Parser

from keynonce_guard.config import Settings
from keynonce_guard.exploitability import assess
from keynonce_guard.java.analyzer import JavaAnalyzer
from keynonce_guard.java.program import _LANGUAGE
from keynonce_guard.source_facts import annotate_java, code_role

RULES = {"KN001", "KN002", "KN003", "KN006", "KN008", "KN033"}
HOW = ("zeros", "random")


def load(folder: Path) -> dict[str, str]:
    return {p.relative_to(folder).as_posix(): p.read_bytes().decode("utf-8", "replace").replace("\0", "")
            for p in sorted(folder.rglob("*.java")) if p.is_file() and not p.is_symlink()}


def walk(node):
    stack = [node]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def sites(files: dict[str, str]) -> list[dict]:
    """`x.nextBytes(array);` and `x.generateSeed(n)` in product files that name SecureRandom."""
    parser, found = Parser(_LANGUAGE), []
    for path, source in files.items():
        if "SecureRandom" not in source or code_role(path) != "product":
            continue
        for node in walk(parser.parse(source.encode()).root_node):
            if node.type != "method_invocation":
                continue
            name = node.child_by_field_name("name").text.decode()
            args = node.child_by_field_name("arguments").named_children
            if len(args) != 1 or node.child_by_field_name("object") is None:
                continue
            if name == "generateSeed" or name == "nextBytes" and node.parent.type == "expression_statement":
                found.append({"path": path, "start": node.start_byte, "end": node.end_byte,
                              "line": node.start_point[0] + 1, "kind": name,
                              "size": args[0].text.decode("utf-8", "replace"),
                              "receiver": node.child_by_field_name("object").text.decode("utf-8", "replace")[:80]})
    return found


def changed(source: str, site: dict, how: str) -> str:
    size = site["size"]
    if site["kind"] == "nextBytes":
        new = "" if how == "zeros" else f"new java.util.Random().nextBytes({size})"
    else:
        new = f"new byte[{size}]" if how == "zeros" else \
            f"new java.math.BigInteger(8 * ({size}), new java.util.Random()).toByteArray()"
    raw = source.encode()
    return (raw[:site["start"]] + new.encode() + raw[site["end"]:]).decode("utf-8", "replace")


def scan(files: dict[str, str]):
    result = JavaAnalyzer().analyze(list(files.items()), "S-eval", Settings.from_env().max_ast_nodes)
    for path, source in files.items():
        annotate_java(source, path, result.findings)
    return result


def keys(result) -> set[tuple]:
    return {(f.rule_id, f.location.path, f.location.line, f.evidence["reason_codes"][0])
            for f in result.findings if f.rule_id in RULES}


@lru_cache(maxsize=1)
def baseline(folder: str) -> tuple[dict[str, str], frozenset]:
    files = load(Path(folder))
    return files, frozenset(keys(scan(files)))


def run_mutant(job: tuple[str, dict, str]) -> dict:
    folder, site, how = job
    row = {"package": Path(folder).name, "path": site["path"], "line": site["line"], "how": how}
    try:
        files, before = baseline(folder)
        after = scan({**files, site["path"]: changed(files[site["path"]], site, how)})
    except Exception as exc:  # noqa: BLE001 - counted as missed
        return {**row, "detected": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
    new = keys(after) - before
    return {**row, "detected": bool(new), "new": sorted(f"{r} {w} {p}:{n}" for r, p, n, w in new),
            "incomplete": len(after.incomplete)}


def run_scan(folder: str) -> dict:
    files, started = load(Path(folder)), time.perf_counter()
    try:
        result = scan(files)
    except Exception as exc:  # noqa: BLE001 - a crash is a result of the measurement
        return {"package": Path(folder).name, "files": len(files),
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    rows = []
    for f in result.findings:
        decision = assess(f.rule_id, f.evidence)
        rows.append({"rule": f.rule_id, "reason": f.evidence["reason_codes"][0],
                     "path": f.location.path, "line": f.location.line,
                     "function": f.evidence["function"], "code": code_role(f.location.path),
                     "api": f.evidence["api"], "algorithm": f.evidence.get("algorithm"),
                     "class": decision["class"],
                     "why": decision.get("basis") or decision.get("question")})
    return {"package": Path(folder).name, "files": len(files),
            "syntax_errors": len(result.syntax_errors), "incomplete": len(result.incomplete),
            "unread": len(result.unread), "not_followed": result.without_calls,
            "seconds": round(time.perf_counter() - started, 2), "findings": rows}


def context(source: str, line: int, around: int = 12) -> str:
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
    return [{"package": Path(folder).name, **{k: s[k] for k in ("path", "line", "start", "kind", "receiver")},
             "context": context(files[s["path"]], s["line"])} for s in drawn(folder, files, limit, seed)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scan", "sites", "mutants", "write"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--per-package", type=int, default=0, help="sites drawn from a library")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--labels", type=Path,
                        help='mutants: {"package:path:start": "key|nonce|token|salt|other"}')
    args = parser.parse_args()
    folders = [str(p) for p in sorted(args.folder.iterdir()) if p.is_dir()]
    labels = json.loads(args.labels.read_text("utf-8")) if args.labels else {}
    if args.mode in ("mutants", "write"):
        jobs = [(f, s, how) for f in folders for s in drawn(f, load(Path(f)), args.per_package, args.seed)
                if not labels or f"{Path(f).name}:{s['path']}:{s['start']}" in labels for how in HOW]
    if args.mode == "write":  # only the changed files, for another tool to read
        for i, (folder, site, how) in enumerate(jobs):
            target = args.out / f"{i:04d}" / Path(site["path"]).name
            target.parent.mkdir(parents=True)
            source = load(Path(folder))[site["path"]]
            target.write_text(changed(source, site, how), "utf-8")
        print(len(jobs), "files")
        return
    with ProcessPoolExecutor(args.jobs) as pool:
        if args.mode == "scan":
            rows = list(pool.map(run_scan, folders))
        elif args.mode == "sites":
            rows = [s for found in pool.map(
                list_sites, [(f, args.per_package, args.seed) for f in folders]) for s in found]
        else:
            rows = list(pool.map(run_mutant, jobs, chunksize=2))
            for row, (f, s, _) in zip(rows, jobs, strict=True):
                row["label"] = labels.get(f"{Path(f).name}:{s['path']}:{s['start']}")
    args.out.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(len(rows), "rows;", len(folders), "libraries")
    if args.mode == "mutants":
        for how in HOW:
            part = [r for r in rows if r["how"] == how]
            print(how, sum(r["detected"] for r in part), "/", len(part))


if __name__ == "__main__":
    main()
