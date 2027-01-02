"""Draws npm packages that ship infrastructure, certificate, contract or TLS client files.

One draw per kind in the protocol. Names come from fixed search words, are shuffled with a seed and
taken in that order. A package is kept when it holds a file of the kind that matches the kind's
content test; the findings of any tool play no part. Tarballs are read only: nothing is installed
or run, and only files of the kind are written out.
Usage: python -I scripts/sample_posture.py PROTOCOL.json EXCLUDE.txt OUT_DIR LIST.json
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import re
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sample_npm import REGISTRY, fetch, search

MAX_TARBALL, MAX_FILE, MAX_FILES = 15_000_000, 1_000_000, 400


def wanted(kind: dict, path: str) -> bool:
    name = path.lower().rsplit("/", 1)[-1]
    return any(name == s or name.endswith(s) or name.startswith(s) for s in kind["files"])


def files_of(name: str, kind: dict) -> tuple[dict, dict[str, bytes]]:
    about = json.loads(fetch(f"{REGISTRY}/{name.replace('/', '%2f')}/latest"))
    raw, files = fetch(about["dist"]["tarball"]), {}
    if len(raw) > MAX_TARBALL:
        raise ValueError("too big")
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for item in archive:
            path = item.name.split("/", 1)[-1]
            if item.isfile() and item.size <= MAX_FILE and ".." not in path.split("/") \
                    and "node_modules/" not in path and wanted(kind, path) and len(files) < MAX_FILES:
                files[path] = archive.extractfile(item).read()
    facts = {"name": name, "version": about["version"], "license": str(about.get("license")),
             "tarball_sha256": hashlib.sha256(raw).hexdigest()}
    return facts, files


def attempt(job: tuple[str, dict]) -> tuple[dict, dict[str, bytes]]:
    try:
        return files_of(*job)
    except Exception as exc:  # noqa: BLE001 - recorded, the next name is taken
        return {"name": job[0], "refused": type(exc).__name__}, {}


def draw(kind_name: str, kind: dict, plan: dict, known: set[str], out: Path) -> dict:
    scopes = {n.split("/")[0] for n in known if n.startswith("@")}
    with ThreadPoolExecutor(4) as pool:
        found = {n for names in pool.map(search, [(w, s) for w in kind["search_words"]
                                                 for s in plan["search_from"]]) for n in names}
    names = sorted(n for n in found if n not in known and n.split("/")[0] not in scopes)
    random.Random(f"{plan['seed']}-{kind_name}").shuffle(names)
    test = re.compile(kind["kept_when"].encode())
    kept, passed, per_scope, seen = [], [], {}, set()
    with ThreadPoolExecutor(12) as pool:
        for start in range(0, len(names), 48):
            for facts, files in pool.map(attempt, [(n, kind) for n in names[start:start + 48]]):
                scope = facts["name"].split("/")[0]
                files = {p: b for p, b in files.items() if test.search(b)}
                hashes = {hashlib.sha256(b).hexdigest() for b in files.values()}
                why = facts.get("refused") or ("none of the kind" if not files else
                      "copy" if hashes <= seen else
                      "scope" if per_scope.get(scope, 0) >= plan["per_scope"] else "")
                if why or len(kept) >= kind["packages"]:
                    passed.append(f"{facts['name']}: {why or 'enough'}")
                    continue
                seen |= hashes
                per_scope[scope] = per_scope.get(scope, 0) + 1
                kept.append({**facts, "files": len(files)})
                known.add(facts["name"])
                for path, data in files.items():
                    target = out / kind_name / facts["name"].replace("/", "__") / path
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                    except OSError:
                        continue
            if len(kept) >= kind["packages"]:
                break
    print(kind_name, len(found), "found;", len(names), "eligible;", len(kept), "kept", flush=True)
    return {"found": len(found), "after_exclusion": len(names), "looked_at": len(kept) + len(passed),
            "kept": kept, "passed": passed}


def main() -> None:
    protocol, exclude, out, listing = (Path(a) for a in sys.argv[1:5])
    plan = json.loads(protocol.read_text("utf-8"))["sampling"]
    known = {n.strip() for n in exclude.read_text("utf-8").splitlines() if n.strip()}
    result = {name: draw(name, kind, plan, known, out) for name, kind in plan["kinds"].items()}
    listing.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", "utf-8")


if __name__ == "__main__":
    main()
