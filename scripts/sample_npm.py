"""Draws npm packages for a blind measurement and unpacks their source files.

Names come from fixed search words, are shuffled with a seed and taken in that order. A package is
kept when one of its source files uses secure random bytes or a cipher; the findings of any tool
play no part. Tarballs are read only: nothing is installed or run.
Usage: python -I scripts/sample_npm.py PROTOCOL.json EXCLUDE.txt OUT_DIR LIST.json
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REGISTRY = "https://registry.npmjs.org"
SOURCE = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx")
USES = re.compile(rb"randomBytes|getRandomValues|createCipheriv|subtle\.encrypt|WordArray\.random")
MAX_TARBALL, MAX_FILE, MAX_FILES = 15_000_000, 2_000_000, 5_000


def fetch(url: str) -> bytes:
    for wait in (2, 6, 15, 0):
        try:
            with urllib.request.urlopen(url, timeout=60) as reply:
                return reply.read(MAX_TARBALL + 1)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or not wait:
                raise
            time.sleep(wait)
    raise RuntimeError(url)


def search(job: tuple[str, int]) -> list[str]:
    words, start = job
    query = urllib.parse.urlencode({"text": words, "size": 250, "from": start})
    return [o["package"]["name"] for o in json.loads(fetch(f"{REGISTRY}/-/v1/search?{query}"))["objects"]]


def sources(name: str) -> tuple[dict, dict[str, bytes]]:
    about = json.loads(fetch(f"{REGISTRY}/{name.replace('/', '%2f')}/latest"))
    raw, files = fetch(about["dist"]["tarball"]), {}
    if len(raw) > MAX_TARBALL:
        raise ValueError("too big")
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for item in archive:
            path = item.name.split("/", 1)[-1]
            if item.isfile() and item.size <= MAX_FILE and ".." not in path.split("/") \
                    and path.lower().endswith(SOURCE) and len(files) < MAX_FILES:
                files[path] = archive.extractfile(item).read()
    facts = {"name": name, "version": about["version"], "license": str(about.get("license")),
             "tarball_sha256": hashlib.sha256(raw).hexdigest()}
    return facts, files


def attempt(name: str) -> tuple[dict, dict[str, bytes]]:
    try:
        return sources(name)
    except Exception as exc:  # noqa: BLE001 - recorded, the next name is taken
        return {"name": name, "refused": type(exc).__name__}, {}


def main() -> None:
    protocol, exclude, out, listing = (Path(a) for a in sys.argv[1:5])
    plan = json.loads(protocol.read_text("utf-8"))["sampling"]
    known = {n.strip() for n in exclude.read_text("utf-8").splitlines() if n.strip()}
    scopes = {n.split("/")[0] for n in known if n.startswith("@")}
    with ThreadPoolExecutor(4) as pool:
        found = {n for names in pool.map(search, [(w, s) for w in plan["search_words"]
                                                 for s in plan["search_from"]]) for n in names}
    names = sorted(n for n in found if n not in known and n.split("/")[0] not in scopes)
    random.Random(plan["seed"]).shuffle(names)
    kept, passed, per_scope, seen = [], [], {}, set()
    with ThreadPoolExecutor(12) as pool:
        for start in range(0, len(names), 48):
            for facts, files in pool.map(attempt, names[start:start + 48]):
                scope = facts["name"].split("/")[0]
                using = {hashlib.sha256(b).hexdigest() for b in files.values() if USES.search(b)}
                why = facts.get("refused") or ("no use" if not using else "copy" if using & seen
                      else "scope" if per_scope.get(scope, 0) >= plan["per_scope"] else "")
                if why or len(kept) >= plan["packages"]:
                    passed.append(f"{facts['name']}: {why or 'enough'}")
                    continue
                seen |= using
                per_scope[scope] = per_scope.get(scope, 0) + 1
                kept.append(facts)
                for path, data in files.items():
                    target = out / facts["name"].replace("/", "__") / path
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                    except OSError:
                        continue
            if len(kept) >= plan["packages"]:
                break
    listing.write_text(json.dumps({"found": len(found), "after_exclusion": len(names),
                                   "looked_at": len(kept) + len(passed), "kept": kept,
                                   "passed": passed}, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print(len(found), "found;", len(names), "eligible;", len(kept), "kept")


if __name__ == "__main__":
    main()
