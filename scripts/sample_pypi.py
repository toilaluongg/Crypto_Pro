"""Draws Python packages from PyPI for a blind measurement and unpacks their .py files.

The frame is the names in PyPI's own index that hold one of the protocol's words, in a seeded
shuffle. A package is kept when one of its files encrypts, agrees on a key or checks a token; the
findings of any tool play no part. Archives are read only: nothing is built, installed or run.
Usage: python -I scripts/sample_pypi.py PROTOCOL.json EXCLUDE.txt OUT_DIR LIST.json
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import re
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

USES = re.compile(rb"\b(?:AESGCM|AESCCM|ChaCha20\w*|AES|DES3|Salsa20)\s*(?:\(|\.new\s*\()|\bmodes\.[A-Z]|"
                  rb"\bjwt\.decode\s*\(|\.exchange\s*\(\s*ec\.|X25519PrivateKey")
MAX_ARCHIVE, MAX_FILE, MAX_FILES = 6_000_000, 1_000_000, 2_000


def fetch(url: str, limit: int, accept: str = "*/*") -> bytes:
    request = urllib.request.Request(url, headers={"Accept": accept})
    with urllib.request.urlopen(request, timeout=30) as reply:
        raw = reply.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("too big")
    return raw


def unpack(raw: bytes) -> dict[str, bytes]:
    def wanted(path: str, size: int) -> bool:
        return path.endswith(".py") and size <= MAX_FILE and ".." not in path.split("/") \
            and not path.startswith("/")
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as box:
            return {i.filename: box.read(i) for i in box.infolist()[:MAX_FILES]
                    if wanted(i.filename, i.file_size)}
    with tarfile.open(fileobj=io.BytesIO(raw)) as box:
        return {m.name: box.extractfile(m).read() for _, m in zip(range(MAX_FILES), box, strict=False)
                if m.isfile() and wanted(m.name, m.size)}


def attempt(name: str) -> tuple[dict, dict[str, bytes]]:
    try:
        about = json.loads(fetch(f"https://pypi.org/pypi/{name}/json", 20_000_000))
        best = min(about["urls"], key=lambda u: (u["packagetype"] != "sdist", u["size"]))
        raw = fetch(best["url"], MAX_ARCHIVE)
        return {"name": name, "version": about["info"]["version"],
                "archive_sha256": hashlib.sha256(raw).hexdigest()}, unpack(raw)
    except Exception as exc:  # noqa: BLE001 - recorded, the next name is taken
        return {"name": name, "refused": type(exc).__name__}, {}


def main() -> None:
    protocol, exclude, out, listing = (Path(a) for a in sys.argv[1:5])
    plan = json.loads(protocol.read_text("utf-8"))["sampling"]["python"]
    known = {n.strip() for n in exclude.read_text("utf-8").splitlines() if n.strip()}
    raw = fetch("https://pypi.org/simple/", 100_000_000, "application/vnd.pypi.simple.v1+json")
    words = re.compile("|".join(plan["name_words"]), re.IGNORECASE)
    names = sorted(p["name"] for p in json.loads(raw)["projects"]
                   if words.search(p["name"]) and p["name"] not in known)
    random.Random(plan["seed"]).shuffle(names)
    kept, passed, seen = [], [], set()
    with ThreadPoolExecutor(28) as pool:
        for start in range(0, len(names), 140):
            for facts, files in pool.map(attempt, names[start:start + 140]):
                using = {hashlib.sha256(b).hexdigest() for b in files.values() if USES.search(b)}
                why = facts.get("refused") or ("no use" if not using else "copy" if using & seen
                                               else "")
                if why or len(kept) >= plan["packages"]:
                    passed.append(f"{facts['name']}: {why or 'enough'}")
                    continue
                seen |= using
                kept.append(facts)
                for path, data in files.items():
                    target = out / facts["name"] / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            if len(kept) >= plan["packages"]:
                break
    listing.write_text(json.dumps({"eligible": len(names), "looked_at": len(kept) + len(passed),
                                   "kept": kept, "passed": passed}, indent=1) + "\n", "utf-8")
    print(len(names), "eligible;", len(kept) + len(passed), "looked at;", len(kept), "kept")


if __name__ == "__main__":
    main()
