"""Draws Java libraries from Maven Central for a blind measurement and unpacks their source files.

The frame is the official weekly index: every artifact released in the weeks that the protocol
names, with a sources jar. Order: one artifact of every group in a seeded shuffle, then a second of
every group, and so on. A library is kept when a .java file uses secure random or a JCA cipher or
key; the findings of any tool play no part. Jars are read only: nothing is built or run.
Usage: python -I scripts/sample_maven.py PROTOCOL.json EXCLUDE.txt OUT_DIR LIST.json
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CENTRAL = "https://repo1.maven.org/maven2"
USES = re.compile(rb"\bSecureRandom\b|Cipher\s*\.\s*getInstance|\bSecretKeySpec\b|\bPBEKeySpec\b")
MAX_JAR, MAX_FILE, MAX_FILES = 15_000_000, 2_000_000, 5_000


def fetch(url: str, limit: int) -> bytes:
    for wait in (3, 10, 30, 0):
        try:
            with urllib.request.urlopen(url, timeout=60) as reply:
                raw = reply.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("too big")
            return raw
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 503) or not wait:
                raise
            time.sleep(wait)
    raise RuntimeError(url)


def released(week: int) -> tuple[str, set[tuple[str, str, str]]]:
    """Coordinates with a sources jar in one weekly index: records of (flags, name, value) fields."""
    raw = fetch(f"{CENTRAL}/.index/nexus-maven-repository-index.{week}.gz", 200_000_000)
    data, at, out = gzip.decompress(raw), 9, set()
    while at + 4 <= len(data):
        fields, at = int.from_bytes(data[at:at + 4]), at + 4
        for _ in range(fields):
            size = int.from_bytes(data[at + 1:at + 3])
            name, at = data[at + 3:at + 3 + size], at + 3 + size
            size = int.from_bytes(data[at:at + 4])
            value, at = data[at + 4:at + 4 + size], at + 4 + size
            if name == b"u":
                part = value.decode("utf-8", "replace").split("|")
                if len(part) == 5 and part[3:] == ["sources", "jar"]:
                    out.add((part[0], part[1], part[2]))
    return hashlib.sha256(raw).hexdigest(), out


def attempt(item: tuple[str, str, str]) -> tuple[dict, dict[str, bytes]]:
    group, artifact, version = item
    facts, files = {"name": f"{group}:{artifact}", "version": version}, {}
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}-sources.jar"
    try:
        raw = fetch(urllib.parse.quote(url, safe=":/"), MAX_JAR)
        with zipfile.ZipFile(io.BytesIO(raw)) as jar:
            for entry in jar.infolist():
                if entry.filename.endswith(".java") and entry.file_size <= MAX_FILE \
                        and ".." not in entry.filename.split("/") \
                        and not entry.filename.startswith("/") and len(files) < MAX_FILES:
                    files[entry.filename] = jar.read(entry)
    except Exception as exc:  # noqa: BLE001 - recorded, the next name is taken
        return {**facts, "refused": type(exc).__name__}, {}
    return {**facts, "jar_sha256": hashlib.sha256(raw).hexdigest()}, files


def order(found: set[tuple[str, str, str]], known: set[str], plan: dict) -> list[tuple[str, str, str]]:
    draw, groups = random.Random(plan["seed"]), {}
    for group, artifact, version in sorted(found):
        if not any(group == k or group.startswith(k + ".") for k in known):
            groups.setdefault(group, {})[artifact] = version
    names = sorted(groups)
    draw.shuffle(names)
    shuffled = {g: draw.sample(sorted(groups[g]), len(groups[g])) for g in names}
    return [(g, shuffled[g][i], groups[g][shuffled[g][i]]) for i in range(plan["tries_per_group"])
            for g in names if i < len(shuffled[g])]


def main() -> None:
    protocol, exclude, out, listing = (Path(a) for a in sys.argv[1:5])
    plan = json.loads(protocol.read_text("utf-8"))["sampling"]
    known = {n.strip() for n in exclude.read_text("utf-8").splitlines() if n.strip()}
    weeks = {week: released(week) for week in plan["index_weeks"]}
    names = order(set().union(*(w[1] for w in weeks.values())), known, plan)
    kept, passed, per_group, seen = [], [], {}, set()
    with ThreadPoolExecutor(8) as pool:
        for start in range(0, len(names), 64):
            for facts, files in pool.map(attempt, names[start:start + 64]):
                group = facts["name"].split(":")[0]
                using = {hashlib.sha256(b).hexdigest() for b in files.values() if USES.search(b)}
                why = facts.get("refused") or ("no use" if not using else "copy" if using & seen
                      else "group" if per_group.get(group, 0) >= plan["per_group"] else "")
                if why or len(kept) >= plan["packages"]:
                    passed.append(f"{facts['name']}: {why or 'enough'}")
                    continue
                seen |= using
                per_group[group] = per_group.get(group, 0) + 1
                kept.append({**facts, "java_files": len(files)})
                for path, data in files.items():
                    target = out / facts["name"].replace(":", "__") / path
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                    except OSError:
                        continue
            if len(kept) >= plan["packages"]:
                break
    listing.write_text(json.dumps({
        "index_sha256": {str(k): v[0] for k, v in weeks.items()}, "eligible": len(names),
        "looked_at": len(kept) + len(passed), "kept": kept, "passed": passed},
        indent=1, ensure_ascii=False) + "\n", "utf-8")
    print(len(names), "eligible;", len(kept) + len(passed), "looked at;", len(kept), "kept")


if __name__ == "__main__":
    main()
