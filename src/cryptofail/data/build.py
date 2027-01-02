"""Build the data sets: python -m cryptofail.data.build OUT [--only SET]

Every row comes from a seed made of the set name and the row number, so the files can be made again
byte for byte. The manifest holds their SHA-256; the test sets are committed before any training.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
from multiprocessing import Pool
from pathlib import Path

from ..attacks import ATTACKS, prove
from ..catalog import CATALOG, NONE
from ..reading import read_table
from .cases import make
from .render import write

TRAIN_ROWS = 6000
TEST_ROWS = (10, 6)  # failing cases and near misses, for each failure, in each test set


def build_row(job: tuple[str, int, str, bool]) -> dict:
    name, number, failure, fails = job
    rng = random.Random(f"cryptofail/{name}/{number}")
    new_names = new_layout = False
    if name == "t2":  # a third each: new names, new layout and encoding, both
        new_names, new_layout = [(True, False), (False, True), (True, True)][number % 3]
    case = make(failure, rng, fails, hard=name == "t3", test=name in ("t2", "t3"))
    made = write(case, rng, new_names, new_layout,
                 made_up=name in ("train", "dev") and rng.random() < 0.2)
    roles = {role: made.columns[role] for role in ATTACKS[failure].roles if role in made.columns}
    return {"id": f"{name}-{number:04}", "failure": failure if fails else NONE, "about": failure,
            "text": made.text, "columns": roles, "layout": made.layout, "encoding": made.encoding,
            "new_names": new_names, "new_layout": new_layout}


def jobs(name: str) -> list[tuple[str, int, str, bool]]:
    rng = random.Random(f"cryptofail/{name}/order")
    if name == "train":
        kinds = [(f, i % 3 < 2) for i in range(TRAIN_ROWS // len(CATALOG) + 1) for f in CATALOG]
        kinds = kinds[:TRAIN_ROWS]
    else:
        fail, near = (5, 3) if name == "dev" else TEST_ROWS
        kinds = [(f, i < fail) for i in range(fail + near) for f in CATALOG]
    blocks = [kinds[i : i + 3 * len(CATALOG)] for i in range(0, len(kinds), 3 * len(CATALOG))]
    for block in blocks:  # shuffled in blocks, so the first rows are a balanced smaller set
        rng.shuffle(block)
    return [(name, i, *kind) for i, kind in enumerate(k for block in blocks for k in block)]


def proven_as_labelled(row: dict) -> bool:
    table = read_table(row["text"])
    found = prove(row["about"], {r: table.get(path, []) for r, path in row["columns"].items()})
    return (found is not None) == (row["failure"] != NONE)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--only", choices=["train", "dev", "t1", "t2", "t3"])
    options = parser.parse_args()
    options.out.mkdir(parents=True, exist_ok=True)
    manifest_path = options.out / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    with Pool() as pool:
        for name in [options.only] if options.only else ["dev", "t1", "t2", "t3", "train"]:
            rows = pool.map(build_row, jobs(name), chunksize=8)
            wrong = [] if name == "train" else [r["id"] for r, ok in zip(
                rows, pool.map(proven_as_labelled, rows, chunksize=4), strict=True) if not ok]
            data = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode()
            with gzip.GzipFile(options.out / f"{name}.jsonl.gz", "wb", mtime=0) as file:
                file.write(data)
            manifest[name] = {"rows": len(rows), "sha256": hashlib.sha256(data).hexdigest(),
                              "with_failure": sum(r["failure"] != NONE for r in rows)}
            if name != "train":
                manifest[name]["not_provable_with_true_columns"] = wrong
            print(name, manifest[name], flush=True)
    manifest_path.write_text(json.dumps(manifest, indent=1) + "\n")


if __name__ == "__main__":
    main()
