"""Real CVE records about cryptography, split by time.

Source: NVD records collected in `stasvinokur/cve-and-cwe-dataset-1999-2025` (CC0, Hugging Face).
Labels are the CWE that NVD states; nothing is relabelled or generated. The year in the CVE id is
used as the time of a record: train up to 2022, validation 2023, test 2024 and 2025.
"""

from __future__ import annotations

import csv
import hashlib
import re
from pathlib import Path

URL = ("https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025/resolve/main/"
       "CVE_CWE_2025.csv")
SHA256 = "010d53e2c818a0aae578c99d00a327b221aa2a6fcfcbe7db1a5f775df2e16891"

# CWE weaknesses about cryptography. Left out: the categories CWE-310/320 (not a weakness), and
# CWE-522/346, which NVD uses for access control as much as for cryptography.
CLASSES = {
    "CWE-208": "timing side channel", "CWE-259": "hard-coded password",
    "CWE-295": "certificate validation", "CWE-311": "missing encryption",
    "CWE-312": "cleartext storage", "CWE-319": "cleartext transmission",
    "CWE-321": "hard-coded key", "CWE-326": "inadequate strength",
    "CWE-327": "broken algorithm", "CWE-330": "insufficient randomness",
    "CWE-331": "insufficient entropy", "CWE-338": "weak PRNG",
    "CWE-345": "data authenticity", "CWE-347": "signature verification",
    "CWE-354": "integrity check", "CWE-798": "hard-coded credentials",
    "CWE-916": "weak password hash",
}


def _shape(text: str) -> str:
    """Two records that differ only in versions and numbers count as the same text."""
    return re.sub(r"[^a-z]+", " ", text.lower()).strip()


def load(path: Path) -> tuple[dict[str, list[tuple[str, str, str]]], dict[str, int]]:
    """{split: [(cve id, description, cwe)]} and what was left out."""
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"{path}: not the pinned dataset file")
    csv.field_size_limit(10**7)
    rows = []
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            cwe = row["CWE-ID"].strip()
            if cwe in CLASSES and row["DESCRIPTION"].strip():
                rows.append((row["CVE-ID"].strip(), " ".join(row["DESCRIPTION"].split()), cwe))
    rows.sort()
    splits: dict[str, list[tuple[str, str, str]]] = {"train": [], "validation": [], "test": []}
    seen: set[str] = set()
    repeated = 0
    # oldest first, so that a text repeated later never reaches validation or test
    for cve, text, cwe in sorted(rows, key=lambda r: int(r[0].split("-")[1])):
        shape = _shape(text)
        if shape in seen:
            repeated += 1
            continue
        seen.add(shape)
        year = int(cve.split("-")[1])
        splits["train" if year <= 2022 else "validation" if year == 2023 else "test"].append(
            (cve, text, cwe))
    return splits, {"records": len(rows), "repeated_text_removed": repeated}
