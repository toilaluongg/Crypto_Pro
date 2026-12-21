"""Pinned digest of the validation corpora and the evaluation results recorded against them.

Reports cite this so a reader can tell which corpus the published metrics came from. It is
provenance only: it says nothing about accuracy on the input being scanned.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

RESOURCE = Path(__file__).resolve().parent / "resources" / "validation_corpus.json"
CORPUS_SETS = ("source", "pcap", "hunt", "deps", "telemetry", "fixtures")
BINARY_SUFFIXES = {".pcap", ".pcapng", ".zip", ".dat", ".gz"}


def _file_digest(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix.lower() not in BINARY_SUFFIXES:
        # Git on Windows may check text out with CRLF; hash the committed form.
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _tree_digest(base: Path, files: list[Path]) -> str:
    lines = [f"{p.relative_to(base).as_posix()}\t{_file_digest(p)}" for p in files]
    return "sha256:" + hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


def compute(root: Path) -> dict[str, Any]:
    corpus: dict[str, Any] = {}
    for name in CORPUS_SETS:
        base = root / "corpus" / name
        files = sorted(p for p in base.rglob("*") if p.is_file()
                       and "__pycache__" not in p.parts) if base.is_dir() else []
        if files:
            corpus[name] = {"files": len(files), "digest": _tree_digest(base, files)}
    evidence_dir = root / "docs" / "evidence"
    evidence = {p.name: "sha256:" + _file_digest(p)
                for p in sorted(evidence_dir.glob("*.json"))} if evidence_dir.is_dir() else {}
    combined = hashlib.sha256(json.dumps({"corpus": corpus, "evidence": evidence},
                                         sort_keys=True).encode()).hexdigest()
    return {"corpus_digest": "sha256:" + combined, "corpus": corpus,
            "evaluation_evidence": evidence,
            "note": ("Digest của corpus kiểm thử và kết quả đánh giá đã công bố; không phải "
                     "độ chính xác trên input đang quét.")}


def render(root: Path) -> str:
    return json.dumps(compute(root), indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def write(root: Path) -> Path:
    RESOURCE.write_text(render(root), encoding="utf-8")
    return RESOURCE


@lru_cache(maxsize=1)
def load_validation() -> dict[str, Any]:
    if not RESOURCE.is_file():
        return {}
    return json.loads(RESOURCE.read_text(encoding="utf-8"))
