"""Signed evidence checkpoints.

The SQLite hash chain detects an edited record, but anyone who can write the database can rebuild
the whole chain or drop its tail. A checkpoint pins every run's chain head and length, signed with
an ML-DSA-87 (FIPS 204) key that never enters the database. Store the checkpoint file somewhere append-only
(WORM bucket, ticket, signed commit); verifying it later shows whether recorded evidence was
removed, truncated or rewritten. Records appended after the checkpoint are allowed and reported.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

from .storage import EvidenceStore

SCHEMA = "keynonce-guard/evidence-checkpoint/v1"
ALGORITHM = "ML-DSA-87"


class CheckpointError(ValueError):
    pass


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _public_fingerprint(public: MLDSA87PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def generate_keypair(out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    private = MLDSA87PrivateKey.generate()
    private_path = out_dir / "evidence-signing.key"
    public_path = out_dir / "evidence-signing.pub"
    if private_path.exists():
        raise CheckpointError(f"{private_path} đã tồn tại; không ghi đè khóa")
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(private.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    public_path.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return private_path, public_path


def _load_private(pem: bytes) -> MLDSA87PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, MLDSA87PrivateKey):
        raise CheckpointError("Khóa ký phải là ML-DSA-87")
    return key


def _load_public(pem: bytes) -> MLDSA87PublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, MLDSA87PublicKey):
        raise CheckpointError("Khóa công khai phải là ML-DSA-87")
    return key


def run_chains(store: EvidenceStore) -> dict[str, list[str]]:
    """Record digests per run, in the order the integrity check walks them."""
    with store.connect() as conn:
        rows = conn.execute("SELECT run_id, record_digest FROM evidence "
                            "ORDER BY run_id, created_at, rowid").fetchall()
    chains: dict[str, list[str]] = {}
    for row in rows:
        chains.setdefault(row["run_id"], []).append(row["record_digest"])
    return chains


def _root(runs: dict[str, dict[str, Any]]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(runs)).hexdigest()


def create_checkpoint(store: EvidenceStore, private_pem: bytes) -> dict[str, Any]:
    integrity = store.verify_evidence_integrity()
    if not integrity["valid"]:
        raise CheckpointError("Evidence chain đang hỏng; không ký checkpoint cho dữ liệu đã sửa")
    private = _load_private(private_pem)
    runs = {run: {"head": chain[-1], "count": len(chain)}
            for run, chain in sorted(run_chains(store).items())}
    body = {"schema": SCHEMA, "algorithm": ALGORITHM, "created_at": datetime.now(UTC).isoformat(),
            "record_count": sum(r["count"] for r in runs.values()), "run_count": len(runs),
            "runs": runs, "root": _root(runs),
            "public_key_fingerprint": _public_fingerprint(private.public_key())}
    signature = private.sign(_canonical(body))
    return {**body, "signature": base64.b64encode(signature).decode()}


def verify_checkpoint(store: EvidenceStore, checkpoint: dict[str, Any],
                      public_pem: bytes) -> dict[str, Any]:
    """Check the signature with a trusted public key, then compare the database to it."""
    public = _load_public(public_pem)
    body = {k: v for k, v in checkpoint.items() if k != "signature"}
    problems: list[dict[str, str]] = []
    if body.get("schema") != SCHEMA or body.get("algorithm") != ALGORITHM:
        raise CheckpointError("Không phải checkpoint evidence của KeyNonce Guard")
    if body.get("public_key_fingerprint") != _public_fingerprint(public):
        problems.append({"reason": "signed_by_other_key"})
    try:
        public.verify(base64.b64decode(str(checkpoint.get("signature", ""))), _canonical(body))
        signature_valid = True
    except (InvalidSignature, ValueError):
        signature_valid = False
        problems.append({"reason": "bad_signature"})
    runs = body.get("runs") or {}
    if _root(runs) != body.get("root"):
        problems.append({"reason": "root_mismatch"})
    chains = run_chains(store)
    appended = 0
    for run, pinned in sorted(runs.items()):
        chain = chains.get(run, [])
        count = int(pinned.get("count", 0))
        if not chain:
            problems.append({"run_id": run, "reason": "run_missing"})
        elif len(chain) < count:
            problems.append({"run_id": run, "reason": "truncated"})
        elif chain[count - 1] != pinned.get("head"):
            problems.append({"run_id": run, "reason": "rewritten"})
        else:
            appended += len(chain) - count
    new_runs = sorted(set(chains) - set(runs))
    integrity = store.verify_evidence_integrity()
    if not integrity["valid"]:
        problems.append({"reason": "chain_integrity_failed"})
    return {"valid": not problems, "signature_valid": signature_valid,
            "checkpoint_created_at": body.get("created_at"),
            "pinned_records": body.get("record_count"), "records_appended_since": appended,
            "runs_added_since": new_runs, "problems": problems,
            "integrity": {"valid": integrity["valid"], "broken": integrity["broken"]}}


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CheckpointError(f"Không đọc được {path}") from exc
    if not isinstance(data, dict):
        raise CheckpointError("Checkpoint phải là JSON object")
    return data
