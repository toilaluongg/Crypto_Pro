"""Signed evidence checkpoints catch what the in-database hash chain cannot."""
from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keynonce_guard.checkpoint import (
    CheckpointError,
    create_checkpoint,
    generate_keypair,
    verify_checkpoint,
)
from keynonce_guard.models import EvidenceRecord
from keynonce_guard.storage import EvidenceStore


def _record(run: str, n: int) -> EvidenceRecord:
    return EvidenceRecord(run_id=run, target_digest=f"sha256:{n:064x}", tool_id="test",
                          tool_version="1", rule_id="KN001", observed={"n": n})


@pytest.fixture
def setup(tmp_path: Path):
    store = EvidenceStore(tmp_path / "db.sqlite")
    for run in ("CS-a", "S-b"):
        for n in range(3):
            store.add_evidence(None, _record(run, n))
    private, public = generate_keypair(tmp_path / "keys")
    signed = create_checkpoint(store, private.read_bytes())
    return store, signed, public.read_bytes(), tmp_path


def _rebuild_chain(store: EvidenceStore, run: str, observed: dict) -> None:
    """An attacker with DB write access edits a record and recomputes every digest."""
    with store.connect() as conn:
        rows = conn.execute("SELECT rowid, payload_json FROM evidence WHERE run_id=? "
                            "ORDER BY created_at, rowid", (run,)).fetchall()
        parent = None
        for index, row in enumerate(rows):
            record = EvidenceRecord.model_validate_json(row["payload_json"])
            if index == 0:
                record.observed = observed
            record.parent_digest = parent
            record.record_digest = store.compute_record_digest(record)
            parent = record.record_digest
            conn.execute("UPDATE evidence SET payload_json=?, record_digest=? WHERE rowid=?",
                         (record.model_dump_json(), record.record_digest, row["rowid"]))


def test_checkpoint_is_signed_and_verifies(setup) -> None:
    store, signed, public, _ = setup
    assert signed["algorithm"] == "ML-DSA-87" and signed["record_count"] == 6
    assert set(signed["runs"]) == {"CS-a", "S-b"}
    result = verify_checkpoint(store, signed, public)
    assert result["valid"] and result["signature_valid"] and result["problems"] == []


def test_appended_evidence_is_allowed_and_counted(setup) -> None:
    store, signed, public, _ = setup
    store.add_evidence(None, _record("CS-a", 9))
    store.add_evidence(None, _record("TS-new", 1))
    result = verify_checkpoint(store, signed, public)
    assert result["valid"]
    assert result["records_appended_since"] == 1 and result["runs_added_since"] == ["TS-new"]


def test_rebuilt_chain_passes_integrity_but_fails_checkpoint(setup) -> None:
    store, signed, public, _ = setup
    _rebuild_chain(store, "CS-a", {"n": "forged"})
    assert store.verify_evidence_integrity()["valid"] is True
    result = verify_checkpoint(store, signed, public)
    assert not result["valid"]
    assert {"run_id": "CS-a", "reason": "rewritten"} in result["problems"]


def test_dropped_tail_and_deleted_run_are_detected(setup) -> None:
    store, signed, public, _ = setup
    with store.connect() as conn:
        conn.execute("DELETE FROM evidence WHERE rowid=(SELECT MAX(rowid) FROM evidence "
                     "WHERE run_id='CS-a')")
        conn.execute("DELETE FROM evidence WHERE run_id='S-b'")
    assert store.verify_evidence_integrity()["valid"] is True
    problems = verify_checkpoint(store, signed, public)["problems"]
    assert {"run_id": "CS-a", "reason": "truncated"} in problems
    assert {"run_id": "S-b", "reason": "run_missing"} in problems


def test_edited_checkpoint_or_other_key_is_rejected(setup) -> None:
    store, signed, public, tmp_path = setup
    forged = json.loads(json.dumps(signed))
    forged["runs"]["CS-a"]["count"] = 2
    result = verify_checkpoint(store, forged, public)
    assert not result["valid"] and not result["signature_valid"]
    assert {"reason": "root_mismatch"} in result["problems"]
    _, other_public = generate_keypair(tmp_path / "other")
    reasons = {p["reason"] for p in
               verify_checkpoint(store, signed, other_public.read_bytes())["problems"]}
    assert {"signed_by_other_key", "bad_signature"} <= reasons
    with pytest.raises(CheckpointError):
        verify_checkpoint(store, {**signed, "algorithm": "Ed25519"}, public)


def test_refuses_to_sign_a_broken_chain_and_never_overwrites_keys(setup) -> None:
    store, _, _, tmp_path = setup
    with store.connect() as conn:
        conn.execute("UPDATE evidence SET record_digest='sha256:0' WHERE run_id='S-b'")
    with pytest.raises(CheckpointError, match="hỏng"):
        create_checkpoint(store, (tmp_path / "keys" / "evidence-signing.key").read_bytes())
    with pytest.raises(CheckpointError, match="không ghi đè"):
        generate_keypair(tmp_path / "keys")
    mode = (tmp_path / "keys" / "evidence-signing.key").stat().st_mode
    assert stat.S_IMODE(mode) == 0o600


def test_cli_checkpoint_round_trip_and_exit_codes(tmp_path: Path) -> None:
    db = tmp_path / "db.sqlite"
    store = EvidenceStore(db)
    store.add_evidence(None, _record("CS-x", 1))
    env = {"KEYNONCE_DB_PATH": str(db), "PATH": "", "PYTHONPATH": ":".join(sys.path)}

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "keynonce_guard.cli", *args],
                              capture_output=True, text=True, env=env, check=False)

    assert run("evidence-keygen", "--out", str(tmp_path / "k")).returncode == 0
    checkpoint = tmp_path / "cp.json"
    assert run("evidence-checkpoint", "--key", str(tmp_path / "k/evidence-signing.key"),
               "--out", str(checkpoint)).returncode == 0
    verify = ("evidence-verify", "--checkpoint", str(checkpoint),
              "--public-key", str(tmp_path / "k/evidence-signing.pub"))
    assert run(*verify).returncode == 0
    with store.connect() as conn:
        conn.execute("DELETE FROM evidence")
    failed = run(*verify)
    assert failed.returncode == 1 and "run_missing" in failed.stdout
    assert "PRIVATE KEY" not in checkpoint.read_text()
