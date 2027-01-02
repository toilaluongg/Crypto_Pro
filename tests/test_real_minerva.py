"""Blind real-data check for the K02.1 nonce-bias rule, on the Minerva timing datasets (real ECDSA
signatures from a smartcard and from libgcrypt; corpus/real-blind/minerva, MIT, see ATTRIBUTION.md).

The Minerva leak is a timing side-channel: the nonce VALUES are uniform (mean leading-zero bits ~1.0).
So the value-distribution bias test must stay SILENT here - firing would be a false alarm. This is the
case that made us replace a fixed 'N short nonces' count (which false-alarms on any large healthy set,
where ~n/256 nonces are short by chance) with a z-test on the mean leading-zero-bit count."""

from __future__ import annotations

from pathlib import Path

from keynonce_guard.rng.detectors import detect
from keynonce_guard.rng.generator import fingerprint, key_id

ROOT = Path(__file__).resolve().parent.parent
MINERVA = ROOT / "corpus/real-blind/minerva"


def _events(lzbs, signer):
    kid = key_id(signer)
    return [{"timestamp": "1970-01-01T00:00:00Z", "component_id": "c", "device_id": "d0",
             "boot_id": "d0-b0", "worker_id": "w0", "session_id": "s", "operation": "sign",
             "material_type": "nonce", "algorithm_profile": "ecdsa-p256",
             "generator_provider": "u", "lifecycle_state": "active", "event_id": f"e{i}",
             "key_id_hash": kid, "value_fingerprint": fingerprint(f"{signer}-{i}".encode()),
             "value_bits": 256 - lz} for i, lz in enumerate(lzbs)]


def _lzb(name):
    return [int(ln.split(",")[1]) for ln in (MINERVA / name).read_text().splitlines() if "," in ln]


def test_real_minerva_nonces_are_not_flagged_as_value_biased() -> None:
    for name in ("time_athena.csv", "time_gcrypt.csv"):
        lzbs = _lzb(name)
        assert len(lzbs) == 50000
        hits = [h for h in detect(_events(lzbs, name)) if h.reason == "SIGNATURE_NONCE_BIASED"]
        assert hits == []  # nonce values are uniform; the leak is timing, which is out of scope


def test_a_truly_truncated_rng_is_flagged() -> None:
    import random

    rng = random.Random(7)
    lzbs = [6 if rng.random() < 0.5 else 7 for _ in range(50000)]  # nonces ~2^250: real value bias
    hits = [h for h in detect(_events(lzbs, "broken")) if h.reason == "SIGNATURE_NONCE_BIASED"]
    assert len(hits) == 1 and hits[0].context["bias_zscore"] > 50
