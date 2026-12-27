"""Adapter: scan a set of real ECDSA/DSA signatures for nonce reuse with the existing KN007 detector.

A signature exposes (z, s, r). The nonce k is secret, but r = (k·G).x is a public, deterministic
function of k, so two signatures share r exactly when they shared the nonce. Fingerprinting r
therefore stands in for the nonce fingerprint a production probe would emit, and `detect` finds the
reuse. This is DETECTION ONLY — it flags that a nonce repeated; it does not recover any key, and must
not be pointed at third-party keys for recovery.

Nonce *bias* (the HNP precondition) is deliberately NOT derived here: r is uniform and full-width
regardless of how short the nonce was, so bias is simply not observable from public (z, s, r). It
needs telemetry that logs the nonce's true bit length. We pass value_bits as the full group width so
the bias rule correctly stays silent on public signatures.
"""

from __future__ import annotations

from collections.abc import Iterable

from .generator import fingerprint, key_id

# bit width of the group order per curve, used only to mark r as full-width (never as a bias signal)
GROUP_BITS = {"secp256k1": 256, "ecdsa-secp256k1": 256, "p256": 256, "ecdsa-p256": 256,
              "p384": 384, "p521": 521, "dsa": 256}


def signatures_to_events(rows: Iterable[tuple[int, int, int]], signer: str,
                         profile: str = "ecdsa-secp256k1") -> list[dict]:
    """Turn (z, s, r) signature tuples from one signer into signing-telemetry events the KN007
    detector consumes. `signer` is any stable label for the key; it is hashed, not stored raw."""
    kid = key_id(signer)
    width = GROUP_BITS.get(profile.lower(), 256)
    events = []
    for i, (_z, _s, r) in enumerate(rows):
        events.append({
            "timestamp": "1970-01-01T00:00:00Z", "component_id": "sig-adapter",
            "device_id": "dev0", "boot_id": "dev0-b0", "worker_id": "w0", "session_id": "s",
            "operation": "sign", "material_type": "nonce", "algorithm_profile": profile,
            "generator_provider": "unknown", "lifecycle_state": "active",
            "event_id": f"sig{i}", "key_id_hash": kid,
            "value_fingerprint": fingerprint(int(r).to_bytes((width + 7) // 8, "big")),
            "value_bits": width,  # r is full-width; nonce length is unknowable from public (z,s,r)
        })
    return events
