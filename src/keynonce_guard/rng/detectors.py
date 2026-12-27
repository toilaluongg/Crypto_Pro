"""Deterministic state detectors for key/nonce/token generation events (D1 schema).

Input is secret-free metadata: HMAC fingerprints, key IDs, device/boot/worker IDs, declared
provider and lifecycle. Each detector is an invariant from the standards anchors of the topic:
- nonce/IV unique per key (SP 800-38D §8): KN004 within one session; KN026 across a restart, a
  fork/worker or a device (state reset or cloned state);
- generated material must not repeat across boots or devices (SP 800-90A/C seeding): KN027;
- output length at least the profile minimum: KN028;
- originator use only inside the cryptoperiod (SP 800-57 Pt1 §5.3): KN029 (decrypt after expiry is
  recipient use and is allowed);
- approved RBG provenance (SP 800-90A/C): KN030 for a declared non-cryptographic generator or a
  time seed;
- a device-scoped key loaded with the same value on several devices is a key built into the image
  (CWE-321): KN001.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .hnp import nonce_bias_zscore

# Minimum output length in bits per material/profile (topic §13.2 truncated_output).
MIN_BITS = {
    ("nonce", "AES-256-GCM"): 96, ("nonce", "AES-128-GCM"): 96,
    ("nonce", "ChaCha20-Poly1305"): 96, ("nonce", "XChaCha20-Poly1305"): 192,
    ("key", "AES-256-GCM"): 256, ("key", "AES-128-GCM"): 128,
    ("token", None): 128, ("salt", None): 128, ("iv", None): 128,
}
NON_CRYPTO_PROVIDERS = {"python-random", "lcg-glibc-rand", "java.util.random", "math.random",
                        "mt19937", "rand", "lcg"}
NONCE_MATERIAL = {"nonce", "iv"}
GENERATED_MATERIAL = {"key", "token", "salt"}
# schemes whose per-signature ephemeral must never repeat under one key (a repeat reveals the key)
SIGNATURE_PROFILES = ("ecdsa", "dsa", "elgamal", "schnorr", "gost")
# symmetric authenticators: one shared key gives no proof of which party sent a message
MAC_PROFILES = ("hmac", "cmac", "gmac", "poly1305", "kmac", "siphash", "mac")
# bit length of the group order per signature profile: a nonce shorter than this is biased, which
# is the Hidden Number Problem precondition (recovering the key then needs a lattice, not done here)
ORDER_BITS = {"p192": 192, "secp192": 192, "p224": 224, "secp224": 224, "p256": 256,
              "secp256": 256, "prime256": 256, "ed25519": 253, "p384": 384, "secp384": 384,
              "p521": 521, "secp521": 521}


def _order_bits(profile: str) -> int | None:
    low = profile.lower()
    for name, bits in ORDER_BITS.items():
        if name in low:
            return bits
    return None


@dataclass
class Detection:
    rule_id: str
    reason: str
    event_ids: list[str]
    context: dict[str, Any] = field(default_factory=dict)


def _min_bits(event: dict[str, Any]) -> int | None:
    material, profile = event.get("material_type"), event.get("algorithm_profile")
    return MIN_BITS.get((material, profile), MIN_BITS.get((material, None)))


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _several_per_device(group: list[dict[str, Any]], name: str) -> bool:
    seen: dict[str, set[str]] = defaultdict(set)
    for event in group:
        seen[event["device_id"]].add(event[name])
    return any(len(values) > 1 for values in seen.values())


def _repeat_reasons(group: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Every way in which one nonce came back under one key."""
    out = []
    if len({e["device_id"] for e in group}) > 1:
        out.append(("KN026", "NONCE_REUSED_ACROSS_DEVICES"))
    if _several_per_device(group, "boot_id"):
        out.append(("KN026", "NONCE_REUSED_AFTER_RESTART"))
    workers: dict[tuple[str, str], set[str]] = defaultdict(set)
    sessions = set()
    for event in group:
        workers[(event["device_id"], event["boot_id"])].add(event["worker_id"])
        sessions.add((event["device_id"], event["boot_id"], event["worker_id"]))
    if any(len(w) > 1 for w in workers.values()):
        out.append(("KN026", "NONCE_REUSED_ACROSS_WORKERS"))
    if len(sessions) < len(group):
        out.append(("KN004", "KEY_NONCE_PAIR_REPEATED"))
    return out


def _ids(groups: list[list[dict[str, Any]]]) -> list[str]:
    return [e["event_id"] for g in groups for e in g[:2]][:6]


def detect(events: list[dict[str, Any]]) -> list[Detection]:
    found: list[Detection] = []
    nonce_seen: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    generated: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    device_keys: dict[str, list[dict[str, Any]]] = defaultdict(list)
    signing: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    bias_samples: dict[str, list[int]] = defaultdict(list)
    mac_keys: dict[str, list[dict[str, Any]]] = defaultdict(list)
    short: list[dict[str, Any]] = []
    weak: dict[str, list[dict[str, Any]]] = defaultdict(list)
    expired: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        material = event.get("material_type")
        fp = event["value_fingerprint"]
        if material in NONCE_MATERIAL and event.get("key_id_hash") and event.get(
                "operation", "encrypt") == "encrypt":
            nonce_seen[(event["key_id_hash"], fp)].append(event)
        profile = str(event.get("algorithm_profile", "")).lower()
        if (material in NONCE_MATERIAL and event.get("key_id_hash")
                and event.get("operation") == "sign"
                and any(name in profile for name in SIGNATURE_PROFILES)):
            signing[(event["key_id_hash"], fp)].append(event)
            bias_bits = _order_bits(profile)
            value_bits = event.get("value_bits")
            if bias_bits is not None and isinstance(value_bits, int):
                bias_samples[event["key_id_hash"]].append(bias_bits - value_bits)
        if (material == "key" and any(name in profile for name in MAC_PROFILES)
                and event.get("operation") in ("key_load", "sign", "encrypt")):
            mac_keys[fp].append(event)
        if material in GENERATED_MATERIAL and event.get("operation") in {"key_generate",
                                                                         "token_issue"}:
            generated[(material, fp)].append(event)
        if material == "key" and event.get("operation") == "key_load" and event.get(
                "key_scope") == "device":
            device_keys[fp].append(event)
        minimum = _min_bits(event)
        if minimum is not None and event.get("value_bits", minimum) < minimum:
            short.append(event)
        provider = str(event.get("generator_provider", "")).lower()
        if provider in NON_CRYPTO_PROVIDERS:
            weak[f"provider:{provider}"].append(event)
        if event.get("seed_source") == "time":
            weak["seed:time"].append(event)
        if event.get("operation", "encrypt") == "encrypt" and event.get("key_id_hash"):
            if event.get("lifecycle_state") in {"revoked", "destroyed", "compromised"}:
                expired[(event["key_id_hash"], "KEY_USED_AFTER_REVOCATION")].append(event)
            elif event.get("expires_at") and _ts(event["timestamp"]) > _ts(event["expires_at"]):
                expired[(event["key_id_hash"], "KEY_USED_AFTER_EXPIRY")].append(event)

    # One detection per (rule, reason, key or material), counting the distinct repeated values.
    repeats: dict[tuple[str, str, str], list[list[dict[str, Any]]]] = defaultdict(list)
    for (key, _fp), group in nonce_seen.items():
        if len(group) > 1:
            for rule, reason in _repeat_reasons(group):
                repeats[(rule, reason, key)].append(group)
    for (rule, reason, key), groups in repeats.items():
        found.append(Detection(rule, reason, _ids(groups), {
            "key_id_hash": key, "repeated_values": len(groups),
            "events": sum(len(g) for g in groups)}))

    material_repeats: dict[tuple[str, str], list[list[dict[str, Any]]]] = defaultdict(list)
    for (material, _fp), group in generated.items():
        if len({e["device_id"] for e in group}) > 1:
            material_repeats[(material, "VALUE_REPEATED_ACROSS_DEVICES")].append(group)
        if _several_per_device(group, "boot_id"):
            material_repeats[(material, "BOOT_SEQUENCE_REPEATED")].append(group)
    for (material, reason), groups in material_repeats.items():
        found.append(Detection("KN027", reason, _ids(groups), {
            "material_type": material, "repeated_values": len(groups),
            "devices": len({e["device_id"] for g in groups for e in g}),
            "boots": len({e["boot_id"] for g in groups for e in g})}))

    for group in device_keys.values():
        devices = sorted({e["device_id"] for e in group})
        if len(devices) > 1:
            found.append(Detection("KN001", "KEY_IDENTICAL_ACROSS_DEVICES",
                                   [e["event_id"] for e in group[:5]],
                                   {"devices": len(devices), "key_scope": "device"}))

    for (key, _fp), group in signing.items():
        if len(group) > 1:  # one ephemeral seen twice under one signing key
            found.append(Detection("KN007", "SIGNATURE_NONCE_REUSED",
                                   [e["event_id"] for e in group[:5]],
                                   {"key_id_hash": key, "signatures": len(group),
                                    "algorithm_profile": group[0].get("algorithm_profile")}))
    # Nonce bias (Hidden Number Problem precondition, week 7). Bias is invisible per signature, so we
    # test the MEAN leading-zero-bit count against the uniform expectation of 1.0: a few grossly short
    # nonces or a large set that is subtly short both drive the z-score up. A fixed "N short nonces"
    # count would false-alarm on big healthy sets, where ~n/256 nonces are short by chance (the real
    # Minerva datasets, whose leak is timing not nonce value, sit right at the uniform mean).
    for key, samples in bias_samples.items():
        z = nonce_bias_zscore([256 - s for s in samples], 256)
        if z is not None and z > 8.0:
            ids = [e["event_id"] for (k, _fp), grp in signing.items() if k == key for e in grp][:5]
            found.append(Detection("KN007", "SIGNATURE_NONCE_BIASED", ids,
                                   {"key_id_hash": key, "bias_zscore": round(z, 1),
                                    "signatures": len(samples)}))

    for group in mac_keys.values():
        devices = sorted({e["device_id"] for e in group})
        if len(devices) > 2 and str(group[0].get("key_scope")) != "device":
            found.append(Detection("KN055", "MAC_KEY_SHARED_ACROSS_DEVICES",
                                   [e["event_id"] for e in group[:5]],
                                   {"devices": len(devices),
                                    "algorithm_profile": group[0].get("algorithm_profile")}))

    by_profile: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in short:
        by_profile[(event.get("material_type", ""), event.get("algorithm_profile", ""))].append(
            event)
    for (material, profile), group in by_profile.items():
        found.append(Detection("KN028", "OUTPUT_TRUNCATED", [e["event_id"] for e in group[:5]],
                               {"material_type": material, "algorithm_profile": profile,
                                "value_bits": min(e["value_bits"] for e in group),
                                "minimum_bits": _min_bits(group[0]), "events": len(group)}))

    for (key, reason), group in expired.items():
        found.append(Detection("KN029", reason, [e["event_id"] for e in group[:5]],
                               {"key_id_hash": key, "events": len(group)}))

    for marker, group in weak.items():
        reason = "TIME_SEEDED_GENERATOR" if marker == "seed:time" else "NON_CSPRNG_PROVIDER"
        found.append(Detection("KN030", reason, [e["event_id"] for e in group[:5]],
                               {"declared": marker.split(":", 1)[1], "events": len(group)}))
    return found
