"""D1 lab corpus: key/nonce/token generation events with ground truth (Topic 03 §13).

Every scenario simulates devices, boots and workers of one component and emits secret-free events
(values are HMAC fingerprints under a lab monitoring key). Nine failure classes of §13.2 plus `good`,
and benign controls that look like the failures (restart with a persisted counter, fork with
reseed, decrypt with an expired key, a service key shared by replicas, ...).

Reproducibility: values come from a seeded HMAC-SHA256 counter generator so the corpus regenerates
byte-for-byte and its digests can be pinned. That generator stands in for the *simulated* system's
provider; it is not a recommendation (real keys come from the OS CSPRNG / an approved DRBG). Raw
values exist only in memory (`Scenario.raw`) for the lab-only health tests and are never written to
the event files.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

LAB_MONITORING_KEY = b"keynonce-guard-d1-lab-monitoring-key"  # lab constant, not a secret
EPOCH = datetime(2026, 9, 1, tzinfo=UTC)
FAMILIES = ("good", "weak_prng", "timestamp_seed", "low_entropy_boot", "nonce_reuse",
            "counter_reset", "fork_clone", "truncated_output", "hardcoded_key", "expired_key_use")
EXPECTED = {
    "good": [], "weak_prng": ["KN030"], "timestamp_seed": ["KN027", "KN030"],
    "low_entropy_boot": ["KN027"], "nonce_reuse": ["KN004"], "counter_reset": ["KN026"],
    "fork_clone": ["KN026"], "truncated_output": ["KN028"], "hardcoded_key": ["KN001"],
    "expired_key_use": ["KN029"],
    "sig_nonce_reuse": ["KN007"], "sig_nonce_biased": ["KN007"], "shared_mac": ["KN055"],
}


class LabStream:
    """Deterministic byte stream: HMAC-SHA256(seed, counter). Same seed -> same stream."""

    def __init__(self, seed: str) -> None:
        self.seed, self.counter, self.buffer = seed.encode(), 0, b""

    def take(self, n: int) -> bytes:
        while len(self.buffer) < n:
            self.buffer += hmac.new(self.seed, self.counter.to_bytes(8, "big"),
                                    hashlib.sha256).digest()
            self.counter += 1
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out

    def below(self, n: int) -> int:
        return int.from_bytes(self.take(4), "big") % n


def fingerprint(value: bytes) -> str:
    return "hmac-sha256:" + hmac.new(LAB_MONITORING_KEY, value, hashlib.sha256).hexdigest()


def key_id(name: str) -> str:
    return "kid-" + hashlib.sha256(name.encode()).hexdigest()[:16]


@dataclass
class Scenario:
    scenario_id: str
    family: str
    variant: str
    split: str
    expected_rules: list[str]
    control: bool
    events: list[dict[str, Any]] = field(default_factory=list)
    raw_values: list[bytes] = field(default_factory=list)  # lab-only, never serialised

    @property
    def raw(self) -> bytes:
        return b"".join(self.raw_values)

    def to_jsonl(self) -> bytes:
        return "".join(json.dumps(e, sort_keys=True) + "\n" for e in self.events).encode()


class _Builder:
    def __init__(self, scenario: Scenario, component: str) -> None:
        self.s, self.component, self.n = scenario, component, 0

    def emit(self, *, t: float, device: str, boot: int, worker: str, material: str, profile: str,
             value: bytes, provider: str, operation: str = "encrypt", key: str | None = None,
             counter: int | None = None, lifecycle: str = "active",
             expires_at: datetime | None = None, extra: dict[str, Any] | None = None) -> None:
        self.n += 1
        self.s.raw_values.append(value)
        event: dict[str, Any] = {
            "event_id": f"{self.s.scenario_id}-{self.n:05d}",
            "timestamp": (EPOCH + timedelta(seconds=t)).isoformat().replace("+00:00", "Z"),
            "component_id": self.component, "device_id": device,
            "boot_id": f"{device}-b{boot}", "worker_id": worker,
            "session_id": f"{device}-b{boot}-{worker}", "operation": operation,
            "material_type": material, "algorithm_profile": profile,
            "value_fingerprint": fingerprint(value), "value_bits": len(value) * 8,
            "generator_provider": provider, "lifecycle_state": lifecycle,
            "scenario_id": self.s.scenario_id,
        }
        if key is not None:
            event["key_id_hash"] = key_id(key)
        if counter is not None:
            event["counter"] = counter
        if expires_at is not None:
            event["expires_at"] = expires_at.isoformat().replace("+00:00", "Z")
        if extra:
            event.update(extra)
        self.s.events.append(event)


def _random_nonces(b: _Builder, rng: LabStream, *, devices: int, boots: int, workers: int,
                   per_session: int, provider: str = "os-csprng", key_per: str = "device",
                   reuse_every: int = 0, start: float = 0.0) -> float:
    t = start
    for d in range(devices):
        for boot in range(boots):
            for w in range(workers):
                previous = None
                for i in range(per_session):
                    t += 1.0
                    key = f"{b.s.scenario_id}-{key_per == 'device' and d or 'svc'}"
                    nonce = (previous if reuse_every and previous is not None
                             and i % reuse_every == 0 else rng.take(12))
                    previous = nonce
                    b.emit(t=t, device=f"dev{d}", boot=boot, worker=f"w{w}", material="nonce",
                           profile="AES-256-GCM", value=nonce, provider=provider, key=key)
    return t


def _counter_nonces(b: _Builder, *, devices: int, boots: int, workers: int, per_session: int,
                    persist: bool, rotate_key_each_boot: bool, worker_keys: bool) -> None:
    t = 0.0
    for d in range(devices):
        stored = 0
        for boot in range(boots):
            counters = {w: (stored if persist else 0) for w in range(workers)}
            for i in range(per_session):
                for w in range(workers):
                    t += 1.0
                    key = f"{b.s.scenario_id}-{d}"
                    if rotate_key_each_boot:
                        key += f"-boot{boot}"
                    if worker_keys:
                        key += f"-w{w}"
                    c = counters[w]
                    counters[w] = c + 1
                    value = (d.to_bytes(4, "big") + c.to_bytes(8, "big"))
                    b.emit(t=t, device=f"dev{d}", boot=boot, worker=f"w{w}", material="nonce",
                           profile="AES-256-GCM", value=value, provider="counter", key=key,
                           counter=c)
            stored = max(counters.values()) if persist else 0


def _tokens(b: _Builder, streams: dict[tuple[int, int], LabStream], *, devices: int, boots: int,
            per_boot: int, size: int, provider: str, extra: dict[str, Any] | None = None,
            material: str = "token", profile: str = "session-token-128") -> None:
    t = 0.0
    for d in range(devices):
        for boot in range(boots):
            stream = streams[(d, boot)]
            for _ in range(per_boot):
                t += 1.0
                b.emit(t=t, device=f"dev{d}", boot=boot, worker="w0", material=material,
                       profile=profile, value=stream.take(size), provider=provider,
                       operation="token_issue", extra=extra)


def build(family: str, variant: str, split: str, index: int, *, scale: int = 1) -> Scenario:
    """One scenario. `variant` selects a failure or its look-alike benign control."""
    sid = f"D1-{family}-{variant}-{index:02d}"
    control = family == "good"
    s = Scenario(sid, family, variant, split, list(EXPECTED[family]), control)
    b = _Builder(s, component=f"svc-{family.replace('_', '-')}")
    rng = LabStream(sid)
    n = 25 * scale
    if family == "good" and variant == "random_nonce":
        _random_nonces(b, rng, devices=3, boots=3, workers=2, per_session=n)
    elif family == "good" and variant == "counter_persisted":     # control for counter_reset
        _counter_nonces(b, devices=2, boots=4, workers=1, per_session=2 * n, persist=True,
                        rotate_key_each_boot=False, worker_keys=False)
    elif family == "good" and variant == "counter_key_rotated":   # control for counter_reset
        _counter_nonces(b, devices=2, boots=4, workers=1, per_session=2 * n, persist=False,
                        rotate_key_each_boot=True, worker_keys=False)
    elif family == "good" and variant == "fork_reseeded":         # control for fork_clone
        _random_nonces(b, rng, devices=2, boots=2, workers=3, per_session=n)
    elif family == "good" and variant == "worker_keys":           # control for fork_clone
        _counter_nonces(b, devices=1, boots=2, workers=3, per_session=2 * n, persist=True,
                        rotate_key_each_boot=False, worker_keys=True)
    elif family == "good" and variant == "token_128":             # control for truncated
        streams = {(d, k): LabStream(f"{sid}-{d}-{k}") for d in range(3) for k in range(3)}
        _tokens(b, streams, devices=3, boots=3, per_boot=n, size=16, provider="os-csprng")
    elif family == "good" and variant == "service_key_shared":    # control for hardcoded_key
        key = rng.take(32)
        for d in range(4):
            b.emit(t=float(d), device=f"dev{d}", boot=0, worker="w0", material="key",
                   profile="AES-256-GCM", value=key, provider="kms", operation="key_load",
                   extra={"key_scope": "service"})
        _random_nonces(b, rng, devices=4, boots=1, workers=1, per_session=2 * n,
                       key_per="service", start=10.0)
    elif family == "good" and variant == "expired_decrypt_only":  # control for expired_key_use
        expiry = EPOCH + timedelta(seconds=40)
        for i in range(4 * n):
            old = i % 2 == 0
            b.emit(t=float(i), device="dev0", boot=0, worker="w0", material="nonce",
                   profile="AES-256-GCM", value=rng.take(12), provider="os-csprng",
                   key=f"{sid}-{'old' if old else 'new'}",
                   operation="decrypt" if old else "encrypt",
                   expires_at=expiry if old else expiry + timedelta(days=90))
    elif family == "weak_prng":
        provider = {"mt": "python-random", "lcg": "lcg-glibc-rand"}[variant]
        streams = {(d, k): LabStream(f"{sid}-{d}-{k}") for d in range(3) for k in range(3)}
        _tokens(b, streams, devices=3, boots=3, per_boot=n, size=16, provider=provider)
    elif family == "timestamp_seed":
        # devices booting in the same second get the same seed, hence the same token stream
        boot_second = {"same_second": [0, 0, 5, 9], "racks": [3, 3, 3, 7]}[variant]
        streams = {(d, k): LabStream(f"{variant}-t{boot_second[d] + 100 * k}")
                   for d in range(4) for k in range(2)}
        _tokens(b, streams, devices=4, boots=2, per_boot=n, size=16, provider="python-random",
                extra={"seed_source": "time"})
    elif family == "low_entropy_boot":
        pool = {"pool4": 4, "pool2": 2}[variant]
        streams = {(d, k): LabStream(f"{sid}-pool{(d * 7 + k * 3) % pool}")
                   for d in range(2) for k in range(5)}
        t = 0.0
        for d in range(2):
            for boot in range(5):
                stream = streams[(d, boot)]
                t += 1.0
                b.emit(t=t, device=f"dev{d}", boot=boot, worker="w0", material="key",
                       profile="AES-256-GCM", value=stream.take(32), provider="vendor-drbg",
                       operation="key_generate")
                for _ in range(n // 2):
                    t += 1.0
                    b.emit(t=t, device=f"dev{d}", boot=boot, worker="w0", material="token",
                           profile="session-token-128", value=stream.take(16),
                           provider="vendor-drbg", operation="token_issue")
    elif family == "nonce_reuse":
        every = {"every7": 7, "every13": 13}[variant]
        _random_nonces(b, rng, devices=2, boots=2, workers=2, per_session=n, reuse_every=every)
    elif family == "counter_reset":
        _counter_nonces(b, devices=2, boots=4, workers=1, per_session=2 * n, persist=False,
                        rotate_key_each_boot=False, worker_keys=False)
    elif family == "fork_clone":
        # workers forked from one parent state without reseed: identical nonce streams
        t = 0.0
        for d in range({"two_workers": 1, "three_workers": 2}[variant]):
            for boot in range(2):
                for w in range({"two_workers": 2, "three_workers": 3}[variant]):
                    stream = LabStream(f"{sid}-{d}-{boot}-parent")
                    for _ in range(n):
                        t += 1.0
                        b.emit(t=t, device=f"dev{d}", boot=boot, worker=f"w{w}",
                               material="nonce", profile="AES-256-GCM", value=stream.take(12),
                               provider="os-csprng", key=f"{sid}-{d}")
    elif family == "truncated_output":
        size = {"bits32": 4, "bits64": 8}[variant]
        streams = {(d, k): LabStream(f"{sid}-{d}-{k}") for d in range(3) for k in range(3)}
        _tokens(b, streams, devices=3, boots=3, per_boot=n, size=size, provider="os-csprng")
    elif family == "hardcoded_key":
        key = LabStream(f"{variant}-firmware").take(32)
        devices = {"firmware": 4, "image": 6}[variant]
        for d in range(devices):
            b.emit(t=float(d), device=f"dev{d}", boot=0, worker="w0", material="key",
                   profile="AES-256-GCM", value=key, provider="embedded", operation="key_load",
                   extra={"key_scope": "device"})
        _random_nonces(b, rng, devices=devices, boots=1, workers=1, per_session=n,
                       key_per="service", start=10.0)
    elif family == "expired_key_use":
        expiry = EPOCH + timedelta(seconds={"after_expiry": 30, "revoked": 10_000}[variant])
        for i in range(4 * n):
            revoked = variant == "revoked" and i > 2 * n
            b.emit(t=float(i), device="dev0", boot=0, worker="w0", material="nonce",
                   profile="AES-256-GCM", value=rng.take(12), provider="os-csprng",
                   key=f"{sid}-k", expires_at=expiry,
                   lifecycle="revoked" if revoked else "active")
    elif family == "good" and variant == "distinct_sig_nonces":   # control for sig_nonce_reuse
        _signatures(b, rng, profile="ecdsa-p256", key=f"{sid}-k", count=6 * n)
    elif family == "good" and variant == "full_length_nonce":     # control for sig_nonce_biased
        _signatures(b, rng, profile="ecdsa-p256", key=f"{sid}-k", count=6 * n, nonce_bytes=32)
    elif family == "good" and variant == "per_device_mac":        # control for shared_mac
        _mac_keys(b, rng, devices=4, scope="device", per_device=True)
    elif family == "sig_nonce_reuse":
        profile = {"ecdsa": "ecdsa-p256", "elgamal": "elgamal"}[variant]
        _signatures(b, rng, profile=profile, key=f"{sid}-k", count=4 * n, reuse=True)
    elif family == "sig_nonce_biased":
        nbytes = {"p256_240": 30, "p256_232": 29}[variant]
        _signatures(b, rng, profile="ecdsa-p256", key=f"{sid}-k", count=4 * n, nonce_bytes=nbytes)
    elif family == "shared_mac":
        devices = {"three": 3, "five": 5}[variant]
        _mac_keys(b, rng, devices=devices, scope="service", per_device=False)
    else:
        raise ValueError(f"unknown scenario {family}/{variant}")
    return s


# (family, variant, split): two development variants and one held-out variant per family, so the
# held-out scenarios differ in parameters (device/worker counts, rates, sizes), not only in seed.
PLAN: tuple[tuple[str, str, str], ...] = (
    ("good", "random_nonce", "development"), ("good", "counter_persisted", "development"),
    ("good", "fork_reseeded", "development"), ("good", "token_128", "development"),
    ("good", "service_key_shared", "heldout"), ("good", "counter_key_rotated", "heldout"),
    ("good", "worker_keys", "heldout"), ("good", "expired_decrypt_only", "heldout"),
    ("weak_prng", "mt", "development"), ("weak_prng", "lcg", "heldout"),
    ("timestamp_seed", "same_second", "development"), ("timestamp_seed", "racks", "heldout"),
    ("low_entropy_boot", "pool4", "development"), ("low_entropy_boot", "pool2", "heldout"),
    ("nonce_reuse", "every7", "development"), ("nonce_reuse", "every13", "heldout"),
    ("counter_reset", "default", "development"), ("counter_reset", "default", "heldout"),
    ("fork_clone", "two_workers", "development"), ("fork_clone", "three_workers", "heldout"),
    ("truncated_output", "bits32", "development"), ("truncated_output", "bits64", "heldout"),
    ("hardcoded_key", "firmware", "development"), ("hardcoded_key", "image", "heldout"),
    ("expired_key_use", "after_expiry", "development"), ("expired_key_use", "revoked", "heldout"),
    ("good", "distinct_sig_nonces", "development"), ("good", "full_length_nonce", "heldout"),
    ("good", "per_device_mac", "heldout"),
    ("sig_nonce_reuse", "ecdsa", "development"), ("sig_nonce_reuse", "elgamal", "heldout"),
    ("sig_nonce_biased", "p256_240", "development"), ("sig_nonce_biased", "p256_232", "heldout"),
    ("shared_mac", "three", "development"), ("shared_mac", "five", "heldout"),
)


def _signatures(b: _Builder, rng: LabStream, *, profile: str, key: str, count: int,
                nonce_bytes: int = 32, reuse: bool = False) -> None:
    """Signature events under one key. `reuse` repeats one ephemeral; otherwise each is fresh."""
    fixed = rng.take(nonce_bytes)
    for i in range(count):
        t = float(i + 1)
        value = fixed if reuse else rng.take(nonce_bytes)
        b.emit(t=t, device="dev0", boot=0, worker="w0", material="nonce", profile=profile,
               value=value, provider="os-csprng", operation="sign", key=key)


def _mac_keys(b: _Builder, rng: LabStream, *, devices: int, scope: str, per_device: bool) -> None:
    shared = rng.take(32)
    for d in range(devices):
        value = rng.take(32) if per_device else shared
        b.emit(t=float(d), device=f"dev{d}", boot=0, worker="w0", material="key",
               profile="HMAC-SHA256", value=value, provider="kms", operation="key_load",
               key=f"mac-{d if per_device else 'svc'}", extra={"key_scope": scope})


def generate(scale: int = 1) -> list[Scenario]:
    return [build(f, v, split, i, scale=scale) for i, (f, v, split) in enumerate(PLAN)]


def write_corpus(folder: Path, scale: int = 1) -> dict[str, Any]:
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    for scenario in generate(scale):
        data = scenario.to_jsonl()
        (folder / f"{scenario.scenario_id}.jsonl").write_bytes(data)
        rows.append({"scenario_id": scenario.scenario_id, "family": scenario.family,
                     "variant": scenario.variant, "split": scenario.split,
                     "control": scenario.control, "expected_rules": scenario.expected_rules,
                     "events": len(scenario.events),
                     "sha256": hashlib.sha256(data).hexdigest()})
    return {"schema_version": 1, "dataset": "D1 key/nonce/RNG lab corpus (Topic 03 §13)",
            "scale": scale, "generator": "keynonce_guard.rng.generator",
            "note": "lab-only; values are HMAC fingerprints under a published lab monitoring "
                    "key; no real key material. Regenerate with `keynonce-guard rng-corpus`.",
            "scenarios": rows}
