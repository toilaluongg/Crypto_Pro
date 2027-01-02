"""Window features for the E1 ML arms, computed online (state carried across windows).

Two feature sets, so the experiment can separate what an invariant buys from what statistics buy:
- INVARIANT: rates of the same state facts the rules use (repeat inside a session / after a restart
  / across workers / across devices, short output, declared provider, use after expiry).
- STATISTICAL: only output statistics (lab raw bytes: MCV min-entropy, longest run, byte chi-square;
  plus value length). No identity/state information.
"""

from __future__ import annotations

import itertools
import math
from collections import Counter
from datetime import datetime
from typing import Any

from .detectors import GENERATED_MATERIAL, NON_CRYPTO_PROVIDERS, NONCE_MATERIAL, _min_bits
from .health import most_common_value_entropy

INVARIANT = ("repeat_same_session", "repeat_after_restart", "repeat_across_workers",
             "repeat_across_devices", "generated_repeat", "device_key_shared", "short_output",
             "non_csprng_provider", "time_seeded", "use_after_expiry")
STATISTICAL = ("mcv_entropy", "longest_run", "chi_square", "mean_bits")


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def window_features(events: list[dict[str, Any]], raw_by_event: list[bytes],
                    window: int = 200) -> list[dict[str, float]]:
    nonce_first: dict[tuple[str, str], dict[str, Any]] = {}
    generated_first: dict[str, dict[str, Any]] = {}
    key_devices: dict[str, set[str]] = {}
    rows = []
    for start in range(0, len(events), window):
        chunk = events[start:start + window]
        raw = b"".join(raw_by_event[start:start + window])
        counts = Counter()
        for e in chunk:
            material, fp = e.get("material_type"), e["value_fingerprint"]
            if material in NONCE_MATERIAL and e.get("key_id_hash") and e.get(
                    "operation", "encrypt") == "encrypt":
                first = nonce_first.setdefault((e["key_id_hash"], fp), e)
                if first is not e:
                    if first["device_id"] != e["device_id"]:
                        counts["repeat_across_devices"] += 1
                    elif first["boot_id"] != e["boot_id"]:
                        counts["repeat_after_restart"] += 1
                    elif first["worker_id"] != e["worker_id"]:
                        counts["repeat_across_workers"] += 1
                    else:
                        counts["repeat_same_session"] += 1
            if material in GENERATED_MATERIAL and e.get("operation") in {"key_generate",
                                                                         "token_issue"}:
                first = generated_first.setdefault(fp, e)
                if first is not e and (first["device_id"], first["boot_id"]) != (
                        e["device_id"], e["boot_id"]):
                    counts["generated_repeat"] += 1
            if e.get("operation") == "key_load" and e.get("key_scope") == "device":
                devices = key_devices.setdefault(fp, set())
                devices.add(e["device_id"])
                if len(devices) > 1:
                    counts["device_key_shared"] += 1
            minimum = _min_bits(e)
            if minimum is not None and e.get("value_bits", minimum) < minimum:
                counts["short_output"] += 1
            if str(e.get("generator_provider", "")).lower() in NON_CRYPTO_PROVIDERS:
                counts["non_csprng_provider"] += 1
            if e.get("seed_source") == "time":
                counts["time_seeded"] += 1
            if e.get("operation", "encrypt") == "encrypt" and (
                    e.get("lifecycle_state") in {"revoked", "destroyed", "compromised"}
                    or (e.get("expires_at") and _ts(e["timestamp"]) > _ts(e["expires_at"]))):
                counts["use_after_expiry"] += 1
        n = len(chunk)
        row = {name: counts[name] / n for name in INVARIANT}
        byte_counts = Counter(raw)
        expected = len(raw) / 256 if raw else 1
        run = longest = 1
        for prev, cur in itertools.pairwise(raw):
            run = run + 1 if cur == prev else 1
            longest = max(longest, run)
        row.update({
            "mcv_entropy": most_common_value_entropy(raw) or 0.0,
            "longest_run": float(longest),
            "chi_square": sum((byte_counts.get(b, 0) - expected) ** 2 / expected
                              for b in range(256)) / max(len(raw), 1),
            "mean_bits": sum(e.get("value_bits", 0) for e in chunk) / n,
        })
        row["_events"] = float(n)
        rows.append(row)
        if not math.isfinite(row["chi_square"]):
            row["chi_square"] = 0.0
    return rows
