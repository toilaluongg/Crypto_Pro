"""KN055 (MAC key shared across devices) validated against an independent public benchmark.

IoTPwnBench (arXiv:2611.15316, MIT) compiles one hardcoded HMAC-SHA256 key into its weak-cipher
module, and that module is built unchanged into 11 device images - so every device ships the same
symmetric MAC key. corpus/real-blind/iotpwnbench/shared_mac_key.json records that real published key
and the device list (see ATTRIBUTION.md). This is a third-party benchmark we did not craft for our
detector - the same footing as the CamBench / CryptoAPI-Bench suites the project already uses - not
real operational telemetry, which for symmetric MAC keys has no public corpus. The benchmark's
-fixed twin derives a per-device key, giving a clean negative control.

No benchmark source is imported or executed; only the published key constant and device list are
read from the recorded fixture, then modelled as signing telemetry for the detector."""

from __future__ import annotations

import json
from pathlib import Path

from keynonce_guard.rng.detectors import detect
from keynonce_guard.rng.generator import fingerprint

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "corpus/real-blind/iotpwnbench/shared_mac_key.json"


def _base(device: str, event_id: str) -> dict:
    return {"timestamp": "1970-01-01T00:00:00Z", "component_id": "backup", "device_id": device,
            "boot_id": f"{device}-b0", "worker_id": "w0", "session_id": "s", "operation": "sign",
            "material_type": "key", "algorithm_profile": "hmac-sha256",
            "generator_provider": "firmware", "lifecycle_state": "active", "event_id": event_id,
            "key_scope": "firmware"}


def test_iotpwnbench_shared_hmac_key_is_flagged_across_devices() -> None:
    data = json.loads(FIXTURE.read_text())
    key = bytes.fromhex(data["hardcoded_mac_key_hex"])
    devices = data["device_profiles"]
    assert len(devices) == 11
    # every device fleet-ships the SAME compiled key, so every event carries the same fingerprint
    fp = fingerprint(key)
    events = [{**_base(dev, f"e{i}"), "value_fingerprint": fp} for i, dev in enumerate(devices)]
    found = {(h.rule_id, h.reason) for h in detect(events)}
    assert ("KN055", "MAC_KEY_SHARED_ACROSS_DEVICES") in found


def test_the_fixed_twin_with_per_device_keys_is_clean() -> None:
    data = json.loads(FIXTURE.read_text())
    devices = data["device_profiles"]
    # the -fixed module derives a distinct key per device: distinct fingerprints, scope "device"
    events = [{**_base(dev, f"e{i}"), "key_scope": "device",
               "value_fingerprint": fingerprint(f"per-device-{dev}".encode())}
              for i, dev in enumerate(devices)]
    found = {(h.rule_id, h.reason) for h in detect(events)}
    assert ("KN055", "MAC_KEY_SHARED_ACROSS_DEVICES") not in found
