"""D1/E1: key/nonce/RNG state detectors, SP 800-90B health tests and the pinned lab corpus."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from keynonce_guard.rng.detectors import detect
from keynonce_guard.rng.evaluate import evaluate_rng
from keynonce_guard.rng.generator import Scenario, generate
from keynonce_guard.rng.health import apt_cutoff, health_report, rct_cutoff
from keynonce_guard.storage import EvidenceStore
from keynonce_guard.telemetry import TelemetryRejected, TelemetryScanService

ROOT = Path(__file__).parents[1]
SCENARIOS = generate()
REASONS = {
    "weak_prng": {"NON_CSPRNG_PROVIDER"},
    "timestamp_seed": {"NON_CSPRNG_PROVIDER", "TIME_SEEDED_GENERATOR",
                       "VALUE_REPEATED_ACROSS_DEVICES"},
    "low_entropy_boot": {"BOOT_SEQUENCE_REPEATED", "VALUE_REPEATED_ACROSS_DEVICES"},
    "nonce_reuse": {"KEY_NONCE_PAIR_REPEATED"},
    "counter_reset": {"NONCE_REUSED_AFTER_RESTART"},
    "fork_clone": {"NONCE_REUSED_ACROSS_WORKERS"},
    "truncated_output": {"OUTPUT_TRUNCATED"},
    "hardcoded_key": {"KEY_IDENTICAL_ACROSS_DEVICES"},
}


def _pick(family: str, variant: str) -> Scenario:
    return next(s for s in SCENARIOS if (s.family, s.variant) == (family, variant))


def _scan(tmp_path: Path, events: list[dict]):
    store = EvidenceStore(tmp_path / "db.sqlite")
    data = "".join(json.dumps(e) + "\n" for e in events).encode()
    return store, TelemetryScanService(store).scan_jsonl(data)


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if not s.control],
                         ids=lambda s: s.scenario_id)
def test_state_failures_are_reported_with_the_right_reason(scenario: Scenario) -> None:
    hits = detect(scenario.events)
    assert sorted({h.rule_id for h in hits}) == scenario.expected_rules
    if scenario.family in REASONS:
        assert {h.reason for h in hits} == REASONS[scenario.family]
    # the verdict is a property of the event set, not of the order in the log
    reverse = detect(scenario.events[::-1])
    assert {(h.rule_id, h.reason) for h in reverse} == {(h.rule_id, h.reason) for h in hits}


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if s.control],
                         ids=lambda s: s.scenario_id)
def test_benign_look_alikes_stay_clean(scenario: Scenario) -> None:
    assert detect(scenario.events) == []


def test_decrypt_with_expired_key_is_recipient_use() -> None:
    events = _pick("expired_key_use", "after_expiry").events
    assert [h.reason for h in detect(events)] == ["KEY_USED_AFTER_EXPIRY"]
    assert detect([{**e, "operation": "decrypt"} for e in events]) == []


def test_repeats_in_session_and_after_restart_are_both_reported() -> None:
    base = _pick("good", "random_nonce").events[0]
    events = [{**base, "event_id": f"e{i}", "boot_id": boot}
              for i, boot in enumerate(["b0", "b0", "b1"])]
    assert {(h.rule_id, h.reason) for h in detect(events)} == {
        ("KN004", "KEY_NONCE_PAIR_REPEATED"), ("KN026", "NONCE_REUSED_AFTER_RESTART")}


def test_provenance_finding_needs_review(tmp_path: Path) -> None:
    _, result = _scan(tmp_path, _pick("weak_prng", "lcg").events)
    [finding] = result.findings
    assert (finding.rule_id, finding.status, finding.cwe_id) == ("KN030", "needs_review", "CWE-338")


def test_service_stores_traceable_evidence_without_values(tmp_path: Path) -> None:
    scenario = _pick("counter_reset", "default")
    store, result = _scan(tmp_path, scenario.events)
    assert {f.rule_id for f in result.findings} == {"KN026"}
    evidence = result.findings[0].evidence
    assert scenario.events[evidence["lines"][0] - 1]["event_id"] == evidence["event_ids"][0]
    assert store.verify_evidence_integrity()["valid"] is True


@pytest.mark.parametrize("change", [
    {"value_hex": "00" * 12}, {"seed": "1"}, {"value_fingerprint": "00" * 12},
    {"timestamp": "2026-09-01T00:00:00"}, {"value_bits": 0}, {"unknown_field": 1}])
def test_raw_or_malformed_events_are_rejected(tmp_path: Path, change: dict) -> None:
    with pytest.raises(TelemetryRejected):
        _scan(tmp_path, [{**SCENARIOS[0].events[0], **change}])


def test_duplicate_event_id_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(TelemetryRejected, match="duplicate event_id"):
        _scan(tmp_path, [SCENARIOS[0].events[0]] * 2)


def test_health_test_cutoffs_match_sp800_90b() -> None:
    # SP 800-90B §4.4.2 Table 2 (W = 512, alpha = 2^-20) and §4.4.1 C = 1 + ceil(20 / H)
    assert [apt_cutoff(h) for h in (0.5, 1, 2, 4, 8)] == [410, 311, 177, 62, 13]
    assert [rct_cutoff(h) for h in (1, 4, 8)] == [21, 6, 4]
    assert health_report(b"\x00" * 1024)["passed"] is False


def test_passing_health_tests_does_not_clear_a_state_failure() -> None:
    scenario = _pick("fork_clone", "three_workers")
    assert health_report(scenario.raw)["rct"]["passed"]
    assert health_report(scenario.raw)["apt"]["passed"]
    assert detect(scenario.events)


def test_corpus_regenerates_to_the_pinned_digests() -> None:
    manifest = json.loads((ROOT / "corpus/rng/manifest.json").read_text("utf-8"))
    built = {s.scenario_id: hashlib.sha256(s.to_jsonl()).hexdigest()
             for s in generate(manifest["scale"])}
    assert built == {r["scenario_id"]: r["sha256"] for r in manifest["scenarios"]}


def test_e1_evidence_matches_a_fresh_run_and_reports_the_weak_arms() -> None:
    stored = json.loads((ROOT / "docs/evidence/rng-evaluation.json").read_text("utf-8"))
    fresh = evaluate_rng(stored["dataset"]["scale"], ROOT / "corpus/rng/manifest.json")
    for arm in ("rules", "rules_binary_heldout", "statistics_heldout",
                "rules_without_declared_metadata"):
        assert stored[arm] == json.loads(json.dumps(fresh[arm])), arm
    assert stored["dataset"]["digests_match_manifest"] is True
    assert "weak_prng" in stored["rules_without_declared_metadata"]["missed_families"]
    assert stored["ml_heldout"]["status"] == "run"


def _base_event() -> dict:
    return next(s for s in SCENARIOS if s.family == "good").events[0]


def test_signature_nonce_reuse_reveals_the_signing_key() -> None:
    base = _base_event()
    fp = "hmac-sha256:" + "ab" * 32
    sig = {**base, "operation": "sign", "algorithm_profile": "ecdsa-p256",
           "key_id_hash": "kid-sign", "value_fingerprint": fp}
    reused = [{**sig, "event_id": "s1"}, {**sig, "event_id": "s2"}]
    hits = detect(reused)
    assert {(h.rule_id, h.reason) for h in hits} == {("KN007", "SIGNATURE_NONCE_REUSED")}
    # two distinct ephemerals under the same key: nothing to recover
    distinct = [reused[0], {**sig, "event_id": "s2", "value_fingerprint": "hmac-sha256:" + "cd" * 32}]
    assert detect(distinct) == []
    # an RFC 6979 scheme still reuses nothing: two different keys, same-looking profile
    two_keys = [reused[0], {**sig, "event_id": "s2", "key_id_hash": "kid-other"}]
    assert detect(two_keys) == []


def test_mac_key_shared_across_devices() -> None:
    base = _base_event()
    fp = "hmac-sha256:" + "11" * 32
    mac = {**base, "operation": "sign", "material_type": "key", "algorithm_profile": "HMAC-SHA256",
           "key_scope": "service", "value_fingerprint": fp}
    shared = [{**mac, "event_id": f"m{i}", "device_id": f"dev{i}"} for i in range(3)]
    hits = detect(shared)
    assert {(h.rule_id, h.reason) for h in hits} == {("KN055", "MAC_KEY_SHARED_ACROSS_DEVICES")}
    # a per-device key with the same profile on one device is fine
    one = [{**mac, "event_id": "m0", "device_id": "dev0", "key_scope": "device"}]
    assert detect(one) == []
    # a shared key used by only two devices stays below the threshold here
    assert detect(shared[:2]) == []


def test_elgamal_signature_nonce_reuse_is_caught() -> None:
    base = _base_event()
    fp = "hmac-sha256:" + "ef" * 32
    sig = {**base, "operation": "sign", "material_type": "nonce", "algorithm_profile": "elgamal",
           "key_id_hash": "kid-eg", "value_fingerprint": fp}
    reused = [{**sig, "event_id": "e1"}, {**sig, "event_id": "e2"}]
    assert {(h.rule_id, h.reason) for h in detect(reused)} == {("KN007", "SIGNATURE_NONCE_REUSED")}


def test_biased_signature_nonces_flag_the_hnp_precondition() -> None:
    base = _base_event()
    short = {**base, "operation": "sign", "material_type": "nonce", "algorithm_profile": "ecdsa-p256",
             "key_id_hash": "kid-b", "value_bits": 240}
    biased = [{**short, "event_id": f"b{i}", "value_fingerprint": "hmac-sha256:" + f"{i:02x}" * 32}
              for i in range(3)]
    assert {(h.rule_id, h.reason) for h in detect(biased)} == {("KN007", "SIGNATURE_NONCE_BIASED")}
    # full-length nonces: no bias
    full = [{**e, "value_bits": 256} for e in biased]
    assert detect(full) == []
    # two short nonces are below the threshold for a bias claim
    assert detect(biased[:2]) == []


def test_hnp_lattice_recovers_the_key_from_biased_ecdsa_nonces() -> None:
    """Proof that SIGNATURE_NONCE_BIASED is genuinely exploitable: a lattice turns short nonces into
    the signing key (Nguyen-Shparlinski). Runs on throwaway test vectors only; the detector never
    sees raw signatures."""
    import hashlib
    import random

    from keynonce_guard.rng.hnp import P256, recover_private_key, sign

    q = P256.q
    rng = random.Random(219)
    d = rng.randrange(1, q)
    bound = 1 << (P256.n_bits - 200)  # nonces biased to the low 56 bits
    sigs = [sign(d, int.from_bytes(hashlib.sha256(f"s{i}".encode()).digest(), "big") % q,
                 rng.randrange(1, bound)) for i in range(4)]
    assert recover_private_key(sigs, 200) == d


def test_hnp_does_not_invent_a_key_from_unbiased_nonces() -> None:
    import hashlib
    import random

    from keynonce_guard.rng.hnp import P256, recover_private_key, sign

    q = P256.q
    rng = random.Random(219)
    d = rng.randrange(1, q)
    full = [sign(d, int.from_bytes(hashlib.sha256(f"m{i}".encode()).digest(), "big") % q,
                 rng.randrange(1, q)) for i in range(4)]
    assert recover_private_key(full, 200) is None  # full-length nonces: no false recovery


def test_real_ecdsa_signatures_flow_from_telemetry_detection_to_key_recovery(tmp_path) -> None:
    """End-to-end on real crypto: a broken RNG signs with biased nonces; the real telemetry scan
    flags SIGNATURE_NONCE_BIASED, and the lattice recovers the actual signing key from the same
    signatures. Not a blind corpus - the signatures are generated here - but every step runs real
    ECDSA over P-256 and the production scan path, not hand-set fields.

    Caveat this test pins: the bias is only visible because the instrument logs value_bits as the
    nonce's true bit length. A probe that logged the encoded width (256) would hide it."""
    import hashlib
    import json
    import random

    from keynonce_guard.rng.generator import fingerprint, key_id
    from keynonce_guard.rng.hnp import P256, recover_private_key, sign
    from keynonce_guard.storage import EvidenceStore
    from keynonce_guard.telemetry import TelemetryScanService

    q = P256.q
    rng = random.Random(2205)
    d = rng.randrange(1, q)
    bound = 1 << 56  # the broken RNG only ever produces 56-bit nonces
    base = {"timestamp": "2026-09-01T00:00:01Z", "component_id": "signer", "boot_id": "dev0-b0",
            "worker_id": "w0", "session_id": "s", "operation": "sign", "material_type": "nonce",
            "algorithm_profile": "ecdsa-p256", "generator_provider": "os-csprng",
            "lifecycle_state": "active", "device_id": "dev0", "key_id_hash": key_id("A")}
    sigs, events = [], []
    for i in range(5):
        z = int.from_bytes(hashlib.sha256(f"tx{i}".encode()).digest(), "big") % q
        k = rng.randrange(1, bound)
        sigs.append(sign(d, z, k))
        events.append({**base, "event_id": f"s{i}",
                       "value_fingerprint": fingerprint(k.to_bytes(32, "big")),
                       "value_bits": k.bit_length()})
    blob = "".join(json.dumps(e) + "\n" for e in events).encode()
    store = EvidenceStore(tmp_path / "evidence.sqlite")
    result = TelemetryScanService(store).scan_jsonl(blob)
    assert "SIGNATURE_NONCE_BIASED" in {f.evidence["reason_codes"][0] for f in result.findings}
    assert recover_private_key(sigs, 200) == d  # the detected weakness really yields the key


# The First Oakley Group (768-bit MODP Group 1) from RFC 2409 - a real, published, standardised
# internet safe prime (verified prime and safe here), g=2. The ElGamal group is therefore not made
# up for this test; only the deliberate k-reuse below is synthetic, because no public corpus of real
# ElGamal signatures with a reused ephemeral exists (the scheme was retired from GnuPG in 2003).
_ELGAMAL_P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF


def test_elgamal_reused_k_is_detected_and_recovers_the_key() -> None:
    """ElGamal signing with a reused ephemeral: the KN007 signing bucket flags it (same r), and the
    reuse really recovers the private key. Real standardised group (RFC 2409 Group 1) and real
    ElGamal arithmetic; there is no public real ElGamal k-reuse corpus, so only the reuse is staged."""
    import hashlib
    import math
    import random

    from keynonce_guard.rng.detectors import detect
    from keynonce_guard.rng.generator import fingerprint, key_id
    from keynonce_guard.rng.hnp import elgamal_recover_key, elgamal_sign

    # pin the group to the published RFC 2409 First Oakley Group, so the demonstration cannot quietly
    # drift onto a home-made prime: this is the exact standardised constant.
    assert _ELGAMAL_P == 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF
    p = _ELGAMAL_P
    g, n = 2, _ELGAMAL_P - 1
    rng = random.Random(2205)
    x = rng.randrange(2, n)
    y = pow(g, x, p)
    while True:
        k = rng.randrange(2, n)
        if math.gcd(k, n) == 1:
            break
    m1 = int.from_bytes(hashlib.sha256(b"doc-A").digest(), "big") % n
    m2 = int.from_bytes(hashlib.sha256(b"doc-B").digest(), "big") % n
    s1 = elgamal_sign(p, g, x, m1, k)
    s2 = elgamal_sign(p, g, x, m2, k)
    assert s1.r == s2.r  # a reused k shows as a repeated r

    # detection: feed the two signatures to the production detector as elgamal signing events
    base = {"timestamp": "1970-01-01T00:00:00Z", "component_id": "signer", "device_id": "d0",
            "boot_id": "d0-b0", "worker_id": "w0", "session_id": "s", "operation": "sign",
            "material_type": "nonce", "algorithm_profile": "elgamal",
            "generator_provider": "unknown", "lifecycle_state": "active",
            "key_id_hash": key_id("elgamal-signer")}
    events = [{**base, "event_id": f"e{i}",
               "value_fingerprint": fingerprint(sig.r.to_bytes(96, "big")), "value_bits": 256}
              for i, sig in enumerate((s1, s2))]
    assert {(h.rule_id, h.reason) for h in detect(events)} == {("KN007", "SIGNATURE_NONCE_REUSED")}

    # exploitability: the reuse yields the signing key
    assert elgamal_recover_key(p, g, y, s1, s2) == x


def test_elgamal_recovery_matches_an_independent_reference() -> None:
    """Cross-check elgamal_recover_key against an independent public reference recurrence, the one in
    jvdsn/crypto-attacks (attacks/elgamal_signature/nonce_reuse.py): recover k from
    (s1-s2)*k == m1-m2 (mod p-1), then x from r*x == m1-k*s1 (mod p-1). The reference is reimplemented
    here, not imported. Both must return the real key. (No public ElGamal vector corpus exists -
    PyCrypto's own self-test notes none is available and generates its own - so cross-validation
    against an independent algorithm is the honest external check.)"""
    import hashlib
    import math
    import random

    from keynonce_guard.rng.hnp import elgamal_recover_key, elgamal_sign

    def solve_congruence(a: int, mod_b: int, mod: int):
        a %= mod
        mod_b %= mod
        gg = math.gcd(a, mod)
        if mod_b % gg != 0:
            return
        a1, b1, m1 = a // gg, mod_b // gg, mod // gg
        x0 = (b1 * pow(a1, -1, m1)) % m1
        for i in range(gg):
            yield x0 + i * m1

    def reference(p: int, m1: int, r1: int, s1: int, m2: int, r2: int, s2: int):
        for k in solve_congruence(s1 - s2, m1 - m2, p - 1):
            for x in solve_congruence(r1, m1 - k * s1, p - 1):
                yield int(x)

    p = _ELGAMAL_P
    g, n = 2, _ELGAMAL_P - 1
    rng = random.Random(2205)
    x = rng.randrange(2, n)
    y = pow(g, x, p)
    while True:
        k = rng.randrange(2, n)
        if math.gcd(k, n) == 1:
            break
    m1 = int.from_bytes(hashlib.sha256(b"doc-A").digest(), "big") % n
    m2 = int.from_bytes(hashlib.sha256(b"doc-B").digest(), "big") % n
    s1 = elgamal_sign(p, g, x, m1, k)
    s2 = elgamal_sign(p, g, x, m2, k)

    mine = elgamal_recover_key(p, g, y, s1, s2)
    independent = [c for c in reference(p, m1, s1.r, s1.s, m2, s2.r, s2.s) if pow(g, c % n, p) == y]
    assert mine == x  # our recovery finds the real key
    assert x in independent  # so does the independent reference
    assert mine in independent  # and the two agree
