"""Property-based tests: nonce-reuse detection must not depend on event order, on how messages
are spread over concurrent flows, or on process restarts (new capture file / new source)."""
from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from keynonce_guard.capture.detectors import FindingBuilder, detect_application
from keynonce_guard.capture.observations import (
    AeadMessage,
    Context,
    ObservationSet,
)
from keynonce_guard.storage import EvidenceStore
from keynonce_guard.telemetry import TelemetryScanService

PROFILE = settings(max_examples=60, deadline=None,
                   suppress_health_check=[HealthCheck.function_scoped_fixture])


def fp(prefix: str, value: int) -> str:
    return "hmac-sha256:" + hashlib.sha256(f"{prefix}{value}".encode()).hexdigest()


# One "message" = (key, nonce, ciphertext, file/run, flow/worker). Nonces and ciphertexts are drawn
# from small ranges on purpose so collisions (reuse) are common in generated cases.
message = st.tuples(st.integers(0, 2), st.integers(0, 5), st.integers(0, 3),
                    st.integers(0, 2), st.integers(0, 3))


def _reuse_expected(messages: list[tuple]) -> set[int]:
    """Keys under which some nonce carries two or more different ciphertexts."""
    by_pair: dict[tuple[int, int], set[int]] = {}
    for key, nonce, ct, _run, _flow in messages:
        by_pair.setdefault((key, nonce), set()).add(ct)
    return {key for (key, _), cts in by_pair.items() if len(cts) >= 2}


def _capture_reuse(messages: list[tuple]) -> tuple[set[int], dict[int, set[str]]]:
    obs = ObservationSet(aead=[
        AeadMessage(ctx=Context(file=f"run{run}/app.pcapng", flow=f"flow-{flow}",
                                server="10.0.0.2:8443", transport="tls-decrypted",
                                frame=index + 1, ts=1_700_000_000.0 + index, path="/v1/encrypt"),
                    key_ref=f"key-{key}", algorithm="AES-256-GCM", nonce_fp=fp("n", nonce),
                    nonce_len=12, ciphertext_fp=fp("c", ct), time_hint=None)
        for index, (key, nonce, ct, run, flow) in enumerate(messages)])
    builder = FindingBuilder()
    detect_application(obs, builder)
    flagged: set[int] = set()
    files: dict[int, set[str]] = {}
    for finding in builder.findings("CS-prop"):
        if finding.rule_id in {"KN003", "KN004"}:
            key = int(finding.evidence["key_ref"].split("-")[1])
            flagged.add(key)
            files.setdefault(key, set()).update(finding.evidence.get("files", []))
    return flagged, files


@PROFILE
@given(st.lists(message, max_size=25), st.randoms())
def test_capture_reuse_detection_is_exact_and_order_independent(messages, rnd) -> None:
    expected = _reuse_expected(messages)
    flagged, _ = _capture_reuse(messages)
    assert flagged == expected
    shuffled = list(messages)
    rnd.shuffle(shuffled)
    assert _capture_reuse(shuffled)[0] == expected


@PROFILE
@given(st.lists(st.tuples(st.integers(0, 2), st.integers(0, 3)), min_size=1, max_size=20,
                unique=True), st.integers(0, 2), st.integers(0, 3))
def test_resent_identical_messages_and_shared_nonce_across_keys_are_not_reuse(
        pairs, run, flow) -> None:
    # every (key, nonce) has exactly one ciphertext; each message is sent twice (retry)
    messages = [(key, nonce, 7, run, flow) for key, nonce in pairs]
    messages += [(key, nonce, 7, (run + 1) % 3, (flow + 1) % 4) for key, nonce in pairs]
    assert _capture_reuse(messages)[0] == set()


@PROFILE
@given(st.integers(0, 2), st.integers(0, 5), st.lists(st.integers(1, 2), min_size=1, max_size=3,
                                                       unique=True))
def test_reuse_after_restart_reports_every_run_involved(key, nonce, later_runs) -> None:
    messages = [(key, nonce, 0, 0, 0)] + [(key, nonce, run, run, 0) for run in later_runs]
    flagged, files = _capture_reuse(messages)
    assert flagged == {key}
    assert files[key] == {f"run{r}/app.pcapng" for r in [0, *later_runs]}


# ------------------------------------------------------------------ telemetry (KN004)
event = st.tuples(st.integers(0, 2), st.integers(0, 6), st.integers(0, 3))  # key, nonce, source


def _telemetry(tmp_path: Path, events: list[tuple]) -> int:
    lines = [json.dumps({"event_id": f"e{i}", "timestamp": "2026-12-01T09:00:00Z",
                         "operation": "encrypt", "algorithm": "AES-256-GCM",
                         "key_fingerprint": fp("k", key), "nonce_fingerprint": fp("n", nonce),
                         "source_id": f"worker-{source}"})
             for i, (key, nonce, source) in enumerate(events)]
    store = EvidenceStore(tmp_path / f"t{random.getrandbits(32)}.sqlite")
    result = TelemetryScanService(store).scan_jsonl("\n".join(lines).encode())
    assert store.verify_evidence_integrity()["valid"]
    return len(result.findings)


@settings(max_examples=40, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.lists(event, max_size=30), st.randoms())
def test_telemetry_reports_each_repeat_regardless_of_order_or_worker(tmp_path, events,
                                                                     rnd) -> None:
    distinct = len({(key, nonce) for key, nonce, _ in events})
    expected = len(events) - distinct  # every occurrence after the first is one finding
    assert _telemetry(tmp_path, events) == expected
    shuffled = list(events)
    rnd.shuffle(shuffled)
    assert _telemetry(tmp_path, shuffled) == expected
