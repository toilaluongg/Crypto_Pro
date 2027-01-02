"""The anomaly arm of experiment E6, on events written here and not on the scored corpus."""

from datetime import UTC, datetime, timedelta

import pytest

from keynonce_guard.hunt.adapters import (
    DENIED,
    KEY_DESTROY,
    KEYFILE_READ,
    SECRET_READ,
    SUCCESS,
    AuditEvent,
)
from keynonce_guard.hunt.analytics import Baseline
from keynonce_guard.hunt.anomaly import (
    FEATURES,
    MODELS,
    _auc,
    _score,
    detection_delay,
    windows,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _event(seconds: float, name: str = "s0", *, principal: str = "app", result: str = SUCCESS,
           operation: str = SECRET_READ, process: str | None = None) -> AuditEvent:
    return AuditEvent("cloudtrail", T0 + timedelta(seconds=seconds), operation, "x:Y", principal,
                      "service", result, name, "secret", f"id-{seconds}", "a.json", 1,
                      region="r1", process=process)


def _row(window) -> dict[str, float]:
    return dict(zip(FEATURES, window.features, strict=True))


def test_windows_split_by_actor_and_time() -> None:
    baseline = Baseline(principals={"app"})
    found = windows([_event(0), _event(10, "s1"), _event(400), _event(20, principal="eve"),
                     _event(30, principal="eve", result=DENIED)], baseline)
    assert [(w.actor, len(w.events)) for w in found] == [("app", 2), ("app", 1), ("eve", 2)]
    assert _row(found[0])["distinct_resources"] == 2 and not _row(found[0])["new_actor"]
    assert _row(found[2])["new_actor"] and _row(found[2])["denied"] == 1


def test_key_file_windows_are_counted_per_process() -> None:
    found = windows([_event(0, operation=KEYFILE_READ, process="nginx"),
                     _event(1, operation=KEYFILE_READ, process="python3")], Baseline())
    assert {w.actor: _row(w)["new_key_process"] for w in found} == {"nginx": 0.0, "python3": 1.0}


def test_delay_counts_from_the_first_cited_event() -> None:
    events = [_event(i * 5, f"s{i}") for i in range(12)]
    assert detection_delay(events, Baseline(principals={"app"}), "K12.2") == \
        {"events_needed": 10, "seconds": 45.0}
    destroy = [_event(0), _event(9, operation=KEY_DESTROY)]
    assert detection_delay(destroy, Baseline(principals={"app"}), "K12.4")["seconds"] == 0.0
    assert detection_delay([_event(0)], Baseline(principals={"app"}), "K12.2") is None


def test_scores() -> None:
    row = _score([(True, True), (True, False), (False, False), (False, True)])
    assert (row["tp"], row["fn"], row["tn"], row["fp"]) == (1, 1, 1, 1)
    assert row["mcc"] == 0 and row["f1"] == 0.5
    assert _auc([(True, 0.9), (True, 0.2), (False, 0.2)]) == 0.75
    assert _auc([(True, 0.9)]) is None


def _routine_and_odd() -> tuple[list, list]:
    baseline = Baseline(principals={"app"})
    routine = windows([_event(400 * i + j, f"s{j}") for i in range(30) for j in range(1 + i % 3)],
                      baseline)
    return routine, windows([_event(j, f"s{j}", principal="eve") for j in range(40)], baseline)


def test_nearest_neighbour_sees_a_mass_read_by_a_new_actor() -> None:
    routine, odd = _routine_and_odd()
    scored = MODELS["nearest_neighbour"](routine, [routine[0], *odd])
    assert [alert for alert, _ in scored] == [False, True]


def test_isolation_forest_is_blind_to_a_feature_that_never_varied() -> None:
    """Why the second model exists: no tree can split on a constant column."""
    pytest.importorskip("sklearn")
    routine, _ = _routine_and_odd()
    eve = windows([_event(0, principal="eve")], Baseline(principals={"app"}))
    scored = MODELS["isolation_forest"](routine, [routine[0], *eve])
    assert scored[0][1] == scored[1][1]
