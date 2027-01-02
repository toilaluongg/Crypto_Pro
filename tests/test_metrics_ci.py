"""95% confidence intervals used in every evidence file (Wilson score + seeded bootstrap)."""

from __future__ import annotations

from keynonce_guard.metrics import bootstrap_ci, compute_metrics, confusion_ci, wilson_interval


def test_wilson_interval_matches_reference_values() -> None:
    # reference: Wilson 1927 / Newcombe 1998 table, 81/263 -> [0.2553, 0.3662]
    assert wilson_interval(81, 263) == [0.2553, 0.3662]
    low, high = wilson_interval(46, 46)  # type: ignore[misc]
    assert high == 1.0 and 0.92 < low < 0.93  # perfect score still has an honest lower bound
    assert wilson_interval(0, 0) is None
    assert wilson_interval(0, 10)[0] == 0.0  # type: ignore[index]


def test_bootstrap_is_seeded_and_brackets_the_estimate() -> None:
    items = [1] * 30 + [0] * 70
    mean = lambda s: sum(s) / len(s)
    first, second = bootstrap_ci(items, mean), bootstrap_ci(items, mean)
    assert first == second and first is not None
    assert first[0] < 0.3 < first[1]
    assert bootstrap_ci([], mean) is None


def test_confusion_ci_and_compute_metrics_expose_ci95() -> None:
    ci = confusion_ci(40, 5, 10, 45)
    assert ci["precision"][0] < 40 / 45 < ci["precision"][1]
    assert ci["recall"][0] < 0.8 < ci["recall"][1]
    assert ci["mcc"] is not None and ci["mcc"][0] < ci["mcc"][1]
    rows = ([{"expected": ["KN001"], "observed": ["KN001"]}] * 8
            + [{"expected": ["KN001"], "observed": []}] * 2
            + [{"expected": [], "observed": []}] * 10)
    metrics = compute_metrics(rows)
    assert metrics["ci95"]["recall"] == wilson_interval(8, 10)
    assert metrics["ci95"]["case_mcc"][0] < metrics["case_level"]["mcc"] <= 1.0
