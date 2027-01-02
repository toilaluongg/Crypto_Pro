"""Experiment E1 (topic §18): rules vs statistics vs ML on the D1 lab corpus.

Arms, all scored per scenario on the held-out split (scenario = one component run; variants in the
held-out split differ in parameters from the development split):
- rules: deterministic detectors (rng/detectors.py), expected rule set per scenario;
- statistics: SP 800-90B RCT/APT + MCV on the lab raw output (rng/health.py), alert if any fails;
- ML (scikit-learn, optional): RandomForest on window features, trained on development scenarios;
  (a) invariant features, (b) statistical features only; IsolationForest trained on good windows;
  plus leave-one-family-out: the family is absent from training, recall on its held-out scenario.

ML output is advisory (`needs_review`) and never changes a rule finding. Numbers describe this lab
corpus only; generator and detectors were written by the same project (stated in the report).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..metrics import compute_metrics, confusion_ci, wilson_interval
from .detectors import detect
from .features import INVARIANT, STATISTICAL, window_features
from .generator import FAMILIES, Scenario, generate
from .health import health_report

SEED = 219


def _binary(rows: list[tuple[bool, bool]]) -> dict[str, Any]:
    tp = sum(1 for y, p in rows if y and p)
    fp = sum(1 for y, p in rows if not y and p)
    fn = sum(1 for y, p in rows if y and not p)
    tn = sum(1 for y, p in rows if not y and not p)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
            "ci95": {"recall": wilson_interval(tp, tp + fn),
                     "false_alarm_rate": wilson_interval(fp, fp + tn)}}


def rules_arm(scenarios: list[Scenario]) -> dict[str, Any]:
    rows, control_events, control_alerts, per_family = [], 0, 0, {}
    for s in scenarios:
        detections = detect(s.events)
        observed = sorted({d.rule_id for d in detections})
        rows.append({"expected": s.expected_rules, "observed": observed})
        per_family.setdefault(s.family, []).append({"scenario_id": s.scenario_id,
                                                    "split": s.split,
                                                    "expected": s.expected_rules,
                                                    "observed": observed,
                                                    "reasons": sorted({d.reason
                                                                       for d in detections})})
        if s.control:
            control_events += len(s.events)
            control_alerts += len(detections)
    metrics = compute_metrics(rows)
    return {"metrics": {k: metrics[k] for k in ("cases", "tp", "fp", "fn", "tn", "precision",
                                                "recall", "f1", "macro_f1", "ci95")}
            | {"case_mcc": metrics["case_level"]["mcc"], "per_rule": metrics["per_rule"]},
            "false_alarms_per_10k_control_events": round(control_alerts * 10_000
                                                         / max(control_events, 1), 3),
            "control_events": control_events,
            "per_family": per_family}


def rules_without_metadata(scenarios: list[Scenario]) -> dict[str, Any]:
    """Ablation: the source declares neither provider, seed source nor key scope."""
    drop = {"generator_provider", "seed_source", "key_scope"}
    rows, missed = [], set()
    for s in scenarios:
        alert = bool(detect([{k: v for k, v in e.items() if k not in drop} for e in s.events]))
        rows.append((not s.control, alert))
        if not s.control and not alert:
            missed.add(s.family)
    return {**_binary(rows), "missed_families": sorted(missed), "removed_fields": sorted(drop)}


def statistics_arm(scenarios: list[Scenario]) -> dict[str, Any]:
    rows, details = [], []
    for s in scenarios:
        report = health_report(s.raw)
        alert = not report["passed"]
        rows.append((not s.control, alert))
        details.append({"scenario_id": s.scenario_id, "family": s.family, "alert": alert,
                        "rct_longest_run": report["rct"]["longest_run"],
                        "apt_max_count": report["apt"]["max_count"],
                        "mcv_min_entropy_per_byte": report["mcv_min_entropy_per_byte"]})
    caught = sorted({d["family"] for d in details if d["alert"] and d["family"] != "good"})
    return {"scenario_level": _binary(rows), "families_with_an_alert": caught,
            "false_alarm_controls": sorted(d["scenario_id"] for d in details
                                           if d["alert"] and d["family"] == "good"),
            "cutoffs": {"claimed_min_entropy_per_byte": 7.0, "alpha": "2^-20",
                        "rct": health_report(b"")["rct"]["cutoff"],
                        "apt_window_512": health_report(b"")["apt"]["cutoff"]},
            "scenarios": details}


def _windows(scenarios: list[Scenario]) -> list[tuple[Scenario, dict[str, float]]]:
    out = []
    for s in scenarios:
        out.extend((s, row) for row in window_features(s.events, s.raw_values))
    return out


def ml_arm(dev: list[Scenario], held: list[Scenario]) -> dict[str, Any]:
    try:
        from sklearn.ensemble import IsolationForest, RandomForestClassifier
    except ImportError:
        return {"status": "not run", "reason": "scikit-learn not installed (pip install '.[ml]')"}
    import sklearn

    train, test = _windows(dev), _windows(held)

    def matrix(rows: list[tuple[Scenario, dict[str, float]]], names: tuple[str, ...]):
        return [[r[n] for n in names] for _, r in rows], [not s.control for s, _ in rows]

    def scenario_alerts(rows, predictions) -> dict[str, bool]:
        alerts: dict[str, bool] = {}
        for (s, _), p in zip(rows, predictions, strict=True):
            alerts[s.scenario_id] = alerts.get(s.scenario_id, False) or bool(p)
        return alerts

    def score(rows, predictions, scenarios) -> dict[str, Any]:
        alerts = scenario_alerts(rows, predictions)
        result = _binary([(not s.control, alerts[s.scenario_id]) for s in scenarios])
        result["window_level"] = _binary([(not s.control, bool(p))
                                          for (s, _), p in zip(rows, predictions, strict=True)])
        result["missed_families"] = sorted({s.family for s in scenarios
                                            if not s.control and not alerts[s.scenario_id]})
        result["false_alarm_controls"] = sorted(s.scenario_id for s in scenarios
                                                if s.control and alerts[s.scenario_id])
        return result

    out: dict[str, Any] = {"status": "run", "library": f"scikit-learn {sklearn.__version__}",
                           "seed": SEED, "window_events": 200,
                           "train_windows": len(train), "test_windows": len(test)}
    for label, names in (("random_forest_invariant_features", INVARIANT),
                         ("random_forest_statistical_features", STATISTICAL)):
        x, y = matrix(train, names)
        model = RandomForestClassifier(n_estimators=200, random_state=SEED,
                                       class_weight="balanced").fit(x, y)
        tx, _ = matrix(test, names)
        out[label] = score(test, model.predict(tx), held)
    for label, names in (("isolation_forest_invariant_features", INVARIANT),
                         ("isolation_forest_statistical_features", STATISTICAL)):
        x, _ = matrix([(s, r) for s, r in train if s.control], names)
        model = IsolationForest(n_estimators=200, random_state=SEED, contamination=0.01).fit(x)
        tx, _ = matrix(test, names)
        out[label] = score(test, [p == -1 for p in model.predict(tx)], held)

    lofo = {}
    for family in FAMILIES[1:]:
        x, y = matrix([(s, r) for s, r in train if s.family != family], INVARIANT)
        model = RandomForestClassifier(n_estimators=200, random_state=SEED,
                                       class_weight="balanced").fit(x, y)
        target = [s for s in held if s.family == family]
        rows = [(s, r) for s, r in test if s.family == family]
        alerts = scenario_alerts(rows, model.predict(matrix(rows, INVARIANT)[0]))
        lofo[family] = {"heldout_scenarios": len(target),
                        "detected": sum(alerts[s.scenario_id] for s in target)}
    unseen = sum(v["detected"] for v in lofo.values())
    total = sum(v["heldout_scenarios"] for v in lofo.values())
    out["leave_one_family_out_random_forest_invariant"] = {
        "per_family": lofo, "recall": round(unseen / total, 4) if total else None,
        "ci95": wilson_interval(unseen, total)}
    return out


def evaluate_rng(scale: int = 8, manifest_path: Path | None = None) -> dict[str, Any]:
    scenarios = generate(scale)
    digests = {s.scenario_id: hashlib.sha256(s.to_jsonl()).hexdigest() for s in scenarios}
    pinned = None
    if manifest_path is not None and manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("scale") == scale:
            pinned = all(digests.get(r["scenario_id"]) == r["sha256"]
                         for r in manifest["scenarios"])
    dev = [s for s in scenarios if s.split == "development"]
    held = [s for s in scenarios if s.split == "heldout"]
    rules_all = rules_arm(scenarios)
    rules_held = rules_arm(held)
    return {
        "experiment": "E1 — weak RNG/nonce/key-state assurance: rules vs statistics vs ML",
        "dataset": {"scale": scale, "scenarios": len(scenarios),
                    "events": sum(len(s.events) for s in scenarios),
                    "development": len(dev), "heldout": len(held),
                    "families": list(FAMILIES), "digests_match_manifest": pinned},
        "rules": {"all": rules_all, "heldout": {k: v for k, v in rules_held.items()
                                                 if k != "per_family"}},
        "rules_without_declared_metadata": rules_without_metadata(scenarios),
        "statistics_heldout": statistics_arm(held),
        "statistics_all": {k: v for k, v in statistics_arm(scenarios).items()
                           if k != "scenarios"},
        "ml_heldout": ml_arm(dev, held),
        "rules_binary_heldout": _binary([(not s.control, bool(detect(s.events))) for s in held])
        | {"ci95_confusion": confusion_ci(
            sum(1 for s in held if not s.control and detect(s.events)),
            sum(1 for s in held if s.control and detect(s.events)),
            sum(1 for s in held if not s.control and not detect(s.events)),
            sum(1 for s in held if s.control and not detect(s.events)))},
        "limitations": [
            ("Lab corpus: generator and detectors were written by the same project, so rule "
            "results show the invariants are implemented, not that they generalise to other "
            "systems."),
            ("KN030 relies on the declared generator_provider/seed_source; a system that does not "
            "report provenance is only caught when the weakness produces repeats (KN026/KN027)."),
            "Health tests run on raw lab output only; production telemetry carries fingerprints.",
            ("Isolation Forest on invariant features trains on good windows where every feature is 0; "
            "it has nothing to split on and cannot alert. This is a limit of that setup."),
            "Scenario counts are small (one held-out scenario per family); intervals are wide.",
        ],
    }
