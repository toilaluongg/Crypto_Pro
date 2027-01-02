"""Experiment E6 (topic §18): hunting rules vs an anomaly model vs both.

Two models look at what one actor did in one time window. They see counts and baseline membership,
never a rule result. They are trained on benign controls only, and the case being scored is left out
of training.

* Isolation Forest, with the seed, trees and contamination of experiment E1. It cannot split on a
  feature that is constant in benign data, so on its own it would be a weak opponent.
* Distance to the nearest benign window. It alerts above the largest such distance inside the
  benign windows themselves, so no threshold is chosen by hand.

This module is an experiment. No scan calls it, and its output never reaches a finding or the gate.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ..metrics import confusion_ci
from .adapters import (
    DENIED,
    KEY_DESTROY,
    KEYFILE_READ,
    KEYFILE_WRITE,
    SUCCESS,
    AuditEvent,
    parse_log,
)
from .analytics import ACCESS, Baseline, learn_baseline, parse_baseline, run_analytics

SEED = 219
TREES = 200
CONTAMINATION = 0.01
FEATURES = ("events", "distinct_resources", "denied", "destroy", "new_actor", "new_region",
            "key_file", "new_key_process", "automation")
TOPIC_OPERATIONS = {*ACCESS, KEY_DESTROY, KEYFILE_READ, KEYFILE_WRITE}
# Attack steps of docs/evidence/hunt-real-log-protocol.json, registered before that log was opened
ATTACK_AGENT = "stratus-red-team"
ATTACK_CALLS = {"secretsmanager:GetSecretValue", "ssm:GetParameters"}


@dataclass
class Window:
    actor: str
    events: list[AuditEvent]
    features: list[float]


def windows(events: Iterable[AuditEvent], baseline: Baseline) -> list[Window]:
    """What each actor did, cut into windows as long as the one KN022 uses."""
    length = timedelta(seconds=baseline.burst_window_seconds)
    by_actor: dict[str, list[AuditEvent]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.operation in TOPIC_OPERATIONS:
            actor = event.process if event.operation in (KEYFILE_READ, KEYFILE_WRITE) \
                else event.principal
            by_actor[actor or "unknown"].append(event)
    out = []
    for actor, items in by_actor.items():
        current: list[AuditEvent] = []
        for event in items:
            if current and event.timestamp - current[0].timestamp > length:
                out.append(Window(actor, current, _features(current, baseline)))
                current = []
            current.append(event)
        out.append(Window(actor, current, _features(current, baseline)))
    return out


def _features(items: list[AuditEvent], baseline: Baseline) -> list[float]:
    files = [e for e in items if e.operation in (KEYFILE_READ, KEYFILE_WRITE)]
    calls = [e for e in items if e.operation in ACCESS and e.result == SUCCESS]
    row = {
        "events": len(items),
        "distinct_resources": len({name for e in items for name in e.resources}),
        "denied": sum(e.result == DENIED for e in items),
        "destroy": sum(e.operation == KEY_DESTROY for e in items),
        "new_actor": any(e.principal not in baseline.principals for e in calls),
        "new_region": any(baseline.regions and e.region and e.region not in baseline.regions
                          for e in calls),
        "key_file": len(files),
        "new_key_process": any(e.process not in baseline.key_file_processes for e in files),
        "automation": any(baseline.is_automation(e) for e in items),
    }
    return [float(row[name]) for name in FEATURES]


def judged_windows(events: list[AuditEvent], baseline: Baseline) -> list[Window]:
    """Windows after the part of the log the baseline was learned from."""
    if baseline.judged_from is not None:
        events = [e for e in events if e.timestamp >= baseline.judged_from]
    return windows(events, baseline)


def _isolation_forest(train: list[Window], test: list[Window]) -> list[tuple[bool, float]]:
    from sklearn.ensemble import IsolationForest

    if not test:
        return []
    model = IsolationForest(n_estimators=TREES, random_state=SEED,
                            contamination=CONTAMINATION).fit([w.features for w in train])
    rows = [w.features for w in test]
    return [(bool(label == -1), float(-score)) for label, score in
            zip(model.predict(rows), model.score_samples(rows), strict=True)]


def _nearest_neighbour(train: list[Window], test: list[Window]) -> list[tuple[bool, float]]:
    points = [[math.log1p(v) for v in w.features] for w in train]
    limit = max((min(math.dist(p, q) for j, q in enumerate(points) if j != i)
                 for i, p in enumerate(points)), default=0.0) if len(points) > 1 else 0.0
    scores = [min(math.dist([math.log1p(v) for v in w.features], p) for p in points)
              for w in test]
    return [(score > limit, score) for score in scores]


MODELS = {"isolation_forest": _isolation_forest, "nearest_neighbour": _nearest_neighbour}


def _score(rows: list[tuple[bool, bool]]) -> dict[str, Any]:
    tp = sum(y and p for y, p in rows)
    fp = sum(p and not y for y, p in rows)
    fn = sum(y and not p for y, p in rows)
    tn = len(rows) - tp - fp - fn
    root = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "f1": round(2 * tp / (2 * tp + fp + fn), 4) if tp else 0.0,
            "mcc": round((tp * tn - fp * fn) / root, 4) if root else None,
            "ci95": confusion_ci(tp, fp, fn, tn)}


def _auc(scores: list[tuple[bool, float]]) -> float | None:
    """Chance that an attack case scores above a benign one; it depends on no threshold."""
    good = [s for y, s in scores if not y]
    bad = [s for y, s in scores if y]
    if not good or not bad:
        return None
    wins = sum((b > g) + 0.5 * (b == g) for b in bad for g in good)
    return round(wins / (len(good) * len(bad)), 4)


def detection_delay(events: list[AuditEvent], baseline: Baseline, rule: str
                    ) -> dict[str, Any] | None:
    """Replay the log: when does the rule first fire, counted from the first event it cites?"""
    for end in range(1, len(events) + 1):
        for hit in run_analytics(events[:end], baseline):
            if hit.rule_id == rule:
                first: datetime = min(e.timestamp for e in hit.events)
                return {"events_needed": len(hit.events),
                        "seconds": (events[end - 1].timestamp - first).total_seconds()}
    return None


def _load(corpus: Path, case: dict[str, Any]) -> tuple[list[AuditEvent], Baseline]:
    folder = corpus / "cases" / case["case_id"]
    events = [e for name in case["files"]
              for e in parse_log(name, (folder / name).read_bytes())[0]]
    events.sort(key=lambda e: (e.timestamp, e.path, e.line))
    return events, (parse_baseline((folder / case["baseline"]).read_bytes())
                    if case.get("baseline") else learn_baseline(events))


def compare_arms(corpus: Path) -> dict[str, Any]:
    """Rules, model and both on the labelled cases; one decision per case: attack or not."""
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    loaded = {c["case_id"]: _load(corpus, c) for c in manifest["cases"]}
    benign = [c["case_id"] for c in manifest["cases"] if not c["expected_rules"]]
    normal = {name: windows(*loaded[name]) for name in benign}
    cases, delays = [], []
    for case in manifest["cases"]:
        name = case["case_id"]
        events, baseline = loaded[name]
        train = [w for other in benign if other != name for w in normal[other]]
        row = {"case_id": name, "attack": bool(case["expected_rules"]),
               "expected_rules": case["expected_rules"],
               "rules": bool(run_analytics(events, baseline)), "scores": {}}
        for label, model in MODELS.items():
            scored = model(train, judged_windows(events, baseline))
            row[label] = any(alert for alert, _ in scored)
            row["scores"][label] = round(max((s for _, s in scored), default=0.0), 4)
        cases.append(row)
        for rule in case["expected_rules"]:
            delays.append({"case_id": name, "rule": rule,
                           **(detection_delay(events, baseline, rule) or {})})
    arms = {"rules": _score([(c["attack"], c["rules"]) for c in cases])}
    for label in MODELS:
        arms[label] = _score([(c["attack"], c[label]) for c in cases])
        arms[f"rules_or_{label}"] = _score([(c["attack"], c["rules"] or c[label]) for c in cases])
        arms[f"rules_and_{label}"] = _score([(c["attack"], c["rules"] and c[label])
                                             for c in cases])
    return {
        "decision_unit": "one case: does it contain an attack",
        "cases_scored": len(cases),
        "arms": arms,
        "auc": {label: _auc([(c["attack"], c["scores"][label]) for c in cases])
                for label in MODELS},
        # The rules and these cases share an author. Without a rule, does a model fill its place?
        "one_rule_removed": {
            rule: {"attacks_only_this_rule_catches": len(own),
                   **{label: sum(c[label] for c in own) for label in MODELS}}
            for rule in manifest["rules"]
            if (own := [c for c in cases if c["expected_rules"] == [rule]])},
        "detection_delay": delays,
        "cases": cases,
    }


def compare_on_cloudtrail(folder: Path) -> dict[str, Any]:
    """The same model on the public AWS log, trained on the first half of its own time span."""
    events = [e for path in sorted(folder.glob("*.json"))
              for e in parse_log(path.name, path.read_bytes())[0]]
    events.sort(key=lambda e: (e.timestamp, e.path, e.line))
    baseline = learn_baseline(events)
    train = windows([e for e in events if e.timestamp < baseline.judged_from], baseline)

    def attack(items: Iterable[AuditEvent]) -> bool:
        return any(e.raw_operation in ATTACK_CALLS
                   and ATTACK_AGENT in e.extra.get("user_agent", "") for e in items)

    test = judged_windows(events, baseline)
    hits = run_analytics(events, baseline)
    models = {}
    for label, model in MODELS.items():
        alerted = [w for (alert, _), w in zip(model(train, test), test, strict=True) if alert]
        models[label] = {"alerts": len(alerted),
                         "alerts_with_an_attack": sum(attack(w.events) for w in alerted)}
    return {
        "decision_unit": "one alert: does it contain an attack event",
        "events": len(events), "train_windows": len(train), "judged_windows": len(test),
        "attack_windows_in_training": sum(attack(w.events) for w in train),
        "attack_windows_judged": sum(attack(w.events) for w in test),
        **models,
        "rules": {"alerts": len(hits), "alerts_with_an_attack": sum(attack(h.events)
                                                                    for h in hits)},
    }


def evaluate_arms(corpus: Path, cloudtrail: Path | None = None) -> dict[str, Any]:
    try:
        import sklearn
    except ImportError:
        return {"status": "not run", "reason": "scikit-learn not installed (pip install '.[ml]')"}
    return {
        "experiment": "E6 hunting: rules vs anomaly model vs both",
        "status": "run",
        "models": {
            "features": list(FEATURES),
            "trained_on": "windows of the benign controls, without the case being scored",
            "isolation_forest": {"library": f"scikit-learn {sklearn.__version__}", "trees": TREES,
                                 "contamination": CONTAMINATION, "seed": SEED},
            "nearest_neighbour": "Euclidean distance on log(1 + x); alert above the largest "
                                 "nearest-neighbour distance among the training windows"},
        "synthetic_cases": compare_arms(corpus),
        "public_cloudtrail_log": compare_on_cloudtrail(cloudtrail) if cloudtrail else None,
        "limitations": [
            "25 synthetic cases by the author of the rules: the rule arm checks the design",
            "Not a blind measurement: the models were designed after the cases existed",
            "About a dozen benign controls is little training data for anomaly models",
            "The public log is one account for less than an hour: an observation, not a rate",
        ],
    }
