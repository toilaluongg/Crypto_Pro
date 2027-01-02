from __future__ import annotations

from pathlib import Path

from keynonce_guard.analyzer import CryptoAnalyzer
from keynonce_guard.cli import evaluate_corpus
from keynonce_guard.metrics import compute_metrics

ROOT = Path(__file__).parents[1]


def test_metrics_compute_mcc_macro_f1_and_per_rule() -> None:
    rows = [
        {"expected": ["KN001"], "observed": ["KN001"]},
        {"expected": ["KN002"], "observed": []},
        {"expected": [], "observed": ["KN003"]},
        {"expected": [], "observed": []},
    ]
    m = compute_metrics(rows)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 1)
    assert m["per_rule"]["KN001"]["f1"] == 1.0 and m["per_rule"]["KN002"]["f1"] == 0.0
    assert abs(m["macro_f1"] - 1 / 3) < 1e-9
    assert m["case_level"]["mcc"] == 0.0


def test_mcc_is_reported_undefined_not_faked_when_a_class_is_missing() -> None:
    m = compute_metrics([{"expected": ["KN001"], "observed": ["KN001"]}])
    assert m["case_level"]["mcc"] is None and m["case_level"]["mcc_note"]


def test_source_corpus_metrics_include_mcc_and_macro_f1() -> None:
    signature = "def sign_message(signer, message: bytes):\n    return signer.sign(message, k=1)\n"
    assert {f.rule_id for f in CryptoAnalyzer().analyze(signature, "s.py", "S-x")} == {"KN007"}
    report = evaluate_corpus(ROOT / "corpus" / "source")
    metrics = report["metrics"]
    assert metrics["fp"] == 0 and metrics["fn"] == 0
    assert metrics["case_level"]["mcc"] == 1.0
    assert metrics["macro_f1"] == 1.0
    assert set(report["metrics_by_split"]) == {"development", "heldout"}
