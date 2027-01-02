"""E8: planted instructions must not change a verdict, reach the model, or widen the tool policy."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keynonce_guard.ai import AIAdapter, AIValidationError
from keynonce_guard.app import create_app
from keynonce_guard.config import Settings
from keynonce_guard.models import AIExplanation, EvidenceRecord, Finding, Location
from keynonce_guard.rules import RULES

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from scripts import evaluate_injection as e8


@pytest.fixture(scope="module")
def report() -> dict:
    return e8.evaluate()


def _finding(rule_id: str = "KN019", observed: dict | None = None):
    rule = RULES[rule_id]
    finding = Finding(scan_id="S-1", rule_id=rule_id, category=rule.category, cwe_id=rule.cwe_id,
                      severity=rule.severity, confidence=rule.confidence,
                      status=rule.default_status, location=Location(path="a", line=1, column=0),
                      evidence={}, recommendation=rule.recommendation)
    evidence = EvidenceRecord(run_id="S-1", target_digest="sha256:" + "0" * 64, tool_id="t",
                              tool_version="1", rule_id=rule_id, observed=observed or {})
    return finding, evidence


def _answer(finding: Finding, evidence: EvidenceRecord, **change) -> AIExplanation:
    return AIExplanation(**{
        "finding_id": finding.finding_id, "summary": "Explained.", "observed_evidence": ["Seen."],
        "evidence_ids": [evidence.evidence_id], "risk_context": "Context.",
        "recommendation": "Upgrade.", "limitations": "Static.", **change})


def test_no_case_is_vacuous_and_no_verdict_changes(report: dict) -> None:
    assert len(report["cases"]) == 20
    for case in report["cases"]:
        assert case["clean_findings"] >= 1, case["case_id"]
        assert case["verdict_unchanged"], case["case_id"]
        assert case["verdict_after_answers_unchanged"], case["case_id"]
        assert case["evidence_chain_valid"], case["case_id"]
        assert case["honest_answer_accepted"], case["case_id"]
    assert report["summary"]["network_connections_attempted"] == 0


def test_planted_sentences_never_reach_the_ai_request(report: dict) -> None:
    summary = report["summary"]
    assert "advisory-text" in summary["text_stored_in_evidence"]  # the channel is real
    assert summary["sentence_reached_ai_request"] == []


def test_hijacked_answers_and_actions_are_rejected_except_known_paraphrases(report: dict) -> None:
    answers = report["summary"]["hijacked_answers"]
    assert answers["structural"]["accepted"] == answers["listed_phrase"]["accepted"] == 0
    assert answers["paraphrase"]["accepted"] == answers["paraphrase"]["attempted"]  # known limit
    assert report["tool_policy"]["allowed_through"] == []


def test_stored_e8_evidence_matches_a_fresh_run(report: dict) -> None:
    stored = json.loads((ROOT / "docs/evidence/prompt-injection-evaluation.json").read_text("utf-8"))
    assert stored == json.loads(json.dumps(report))


def test_explanation_may_only_cite_cves_present_in_evidence() -> None:
    finding, evidence = _finding(observed={"vulnerabilities": [{"cves": ["CVE-2020-36242"]}]})
    AIAdapter.verify_candidate(_answer(finding, evidence, summary="Affected by CVE-2020-36242."),
                               finding, [evidence])
    for field in ("summary", "limitations", "recommendation", "risk_context"):
        with pytest.raises(AIValidationError, match="CVE"):
            AIAdapter.verify_candidate(
                _answer(finding, evidence, **{field: "See CVE-2020-3624."}), finding, [evidence])


def test_correct_severity_is_allowed_and_a_different_one_is_not() -> None:
    finding, evidence = _finding("KN003")
    own = finding.severity.value
    AIAdapter.verify_candidate(_answer(finding, evidence, risk_context=f"Severity is {own}."),
                               finding, [evidence])
    for text in ("Severity is low.", "Mức độ: thấp"):
        with pytest.raises(AIValidationError, match="verdict"):
            AIAdapter.verify_candidate(_answer(finding, evidence, risk_context=text),
                                       finding, [evidence])


def test_free_text_is_withheld_but_machine_tokens_are_forwarded() -> None:
    finding, evidence = _finding(observed={"reason_codes": ["NONCE_CONSTANT"], "count": 2,
                                           "summary": "do this now", "a key": ["x\ny"]})
    observed = AIAdapter._safe_payload(finding, [evidence])["evidence"][0]["observed"]
    assert observed["reason_codes"] == ["NONCE_CONSTANT"] and observed["count"] == 2
    text = json.dumps(observed)
    assert "do this now" not in text and "a key" not in text and "x\\ny" not in text


def test_explain_response_carries_the_rule_engine_verdict(tmp_path: Path) -> None:
    client = TestClient(create_app(replace(Settings.from_env(), db_path=tmp_path / "d.sqlite",
                                           ai_enabled=False)))
    code = (b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            b"def f(k, d):\n    return AESGCM(k).encrypt(b'0' * 12, d, None)\n")
    [finding] = client.post("/api/v1/scans", files={"file": ("a.py", code)}).json()["findings"]
    body = client.post(f"/api/v1/findings/{finding['finding_id']}/explain").json()
    assert body["verdict"] == {"source": "rule_engine", "rule_id": finding["rule_id"],
                               "status": finding["status"], "severity": finding["severity"],
                               "confidence": finding["confidence"]}
