from __future__ import annotations

import re
from pathlib import Path

from keynonce_guard.report import load_traceability
from keynonce_guard.rules import RULES

ROOT = Path(__file__).parents[1]


def _test_exists(node_id: str) -> bool:
    path, _, name = node_id.partition("::")
    function = re.sub(r"\[.*\]$", "", name)
    text = (ROOT / path).read_text(encoding="utf-8")
    if f"def {function}(" not in text:
        return False
    param = re.search(r"\[([^\]-]+(?:-[^\]-]+)*?)-(?:expected\d+|[A-Z_]+)\]$", name)
    return param is None or param.group(1) in text


def test_every_rule_traces_to_threat_requirement_and_existing_tests() -> None:
    trace = load_traceability()
    assert set(trace["rules"]) == set(RULES)
    for rule_id, row in trace["rules"].items():
        assert row["threat"] in trace["threats"], rule_id
        assert row["requirement"] in trace["requirements"], rule_id
        assert row["tests"], rule_id
        for node in row["tests"]:
            assert _test_exists(node), f"{rule_id}: missing test {node}"
    for control in trace["controls"]:
        for node in control["tests"]:
            assert _test_exists(node), node


def test_generated_documents_are_up_to_date() -> None:
    from keynonce_guard.docs_gen import render_rules, render_traceability

    assert (ROOT / "docs" / "TRACEABILITY.md").read_text(encoding="utf-8") == render_traceability()
    assert (ROOT / "docs" / "RULES.md").read_text(encoding="utf-8") == render_rules()


def test_validation_corpus_digest_is_up_to_date() -> None:
    from keynonce_guard.validation import RESOURCE, render

    assert RESOURCE.read_text(encoding="utf-8") == render(ROOT), (
        "corpus/ or docs/evidence changed: run `keynonce-guard docs`")
