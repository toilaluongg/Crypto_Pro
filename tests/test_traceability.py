from __future__ import annotations

import json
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


def test_topic_matrix_covers_every_topic_sr_and_cr() -> None:
    trace = load_traceability()
    rows = trace["topic_matrix"]
    assert [r["sr"] for r in rows] == [f"SR-0{i}" for i in range(1, 9)]
    used = {cr for r in rows for cr in r["cr"]}
    assert used == set(trace["topic_crypto_requirements"]) == {f"CR-0{i}" for i in range(1, 8)}
    for row in rows:
        assert set(row["threat"]) <= set(trace["threats"]), row["sr"]
        assert row["tool"] and row["result"] and row["residual"], row["sr"]
        for node in row["tests"]:
            assert _test_exists(node), f"{row['sr']}: missing test {node}"
        for path in row["evidence"]:
            assert (ROOT / path).is_file(), f"{row['sr']}: missing evidence {path}"


def test_mutation_benchmark_evidence_is_internally_consistent() -> None:
    data = json.loads((ROOT / "docs/evidence/mutation-benchmark.json").read_text("utf-8"))
    mutants = data["mutants"]
    assert data["totals"]["mutants"] == len(mutants)
    assert data["totals"]["detected"] == sum(m["detected"] for m in mutants)
    in_scope = [m for m in mutants if m["category"] == "in_scope"]
    assert data["in_scope"]["total"] == len(in_scope)
    assert data["in_scope"]["detected"] == sum(m["detected"] for m in in_scope)
    # a detected mutant is a key, nonce or DH exponent, and every miss carries a reason
    assert all(m["category"] in ("in_scope", "dh_private_value_no_sink")
               for m in mutants if m["detected"])
    assert all(m["note"] for m in mutants)
    assert (ROOT / data["script"]).is_file()


def test_baseline_comparison_evidence_is_internally_consistent() -> None:
    data = json.loads((ROOT / "docs" / "evidence" / "baseline-comparison.json").read_text("utf-8"))
    corpus = data["corpus"]
    for tool in ("bandit", "keynonce_guard"):
        stats = corpus[tool]["all_classes"]
        assert stats["tp"] + stats["fn"] == 46  # rule decisions labelled positive in corpus/source
        assert stats["tn"] == 19
    assert set(data["mapping"]) == {"B105", "B106", "B107", "B311"}
    assert "nonce_misuse" in data["classes_without_bandit_check"]
    bench = data["third_party_benchmark"]
    assert bench["files"] == 543 and bench["keynonce_guard_findings"] == 0
    assert bench["bandit_mapped_hits"] == sum(bench["by_class"].values())


def test_requirement_codes_are_those_of_the_topic() -> None:
    """One numbering everywhere: the rule table, the topic matrix and the release checks."""
    from keynonce_guard.assessment import CONTROLS
    from keynonce_guard.report import load_traceability

    trace = load_traceability()
    assert list(trace["requirements"]) == [r["sr"] for r in trace["topic_matrix"]]
    for rule_id, row in trace["rules"].items():
        assert row["requirement"] in {c.sr for c in CONTROLS if rule_id in c.rules}, rule_id
    assert {c["requirement"] for c in trace["controls"]} <= set(trace["requirements"])


def test_held_out_benchmark_evidence_is_internally_consistent() -> None:
    data = json.loads((ROOT / "docs/evidence/held-out-benchmark.json").read_text("utf-8"))
    sample = data["sets"].pop("G")  # measures false alarms only
    first = sample["findings_first_run"]["frozen_analyzer"]
    assert first["false_alarm"] == len(sample["false_alarms"])
    assert (first["findings_reviewed"] - first["false_alarm"]
            == sum(sample["correct_findings_by_rule"].values()))
    later = data["sets"].pop("H")  # measures planted faults only
    for name, held in [*data["sets"].items(), ("H", later)]:
        hits = [m["detected"] for m in held["mutants"] if m["category"] == "in_scope"]
        recall = held["mutation_in_scope"]["frozen_analyzer"]
        assert (recall["detected"], recall["total"]) == (sum(hits), len(hits)), name
        if name == "H":
            continue
        verdicts = [f["verdict"] for f in held["reviewed_findings"]]
        first = held["findings_first_run"]["frozen_analyzer"]
        for verdict in ("weakness", "by_design", "false_alarm"):
            assert verdicts.count(verdict) == first[verdict], name
        assert first["findings_reviewed"] == len(verdicts)
        # a weakness that is not public yet keeps its place out of the evidence
        assert all("known" in f or (f["package"], f["line"]) == ("withheld", None)
                   for f in held["reviewed_findings"] if f["verdict"] == "weakness")


def test_black_box_evidence_adds_up() -> None:
    data = json.loads((ROOT / "docs/evidence/blackbox-captures.json").read_text("utf-8"))
    rounds, total = data["rounds"], data["blind_total"]
    for item in rounds:
        kinds = item["by_kind"].values()
        assert item["found"] == sum(k["found"] for k in kinds)
        assert item["expected"] == item["found"] + sum(k["missed"] for k in kinds)
        assert item["captures"] == sum(s["captures"] for s in item["sources"].values())
        assert all(len(s["commit"]) == 40 for s in item["sources"].values())
    assert total["captures"] == sum(item["captures"] for item in rounds)
    assert total["found"] == sum(item["found"] for item in rounds)
    assert total["expected"] == sum(item["expected"] for item in rounds) + 13  # round 1
    report = (ROOT / "docs/report/BAO_CAO.md").read_text("utf-8")
    assert "{found:,}/{expected:,}".format(**total).replace(",", ".") in report


def test_logic_round_evidence_adds_up() -> None:
    data = json.loads((ROOT / "docs/evidence/blind-logic-round-1.json").read_text("utf-8"))
    plan = json.loads((ROOT / "docs/evidence/blind-logic-protocol.json").read_text("utf-8"))
    assert data["frozen_source_sha256"] == plan["frozen_source_sha256"]
    rows, judged = data["precision"]["findings"], data["precision"]
    assert len(rows) == judged["judged"] == sum(
        s["findings_of_these_checks"] for s in data["scan"].values())
    for field, name in (("described", "described_correctly"), ("weakness", "real_weakness")):
        assert sum(r[field] == "yes" for r in rows) == judged[name]["hits"]
    assert all(r["package"] == "withheld" for r in rows if r["weakness"] != "no")
    planted = data["recall_planted"]
    for language, operators in planted["by_operator"].items():
        found, total = (sum(o[k] for o in operators.values()) for k in ("found", "planted"))
        side = planted["by_language"][language]
        assert (side["hits"], side["total"]) == (found, total)
        assert total - found == sum(planted["missed"][language].values())
        assert len(data["packages"][language]) == plan["sampling"][language]["packages"]
    whole = planted["total"]
    assert whole["hits"] == sum(s["hits"] for s in planted["by_language"].values())
    report = (ROOT / "docs/report/BAO_CAO.md").read_text("utf-8")
    assert f"{whole['hits']}/{whole['total']}" in report
    assert f"{judged['real_weakness']['hits']}/{judged['judged']}" in report


def test_javascript_round_three_adds_up() -> None:
    data = json.loads((ROOT / "docs/evidence/blind-js-round-3.json").read_text("utf-8"))
    plan = json.loads((ROOT / "docs/evidence/blind-js-protocol-3.json").read_text("utf-8"))
    run = data["results"]
    assert run["source_sha256"] == plan["frozen_source_sha256"]
    assert run["scan"]["packages"] == len(data["packages"]) == plan["sampling"]["packages"]
    assert sum(data["labels"].values()) == data["sites"]
    judged, product = run["precision"], run["scan"]["product_by_class"]
    assert judged["judged"] == sum(product.values()) == run["scan"]["by_code"]["product"]
    assert judged["real_weakness_open"]["of"] == product["likely"] + product["unproven"]
    wrong = judged["described_correctly_all"]
    assert sum(run["wrong_descriptions"].values()) == wrong["of"] - wrong["hit"]
    old = run["same_sample_old_build"]
    for how in ("zeros", "math_random"):
        planted, before = run["recall_planted"], old["recall_planted"]
        whole = planted[f"{how}_nonce+key"]
        for field in ("hit", "of"):
            assert whole[field] == sum(planted[f"{how}_{k}"][field] for k in ("nonce", "key"))
        changed = old["pairs_nonce_key"][how]
        assert whole["hit"] - before[f"{how}_nonce+key"]["hit"] \
            == changed["only_new"] - changed["only_old"]
    assert {k: v["of"] for k, v in run["counter"].items()} == data["counter_labels"]
    report = (ROOT / "docs/report/BAO_CAO.md").read_text("utf-8")
    caught = run["recall_planted"]["zeros_nonce+key"]
    assert f"{caught['hit']}/{caught['of']} ({caught['share']:.0%}" in report
    assert f"{judged['real_weakness_open']['hit']}/{judged['real_weakness_open']['of']} (27%" in report
    pooled = 57 + 52 + caught["hit"], 64 + 76 + caught["of"]  # Python and Java, section 11.2
    assert f"{pooled[0]}/{pooled[1]} ({pooled[0] / pooled[1]:.0%})" in report


def test_javascript_round_four_adds_up() -> None:
    data = json.loads((ROOT / "docs/evidence/blind-js-round-4.json").read_text("utf-8"))
    plan = json.loads((ROOT / "docs/evidence/blind-js-protocol-4.json").read_text("utf-8"))
    run, old = data["results"], data["results"]["same_sample_old_build"]
    assert run["source_sha256"] == plan["frozen_source_sha256"]
    assert run["scan"]["packages"] == len(data["packages"]) == plan["sampling"]["packages"]
    report = (ROOT / "docs/report/BAO_CAO.md").read_text("utf-8")
    for build in (run, old):
        count = build["counter"]
        assert {k: count[k]["of"] for k in data["counter_labels"]} == data["counter_labels"]
        for field in ("hit", "of"):
            assert count["stored+given"][field] == count["stored"][field] + count["given"][field]
        for part in ("stored+given", "fresh"):  # hits and false alarms stand side by side
            assert f"| {count[part]['hit']}/{count[part]['of']}" in report
    for part, pairs in (("stored+given", "pairs_stored_given"), ("fresh", "pairs_fresh")):
        assert run["counter"][part]["hit"] - old["counter"][part]["hit"] \
            == old[pairs]["only_new"] - old[pairs]["only_old"]
    assert sum(run["false_alarms"].values()) == run["counter"]["fresh"]["hit"]
