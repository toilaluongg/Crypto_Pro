"""E4/E5: retrieval ranking and temporal evaluation on pinned OSV/NVD data (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keynonce_guard.deps.retrieval import (
    BM25,
    evaluate,
    keyword_cwe,
    load_nvd,
    ranking_metrics,
)

ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def report() -> dict:
    return evaluate(ROOT / "corpus/deps", ROOT / "corpus/cve")


def test_ranking_metrics_match_hand_calculation() -> None:
    m = ranking_metrics(["x", "a", "b"], {"a", "b"})
    assert m["recall_at_1"] == 0 and m["recall_at_5"] == 1 and m["mrr"] == 0.5
    # DCG = 1/log2(3) + 1/log2(4); ideal = 1 + 1/log2(3)
    assert m["ndcg_at_10"] == pytest.approx((0.63093 + 0.5) / 1.63093, abs=1e-4)
    assert m["false_linkage_at_10"] == pytest.approx(1 / 3)
    assert ranking_metrics([], {"a"})["mrr"] == 0


def test_bm25_prefers_rare_terms_and_is_deterministic() -> None:
    index = BM25({"d1": "crypto library bug", "d2": "crypto library node-forge bug",
                  "d3": "crypto library bug"})
    assert index.search("node-forge crypto")[0][0] == "d2"
    assert [d for d, _ in index.search("library")] == ["d1", "d3", "d2"]  # shorter first, then ID


def test_version_check_beats_name_and_text_retrieval(report: dict) -> None:
    systems = report["retrieval"]["systems"]
    order = [systems[n]["ndcg_at_10"] for n in
             ("text_only_bm25", "component_name", "component_and_version")]
    assert order == sorted(order) and order[2] == 1.0
    assert systems["component_and_version"]["false_linkage_at_10"] == 0
    assert systems["component_and_version"][
        "queries_without_answer_that_got_a_proposal"].startswith("0/")


def test_older_snapshots_miss_more(report: dict) -> None:
    missed = [r["missed"] for r in report["retrieval"]["snapshot_staleness"]]
    assert missed == sorted(missed) and missed[0] > 0


def test_temporal_split_has_no_leak_and_excludes_phrase_selected_records(report: dict) -> None:
    result = report["cwe_over_time"]
    rows = [r for r in load_nvd(ROOT / "corpus/cve") if r["selected_by"] == ["phrase"]]
    assert result["excluded_phrase_selected"] > 0 and rows
    temporal = result["temporal_split"]
    assert temporal["train"] + temporal["test"] == result["records"]
    # the learned classifier loses accuracy on newer CVEs; random splits hide that
    assert (temporal["bm25_nearest_neighbours"]["exact_cwe_accuracy"]
            < result["random_split"]["bm25_nearest_neighbours"]["exact_cwe_accuracy_range"][0])


@pytest.mark.parametrize(("text", "expected"), [
    ("allows nonce reuse in AES-GCM", "CWE-323"),
    ("uses a hard-coded IV", "CWE-329"),
    ("contains a hard-coded cryptographic key", "CWE-321"),
    ("passwords are hashed with MD5", "CWE-328"),
    ("uses a broken algorithm", "CWE-327"),
])
def test_keyword_rules(text: str, expected: str) -> None:
    assert keyword_cwe(text) == expected


def test_tampered_nvd_subset_is_refused(tmp_path: Path) -> None:
    for name in ("nvd-crypto.jsonl.gz", "manifest.json"):
        (tmp_path / name).write_bytes((ROOT / "corpus/cve" / name).read_bytes())
    manifest = json.loads((tmp_path / "manifest.json").read_text("utf-8"))
    (tmp_path / "manifest.json").write_text(json.dumps(manifest | {
        "sha256_uncompressed": "0" * 64}), encoding="utf-8")
    with pytest.raises(ValueError, match="digest"):
        load_nvd(tmp_path)


def test_stored_evidence_matches_a_fresh_run(report: dict) -> None:
    stored = json.loads((ROOT / "docs/evidence/cve-temporal-evaluation.json").read_text("utf-8"))
    assert stored == json.loads(json.dumps(report))
