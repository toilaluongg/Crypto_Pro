from dataclasses import replace

from keynonce_guard import cwe
from keynonce_guard.rules import RULES


def test_every_rule_follows_the_mitre_mapping_notes():
    assert cwe.mapping_problems() == []


def test_catalog_is_pinned():
    catalog = cwe.load_catalog()
    assert catalog["version"] and catalog["date"] and len(catalog["archive_sha256"]) == 64
    assert set(catalog["weaknesses"]) == {r.cwe_id for r in RULES.values() if r.cwe_id}


def test_discouraged_and_unknown_cwes_are_reported(monkeypatch):
    catalog = cwe.load_catalog()
    catalog["weaknesses"]["CWE-284"] = {"mapping_usage": "Discouraged"}
    monkeypatch.setattr(cwe, "load_catalog", lambda: catalog)
    monkeypatch.setitem(cwe.RULES, "KN045", replace(RULES["KN045"], cwe_id="CWE-284"))
    monkeypatch.setitem(cwe.RULES, "KN001", replace(RULES["KN001"], cwe_id="CWE-999999"))
    assert cwe.mapping_problems() == [
        "KN001: CWE-999999 is not in the pinned list", "KN045: CWE-284 is Discouraged"]


def test_review_notes_are_needed_and_not_stale(monkeypatch):
    usage = {c: w["mapping_usage"] for c, w in cwe.load_catalog()["weaknesses"].items()}
    assert set(cwe.REVIEWED) == {
        r.rule_id for r in RULES.values() if r.cwe_id and usage[r.cwe_id] == "Allowed-with-Review"}
    monkeypatch.delitem(cwe.REVIEWED, "KN013")
    assert cwe.mapping_problems() == ["KN013: CWE-327 is Allowed-with-Review"]
