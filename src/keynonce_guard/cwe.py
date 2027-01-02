"""Check every rule's CWE against MITRE's mapping notes in the pinned CWE list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .rules import RULES

CATALOG = Path(__file__).resolve().parent / "resources" / "cwe_catalog.json"

# MITRE marks these CWEs "Allowed-with-Review": usable once a more specific entry is ruled out.
REVIEWED = {
    "K07.1": "Covers old protocol versions and weak suites together; no single child covers both.",
    "K08.1": "Small DH group or reused ephemeral key: the strength is too low, not the algorithm.",
    "K10.1": "ECB leaks patterns; the list has no narrower entry for a cipher mode.",
    "K07.2": "Covers old SSH versions and weak algorithms together.",
    "K13.1": "The product depends on a vulnerable component; the CVE record carries the root CWE.",
    "K07.3": "Weak algorithms negotiated by IKE or Kerberos.",
    "K07.4": "Obsolete authentication or link protocol as a whole.",
    "K04.1": "RSA modulus that can be factored or exponent too small.",
}


def load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def mapping_problems() -> list[str]:
    """Rules whose CWE is unknown, prohibited, discouraged, or in need of a review note."""
    known = load_catalog()["weaknesses"]
    problems = []
    for rule in RULES.values():
        if rule.cwe_id is None:  # hunting hypotheses are mapped to ATT&CK, not to a weakness
            continue
        usage = known.get(rule.cwe_id, {}).get("mapping_usage")
        if usage == "Allowed" or usage == "Allowed-with-Review" and REVIEWED.get(rule.rule_id):
            continue
        problems.append(f"{rule.rule_id}: {rule.cwe_id} is {usage or 'not in the pinned list'}")
    return problems
