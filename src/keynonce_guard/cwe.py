"""Check every rule's CWE against MITRE's mapping notes in the pinned CWE list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .rules import RULES

CATALOG = Path(__file__).resolve().parent / "resources" / "cwe_catalog.json"

# MITRE marks these CWEs "Allowed-with-Review": usable once a more specific entry is ruled out.
REVIEWED = {
    "KN010": "Covers old protocol versions and weak suites together; no single child covers both.",
    "KN012": "Small DH group or reused ephemeral key: the strength is too low, not the algorithm.",
    "KN013": "ECB leaks patterns; the list has no narrower entry for a cipher mode.",
    "KN016": "Covers old SSH versions and weak algorithms together.",
    "KN019": "The product depends on a vulnerable component; the CVE record carries the root CWE.",
    "KN020": "Same as KN019 for components outside cryptography.",
    "KN031": "DES, RC4 and similar ciphers; the narrower children are about hashes and RSA padding.",
    "KN034": "Key shorter than the minimum; the list has no narrower entry for key length.",
    "KN038": "Weak algorithms negotiated by IKE or Kerberos.",
    "KN039": "Obsolete authentication or link protocol as a whole.",
    "KN048": "Passwords, tokens and keys in infrastructure files; CWE-321 covers only keys.",
    "KN051": "RSA modulus that can be factored or exponent too small.",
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
