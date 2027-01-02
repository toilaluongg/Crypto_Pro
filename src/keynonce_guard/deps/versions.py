"""Deterministic version comparison per ecosystem (PEP 440 for PyPI, semver-like otherwise)."""

from __future__ import annotations

import re
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

PRE_RANK = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "milestone": -2, "m": -2, "rc": -1,
            "cr": -1, "snapshot": -1, "": 0, "ga": 0, "final": 0, "release": 0, "sp": 1}


def _tokens(text: str) -> list[tuple[int, int | str]]:
    text = text.strip().lower().lstrip("v").split("+", 1)[0]
    out: list[tuple[int, int | str]] = []
    for part in re.findall(r"\d+|[a-z]+", text):
        if part.isdigit():
            out.append((1, int(part)))
        else:
            out.append((0, PRE_RANK.get(part, -5)))
    return out


def _generic_cmp(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        xa = ta[i] if i < len(ta) else (1, 0)
        xb = tb[i] if i < len(tb) else (1, 0)
        if xa[0] != xb[0]:  # number vs qualifier: a pre-release qualifier sorts before numbers
            return 1 if xa[0] > xb[0] else -1
        if xa[1] != xb[1]:
            return 1 if xa[1] > xb[1] else -1
    return 0


def compare(ecosystem: str, a: str, b: str) -> int:
    if ecosystem == "PyPI":
        try:
            va, vb = Version(a), Version(b)
            return (va > vb) - (va < vb)
        except InvalidVersion:
            pass
    return _generic_cmp(a, b)


def sort_key(ecosystem: str):
    return cmp_to_key(lambda a, b: compare(ecosystem, a, b))


def in_osv_range(ecosystem: str, version: str, events: list[dict]) -> bool:
    """OSV ECOSYSTEM/SEMVER range semantics: introduced <= v < fixed (or <= last_affected)."""
    affected = False
    ordered = sorted(
        (e for e in events if isinstance(e, dict)),
        key=lambda e: cmp_to_key(lambda x, y: compare(ecosystem, x, y))(
            "0" if next(iter(e.values())) in ("0", "") else str(next(iter(e.values())))),
    )
    for event in ordered:
        if "introduced" in event:
            start = str(event["introduced"])
            if start in ("0", "") or compare(ecosystem, version, start) >= 0:
                affected = True
        elif "fixed" in event:
            if compare(ecosystem, version, str(event["fixed"])) >= 0:
                affected = False
        elif "last_affected" in event:
            if compare(ecosystem, version, str(event["last_affected"])) > 0:
                affected = False
        elif "limit" in event and compare(ecosystem, version, str(event["limit"])) >= 0:
            affected = False
    return affected
