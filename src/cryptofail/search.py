"""Finding a failure without a model: try every attack, with columns chosen by name or by force."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice, product

from .attacks import ATTACKS, SCHEMES, Attack, Proof, prove
from .attacks.common import decode
from .reading import Table


# A repeated GCM nonce also repeats the keystream, so the general failure is tried last.
ORDER = sorted(ATTACKS, key=lambda id: id == "keystream_reuse")


@dataclass
class Found:
    """What a search ended with. `tried` counts attacks that were run on some columns."""

    failure: str | None
    proof: Proof | None
    columns: dict[str, str]
    tried: int
    seconds: float


def _required(attack: Attack) -> list[str]:
    return [role for role, spec in attack.roles.items() if "?" not in spec]


def _last_name(path: str) -> str:
    parts = [p for p in path.split(".") if p != "*"]
    return re.sub(r"[*\d]+$", "", parts[-1] if parts else path).strip("_-").lower()


def by_name(table: Table, names: dict[tuple[str, str], set[str]], fuzzy: bool,
            per_attack: int = 30) -> Iterator[tuple[str, dict[str, str]]]:
    """Columns whose name is a known name for the role; `fuzzy` also takes similar names."""
    from difflib import SequenceMatcher

    def fits(path: str, known: set[str]) -> bool:
        name = _last_name(path)
        return name in known or fuzzy and any(
            len(k) > 2 and (k in name or SequenceMatcher(None, k, name).ratio() > 0.75)
            for k in known)

    for id in ORDER:
        attack = ATTACKS[id]
        options = [[p for p in table if fits(p, names[id, role])] or
                   ([""] if role not in _required(attack) else []) for role in attack.roles]
        yield from _assignments(id, attack, options, per_attack)


def by_force(table: Table, per_attack: int = 5000) -> Iterator[tuple[str, dict[str, str]]]:
    """Every assignment of columns whose values can be read as the role's kind, names ignored."""
    for id in ORDER:
        attack = ATTACKS[id]
        options = []
        for role, spec in attack.roles.items():
            kind = spec.rstrip("*?")
            fitting = [p for p, values in table.items() if _can_be(values[0], kind)]
            options.append(fitting + ([""] if role not in _required(attack) else []))
        yield from _assignments(id, attack, options, per_attack)


def _can_be(value: str, kind: str) -> bool:
    if kind in ("text", "msg"):
        return True
    for scheme in SCHEMES:
        try:
            decode(value, kind, scheme)
            return True
        except ValueError:
            continue
    return False


def _assignments(id: str, attack: Attack, options: list[list[str]], limit: int
                 ) -> Iterator[tuple[str, dict[str, str]]]:
    distinct = (c for c in product(*options) if len(set(filter(None, c))) == sum(map(bool, c)))
    for choice in islice(distinct, limit):
        yield id, {role: p for role, p in zip(attack.roles, choice, strict=True) if p}


def search(table: Table, candidates: Iterator[tuple[str, dict[str, str]]],
           seconds: float = 30.0) -> Found:
    """Run candidates in order until one is proven or the time is up."""
    start, tried = time.monotonic(), 0
    for id, columns in candidates:
        if time.monotonic() - start > seconds:
            break
        tried += 1
        if proof := prove(id, {role: table.get(path, []) for role, path in columns.items()}):
            return Found(id, proof, columns, tried, time.monotonic() - start)
    return Found(None, None, {}, tried, time.monotonic() - start)
