"""Program state for the JavaScript interpreter; atoms and joins are shared with the Java one.

Atoms on top of those in `java/values.py`:
  ("m", path)  a library object or function by its path, e.g. "crypto.createCipheriv"
  ("e", name)  a value fixed for the life of the process that the code does not show:
               "env:NAME" for an environment variable, "this:NAME", "var:NAME"
  ("f", id)    a function of the project together with the scope it was made in
  ("k", id)    a class of the project
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import chain, compress, count, islice, product
from operator import is_not

from ..java.values import (
    DATA,
    MAX_ALTERNATIVES,
    NULL,
    PRNG,
    REST,
    STRONG,
    TIME,
    UNKNOWN,
    Atom,
    Obj,
    Value,
    concrete,
    const,
    join,
)

__all__ = ["DATA", "NOTES", "NULL", "PRNG", "REST", "STRONG", "TIME", "UNKNOWN", "Atom", "Obj", "State",
           "Value", "concrete", "const", "derive", "held", "join", "merge", "origins"]


@dataclass
class State:
    """`base` holds what the top level of every module left behind; a run writes to `heap` only."""

    base: dict[object, Obj]
    heap: dict[object, Obj] = field(default_factory=dict)
    alive: bool = True
    owned: set = field(default_factory=set)
    truthy: frozenset = frozenset()  # environment variables proven to be set

    def get(self, key: object) -> Obj | None:
        found = self.heap.get(key)
        return found if found is not None else self.base.get(key)

    def copy(self) -> State:
        self.owned = set()
        return State(self.base, dict(self.heap), self.alive, set(), self.truthy)

    def writable(self, key: object) -> Obj | None:
        if key not in self.owned:
            found = self.get(key)
            if found is None:
                return None
            self.heap[key] = found.copy()
            self.owned.add(key)
        return self.heap[key]

    def add(self, key: object, obj: Obj) -> None:
        self.heap[key] = obj
        self.owned.add(key)

    def become(self, other: State) -> None:
        self.heap, self.alive, self.owned, self.truthy = (
            other.heap, other.alive, other.owned, other.truthy)


def _merge_objects(a: Obj, b: Obj) -> Obj:
    if a.cls == b.cls == "Buf" and ("blank" in a.fields) != ("blank" in b.fields):
        return b if "blank" in a.fields else a  # a loop or a branch filled it: not zeros
    fields = {}
    for key in a.fields.keys() | b.fields.keys():
        left, right = a.fields.get(key), b.fields.get(key)
        fields[key] = left if right is None else right if left is None else join(left, right)
    return Obj(a.cls, fields)


def merge(states: Iterable[State]) -> State:
    states = list(states)
    live = [s for s in states if s.alive]
    if not live:
        return State(states[0].base, alive=False)
    result = live[0]
    for other in live[1:]:
        heap, base = dict(result.heap), result.base
        ours, others = list(result.heap), list(other.heap)
        # branches are copies of one state, so their first keys are the same and mostly unchanged
        same = next(compress(count(), map(is_not, ours, others)), min(len(ours), len(others)))
        changed = compress(islice(others, same),
                           map(is_not, result.heap.values(), other.heap.values()))
        for key in chain(changed, islice(others, same, None)):
            theirs, mine = other.heap[key], heap.get(key)
            if mine is None:
                mine = base.get(key)
            if mine is not theirs:
                heap[key] = theirs if mine is None else _merge_objects(mine, theirs)
        for key in islice(ours, same, None):
            theirs = None if key in other.heap else base.get(key)
            if theirs is not None:
                heap[key] = _merge_objects(heap[key], theirs)
        result = State(result.base, heap, truthy=result.truthy & other.truthy)
    if len(live) > 1:
        result.owned = set()
    return result


NOTES = {"length", "view", "blank", "text"}  # fields of a buffer that are not its content
_RANK = {"u": 0, "s": 1, "e": 2, "w": 3, "d": 4}


def origins(value: Value, state: State, depth: int = 0) -> frozenset[Atom]:
    """Where the bytes may come from, as the atoms u, s, e, w, d; null, undefined and "" say nothing."""
    out: set[Atom] = set()
    for atom in value:
        kind = atom[0]
        if kind == "c":
            if atom[1] is not None and atom[1] != "":
                out.add(("d",))
        elif kind in _RANK:
            out.add(atom)
        elif kind == "o" and depth < 5:
            obj = state.get(atom[1])
            if obj is None or obj.cls not in ("Buf", "[]"):
                out.add(("u",))
                continue
            if obj.fields.get("length") == const(0):
                continue
            parts = [origins(v, state, depth + 1) for k, v in obj.fields.items() if k not in NOTES]
            out |= combine([p for p in parts if p])
        else:
            out.add(("u",))
    return frozenset(out)


def combine(parts: list[frozenset[Atom]]) -> set[Atom]:
    """Data made of several parts is as unpredictable as its best part, and unknown if one is."""
    if not parts:
        return {("u",)}
    unique = set(parts)
    if len(unique) > 5:
        unique = {frozenset().union(*unique)}
    out = set()
    for combo in product(*[sorted(p, key=repr) for p in unique]):
        out.add(min(combo, key=lambda a: (_RANK[a[0]], a == ("w", "time"), repr(a))))
        if len(out) > MAX_ALTERNATIVES:
            return {("u",)}
    return out


def derive(values: Iterable[Value], state: State) -> Value:
    return frozenset(combine([o for o in (origins(v, state) for v in values) if o]))


def held(name: str) -> Value:
    return frozenset({("e", name)})
