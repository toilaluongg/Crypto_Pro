"""Abstract values, objects and program state for the Java interpreter.

A value is a set of alternatives ("atoms"):
  ("c", x)  a known constant (str, int, float, bool or None)
  ("d",)    data computed only from constants; the content is not kept
  ("w", r)  from a non-cryptographic source: r is "prng" or "time"
  ("s",)    from SecureRandom
  ("u",)    unknown
  ("o", i)  reference to object i in the heap
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import product

Atom = tuple
Value = frozenset
UNKNOWN: Value = frozenset({("u",)})
STRONG: Value = frozenset({("s",)})
DATA: Value = frozenset({("d",)})
PRNG: Value = frozenset({("w", "prng")})
TIME: Value = frozenset({("w", "time")})
NULL: Value = frozenset({("c", None)})
MAX_ALTERNATIVES = 12
CONTENT = "content"  # the string a byte or char array was made from, until it is modified
REST = "*"  # array/collection slot for elements without a known index


def const(value: object) -> Value:
    return frozenset({("c", value)})


def join(*values: Value) -> Value:
    if len(values) == 2 and values[0] == values[1]:
        return values[0]
    merged = frozenset().union(*values)
    if len(merged) <= MAX_ALTERNATIVES:
        return merged
    kept = sorted(merged, key=repr)[:MAX_ALTERNATIVES - 1]
    return frozenset(kept) | UNKNOWN


def concrete(value: Value) -> list | None:
    """All alternatives as Python values, or None when any alternative is not a constant."""
    if value and all(a[0] == "c" for a in value):
        return [a[1] for a in value]
    return None


@dataclass
class Obj:
    cls: str
    fields: dict = field(default_factory=dict)

    def copy(self) -> Obj:
        return Obj(self.cls, dict(self.fields))


@dataclass
class State:
    env: dict[str, Value] = field(default_factory=dict)
    heap: dict[object, Obj] = field(default_factory=dict)
    alive: bool = True
    owned: set = field(default_factory=set)  # heap keys not shared with another state

    def copy(self) -> State:
        """Objects are shared until one side asks for a writable one."""
        self.owned = set()
        return State(dict(self.env), dict(self.heap), self.alive)

    def writable(self, key: object) -> Obj:
        if key not in self.owned:
            self.heap[key] = self.heap[key].copy()
            self.owned.add(key)
        return self.heap[key]

    def become(self, other: State) -> None:
        self.env, self.heap, self.alive, self.owned = (
            other.env, other.heap, other.alive, other.owned)


def _merge_objects(a: Obj, b: Obj) -> Obj:
    fields = {}
    for key in a.fields.keys() | b.fields.keys():
        # an index missing on one side reads the "rest" slot there
        left = a.fields.get(key, a.fields.get(REST) if isinstance(key, int) else None)
        right = b.fields.get(key, b.fields.get(REST) if isinstance(key, int) else None)
        fields[key] = left if right is None else right if left is None else join(left, right)
    if a.cls == "[]" and (CONTENT in a.fields) != (CONTENT in b.fields):
        fields.pop(CONTENT, None)
    return Obj(a.cls, fields)


def merge(states: Iterable[State]) -> State:
    live = [s for s in states if s.alive]
    if not live:
        return State(alive=False)
    result = live[0]
    if len(live) > 1:
        result.owned = set()
    for other in live[1:]:
        env = {}
        for name in result.env.keys() | other.env.keys():
            left, right = result.env.get(name), other.env.get(name)
            env[name] = left if right is None else right if left is None else join(left, right)
        heap = dict(result.heap)
        for key, obj in other.heap.items():
            mine = heap.get(key)
            if mine is not obj:
                heap[key] = obj if mine is None else _merge_objects(mine, obj)
        result = State(env, heap)
    return result


_ZERO: Value = frozenset({("c", 0)})
_ABSENT: Value = frozenset({("c", ""), ("c", None)})
_ORDER = ("unknown", "strong", "prng", "time", "const")


def origins(value: Value, heap: dict, depth: int = 0) -> set[str]:
    """Where the bytes may come from: const, prng, time, strong, unknown, null."""
    out: set[str] = set()
    for atom in value:
        if atom[0] == "c":
            out.add("null" if atom[1] is None else "const")
        elif atom[0] == "d":
            out.add("const")
        elif atom[0] == "w":
            out.add(atom[1])
        elif atom[0] == "s":
            out.add("strong")
        elif atom[0] == "o" and depth < 4 and atom[1] in heap:
            out |= _object_origins(heap[atom[1]], heap, depth)
        else:
            out.add("unknown")
    return out


def _object_origins(obj: Obj, heap: dict, depth: int) -> set[str]:
    if obj.cls not in ("[]", "Text", "List"):
        return {"unknown"}
    slots = [v for k, v in obj.fields.items() if k not in ("length", CONTENT)]
    if obj.cls == "[]":  # `new byte[n]` filled on another path, or padded with zeros
        slots = [written(v) for v in slots]
    parts = [origins(v, heap, depth + 1) - {"null"} for v in slots]
    parts = [p for p in parts if p]
    if not parts:
        return {"unknown" if obj.cls == "List" else "const"}
    return combine(parts)


def written(slot: Value) -> Value:
    """The elements that someone wrote: zeros of a new array and fillers beside unknown data go."""
    if ("u",) in slot:
        slot = frozenset(a for a in slot if a[0] != "c")
    return slot - _ZERO or slot


def combine(parts: list[set[str]]) -> set[str]:
    """Origins of data built from several parts: one random part makes the whole non-constant."""
    if not parts:
        return {"unknown"}
    unique = {frozenset(p) for p in parts}
    if len(unique) > 5:
        unique = {frozenset().union(*unique)}
    return {next(o for o in _ORDER if o in combo) for combo in
            product(*[[x if x != "null" else "const" for x in sorted(p)] for p in unique])}


_ATOM = {"unknown": ("u",), "strong": ("s",), "prng": ("w", "prng"), "time": ("w", "time"),
         "const": ("d",)}


def derive(values: Iterable[Value], heap: dict) -> Value:
    # `text == null ? "" : text`: the empty default stands for "no data", not for a fixed value
    return frozenset(_ATOM[o] for o in combine([origins(v - _ABSENT or v, heap) or {"unknown"}
                                                for v in values]))
