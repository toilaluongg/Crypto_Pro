"""Values kept in a place that outlives one call: a module variable, a static or instance field, a
`Map`, a file.

One function writes such a place and another reads it, so a single run cannot say what it holds.
The interpreter records every write. When each write that the code spells was seen, and none of them
stored something unknown, random or configured, the project is read a second time with the joined
value. One write that was not seen, or not understood, and the place stays unknown as before: a
buffer of zeros may be the placeholder that the missing write fills.

A place is (kind, owner, name): kind "var", "prop", "each" (an element of a table) or "file".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from tree_sitter import Node

from ..naming import key_name
from .program import (
    FILLS_ITS_OBJECT,
    FUNCTIONS,
    Module,
    Program,
    callee_of,
    function_name,
    last_name,
    text,
    walk,
)
from .values import NOTES, PRNG, UNKNOWN, State, Value, origins

Place = tuple
FILE_WRITERS = {"writeFile", "writeFileSync", "outputFile", "outputFileSync"}
FILE_READERS = {"readFile", "readFileSync"}
FILLS = {"randomFillSync", "randomFill", "getRandomValues", "randombytes_buf", "copy"}
SECRET = re.compile(r"key|secret|pass|salt|nonce|iv$|token|seed", re.IGNORECASE)
_ASSIGNS = {"assignment_expression", "augmented_assignment_expression", "update_expression"}
_PLAIN = {"", "=", "||=", "??=", "&&="}
_CLASSES = {"class_declaration", "class", "abstract_class_declaration"}
_SELF = {"this", "self", "that", "_this", "_self"}
_INNER = {"parenthesized_expression", "non_null_expression", "as_expression"}


@dataclass(frozen=True)
class Write:
    node: int
    path: str
    name: str
    receiver: str  # "" for a variable, "this", or the last name before the dot
    owner: int  # class around it
    element: bool  # `table[id] = x`, `table.set(id, x)`
    clear: bool  # the value is an expression of the code, not bytes filled in by a call
    function: Node | None
    step: bool = False  # n++, n += 1, n = n + 1
    reset: bool = False  # n = 0


def freeze(value: Value, state: State, depth: int = 0) -> Value:
    """A value without references to one state. null, undefined, false and "" hold nothing."""
    out: set = set()
    for atom in value:
        if atom[0] == "c":
            if atom[1] is not None and atom[1] is not False and atom[1] != "":
                out.add(atom)
            continue
        obj = state.get(atom[1]) if atom[0] == "o" else None
        if obj is None:
            out.add(atom if atom[0] in "dwse" else ("u",))
        elif obj.cls == "Json":
            out |= freeze(obj.fields["value"], state, depth)
        elif obj.cls == "[]":
            out.add(("u",))  # a list of names or settings, hardly ever of key bytes
        elif obj.cls == "{}" and depth < 3:
            out.add(("obj", frozenset((name, freeze(item, state, depth + 1))
                                      for name, item in obj.fields.items() if name not in NOTES)))
        else:
            out |= origins(frozenset({atom}), state)
    return frozenset(out)


def weak(value: Value, name: str) -> bool:
    """Fixed bytes, Math.random, or a string whose name says that it is secret. A flag, a timeout or
    the name of a browser is kept in the same way, but tells nothing about a key."""
    return bool(value) and all(
        a[0] == "d" or a == PRNG
        or a[0] == "c" and isinstance(a[1], str) and SECRET.search(name) is not None
        or a[0] == "obj" and any(weak(v, field) for field, v in a[1]) for a in value)


def thaw(value: Value, make: Callable, state: State) -> Value:
    """The value as objects of this state. `make` is `Interpreter.new`."""
    out: set = set()
    for atom in value:
        if atom[0] == "obj":
            out |= make("{}", state, {name: thaw(item, make, state) or UNKNOWN
                                      for name, item in atom[1]})
        else:
            out.add(atom)
    return frozenset(out)


def receiver(node: Node | None) -> str:
    name = last_name(node) if node is not None and node.type != "this" else "this"
    return "this" if name in _SELF else name


def _counts(node: Node) -> tuple[bool, bool]:
    if node.type == "update_expression":
        return text(node.child_by_field_name("operator")) == "++", False
    left, right = text(node.child_by_field_name("left")), node.child_by_field_name("right")
    if text(node.child_by_field_name("operator")) == "+=":
        return right is not None and right.type == "number", False
    if right is not None and right.type == "binary_expression" and left:
        return re.fullmatch(re.escape(left) + r"\s*\+\s*\d+n?", text(right)) is not None, False
    return False, right is not None and right.type == "number"


class Memory:
    def __init__(self, program: Program, tests: set[str] = frozenset()) -> None:
        self.program = program
        self.stored: dict[Place, dict[int, Value]] = {}
        self.unclear: set[int] = set()  # writes whose target or value was not understood
        self.pending: list[tuple[int, Place | None, Value]] = []
        self.wanted: dict[Place, set[int]] = {}  # with the functions whose run read it
        self.known: dict[Place, Value] = {}
        self.root: dict[int, int] = {}  # class -> the first class it extends, as syntax nodes
        self.writes: dict[str, list[Write]] = {}
        self.by_node: dict[int, Write] = {}
        self.makers: list[Write] = []  # functions that hand out a key and may reach no cipher
        for path, module in program.modules.items():
            if path not in tests:
                self._study(module)

    # ------------------------------------------------------------------ writes in the code
    def _study(self, module: Module) -> None:
        stack: list[tuple[Node, Node | None, int]] = [(module.root, None, 0)]
        while stack:
            node, function, owner = stack.pop()
            if node.type in FUNCTIONS:
                function = node
            elif node.type in _CLASSES:
                owner = node.id
            if function is not None and module.uses_library and self._hands_out(node, module):
                self.makers.append(Write(node.id, module.path, "", "", owner, False, True, function))
            for target, element, clear in self._targets(node):
                write = self._describe(node, target, element, clear, module, function, owner)
                if write is not None:
                    self.writes.setdefault(write.name, []).append(write)
                    self.by_node[node.id] = write
            stack.extend((c, function, owner) for c in node.named_children)

    def _hands_out(self, node: Node, module: Module) -> bool:
        if node.type in FUNCTIONS:
            return key_name(function_name(node), module.text)
        if node.type == "shorthand_property_identifier":
            return key_name(text(node), module.text)
        if node.type == "pair":
            return key_name(text(node.child_by_field_name("key")).strip("'\""), module.text)
        return node.type == "call_expression" and last_name(callee_of(node)) in FILE_WRITERS \
            and key_name(text(node.child_by_field_name("arguments")).split(",")[0])

    @staticmethod
    def _targets(node: Node) -> Iterator[tuple[Node, bool, bool]]:
        """(what is written, whether it is one element, whether the value is spelled)"""
        if node.type in _ASSIGNS:
            left = node.child_by_field_name("left") or node.child_by_field_name("argument")
            while left is not None and left.type in _INNER:
                left = left.named_children[0]
            clear = node.type != "update_expression" and text(
                node.child_by_field_name("operator")) in _PLAIN
            if left is not None and left.type == "subscript_expression":
                yield left.child_by_field_name("object"), True, clear
            elif left is not None:
                yield left, False, clear
        elif node.type == "call_expression":
            callee, arguments = callee_of(node), node.child_by_field_name("arguments")
            name = last_name(callee)
            args = [a for a in arguments.named_children if a.type != "comment"] \
                if arguments is not None else []
            if name in FILE_WRITERS and args:
                yield node, False, True
            elif callee is not None and callee.type == "member_expression" and (
                    name == "set" or FILLS_ITS_OBJECT.match(name)):
                yield callee.child_by_field_name("object"), name == "set", name == "set"
            if name in FILLS and args:
                yield args[0], False, False

    def _describe(self, node: Node, target: Node, element: bool, clear: bool, module: Module,
                  function: Node | None, owner: int) -> Write | None:
        while target.type in (*_INNER, "subscript_expression"):
            target = target.child_by_field_name("object") or target.named_children[0]
        if target is node:
            shown = self.path_text(self.first(node), function)
            return Write(node.id, module.path, shown, "file", owner, False, True, function)
        step, reset = _counts(node)
        if target.type == "identifier":
            return Write(node.id, module.path, text(target), "", owner, element, clear, function,
                         step, reset)
        if target.type != "member_expression":
            return None
        holder = target.child_by_field_name("object")
        if function is not None and holder.type == "this" and not element and text(
                function.child_by_field_name("name")) == "constructor":
            return None  # the interpreter runs the constructor itself
        return Write(node.id, module.path, text(target.child_by_field_name("property")),
                     receiver(holder), owner, element, clear, function, step, reset)

    @staticmethod
    def first(call: Node) -> Node:
        return next(a for a in call.child_by_field_name("arguments").named_children
                    if a.type != "comment")

    @staticmethod
    def path_text(node: Node, function: Node | None) -> str:
        """The way a path is spelled; a local variable stands for the expression it was given."""
        shown = text(node)
        if node.type != "identifier" or function is None:
            return shown
        for item in walk(function):
            if item.type == "variable_declarator" and text(item.child_by_field_name("name")) == shown \
                    and item.child_by_field_name("value") is not None:
                return text(item.child_by_field_name("value"))
        fields = function.child_by_field_name("parameters")
        if fields is not None and any(text(c).split("=")[0].split(":")[0].strip("? ") == shown
                                      for c in fields.named_children):
            return f"{function.id}:{shown}"  # each caller may mean another file
        return shown

    # ------------------------------------------------------------------ writes seen in a run
    def write(self, node: Node, places: list[Place | None], value: Value) -> None:
        if node.id in self.by_node:
            self.pending += [(node.id, place, value) for place in places or [None]]

    def settle(self, state: State, finished: bool) -> None:
        """A buffer may be filled after it was stored, so values are read at the end of a run."""
        for node, place, value in self.pending if finished else ():
            if place is None:
                self.unclear.add(node)
                continue
            seen = self.stored.setdefault(place, {})
            seen[node] = seen.get(node, frozenset()) | freeze(value, state)
        self.pending = []

    # ------------------------------------------------------------------ reading a place
    def read(self, place: Place, reader: int) -> Value | None:
        self.wanted.setdefault(place, set()).add(reader)
        return self.known.get(place)

    def _concerns(self, write: Write, place: Place) -> bool:
        kind, owner, _ = place
        if kind == "file":
            return write.receiver == "file" and write.path == owner
        if write.receiver == "file":
            return False
        if kind == "each" and not write.element:
            return False
        if kind == "var" or owner[0] == "table" and not owner[3]:
            return write.path == owner[1] and write.receiver == ""
        if owner[0] == "class":
            return write.receiver == "this" and self.root.get(write.owner) == owner[1]
        if owner[0] == "table":  # `this.keys = new Map()`
            return write.receiver == owner[3]
        # a static field or a property of an object of the module: named by its holder
        return write.receiver == owner[2] or owner[0] == "static" and write.receiver == "this" \
            and write.owner == owner[1]

    def expected(self, place: Place) -> list[Write]:
        """The writes in the code that may concern a place."""
        return [w for w in self.writes.get(place[2], ()) if self._concerns(w, place)]

    def _seen(self) -> set[int]:
        return {n for nodes in self.stored.values() for n in nodes} | self.unclear

    def missing(self) -> list[Write]:
        """Writes of wanted places in functions that were not run."""
        seen, found = self._seen(), {}
        for place in self.wanted:
            for write in self.expected(place):
                if write.clear and write.node not in seen and write.function is not None:
                    found.setdefault(write.function.id, write)
        return list(found.values())

    def learn(self) -> set[int]:
        """Joins the writes of every wanted place. Gives the functions that read a weak one."""
        seen, readers = self._seen(), set()
        for place in self.wanted.keys() - self.known.keys():
            writes = self.expected(place)
            if not writes or any(not w.clear or w.node in self.unclear or w.node not in seen
                                 for w in writes):
                continue
            value = frozenset().union(*self.stored.get(place, {}).values())
            if weak(value, place[2]):
                self.known[place] = value
                readers |= self.wanted[place] - {0}
        return readers
