"""Context-sensitive abstract interpreter for JavaScript and TypeScript.

Every module's top level is run once, imports first. Then each function that can reach a
cryptographic call is run, callers before the functions they call. Project functions are followed
at each call with the arguments given there; closures see the scope they were made in. Library
calls are modelled in `node_crypto.py`. Whatever is not modelled gives an unknown value, which
never raises a finding.
"""

from __future__ import annotations

import math
import operator
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import count, product

from tree_sitter import Node

from .memory import Memory, freeze, receiver, thaw, weak
from .program import (
    FUNCTIONS,
    Module,
    Program,
    callee_of,
    function_name,
    is_await,
    last_name,
    parameters,
    pattern_names,
    text,
)
from .values import (
    NOTES,
    NULL,
    REST,
    UNKNOWN,
    Obj,
    State,
    Value,
    concrete,
    const,
    derive,
    held,
    join,
    merge,
    origins,
)

MAX_DEPTH = 14
MAX_UNROLL = 40
MAX_ELEMENTS = 12
MAX_READINGS = 2
ENCODES = re.compile(r"(?:(?:bytes|buffer|array)?_?to_?)?(?:base_?(?:16|32|58|62|64)|hex)_?(?:url)?"
                     r"(?:encode)?$|encode(?:_?(?:base_?\d\d|hex))?$", re.IGNORECASE)
# a buffer is only looked at: verifyKey(key), getPublicKey(key)
READS = re.compile(r"(?:get|to|is|verify|encode|sign|publicKey|sha)(?:[A-Z0-9_]|$)(?!andom)|privateKeyVerify")
MAX_TABLE = 12  # functions of a table, `actions[name](...)`, that are tried one by one
MAX_HELPER_DEPTH = 5  # nesting of calls that cannot reach a sink themselves
STEPS_PER_ROOT = 12_000
STEPS_PER_MODULE = 60_000
STEPS_PER_STATEMENT = 8_000  # one statement at the top level, e.g. `main()`
STEPS_IN_ALL = 1_200_000
UNDEFINED = NULL
_GLOBAL_OBJECTS = {"window", "globalThis", "self", "global"}
_COMPARE = {"==": operator.eq, "===": operator.eq, "!=": operator.ne, "!==": operator.ne,
            "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}
_MATH = {"+": operator.add, "-": operator.sub, "*": operator.mul, "%": operator.mod,
         "/": operator.truediv, "**": operator.pow, "&": operator.and_, "|": operator.or_,
         "^": operator.xor, "<<": operator.lshift, ">>": operator.rshift}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "f": "\f", "v": "\v"}
_PASS_THROUGH = {"__importDefault", "__importStar", "_interopRequireDefault", "__toESM",
                 "_interopRequireWildcard", "_interopDefault", "interopDefault", "__toCommonJS",
                 "_interopDefaultLegacy", "_interopNamespace", "__importStar2"}
# the switch that TypeScript and Babel make of an async function for old JavaScript engines
_MACHINE = re.compile(r"\(?(\w+)\.(?:label|next|n|prev\s*=\s*\w+\.next)\)?")
_AWAITERS = {"__awaiter", "_asyncToGenerator", "__async", "asyncToGenerator"}


class BudgetExceeded(Exception):
    pass


# what ends the reading of one entry point; the scan goes on and names the place it did not read
STOPPED = (BudgetExceeded, RecursionError, ValueError, TypeError, LookupError, ArithmeticError,
           AttributeError)


@dataclass
class Closure:
    node: Node
    scope: object
    module: Module
    this: Value | None  # arrow functions keep the `this` they were made with
    owner: int | None = None  # class


@dataclass
class ClassInfo:
    node: Node
    scope: object
    module: Module
    parent: Value
    methods: dict[str, Node] = field(default_factory=dict)
    statics: dict[str, Node] = field(default_factory=dict)
    fields: list[tuple[str, Node | None, bool]] = field(default_factory=list)
    changed: set[str] = field(default_factory=set)  # `this.x` written outside the constructor
    name: str = ""


class Frame:
    def __init__(self, module: Module, node: Node, scope: object, this: Value,
                 owner: int | None = None) -> None:
        self.module, self.node, self.scope, self.this, self.owner = module, node, scope, this, owner
        self.returns: list[tuple[Value, State]] = []
        self.breaks: list[list[State]] = []
        self.continues: list[list[State]] = []
        self.name = function_name(node) if node.type in FUNCTIONS else "<module>"
        self.fid = 0  # closure that is run
        self.site: Node | None = None  # the call that started it
        self.inline = False  # a callback handed to code that is not followed
        self.machine: tuple[str, object, dict] | None = None  # see `_state_machine`


class Interpreter:
    def __init__(self, program: Program, library: object,
                 is_test: Callable[[str], bool] = lambda _: False,
                 memory: Memory | None = None) -> None:
        self.program, self.is_test = program, is_test
        self.memory = memory or Memory(program)
        self.tables: dict[object, tuple] = {}  # `{}` or a Map -> the place of its elements
        self.holders: dict[object, tuple] = {}  # object made at the top level -> owner of its places
        self.starts: dict[str, set[Value]] = {}  # "var:n", "this:n" -> the value it has at first
        self.initial: dict[tuple, Value] = {}  # field of an `instance` -> what the constructor left
        self.library = library
        self.ids = count(1)
        self.closures: dict[int, Closure] = {}
        self.classes: dict[int, ClassInfo] = {}
        self.scopes: dict[object, tuple[object, int]] = {}  # scope -> (parent, function node id)
        self.made_in: dict[int, str] = {}  # object made at the top level -> module path
        self.base: dict[object, Obj] = {}
        self.running: list[str] = []  # modules being run
        self.done: set[str] = set()
        self.visited: set[int] = set()
        self.waiting: list[int] = []
        self.frames: list[Frame] = []
        self.sites: list[tuple[str, int]] = []
        self.steps, self.limit, self.total = 0, STEPS_PER_ROOT, 0
        self.helpers = 0
        self.max_depth = MAX_DEPTH
        self.incomplete: list[str] = []
        self.without_calls = 0
        self.hot, self.direct, self.modules, self.called = program.relevant()

    # ------------------------------------------------------------------ entry points
    def run(self) -> None:
        tests = [p for p in self.modules if self.is_test(p)]
        for group in ([p for p in self.modules if p not in set(tests)], tests):
            for path in group:
                self.load(path)
            roots = [fid for fid in list(self.closures) if self.closures[fid].node.id in self.hot]
            roots += self._methods()
            names = {fid: function_name(self.closures[fid].node) for fid in roots}
            first = [f for f in roots if names[f] not in self.called]
            rest = [f for f in roots if names[f] in self.called]
            for fid in [*first, *rest]:
                self._start(fid, State(self.base))
            if group is not tests:
                self._run_writers()
                for _ in range(MAX_READINGS):  # a stored value turned out to be weak
                    for fid in sorted(self.memory.learn()):
                        self._start(fid, State(self.base), again=True)

    def _run_writers(self) -> None:
        """`function init() { key = Buffer.alloc(32); }` reaches no cipher, but fills what one uses."""
        for write in [*self.memory.missing(), *self.memory.makers]:
            node = write.function
            fid = next((f for f, c in self.closures.items() if c.node.id == node.id), None)
            if fid is None:
                owner = next(((cid, info) for cid, info in self.classes.items() if node in (
                    *info.methods.values(), *info.statics.values())), None)
                if owner is None:
                    continue
                this = frozenset({("k", owner[0])}) if node in owner[1].statics.values() else None
                fid = next(iter(self.function(node, owner[1].scope, owner[1].module, this,
                                              owner[0])))[1]
            self._start(fid, State(self.base), any_function=True)

    def _methods(self) -> list[int]:
        found = []
        for cid, info in list(self.classes.items()):
            for node in [*info.methods.values(), *info.statics.values()]:
                if node.id in self.hot:
                    fid = self.function(node, info.scope, info.module, None, cid)
                    found.append(int(next(iter(fid))[1]))
        return found

    def _start(self, fid: int, state: State, any_function: bool = False,
               again: bool = False) -> None:
        """Runs a function that no followed call reached, with unknown arguments."""
        queue = [(fid, state)]
        while queue:
            fid, state = queue.pop(0)
            closure = self.closures[fid]
            if closure.node.id in self.visited and not again or not (
                    any_function or again or closure.node.id in self.hot):
                continue
            any_function = again = False
            exhausted = self.total > STEPS_IN_ALL
            if exhausted and closure.node.id not in self.direct:
                continue
            for self.max_depth in (1,) if exhausted else (MAX_DEPTH, 1):
                self.steps, self.limit, self.helpers = 0, STEPS_PER_ROOT, 0
                self.frames, self.sites, self.waiting = [], [], []
                trial = state.copy()
                try:
                    this = closure.this
                    if this is None:
                        this = self.instance(closure.owner, trial) if closure.owner else UNKNOWN
                    self.invoke(fid, this, None, trial)
                    finished = True
                except STOPPED:
                    finished = False
                self.library.settle(self, trial)
                self.memory.settle(trial, finished and not self.is_test(closure.module.path))
                self.total += self.steps
                if finished:
                    break
                self.without_calls += self.max_depth > 1
            else:
                self.incomplete.append(f"{closure.module.path}:{function_name(closure.node)}")
            trial.alive = True
            queue += [(f, trial) for f in self.waiting]

    def load(self, path: str) -> None:
        """Runs the top level of a module once; its results become part of the shared base."""
        if path in self.done or path in self.running:
            return
        module = self.program.modules[path]
        self.running.append(path)
        saved = (self.steps, self.limit, self.frames, self.sites, self.helpers, self.max_depth)
        self.steps, self.limit, self.helpers = 0, STEPS_PER_MODULE, 0
        self.frames, self.sites, self.max_depth = [], [], MAX_DEPTH
        state = State(self.base)
        self.base.setdefault(("exports", path), Obj("{}"))
        self.base.setdefault(("module", path), Obj("{}", {
            "exports": frozenset({("o", ("exports", path))})}))
        scope = ("scope", next(self.ids))
        self.scopes[scope] = (None, module.root.id)
        state.add(scope, Obj("scope"))
        frame = Frame(module, module.root, scope, frozenset({("o", ("exports", path))}))
        self.frames.append(frame)
        waiting, self.memory.pending = self.memory.pending, []
        finished = not self.is_test(path)
        try:
            self.block(module.root, state, frame)
        except STOPPED:
            self.incomplete.append(f"{path}:<module>")
            finished = False
        self.library.settle(self, state)
        self.memory.settle(state, finished)
        self.memory.pending = waiting
        self.total += self.steps
        self.base.update(state.heap)
        self.steps, self.limit, self.frames, self.sites, self.helpers, self.max_depth = saved
        self.running.pop()
        self.done.add(path)

    def exports(self, path: str, state: State) -> Value:
        self.load(path)
        box = state.get(("module", path))
        return box.fields["exports"] if box is not None else UNKNOWN

    @property
    def in_function(self) -> bool:
        return len(self.frames) > 1 or bool(self.frames) and self.frames[0].name != "<module>"

    # ------------------------------------------------------------------ objects
    def new(self, cls: object, state: State, fields: dict | None = None) -> Value:
        key = next(self.ids)
        state.add(key, Obj(cls, fields or {}))
        if len(self.frames) == 1 and self.frames[0].name == "<module>":
            self.made_in[key] = self.frames[0].module.path
        return frozenset({("o", key)})

    def objects(self, value: Value, state: State, write: bool = False) -> list[Obj]:
        found = [(state.writable if write else state.get)(a[1]) for a in value if a[0] == "o"]
        return [o for o in found if o is not None]

    def function(self, node: Node, scope: object, module: Module, this: Value | None,
                 owner: int | None = None) -> Value:
        fid = next(self.ids)
        self.closures[fid] = Closure(node, scope, module, this, owner)
        self.waiting.append(fid)
        return frozenset({("f", fid)})

    # ------------------------------------------------------------------ places that outlive a call
    def recall(self, place: tuple, current: Value | None, state: State) -> Value | None:
        """What the project stores there, when all of it is known and weak; see `memory.py`."""
        start = self.frames[0] if self.frames[0].fid else self.frames[-1]
        known = self.memory.read(place, start.fid)
        if known is None:
            return None
        now = freeze(current, state) if current else frozenset()
        if now and not weak(now, place[2]):
            return None
        return join(thaw(known | now, self.new, state))

    def owner_of(self, atom: tuple, state: State) -> tuple | None:
        """Whose property `atom.name` is. None when that is not known."""
        if atom[0] == "k":
            info = self.classes[atom[1]]
            return ("static", info.node.id, info.name)
        obj = state.get(atom[1]) if atom[0] == "o" else None
        if obj is None:
            return None
        if isinstance(obj.cls, tuple) and obj.cls[0] == "class":
            node = self.classes[obj.cls[1]].node.id
            return ("class", self.memory.root.get(node, node))
        if isinstance(atom[1], tuple) and atom[1][0] == "exports":
            return ("object", atom[1], "exports")
        return self.holders.get(atom[1], ("local", 0, ""))

    def hold(self, value: Value, node: Node, table: bool) -> Value:
        """Remembers under which name an object literal or a Map was made."""
        key, parent = next(iter(value))[1], node.parent
        while parent is not None and parent.type in ("as_expression", "parenthesized_expression",
                                                     "satisfies_expression"):
            parent = parent.parent
        kind = parent.type if parent is not None else ""
        if kind == "variable_declarator":
            holder, name = "", text(parent.child_by_field_name("name"))
        elif kind == "assignment_expression":
            left = parent.child_by_field_name("left")
            if left.type != "member_expression":
                return value
            holder = receiver(left.child_by_field_name("object"))
            name = text(left.child_by_field_name("property"))
        elif kind in ("field_definition", "public_field_definition"):
            static = any(c.type == "static" for c in parent.children)
            body = parent.parent.parent if parent.parent is not None else None
            holder = text(body.child_by_field_name("name")) if static and body is not None \
                else "this"
            name = text(parent.child_by_field_name("property") or parent.child_by_field_name("name"))
        else:
            return value
        path = self.frames[-1].module.path
        self.holders[key] = ("object", node.id, name)
        if table:
            self.tables[key] = ("each", ("table", path, node.id, holder), name)
        return value

    def is_counter(self, held_name: str) -> bool:
        """`n` starts as a number in the code and is only ever increased or set to a number."""
        name = held_name.split(":")[1]
        starts, writes = self.starts.get(held_name), self.memory.writes.get(name, [])
        return bool(starts) and bool(writes) and all(
            len(v) == 1 and isinstance(next(iter(v))[1], int) for v in starts
            if next(iter(v))[0] == "c") and all(next(iter(v))[0] == "c" for v in starts) \
            and any(w.step for w in writes) and all(w.step or w.reset for w in writes)

    def is_table(self, value: Value, name: str, path: str) -> bool:
        """A Map or a `{}` of which the code only replaces elements, never the table itself."""
        return bool(value) and all(a[0] == "o" and a[1] in self.tables for a in value) and all(
            w.element for w in self.memory.writes.get(name, ()) if w.path == path)

    def _overwritten(self, key: object, name: str) -> bool:
        """`config.key` made at the top level of a module and assigned by some function."""
        home = self.made_in.get(key) if isinstance(key, int) else (
            key[1] if isinstance(key, tuple) and key[0] == "exports" else None)
        if home is None or not self.in_function:
            return False
        module = self.program.modules.get(home)
        return module is not None and (name in module.written or any(
            name in other.written and home in other.imports
            for other in self.program.modules.values()))

    def get(self, value: Value, name: str, state: State) -> Value:
        """`value.name`"""
        out: list[Value] = []
        for atom in value:
            kind = atom[0]
            if kind == "m":
                out.append(self.library.member(atom[1], name))
            elif kind == "o":
                out.append(self._field(atom, name, state))
            elif kind == "f":
                bag = state.get(("props", atom[1]))
                if name == "prototype":
                    out.append(self._bag(("proto", atom[1]), state))
                elif bag is not None and name in bag.fields:
                    out.append(bag.fields[name])
                else:
                    out.append(value if name == "default" else UNKNOWN)
            elif kind == "k":
                out.append(self._static(atom[1], name, state))
            elif kind == "c" and isinstance(atom[1], str | bytes) and name == "length":
                out.append(const(len(atom[1])))
            elif kind == "c" and atom[1] is None:
                out.append(UNDEFINED)
            elif kind == "u" and name == "subtle":  # getCrypto().subtle: only WebCrypto has it
                out.append(frozenset({("m", "crypto.subtle")}))
            else:
                out.append(derive([frozenset({atom})], state)
                           if kind in "swd" and name != "length" else UNKNOWN)
        return join(*out) if out else UNKNOWN

    def _bag(self, key: object, state: State) -> Value:
        if state.get(key) is None:
            state.add(key, Obj("{}", {}))
        return frozenset({("o", key)})

    def _field(self, atom: tuple, name: str, state: State) -> Value:
        obj = state.get(atom[1])
        if obj is None:
            return UNKNOWN
        if self._overwritten(atom[1], name):
            value = obj.fields.get(name)
            if value and self.is_table(value, name, self.made_in.get(atom[1], "")):
                return value
            owner = self.owner_of(atom, state)
            known = self.recall(("prop", owner, name), value, state) \
                if owner and owner[0] == "object" else None
            return known if known is not None else UNKNOWN
        if (atom[1], name) in self.initial and obj.fields.get(name) in (None, held(f"this:{name}")):
            known = self.recall(("prop", self.owner_of(atom, state), name),
                                thaw(self.initial[atom[1], name], self.new, state), state)
            if known is not None:
                return known
        if name in obj.fields:
            value = obj.fields[name]
            if self.in_function and (atom[1] in self.made_in or isinstance(atom[1], tuple)):
                return self.aged(value, name, state)
            return value
        if isinstance(obj.cls, tuple):
            found = self._method(obj.cls, name, atom, state)
            if found is not None:
                return found
            return UNKNOWN
        if obj.cls in ("Buf", "[]") and name in ("buffer", "bytes", "words"):
            return frozenset({atom})
        if name == "default":
            return frozenset({atom})  # `import x from` a CommonJS module
        if REST in obj.fields:
            return obj.fields[REST] if obj.cls in ("Buf", "[]") and name != "length" else UNKNOWN
        # an object made at the top level may get more properties in another module
        return UNDEFINED if obj.cls == "{}" and atom[1] not in self.made_in \
            and not isinstance(atom[1], tuple) else UNKNOWN

    def _method(self, cls: tuple, name: str, atom: tuple, state: State) -> Value | None:
        this = frozenset({atom})
        if cls[0] == "function":  # function Foo() {}; Foo.prototype.bar = function () {}
            bag = state.get(("proto", cls[1]))
            return bag.fields.get(name) if bag is not None else None
        seen = 0
        cid = cls[1]
        while cid is not None and seen < 8:
            info = self.classes[cid]
            if name in info.methods:
                node = info.methods[name]
                made = self.function(node, info.scope, info.module, this, cid)
                if any(c.type == "get" for c in node.children):
                    return self.invoke(next(iter(made))[1], this, [], state)
                return made
            if name in info.changed:
                return held(f"this:{name}")
            cid = next((a[1] for a in info.parent if a[0] == "k"), None)
            seen += 1
        return None

    def _static(self, cid: int, name: str, state: State) -> Value:
        info = self.classes[cid]
        bag = state.get(("static", cid))
        if bag is not None and name in bag.fields:
            value = bag.fields[name]
            if name not in info.module.written or self.is_table(value, name, info.module.path):
                return value
            known = self.recall(("prop", ("static", info.node.id, info.name), name), value, state)
            return known if known is not None else UNKNOWN
        if name in info.statics:
            return self.function(info.statics[name], info.scope, info.module,
                                 frozenset({("k", cid)}), cid)
        parent = next((a[1] for a in info.parent if a[0] == "k"), None)
        if parent is not None:
            return self._static(parent, name, state)
        return frozenset({("k", cid)}) if name == "default" else UNKNOWN

    def put(self, target: Value, name: str, value: Value, state: State) -> None:
        for atom in target:
            obj = None
            if atom[0] == "o":
                obj = state.writable(atom[1])
            elif atom[0] == "f":
                self._bag(("proto" if name == "prototype" else "props", atom[1]), state)
                if name == "prototype":
                    for source in self.objects(value, state):
                        state.writable(("proto", atom[1])).fields.update(source.fields)
                    continue
                obj = state.writable(("props", atom[1]))
            elif atom[0] == "k":
                self._bag(("static", atom[1]), state)
                obj = state.writable(("static", atom[1]))
            if obj is None:
                continue
            old = obj.fields.get(name)
            obj.fields[name] = value if len(target) == 1 or old is None else join(old, value)

    def spread(self, value: Value, state: State) -> dict[str, Value]:
        out: dict[str, Value] = {}
        for atom in value:
            obj = state.get(atom[1]) if atom[0] == "o" else None
            if obj is None or obj.cls != "{}":
                out[REST] = UNKNOWN
            else:
                for name, item in obj.fields.items():
                    out[name] = join(out[name], item) if name in out else item
        return out

    def aged(self, value: Value, name: str, state: State) -> Value:
        """Random bytes drawn when the module was loaded: the same ones at every call."""
        if not any(a[0] in "so" for a in value):
            return value
        out: set = set()
        for atom in value:
            obj = state.get(atom[1]) if atom[0] == "o" else None
            if atom[0] == "s" or obj is not None and obj.cls == "Buf" and atom[1] in self.made_in \
                    and origins(frozenset({atom}), state) == {("s",)}:
                out.add(("e", f"once:{name}"))
            else:
                out.add(atom)
        return frozenset(out)

    # ------------------------------------------------------------------ names
    def lookup(self, name: str, state: State, frame: Frame) -> Value | None:
        scope = frame.scope
        while scope is not None:
            obj = state.get(scope)
            parent, owner = self.scopes[scope]
            if obj is not None and name in obj.fields:
                if name in frame.module.shared and owner != frame.node.id \
                        and not self._inside(owner):
                    value = obj.fields[name]
                    if any(a[0] in "fk" for a in value) \
                            or self.is_table(value, name, frame.module.path):
                        return value
                    known = self.recall(("var", ("scope", frame.module.path, owner), name), value,
                                        state)
                    if known is not None:
                        return known
                    if parent is None and value != held(f"var:{name}"):  # not after n += 1
                        self.starts.setdefault(f"var:{name}", set()).add(value)
                    return held(f"var:{name}")
                if parent is None and self.in_function:
                    return self.aged(obj.fields[name], name, state)
                return obj.fields[name]
            scope = parent
        return None

    def _inside(self, owner: int) -> bool:
        """Whether this is a callback that runs while the function `owner` runs, as in
        `parts.forEach((p) => { out.set(p, at); at += p.length; })`."""
        for frame in reversed(self.frames):
            if frame.node.id == owner:
                return True
            if not frame.inline:
                return False
        return False

    def declare(self, name: str, value: Value, state: State, frame: Frame) -> None:
        obj = state.writable(frame.scope)
        if obj is not None:
            obj.fields[name] = value

    def store(self, name: str, value: Value, state: State, frame: Frame) -> None:
        scope = frame.scope
        while scope is not None:
            obj = state.get(scope)
            if obj is not None and name in obj.fields:
                state.writable(scope).fields[name] = value
                return
            scope = self.scopes[scope][0]
        self.declare(name, value, state, frame)

    def bind(self, pattern: Node | None, value: Value | None, state: State, frame: Frame,
             declare: bool = True, root: bool = False) -> None:
        """Gives a parameter, a declared name or an assigned pattern its value."""
        if pattern is None:
            return
        kind = pattern.type
        if kind in ("required_parameter", "optional_parameter"):
            fallback = pattern.child_by_field_name("value")
            inner = pattern.child_by_field_name("pattern")
            value = self._default(value, fallback, state, frame, root)
            self.bind(inner, value, state, frame, declare)
            if any(c.type in ("accessibility_modifier", "readonly") for c in pattern.children) \
                    and frame.name == "constructor":
                self.put(frame.this, text(inner), value, state)
        elif kind in ("assignment_pattern", "object_assignment_pattern"):
            value = self._default(value, pattern.child_by_field_name("right"), state, frame, root)
            self.bind(pattern.child_by_field_name("left"), value, state, frame, declare)
        elif kind in ("identifier", "shorthand_property_identifier_pattern"):
            (self.declare if declare else self.store)(
                text(pattern), UNKNOWN if value is None else value, state, frame)
        elif kind == "object_pattern":
            value = UNKNOWN if value is None else value
            for child in pattern.named_children:
                if child.type == "pair_pattern":
                    key = text(child.child_by_field_name("key")).strip("'\"")
                    self.bind(child.child_by_field_name("value"), self.get(value, key, state),
                              state, frame, declare, root)
                elif child.type == "rest_pattern":
                    self.bind(child.named_children[0], value, state, frame, declare)
                elif child.type != "comment":
                    name = next(pattern_names(child), "")
                    self.bind(child, self.get(value, name, state), state, frame, declare, root)
        elif kind == "array_pattern":
            value = UNKNOWN if value is None else value
            items = [c for c in pattern.children if c.type not in ("[", "]", "comment")]
            index = 0
            for child in items:
                if child.type == ",":
                    index += 1
                elif child.type == "rest_pattern":
                    self.bind(child.named_children[0], UNKNOWN, state, frame, declare)
                else:
                    self.bind(child, self.item(value, [index], state), state, frame, declare, root)
        elif kind == "rest_pattern":
            self.bind(pattern.named_children[0], value, state, frame, declare)
        else:
            self.assign(pattern, UNKNOWN if value is None else value, state, frame)

    def _default(self, value: Value | None, fallback: Node | None, state: State, frame: Frame,
                 root: bool) -> Value:
        """`value` is None for an argument that the call leaves out."""
        if fallback is None:
            return (UNKNOWN if root else UNDEFINED) if value is None else value
        if value is None or value == UNDEFINED:
            result = self.expr(fallback, state, frame)
            return join(result, UNKNOWN) if root and value is None else result
        if ("c", None) in value:
            return join(value - NULL, self.expr(fallback, state, frame))
        return value

    # ------------------------------------------------------------------ calls
    def invoke(self, fid: int, this: Value, args: list[Value] | None, state: State,
               site: Node | None = None, inline: bool = False) -> Value:
        """Follows a call. `args` is None for a function started on its own."""
        closure = self.closures[fid]
        node = closure.node
        body = node.child_by_field_name("body")
        if body is None:
            return UNKNOWN
        helper = node.id not in self.hot
        if any(f.node.id == node.id for f in self.frames) or len(self.frames) > self.max_depth \
                or helper and self.helpers >= MAX_HELPER_DEPTH:
            self.forget(args or [], state, every=True)
            return UNKNOWN
        self.visited.add(node.id)
        scope = ("scope", next(self.ids))
        self.scopes[scope] = (closure.scope, node.id)
        state.add(scope, Obj("scope"))
        frame = Frame(closure.module, node, scope,
                      closure.this if closure.this is not None else this, closure.owner)
        frame.inline, frame.fid, frame.site = inline, fid, site
        if site is not None:
            self.sites.append((self.frames[-1].module.path, site.start_point[0] + 1))
        self.frames.append(frame)
        self.helpers += helper
        try:
            root = args is None
            for index, parameter in enumerate(parameters(node)):
                rest = parameter.type == "rest_pattern" or (
                    parameter.type == "required_parameter"
                    and parameter.child_by_field_name("pattern") is not None
                    and parameter.child_by_field_name("pattern").type == "rest_pattern")
                if rest:
                    given = UNKNOWN if root else self.new("[]", state, {
                        REST: UNKNOWN, **dict(enumerate(args[index:]))})
                else:
                    given = args[index] if args is not None and index < len(args) else None
                self.bind(parameter, given, state, frame, root=root)
            if body.type == "statement_block":
                self.block(body, state, frame)
            else:
                value = self.expr(body, state, frame)
                self.library.named(self, frame.name, value, body, state, frame, returned=True)
                frame.returns.append((value, state.copy()))
                state.alive = False
        finally:
            self.frames.pop()
            self.helpers -= helper
            if site is not None:
                self.sites.pop()
        ends = [s for _, s in frame.returns if s.alive]
        result = join(*[v for v, _ in frame.returns]) if frame.returns else UNDEFINED
        if state.alive:
            if frame.returns:
                result = join(result, UNDEFINED)
            ends.append(state)
        merged = merge(ends) if ends else State(state.base, alive=False)
        state.become(merged)
        if args is None and frame.returns:
            self.library.leaves(self, result, state)
        return result

    def call(self, callee: Value, this: Value, args: list[Value], state: State, node: Node,
             frame: Frame) -> Value:
        many = len(callee) <= MAX_TABLE and all(a[0] == "f" for a in callee)
        targets = sorted((a for a in callee), key=repr)[:MAX_TABLE if many else 4]
        ends, results = [], []
        for atom in targets:
            branch = state if len(targets) == 1 else state.copy()
            if atom[0] == "f":
                results.append(self.invoke(atom[1], this, args, branch, node))
            elif atom[0] == "m":
                results.append(self.library.call(self, atom[1], args, node, branch, frame))
            else:
                results.append(self.unfollowed(args, branch, node))
            ends.append(branch)
        if len(targets) > 1:
            state.become(merge(ends))
        return join(*results) if results else UNKNOWN

    def forget(self, args: list[Value], state: State, every: bool = False) -> None:
        """Code that is not followed may fill an empty buffer that it is given."""
        for value in args:
            for atom in value:
                obj = state.get(atom[1]) if atom[0] == "o" else None
                if obj is not None and obj.cls == "Buf" and (every or "blank" in obj.fields):
                    self.fill(atom, UNKNOWN, state)

    def fill(self, atom: tuple, content: Value, state: State, whole: bool = True) -> None:
        """New content for a buffer, and for the buffer that it is a view of."""
        for _ in range(3):
            box = state.writable(atom[1])
            if box is None:
                return
            old = box.fields.get(REST)
            if not whole and old is not None and "blank" not in box.fields:
                content = derive([old, content], state)
            box.fields = {k: v for k, v in box.fields.items() if k in ("length", "view")}
            box.fields[REST] = content
            above = next(iter(box.fields.get("view", ())), None)
            if above is None or above[0] != "o":
                return
            atom, whole = above, False

    def unfollowed(self, args: list[Value], state: State, node: Node) -> Value:
        """Code that is not known: a function handed to it may run, with unknown arguments."""
        name = last_name(callee_of(node))
        if ENCODES.match(name) and args and args[0] and all(
                a[0] in "dw" or a[0] == "o" and state.get(a[1]).cls == "Buf" for a in args[0]):
            return derive(args[:1], state)  # base32.encode(bytes) of some package
        if not READS.match(name):
            self.forget(args, state)
        self.library.handed(self, args, state, node)
        for value in args:
            self.library.leaves(self, value, state)
            self.callback(value, [], state, node)
        return UNKNOWN

    def callback(self, value: Value, args: list[Value], state: State, node: Node,
                 certain: bool = False) -> Value:
        """Runs a function argument that may or may not be called; `certain`: it is called."""
        results = []
        certain = certain and len(value) == 1
        for atom in value:
            if atom[0] != "f":
                continue
            branch = state.copy()
            closure = self.closures[atom[1]]
            wanted = len(parameters(closure.node))
            given = [*args, *[UNKNOWN] * (wanted - len(args))]
            results.append(self.invoke(atom[1], UNKNOWN, given, branch, node, inline=True))
            state.become(branch if certain and branch.alive else merge([state, branch]))
        return join(*results) if results else UNKNOWN

    def construct(self, callee: Value, args: list[Value], state: State, node: Node,
                  frame: Frame) -> Value:
        out = []
        for atom in sorted(callee, key=repr)[:3]:
            if atom[0] == "k":
                value = self.new(("class", atom[1]), state)
                self._initialise(atom[1], value, args, state, node)
                out.append(value)
            elif atom[0] == "f":
                value = self.new(("function", atom[1]), state)
                self.invoke(atom[1], value, args, state, node)
                state.alive = True
                out.append(value)
            elif atom[0] == "m":
                out.append(self.library.construct(self, atom[1], args, node, state, frame))
            else:
                self.unfollowed(args, state, node)
                out.append(UNKNOWN)
        return join(*out) if out else UNKNOWN

    def _initialise(self, cid: int, this: Value, args: list[Value] | None, state: State,
                    node: Node | None) -> None:
        info = self.classes[cid]
        constructor = info.methods.get("constructor")
        parent = next((a[1] for a in info.parent if a[0] == "k"), None)
        if parent is not None and constructor is None:
            self._initialise(parent, this, args, state, node)
        self._fields(cid, this, state)
        if constructor is not None:
            fid = next(iter(self.function(constructor, info.scope, info.module, this, cid)))[1]
            self.invoke(fid, this, args, state, node)
            state.alive = True

    def _fields(self, cid: int, this: Value, state: State) -> None:
        info = self.classes[cid]
        for name, value, static in info.fields:
            if static:
                continue
            frame = Frame(info.module, info.node, info.scope, this, cid)
            self.frames.append(frame)
            try:
                self.put(this, name, self.expr(value, state, frame) if value is not None
                         else UNDEFINED, state)
            finally:
                self.frames.pop()

    def instance(self, cid: int, state: State) -> Value:
        """An object made elsewhere: what methods other than the constructor write is unknown."""
        value = self.new(("class", cid), state)
        self._initialise(cid, value, None, state, None)
        chain, seen = cid, 0
        while chain is not None and seen < 8:
            info = self.classes[chain]
            for obj in self.objects(value, state, write=True):
                for name in info.changed - obj.fields.keys() - info.methods.keys():
                    self.initial[next(iter(value))[1], name] = frozenset()
                for name in list(obj.fields):
                    if self.is_table(obj.fields[name], name, info.module.path):
                        continue
                    filled = any(not w.clear and w.receiver == "this" and w.owner == info.node.id
                                 and function_name(w.function) != "constructor"
                                 for w in self.memory.writes.get(name, ()) if w.function)
                    if name in info.changed or filled or obj.fields[name] == UNKNOWN:
                        self.initial[next(iter(value))[1], name] = freeze(obj.fields[name], state)
                        self.starts.setdefault(f"this:{name}", set()).add(obj.fields[name])
                        obj.fields[name] = held(f"this:{name}")
                    elif origins(obj.fields[name], state) == {("s",)}:
                        obj.fields[name] = held(f"once:this.{name}")
            chain = next((a[1] for a in info.parent if a[0] == "k"), None)
            seen += 1
        return value

    # ------------------------------------------------------------------ statements
    def tick(self) -> None:
        self.steps += 1
        if self.steps > self.limit:
            raise BudgetExceeded

    def block(self, node: Node, state: State, frame: Frame) -> None:
        for child in node.named_children:  # functions can be called before their line
            inner = child.child_by_field_name("declaration") if child.type == "export_statement" \
                else child
            if inner is not None and inner.type in ("function_declaration",
                                                    "generator_function_declaration"):
                self.declare(text(inner.child_by_field_name("name")), self.function(
                    inner, frame.scope, frame.module, None), state, frame)
        top = node is frame.module.root
        for child in node.named_children:
            if not state.alive:
                return
            if top:
                self._top_statement(child, state, frame)
            else:
                self.statement(child, state, frame)

    def _top_statement(self, node: Node, state: State, frame: Frame) -> None:
        """A call that runs a whole program must not hide what the module declares after it."""
        whole, scope, depth = self.limit, frame.scope, len(self.frames)
        self.limit = min(whole, self.steps + STEPS_PER_STATEMENT)
        try:
            self.statement(node, state, frame)
        except STOPPED:
            if self.steps > whole:
                raise
            self.incomplete.append(f"{frame.module.path}:<module>")
            del self.frames[depth:]
            frame.scope, state.alive, state.owned = scope, True, set()
        finally:
            self.limit = whole

    def statement(self, node: Node, state: State, frame: Frame) -> None:
        self.tick()
        handler = getattr(self, f"_s_{node.type}", None)
        if handler:
            handler(node, state, frame)
        elif not node.type.endswith(("_declaration", "comment", "alias_declaration")):
            self.expr(node, state, frame)

    def _s_statement_block(self, node: Node, state: State, frame: Frame) -> None:
        if any(c.type in ("lexical_declaration", "class_declaration") for c in node.named_children):
            outer = frame.scope
            frame.scope = ("scope", next(self.ids))
            self.scopes[frame.scope] = (outer, frame.node.id)
            state.add(frame.scope, Obj("scope"))
            try:
                self.block(node, state, frame)
            finally:
                frame.scope = outer
        else:
            self.block(node, state, frame)

    def _s_expression_statement(self, node: Node, state: State, frame: Frame) -> None:
        for child in node.named_children:
            self.expr(child, state, frame)

    def _s_lexical_declaration(self, node: Node, state: State, frame: Frame) -> None:
        for item in node.named_children:
            if item.type != "variable_declarator":
                continue
            value = item.child_by_field_name("value")
            name = item.child_by_field_name("name")
            result = self.expr(value, state, frame) if value is not None else UNDEFINED
            self.bind(name, result, state, frame)
            if name.type == "identifier":
                self.library.named(self, text(name), result, item, state, frame)

    _s_variable_declaration = _s_lexical_declaration

    def _s_function_declaration(self, node: Node, state: State, frame: Frame) -> None:
        pass  # declared when the block was entered

    _s_generator_function_declaration = _s_function_declaration

    def _s_class_declaration(self, node: Node, state: State, frame: Frame) -> None:
        self.declare(text(node.child_by_field_name("name")),
                     self._e_class(node, state, frame), state, frame)

    _s_abstract_class_declaration = _s_class_declaration

    def _s_enum_declaration(self, node: Node, state: State, frame: Frame) -> None:
        fields, following = {}, 0
        for item in node.child_by_field_name("body").named_children:
            if item.type == "enum_assignment":
                value = self.expr(item.child_by_field_name("value"), state, frame)
                fields[text(item.child_by_field_name("name")).strip("'\"")] = value
            elif item.type != "comment":
                fields[text(item).strip("'\"")] = const(following)
                following += 1
        self.declare(text(node.child_by_field_name("name")),
                     self.new("{}", state, fields), state, frame)

    def _s_import_statement(self, node: Node, state: State, frame: Frame) -> None:
        clause = next((c for c in node.named_children
                       if c.type in ("import_clause", "import_require_clause")), None)
        source = node.child_by_field_name("source")
        if clause is None:
            return
        if clause.type == "import_require_clause":
            source = clause.child_by_field_name("source")
            self.declare(text(clause.named_children[0]),
                         self.module(text(source)[1:-1], state, frame), state, frame)
            return
        loaded = self.module(text(source)[1:-1], state, frame)
        for item in clause.named_children:
            if item.type == "identifier":
                self.declare(text(item), self.get(loaded, "default", state), state, frame)
            elif item.type == "namespace_import":
                self.declare(text(item.named_children[0]), loaded, state, frame)
            elif item.type == "named_imports":
                for one in item.named_children:
                    if one.type == "import_specifier":
                        name = text(one.child_by_field_name("name"))
                        alias = one.child_by_field_name("alias")
                        self.declare(text(alias) if alias is not None else name,
                                     self.get(loaded, name, state), state, frame)

    def _s_export_statement(self, node: Node, state: State, frame: Frame) -> None:
        exports = self._module_exports(state, frame)
        declaration = node.child_by_field_name("declaration")
        source = node.child_by_field_name("source")
        if declaration is not None:
            self.statement(declaration, state, frame)
            default = any(c.type == "default" for c in node.children)
            names = [n for item in declaration.named_children if item.type == "variable_declarator"
                     for n in pattern_names(item.child_by_field_name("name"))]
            named = declaration.child_by_field_name("name")
            if named is not None:
                names.append(text(named))
            for name in names:
                value = self.lookup(name, state, frame)
                if value is not None:
                    self.put(exports, "default" if default else name, value, state)
            return
        value = node.child_by_field_name("value") or next(
            (c for c in node.named_children if c.type not in (
                "export_clause", "string", "comment", "namespace_export", "decorator")), None)
        if value is not None and source is None:
            result = self.expr(value, state, frame)
            if any(c.type == "=" for c in node.children):  # export = x
                state.writable(("module", frame.module.path)).fields["exports"] = result
            else:
                self.put(exports, "default", result, state)
            return
        loaded = self.module(text(source)[1:-1], state, frame) if source is not None else None
        clause = next((c for c in node.named_children if c.type == "export_clause"), None)
        if clause is None:
            for obj in self.objects(loaded or UNKNOWN, state):
                for name, item in list(obj.fields.items()):
                    if name != "default":
                        self.put(exports, name, item, state)
            return
        for one in clause.named_children:
            if one.type != "export_specifier":
                continue
            name = text(one.child_by_field_name("name"))
            alias = one.child_by_field_name("alias")
            value = self.get(loaded, name, state) if loaded is not None else self.lookup(
                name, state, frame)
            if value is not None:
                self.put(exports, text(alias) if alias is not None else name, value, state)

    def _module_exports(self, state: State, frame: Frame) -> Value:
        return state.get(("module", frame.module.path)).fields["exports"]

    def module(self, name: str, state: State, frame: Frame) -> Value:
        path = self.program.resolve(name, frame.module.path)
        if path is not None:
            return self.exports(path, state)
        return UNKNOWN if name.startswith(".") else self.library.package(name)

    def _s_if_statement(self, node: Node, state: State, frame: Frame) -> None:
        condition = node.child_by_field_name("condition")
        yes, no = self.split(condition, state, frame)
        if yes.alive:
            self.statement(node.child_by_field_name("consequence"), yes, frame)
        other = node.child_by_field_name("alternative")
        if other is not None and no.alive:
            for child in other.named_children:
                self.statement(child, no, frame)
        if not yes.alive and no.alive:
            no.truthy |= self._refused(condition, no, frame)
        state.become(merge([yes, no]))

    def _refused(self, condition: Node, state: State, frame: Frame) -> frozenset:
        """`if (!process.env.SECRET) throw ..`: past this line the variable is set."""
        names: set = set()
        todo = [condition]
        while todo:
            node = todo.pop()
            if node.type == "parenthesized_expression":
                todo += node.named_children
            elif node.type == "binary_expression" and text(
                    node.child_by_field_name("operator")) == "||":
                todo += [node.child_by_field_name("left"), node.child_by_field_name("right")]
            elif node.type == "unary_expression" and text(node.child_by_field_name(
                    "operator")) == "!":
                value = self.expr(node.child_by_field_name("argument"), state.copy(), frame)
                names |= {a for a in value if a[0] == "e"}
        return frozenset(names)

    def split(self, condition: Node, state: State, frame: Frame) -> tuple[State, State]:
        known = concrete(self.expr(condition, state, frame))
        if known is not None and len({bool(k) for k in known}) == 1:
            dead = State(state.base, alive=False)
            return (state.copy(), dead) if known[0] else (dead, state.copy())
        yes, no = state.copy(), state.copy()
        self._narrow(condition, yes, no, frame)
        return yes, no

    def _narrow(self, condition: Node, yes: State, no: State, frame: Frame) -> None:
        """`typeof x === "number"`, `x instanceof Uint8Array`: the values that x can have in each
        branch. A branch that no value reaches is dead."""
        while condition.type == "parenthesized_expression" or (
                condition.type == "unary_expression"
                and text(condition.child_by_field_name("operator")) == "!"):
            if condition.type == "unary_expression":
                yes, no = no, yes
                condition = condition.child_by_field_name("argument")
            else:
                condition = condition.named_children[0]
        if condition.type != "binary_expression":
            return
        op = text(condition.child_by_field_name("operator"))
        left, right = (condition.child_by_field_name(n) for n in ("left", "right"))
        if op == "&&" or op == "||":
            # only the branch where both parts are settled can be narrowed
            unused = State(yes.base, alive=False)
            for part in (left, right):
                if op == "&&" and yes.alive:
                    self._narrow(part, yes, unused, frame)
                elif op == "||" and no.alive:
                    self._narrow(part, unused, no, frame)
            return
        if op == "instanceof" and left.type == "identifier":
            name, kind = left, "object"
        elif op in ("===", "!==", "==", "!=") and left.type == "unary_expression" \
                and text(left.child_by_field_name("operator")) == "typeof" \
                and right.type == "string":
            name, kind = left.child_by_field_name("argument"), text(right)[1:-1]
        else:
            return
        if name.type != "identifier":
            return
        if op in ("!==", "!="):
            yes, no = no, yes
        for branch, wanted in ((yes, True), (no, False)):
            value = self.lookup(text(name), branch, frame) if branch.alive else None
            if not value:
                continue
            left_over = frozenset(a for a in value if not self._excluded(
                a, kind, wanted, op == "instanceof", branch))
            if not left_over:
                branch.alive = False
            elif left_over != value:
                self.store(text(name), left_over, branch, frame)

    def _excluded(self, atom: tuple, kind: str, wanted: bool, instance: bool,
                  state: State) -> bool:
        """Whether a value cannot be what the condition says about its type."""
        if atom == ("c", None):  # null and undefined are one value here
            return wanted if instance else (kind in ("undefined", "object")) != wanted \
                and not (kind == "object" and not wanted)
        if atom[0] == "m":
            return not instance and kind == "undefined" and wanted
        found = self._typeof(atom, state)
        if found is None:
            return False
        if instance:
            return wanted and found in ("string", "number", "boolean")
        return (found == kind) != wanted

    def _loop(self, condition: Node | None, body: Node, update: Node | None, state: State,
              frame: Frame, first: bool = False) -> None:
        exits: list[State] = []
        frame.breaks.append(exits)
        try:
            for _ in range(MAX_UNROLL):
                known = [True] if condition is None or first else concrete(
                    self.expr(condition, state, frame))
                if known is not None and not any(known):
                    break
                if known is None or not all(known) or condition is None:
                    self._loop_once(body, update, state, frame)
                    break
                first = False
                self._iteration(body, update, state, frame)
                if not state.alive:
                    break
            else:
                self._loop_once(body, update, state, frame)
        finally:
            frame.breaks.pop()
        state.become(merge([state, *exits]))

    def _iteration(self, body: Node, update: Node | None, state: State, frame: Frame) -> None:
        skipped: list[State] = []
        frame.continues.append(skipped)
        self.statement(body, state, frame)
        frame.continues.pop()
        state.become(merge([state, *skipped]))
        if update is not None and state.alive:
            self.expr(update, state, frame)

    def _loop_once(self, body: Node, update: Node | None, state: State, frame: Frame) -> None:
        """Unknown number of rounds: names counted up in the loop become unknown."""
        from .program import walk
        for root in [body, update] if update is not None else [body]:
            for node in walk(root, into=False):
                target = None
                if node.type == "update_expression":
                    target = node.child_by_field_name("argument")
                elif node.type == "augmented_assignment_expression":
                    target = node.child_by_field_name("left")
                if target is not None and target.type == "identifier":
                    name = text(target)
                    old = self.lookup(name, state, frame)
                    known = concrete(old) if old is not None else None
                    if known and all(isinstance(k, int | float) for k in known):
                        self.store(name, UNKNOWN, state, frame)
        self._iteration(body, update, state, frame)

    def _scoped(self, state: State, frame: Frame, action: Callable) -> None:
        outer = frame.scope
        frame.scope = ("scope", next(self.ids))
        self.scopes[frame.scope] = (outer, frame.node.id)
        state.add(frame.scope, Obj("scope"))
        try:
            action()
        finally:
            frame.scope = outer

    def _s_for_statement(self, node: Node, state: State, frame: Frame) -> None:
        def run() -> None:
            initial = node.child_by_field_name("initializer")
            if initial is not None:
                self.statement(initial, state, frame)
            condition = node.child_by_field_name("condition")
            if condition is not None and condition.type == "expression_statement":
                condition = condition.named_children[0] if condition.named_children else None
            self._loop(condition if condition is not None
                       and condition.type != "empty_statement" else None,
                       node.child_by_field_name("body"), node.child_by_field_name("increment"),
                       state, frame)
        self._scoped(state, frame, run)

    def _s_for_in_statement(self, node: Node, state: State, frame: Frame) -> None:
        def run() -> None:
            items = self.expr(node.child_by_field_name("right"), state, frame)
            of = any(c.type == "of" for c in node.children)
            found = self.objects(items, state)
            each = self.elements(found[0]) if of and len(found) == len(items) == 1 \
                and found[0].cls == "[]" else [self.item(items, None, state) if of else UNKNOWN]
            exits: list[State] = []
            frame.breaks.append(exits)
            for value in each or [UNKNOWN]:
                self.bind(node.child_by_field_name("left"), value, state, frame,
                          declare=node.child_by_field_name("kind") is not None)
                if len(each) > 1:
                    self._iteration(node.child_by_field_name("body"), None, state, frame)
                else:
                    self._loop_once(node.child_by_field_name("body"), None, state, frame)
                if not state.alive:
                    break
            frame.breaks.pop()
            state.become(merge([state, *exits]))
        self._scoped(state, frame, run)

    def _s_while_statement(self, node: Node, state: State, frame: Frame) -> None:
        self._loop(node.child_by_field_name("condition"), node.child_by_field_name("body"), None,
                   state, frame)

    def _s_do_statement(self, node: Node, state: State, frame: Frame) -> None:
        self._loop(node.child_by_field_name("condition"), node.child_by_field_name("body"), None,
                   state, frame, first=True)

    def _s_return_statement(self, node: Node, state: State, frame: Frame) -> None:
        values = [c for c in node.named_children if c.type != "comment"]
        if frame.machine is not None:
            again, value = self._machine_return(values[0] if values else None, state, frame)
            if again:
                return
        else:
            value = self.expr(values[0], state, frame) if values else UNDEFINED
        self.library.named(self, frame.name, value, node, state, frame, returned=True)
        frame.returns.append((value, state.copy()))
        state.alive = False

    def _s_throw_statement(self, node: Node, state: State, frame: Frame) -> None:
        for child in node.named_children:
            self.expr(child, state, frame)
        state.alive = False

    def _s_break_statement(self, _: Node, state: State, frame: Frame) -> None:
        if frame.breaks:
            frame.breaks[-1].append(state.copy())
        state.alive = False

    def _s_continue_statement(self, _: Node, state: State, frame: Frame) -> None:
        if frame.continues:
            frame.continues[-1].append(state.copy())
        state.alive = False

    def _s_labeled_statement(self, node: Node, state: State, frame: Frame) -> None:
        self.statement(node.child_by_field_name("body"), state, frame)

    def _s_empty_statement(self, *_: object) -> None:
        pass

    def _s_try_statement(self, node: Node, state: State, frame: Frame) -> None:
        before = state.copy()
        returned = len(frame.returns)
        self.statement(node.child_by_field_name("body"), state, frame)
        ends = [state.copy()]
        handler = node.child_by_field_name("handler")
        if handler is not None:
            after = [s for _, s in frame.returns[returned:]]
            branch = (state if state.alive else after[-1] if after else before).copy()
            branch.alive = True
            self.bind(handler.child_by_field_name("parameter"), UNKNOWN, branch, frame)
            self.statement(handler.child_by_field_name("body"), branch, frame)
            ends.append(branch)
        state.become(merge(ends))
        final = node.child_by_field_name("finalizer")
        if final is not None:
            alive = state.alive
            state.alive = True
            self.statement(final.child_by_field_name("body"), state, frame)
            state.alive = alive and state.alive

    def _state_machine(self, name: str, node: Node, state: State, frame: Frame) -> None:
        """`await x; y` compiled to `case 0: return [4, x]; case 1: _a.sent(); y`: its cases are
        run in the order of the original statements."""
        machine = self.new("{}", state, {})
        self.store(name, machine, state, frame)
        key = next(iter(machine))[1]
        waiting: dict[object, list[State]] = {}
        before, frame.machine = frame.machine, (name, key, waiting)
        entry, through = state.copy(), state.copy()
        for case in node.child_by_field_name("body").named_children:
            if case.type not in ("switch_case", "switch_default"):
                continue
            label = concrete(self.expr(case.child_by_field_name("value"), entry, frame)) \
                if case.type == "switch_case" else None
            come = waiting.pop(label[0], []) if label and len(label) == 1 else []
            come += waiting.pop("+1", [])
            come += [through] if through.alive else []
            now = merge(come) if come else entry.copy()  # a catch block, or a loop
            exits: list[State] = []
            frame.breaks.append(exits)
            for part in case.children_by_field_name("body"):
                if now.alive:
                    self.statement(part, now, frame)
            frame.breaks.pop()
            for left in exits:
                self._machine_wait(left, frame)
            through = now
        frame.machine = before
        left = [s for states in waiting.values() for s in states]
        state.become(merge([through, *left]))

    def _machine_wait(self, state: State, frame: Frame) -> None:
        """This path goes on at the case that `_context.n = 3` named, or at the next one."""
        _, key, waiting = frame.machine
        fields = state.get(key).fields
        label = concrete(fields.get("n") or fields.get("next") or UNKNOWN)
        waiting.setdefault(label[0] if label and len(label) == 1 else "+1", []).append(state)

    def _machine_return(self, node: Node | None, state: State,
                        frame: Frame) -> tuple[bool, Value]:
        """Whether the function goes on after this `return`, and else what it returns."""
        name, key, waiting = frame.machine
        inner = [c for c in node.named_children if c.type != "comment"] if node is not None else []
        code, value = None, UNDEFINED
        if node is None:
            return False, value
        if node.type == "array" and inner and inner[0].type == "number":  # [4 /*yield*/, value]
            code = {"2": "return", "3": "jump", "4": "wait", "5": "wait", "7": "wait"}.get(
                text(inner[0]))
            value = self.expr(inner[1], state, frame) if len(inner) > 1 else UNDEFINED
        elif node.type == "call_expression" and re.match(
                rf"{re.escape(name)}\.(?:a|abrupt|stop|f|finish)\(", text(node)):
            args = self.args(node.child_by_field_name("arguments"), state, frame)
            how = concrete(args[0]) if args else None
            code = "return" if how and how[0] in (2, "return") else "jump" \
                if how and how[0] in (3, "break", "continue") else "wait"
            value = args[1] if len(args) > 1 else UNDEFINED
        else:
            code, value = "wait", self.expr(node, state, frame)
        if code == "return":
            return False, value
        if code == "jump":
            label = concrete(value)
            waiting.setdefault(label[0] if label and len(label) == 1 else "+1", []).append(
                state.copy())
        else:
            state.writable(key).fields.update({"v": value, "sent": value})
            self._machine_wait(state.copy(), frame)
        state.alive = False
        return True, value

    def _s_switch_statement(self, node: Node, state: State, frame: Frame) -> None:
        machine = _MACHINE.fullmatch(text(node.child_by_field_name("value")))
        if machine and re.search(r"generator|_context|\.abrupt\(|\.sent\b|\.stop\(|\.a\(2",
                                 text(node) + frame.name):
            self._state_machine(machine[1], node, state, frame)
            return
        subject = concrete(self.expr(node.child_by_field_name("value"), state, frame))
        cases = [c for c in node.child_by_field_name("body").named_children
                 if c.type in ("switch_case", "switch_default")]
        possible, default, sure = [], None, False
        for index, case in enumerate(cases):
            if case.type == "switch_default":
                default = index
                continue
            label = concrete(self.expr(case.child_by_field_name("value"), state, frame))
            if subject is None or label is None or set(label) & set(subject):
                possible.append(index)
                sure = sure or bool(subject and label and len(subject) == len(label) == 1)
        if not sure and default is not None:
            possible.append(default)
        exits: list[State] = []
        frame.breaks.append(exits)
        ends = []
        start = state.copy()
        for index in possible:
            branch = start.copy()
            for case in cases[index:]:
                for part in case.children_by_field_name("body"):
                    if branch.alive:
                        self.statement(part, branch, frame)
                if not branch.alive:
                    break
            ends.append(branch)
        frame.breaks.pop()
        if not sure and default is None:
            ends.append(start)
        state.become(merge([*ends, *exits]) if ends or exits else start)

    # ------------------------------------------------------------------ expressions
    def expr(self, node: Node | None, state: State, frame: Frame) -> Value:
        if node is None:
            return UNKNOWN
        self.tick()
        handler = getattr(self, f"_e_{node.type}", None)
        if handler:
            return handler(node, state, frame)
        for child in node.named_children:  # JSX and the like: only the functions in it matter
            if child.type not in ("comment", "type_annotation", "type_arguments"):
                self.expr(child, state, frame)
        return UNKNOWN

    def _first(self, node: Node, state: State, frame: Frame) -> Value:
        inner = [c for c in node.named_children if c.type != "comment"]
        return self.expr(inner[0], state, frame) if inner else UNKNOWN

    _e_as_expression = _e_satisfies_expression = _e_non_null_expression = _first
    _e_await_expression = _e_parenthesized_expression = _first

    def _e_type_assertion(self, node: Node, state: State, frame: Frame) -> Value:
        return self.expr(node.named_children[-1], state, frame)

    def _e_sequence_expression(self, node: Node, state: State, frame: Frame) -> Value:
        value = UNKNOWN
        for child in node.named_children:
            value = self.expr(child, state, frame)
        return value

    def _e_string(self, node: Node, *_: object) -> Value:
        return const("".join(self._piece(c) for c in node.named_children))

    @staticmethod
    def _piece(node: Node) -> str:
        raw = text(node)
        if node.type != "escape_sequence":
            return raw
        body = raw[1:]
        if body[:1] in ("x", "u"):
            try:
                return chr(int(body[1:].strip("{}"), 16))
            except (ValueError, OverflowError):
                return raw
        return "" if body[:1] == "\n" else _ESCAPES.get(body, body)

    def _e_template_string(self, node: Node, state: State, frame: Frame) -> Value:
        parts = []
        for child in node.named_children:
            parts.append(self._first(child, state, frame) if child.type == "template_substitution"
                         else const(self._piece(child)))
        return self.concat(parts, state) if parts else const("")

    def concat(self, parts: list[Value], state: State) -> Value:
        known = [concrete(p) for p in parts]
        if all(k is not None and all(x is not None and not isinstance(x, bytes) for x in k)
               for k in known):
            combos = list(product(*known))[:16]
            return frozenset(("c", "".join(_string(x) for x in c)) for c in combos)
        parts = [p for p in parts if p != const("")]
        return derive(parts, state)

    def _e_number(self, node: Node, *_: object) -> Value:
        raw = text(node).replace("_", "").rstrip("n")
        try:
            return const(int(raw, 0))
        except ValueError:
            try:
                number = float(raw)
                return const(int(number) if number.is_integer() else number)
            except (ValueError, OverflowError):
                return UNKNOWN

    def _e_true(self, *_: object) -> Value:
        return const(True)

    def _e_false(self, *_: object) -> Value:
        return const(False)

    def _e_null(self, *_: object) -> Value:
        return NULL

    _e_undefined = _e_null

    def _e_regex(self, *_: object) -> Value:
        return UNKNOWN

    def _e_this(self, _: Node, __: State, frame: Frame) -> Value:
        return frame.this

    def _e_super(self, _: Node, __: State, frame: Frame) -> Value:
        return frame.this

    def _e_identifier(self, node: Node, state: State, frame: Frame) -> Value:
        name = text(node)
        value = self.lookup(name, state, frame)
        if value is not None:
            return value
        if name == "exports":
            return frozenset({("o", ("exports", frame.module.path))})
        if name == "module":
            return frozenset({("o", ("module", frame.module.path))})
        if name in ("NaN", "Infinity", "arguments"):
            return UNKNOWN
        return frozenset({("m", name)}) if name not in _GLOBAL_OBJECTS else frozenset({("m", "")})

    _e_shorthand_property_identifier = _e_identifier

    def _e_member_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = node.child_by_field_name("object")
        name = text(node.child_by_field_name("property"))
        if target.type == "meta_property" or text(target) == "import.meta":
            return frozenset({("m", "process.env")}) if name == "env" else UNKNOWN
        return self.get(self.expr(target, state, frame), name, state)

    def _e_subscript_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = self.expr(node.child_by_field_name("object"), state, frame)
        index = self.expr(node.child_by_field_name("index"), state, frame)
        known = concrete(index)
        if known and all(isinstance(k, str) for k in known):
            return join(*[self.get(target, k, state) for k in known])
        if any(a == ("m", "process.env") for a in target):
            return held("env:?")
        value = self.item(target, known, state)
        table = any(a[0] == "o" and a[1] in self.tables for a in target)
        return value if known is not None or table else self._chosen(value, index, state)

    def _chosen(self, value: Value, index: Value, state: State) -> Value:
        """`letters[Math.floor(Math.random() * n)]` is as random as its index."""
        found = origins(value, state)
        if found == {("d",)}:
            return derive([index], state)
        return UNKNOWN if ("d",) in found else value

    def item(self, value: Value, index: list | None, state: State) -> Value:
        """One element; any of them when the index is not known."""
        out = []
        for atom in value:
            if atom[0] == "o":
                obj = state.get(atom[1])
                if obj is not None and atom[1] in self.tables:
                    known = self.recall(self.tables[atom[1]], obj.fields.get(REST), state)
                    out.append(known if known is not None else UNKNOWN)
                    continue
                if obj is not None and obj.cls == "{}" and index is None and obj.fields and all(
                        a[0] == "f" for v in obj.fields.values() for a in v):
                    out.append(join(*obj.fields.values()))  # actions[name](...)
                    continue
                if obj is None or obj.cls not in ("[]", "Buf"):
                    out.append(UNKNOWN)
                    continue
                items = {k: v for k, v in obj.fields.items() if k not in NOTES}
                if index is not None and all(k in items for k in index):
                    out += [items[k] for k in index]
                elif obj.cls == "Buf":
                    out.append(derive(items.values(), state) if items else UNKNOWN)
                else:
                    out.append(join(*items.values()) if items else UNKNOWN)
            elif atom[0] == "c" and isinstance(atom[1], str):
                known = [i for i in index or [] if isinstance(i, int) and 0 <= i < len(atom[1])]
                out.append(join(*[const(atom[1][i]) for i in known]) if known else DATA_CHAR)
            else:
                out.append(frozenset({atom}) if atom[0] in "swd" else UNKNOWN)
        return join(*out) if out else UNKNOWN

    def _e_array(self, node: Node, state: State, frame: Frame) -> Value:
        fields: dict = {}
        index, open_end = 0, False
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                value = self.item(self._first(child, state, frame), None, state)
                open_end = True
            else:
                value = self.expr(child, state, frame)
            fields[("*", index) if open_end else index] = value
            index += 1
        if not open_end:
            fields["length"] = const(index)
        return self.new("[]", state, fields)

    @staticmethod
    def elements(obj: Obj) -> list[Value]:
        """The elements one by one when they are known and few, else any of them."""
        items = [v for k, v in obj.fields.items() if k not in NOTES]
        return items if len(items) <= MAX_ELEMENTS else [join(*items)]

    def append(self, atom: tuple, value: Value, state: State) -> None:
        box = state.writable(atom[1])
        if box is not None:
            box.fields.pop("length", None)
            box.fields[("*", len(box.fields)) if len(box.fields) < 32 else REST] = value

    def _e_object(self, node: Node, state: State, frame: Frame) -> Value:
        fields: dict = {}
        value = self.new("{}", state, fields)
        for child in node.named_children:
            if child.type == "pair":
                key = child.child_by_field_name("key")
                if key.type == "computed_property_name":
                    known = concrete(self._first(key, state, frame))
                    name = str(known[0]) if known and len(known) == 1 else REST
                else:
                    name = text(key).strip("'\"")
                item = child.child_by_field_name("value")
                fields[name] = self.expr(item, state, frame)
                self.library.named(self, name, fields[name], child, state, frame)
            elif child.type == "shorthand_property_identifier":
                fields[text(child)] = self._e_identifier(child, state, frame)
                self.library.handed_out(self, text(child), fields[text(child)], child, frame)
            elif child.type == "method_definition":
                fields[text(child.child_by_field_name("name"))] = self.function(
                    child, frame.scope, frame.module, value)
            elif child.type == "spread_element":
                fields.update(self.spread(self._first(child, state, frame), state))
        for obj in self.objects(value, state, write=True):  # none if a call in it always throws
            obj.fields = fields
        return self.hold(value, node, table=not fields)

    def _function(self, node: Node, _: State, frame: Frame) -> Value:
        arrow = node.type == "arrow_function"
        return self.function(node, frame.scope, frame.module, frame.this if arrow else None)

    _e_function_expression = _e_arrow_function = _e_generator_function = _function
    _e_function_declaration = _function

    def _e_class(self, node: Node, state: State, frame: Frame) -> Value:
        heritage = next((c for c in node.named_children if c.type == "class_heritage"), None)
        parent = UNKNOWN
        if heritage is not None:
            clause = heritage.named_children[0] if heritage.named_children else None
            if clause is not None and clause.type == "extends_clause":
                clause = clause.child_by_field_name("value")
            if clause is not None and clause.type != "implements_clause":
                parent = self.expr(clause, state, frame)
        cid = next(self.ids)
        info = ClassInfo(node, frame.scope, frame.module, parent)
        info.name = text(node.child_by_field_name("name"))
        self.classes[cid] = info
        base = next((self.classes[a[1]].node.id for a in parent if a[0] == "k"), node.id)
        self.memory.root[node.id] = self.memory.root.get(base, base)
        self._bag(("static", cid), state)
        this = frozenset({("k", cid)})
        for member in node.child_by_field_name("body").named_children:
            static = any(c.type == "static" for c in member.children)
            if member.type == "method_definition":
                name = text(member.child_by_field_name("name")).strip("'\"")
                (info.statics if static else info.methods)[name] = member
                if name != "constructor" and not static:
                    info.changed |= _own_writes(member)
            elif member.type in ("field_definition", "public_field_definition"):
                name = text(member.child_by_field_name("property")
                            or member.child_by_field_name("name"))
                value = member.child_by_field_name("value")
                info.fields.append((name, value, static))
                if static:
                    self.put(this, name, self.expr(value, state, frame) if value is not None
                             else UNDEFINED, state)
        return this

    def _e_unary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        op = text(node.child_by_field_name("operator"))
        value = self.expr(node.child_by_field_name("argument"), state, frame)
        known = concrete(value)
        if op == "!":
            if known is not None:
                return frozenset(("c", not k) for k in known)
            if any(a[0] in "ofk" for a in value) and all(a[0] in "ofk" for a in value) or \
                    value and value <= state.truthy:
                return const(False)
            return UNKNOWN
        if op == "typeof":
            kinds = {self._typeof(a, state) for a in value}
            return UNKNOWN if None in kinds else frozenset(("c", k) for k in kinds)
        if op == "void":
            return UNDEFINED
        if op in ("-", "+", "~") and known and all(isinstance(k, int | float) for k in known):
            return frozenset(("c", -k if op == "-" else k if op == "+" else ~int(k)) for k in known)
        return derive([value], state) if op in ("-", "+", "~") else UNKNOWN

    @staticmethod
    def _typeof(atom: tuple, state: State) -> str | None:
        if atom[0] == "c":
            return {str: "string", bool: "boolean", int: "number", float: "number"}.get(
                type(atom[1]))
        obj = state.get(atom[1]) if atom[0] == "o" else None
        if obj is not None and obj.cls == "Json":
            return "string"
        return "function" if atom[0] in "fk" else "object" if obj is not None else None

    def _e_binary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        op = text(node.child_by_field_name("operator"))
        left = self.expr(node.child_by_field_name("left"), state, frame)
        right_node = node.child_by_field_name("right")
        if op in ("||", "??", "&&"):
            return self._short(op, left, right_node, state, frame)
        right = self.expr(right_node, state, frame)
        return self.binary(op, left, right, state)

    def _short(self, op: str, left: Value, right: Node, state: State, frame: Frame) -> Value:
        """`a || b`, `a ?? b`, `a && b`"""
        def holds(atom: tuple) -> bool | None:
            if atom[0] == "c":
                return atom[1] is not None if op == "??" else bool(atom[1])
            if atom[0] in "ofks" or atom in state.truthy:
                return True
            return None
        keeps, goes_on = set(), False
        for atom in left:
            truth = holds(atom)
            if op == "&&":
                goes_on = goes_on or truth is not False
                if truth is False:
                    keeps.add(atom)
            else:
                goes_on = goes_on or truth is not True
                if truth is not False:
                    keeps.add(atom)
        if not goes_on:
            return frozenset(keeps)
        branch = state.copy()
        value = self.expr(right, branch, frame)
        state.become(merge([state, branch]) if keeps else branch)
        return join(frozenset(keeps), value)

    def binary(self, op: str, left: Value, right: Value, state: State) -> Value:
        a, b = concrete(left), concrete(right)
        if a is not None and b is not None and len(a) * len(b) <= 16:
            out = set()
            for x, y in product(a, b):
                result = _compute(op, x, y)
                if result is None:
                    return UNKNOWN if op in _COMPARE else derive([left, right], state)
                out.add(result)
            return frozenset(out)
        if op in _COMPARE or op in ("in", "instanceof"):
            return UNKNOWN
        if op == "+" and (left == const("") or right == const("")):
            left = right if left == const("") else left
            return derive([left], state)
        if op in ("<<", ">>", ">>>") and a is None and ("d",) in left:
            return derive([left], state)  # bits taken out of fixed bytes; how far is a position
        return derive([left, right], state)

    def _e_ternary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        yes, no = self.split(node.child_by_field_name("condition"), state, frame)
        out = []
        for branch, name in ((yes, "consequence"), (no, "alternative")):
            if branch.alive:
                out.append(self.expr(node.child_by_field_name(name), branch, frame))
        state.become(merge([yes, no]))
        return join(*out) if out else UNKNOWN

    def _e_update_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = node.child_by_field_name("argument")
        old = self.expr(target, state, frame)
        op = "+" if "++" in text(node) else "-"
        new = self.binary(op, old, const(1), state)
        self.assign(target, new, state, frame)
        return old if text(node).endswith(("++", "--")) else new

    def _e_assignment_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = node.child_by_field_name("left")
        value = self.expr(node.child_by_field_name("right"), state, frame)
        self.assign(target, value, state, frame, node)
        from .program import last_name
        name = last_name(target)
        if name:
            self.library.named(self, name, value, node, state, frame)
        return value

    def _e_augmented_assignment_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = node.child_by_field_name("left")
        op = text(node.child_by_field_name("operator"))[:-1]
        old = self.expr(target, state, frame)
        if op in ("||", "??", "&&"):
            value = self._short(op, old, node.child_by_field_name("right"), state, frame)
            # `key ??= make()` puts one new value there; the old one is not another write
            self.assign(target, value, state, frame, node, value if op == "&&" else value - old)
            return value
        value = self.binary(op, old, self.expr(node.child_by_field_name("right"), state, frame), state)
        self.assign(target, value, state, frame, node)
        return value

    def assign(self, target: Node, value: Value, state: State, frame: Frame,
               node: Node | None = None, new: Value | None = None) -> None:
        kind, new = target.type, value if new is None else new
        if kind == "identifier":
            name = text(target)
            if node is not None:
                self.memory.write(node, [self._variable(name, state, frame)], new)
            self.store(name, value, state, frame)
        elif kind in ("parenthesized_expression", "non_null_expression", "as_expression"):
            self.assign(target.named_children[0], value, state, frame, node, new)
        elif kind == "member_expression":
            owner = self.expr(target.child_by_field_name("object"), state, frame)
            name = text(target.child_by_field_name("property"))
            if node is not None:
                owners = [self.owner_of(a, state) for a in owner]
                self.memory.write(node, [o and ("prop", o, name) for o in owners], new)
            self.put(owner, name, value, state)
        elif kind == "subscript_expression":
            owner = self.expr(target.child_by_field_name("object"), state, frame)
            index = concrete(self.expr(target.child_by_field_name("index"), state, frame))
            if node is not None:
                self.memory.write(node, [self.tables.get(a[1]) if a[0] == "o" else None
                                         for a in owner], new)
            for atom in owner:
                obj = state.writable(atom[1]) if atom[0] == "o" else None
                if obj is None:
                    continue
                if obj.cls == "{}":
                    known = index if index and all(isinstance(i, str) for i in index) else [REST]
                    for name in known:
                        obj.fields[name] = value
                elif obj.cls == "Buf":
                    known = self.is_content(target, value) and ("u",) not in derive([value], state)
                    self.fill(atom, value if known else UNKNOWN, state, whole=False)
                elif obj.cls == "[]" and index and len(index) == 1:
                    obj.fields[index[0]] = value
                elif obj.cls == "[]":
                    self.append(atom, value, state)
        elif kind in ("object_pattern", "array_pattern"):
            self.bind(target, value, state, frame, declare=False)

    def _variable(self, name: str, state: State, frame: Frame) -> tuple:
        scope = frame.scope
        while scope is not None:
            obj = state.get(scope)
            if obj is not None and name in obj.fields:
                break
            scope = self.scopes[scope][0]
        owner = self.scopes[scope][1] if scope is not None else 0
        return ("var", ("scope", frame.module.path, owner), name)

    @staticmethod
    def is_content(target: Node, value: Value) -> bool:
        """`iv[11] = counter`: the number seen in one pass is not what a buffer always holds."""
        numbers = concrete(value)
        if not numbers or not all(isinstance(n, int | float) for n in numbers):
            return True
        source = target.parent.child_by_field_name("right") if target.parent is not None else None
        if source is None or source.type in ("number", "subscript_expression", "call_expression"):
            return source is not None
        return text(source) == text(target.child_by_field_name("index"))  # iv[i] = i

    def _e_new_expression(self, node: Node, state: State, frame: Frame) -> Value:
        callee = self.expr(node.child_by_field_name("constructor"), state, frame)
        args = self.args(node.child_by_field_name("arguments"), state, frame)
        return self.construct(callee, args, state, node, frame)

    def args(self, node: Node | None, state: State, frame: Frame) -> list[Value]:
        if node is None or node.type != "arguments":
            return []
        out = []
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                self._first(child, state, frame)
                out += [UNKNOWN] * 4
                break
            out.append(self.expr(child, state, frame))
        return out

    def _e_call_expression(self, node: Node, state: State, frame: Frame) -> Value:
        arguments = node.child_by_field_name("arguments")
        if is_await(node):
            return self.args(arguments, state, frame)[-1]
        callee = callee_of(node)
        name = text(callee)
        if frame.machine is not None and name == f"{frame.machine[0]}.sent":
            return state.get(frame.machine[1]).fields.get("sent", UNKNOWN)
        if name in ("require", "import") and self.lookup(name, state, frame) is None:
            known = concrete(self.args(arguments, state, frame)[0]) if arguments.named_children \
                else None
            return self.module(known[0], state, frame) if known and len(known) == 1 and isinstance(
                known[0], str) else UNKNOWN
        while callee.type in ("parenthesized_expression", "non_null_expression"):
            callee = callee.named_children[-1]
        if callee.type == "sequence_expression":  # (0, lib_1.fn)(..)
            callee = callee.named_children[-1]
        if callee.type == "super":
            args = self.args(arguments, state, frame)
            info = self.classes.get(frame.owner or 0)
            for atom in info.parent if info else ():
                if atom[0] == "k":
                    self._initialise(atom[1], frame.this, args, state, node)
            return UNDEFINED
        if callee.type == "member_expression":
            return self._method_call(callee, arguments, node, state, frame)
        if name in _PASS_THROUGH:
            args = self.args(arguments, state, frame)
            return args[0] if args else UNKNOWN
        value = self.expr(callee, state, frame)
        args = self.args(arguments, state, frame)
        if name in _AWAITERS and args:
            return self.callback(args[-1], [], state, node)
        return self.call(value, UNKNOWN, args, state, node, frame)

    def _method_call(self, callee: Node, arguments: Node, node: Node, state: State,
                     frame: Frame) -> Value:
        target = callee.child_by_field_name("object")
        name = text(callee.child_by_field_name("property"))
        if target.type == "super":
            info = self.classes.get(frame.owner or 0)
            parent = next((a[1] for a in info.parent if a[0] == "k"), None) if info else None
            this = frame.this
            found = self._method(("class", parent), name, next(iter(this)), state) \
                if parent is not None and len(this) == 1 else None
            args = self.args(arguments, state, frame)
            return self.call(found, this, args, state, node, frame) if found else UNKNOWN
        receiver = self.expr(target, state, frame)
        args = self.args(arguments, state, frame)
        if name in ("call", "apply", "bind") and any(a[0] in "fm" for a in receiver):
            if name == "bind":
                return receiver
            rest = args[1:] if name == "call" else [UNKNOWN] * 4
            return self.call(receiver, args[0] if args else UNKNOWN, rest, state, node, frame)
        out, ends = [], []
        # a call on null or undefined throws, so past this line the receiver is one of the others
        receiver = frozenset(a for a in receiver if a != ("c", None)) or receiver
        atoms = sorted(receiver, key=repr)[:5]
        for atom in atoms:
            branch = state if len(atoms) == 1 else state.copy()
            one = frozenset({atom})
            result = self.library.method(self, atom, name, args, node, branch, frame)
            if result is None:
                found = self.get(one, name, branch)
                result = self.call(found, one, args, branch, node, frame) if any(
                    a[0] in "fmk" for a in found) else self.unfollowed(args, branch, node)
            out.append(result)
            ends.append(branch)
        if len(atoms) > 1:
            state.become(merge(ends))
        return join(*out) if out else UNKNOWN


def _own_writes(method: Node) -> set[str]:
    from .program import walk
    out = set()
    for node in walk(method):
        target = None
        if node.type in ("assignment_expression", "augmented_assignment_expression"):
            target = node.child_by_field_name("left")
        elif node.type == "update_expression":
            target = node.child_by_field_name("argument")
        while target is not None and target.type == "subscript_expression":
            target = target.child_by_field_name("object")
        if target is not None and target.type == "member_expression" \
                and target.child_by_field_name("object").type == "this":
            out.add(text(target.child_by_field_name("property")))
    return out


def _string(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _compute(op: str, x: object, y: object) -> tuple | None:
    if op in ("===", "!==", "==", "!="):
        return ("c", _COMPARE[op](x, y))
    if x is None or y is None or isinstance(x, bytes) or isinstance(y, bytes):
        return None
    if op == "+" and (isinstance(x, str) or isinstance(y, str)):
        return ("c", _string(x) + _string(y)) if len(_string(x) + _string(y)) < 4096 else ("d",)
    numbers = isinstance(x, int | float) and isinstance(y, int | float)
    if op in _COMPARE:
        return ("c", _COMPARE[op](x, y)) if numbers or (
            isinstance(x, str) and isinstance(y, str)) else None
    if op not in _MATH or not numbers or (op in ("<<", "**") and not 0 <= y <= 64):
        return None
    try:
        if op in ("&", "|", "^", "<<", ">>"):
            return ("c", _MATH[op](int(x), int(y)))
        result = _MATH[op](x, y)
    except (ArithmeticError, ValueError):
        return None
    if isinstance(result, complex) or not math.isfinite(result):
        return None
    return ("c", int(result) if isinstance(result, float) and result.is_integer() else result)


DATA_CHAR = frozenset({("d",)})
