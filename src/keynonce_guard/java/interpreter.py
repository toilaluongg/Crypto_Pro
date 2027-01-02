"""Context-sensitive abstract interpreter for Java method bodies.

Project methods are inlined at each call, so constants flow through parameters, fields and return
values, and a branch whose condition is constant is followed on one side only. Library calls are
modelled in `jca.py`; an unmodelled call yields an unknown value, which never raises a finding.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable
from itertools import count, product

from tree_sitter import Node

from ..naming import secret_name
from ..source_facts import code_role
from .jca import PURE
from .program import TYPE_NODES, ClassInfo, Method, Program, makes_secret, simple_type, text, walk
from .values import (
    CONTENT,
    DATA,
    NULL,
    REST,
    UNKNOWN,
    Obj,
    State,
    Value,
    concrete,
    const,
    derive,
    join,
    merge,
    origins,
    written,
)

MAX_DEPTH = 14
MAX_UNROLL = 64
MAX_BUILT = 12
FUNCTION = "=>"
_COMBINES = {"andThen", "compose", "negate", "and", "or", "identity", "hashCode", "equals"}
MAX_HELPER_DEPTH = 4  # nesting of calls that cannot reach a sink themselves
STEPS_PER_ROOT = 10_000
STEPS_FOLLOWING_CALLS = 3_000_000  # whole scan; afterwards each method is read on its own
INTEGERS = {"int": 32, "long": 64, "short": 16, "byte": 8, "char": 16}
_COMPARE = {"==": operator.eq, "!=": operator.ne, "<": operator.lt, "<=": operator.le,
            ">": operator.gt, ">=": operator.ge}
_MATH = {"+": operator.add, "-": operator.sub, "*": operator.mul, "&": operator.and_,
         "|": operator.or_, "^": operator.xor, "<<": operator.lshift, ">>": operator.rshift}
_EMPTY = re.compile(r"([\w.]+)\.length\s*==\s*0\s*\)?$")


class BudgetExceeded(Exception):
    pass


# what ends the reading of one entry point; the scan goes on and names the place it did not read
STOPPED = (BudgetExceeded, RecursionError, ValueError, TypeError, LookupError, ArithmeticError,
           AttributeError)


CIPHER_MODES = {"ENCRYPT_MODE": 1, "DECRYPT_MODE": 2, "WRAP_MODE": 3, "UNWRAP_MODE": 4}

class Frame:
    def __init__(self, method: Method | None, cls: ClassInfo, this: Value) -> None:
        self.method, self.cls, self.this = method, cls, this
        self.types: dict[str, str] = {}
        self.returns: list[tuple[Value, State]] = []
        self.breaks: list[list[State]] = []
        self.continues: list[list[State]] = []
        self.yields: list[list[tuple[Value, State]]] = []
        self.name = method.name if method else "<init>"


class Interpreter:
    def __init__(self, program: Program, library: Callable, report: Callable) -> None:
        self.program, self.library, self.report = program, library, report
        self.ids = count(1)
        self.visited: set[int] = set()
        self.stack: list[int] = []
        self.method_names: dict[int, str] = {}
        self.steps = 0
        self.total_steps = 0
        self.incomplete: list[str] = []
        self.pending: dict[int, dict] = {}
        self.uses: dict[int, set[str]] = {}  # what a Cipher or IV is for, by where it is made
        self.loose: set[str] = set()  # files that also encrypt with a cipher of unknown origin
        self.functions: dict[int, tuple] = {}  # lambdas and method references, by object id
        self.born: list[tuple[ClassInfo, Value]] = []  # project objects built by this entry point
        self.examined: set[tuple] = set()
        self.told: set[tuple] = set()
        self.sink_methods, self.sink_classes, self.direct = program.relevant()
        self.started: set[str] = set()  # classes whose initialisers were run
        self.helpers = 0
        self.max_depth = MAX_DEPTH
        self.sample = False  # the entry point is a test or an example
        self.without_calls = 0  # entry points where calls could not be followed within budget

    # ------------------------------------------------------------------ entry points
    def run(self) -> None:
        methods = [m for c in list(self.program.by_key.values())
                   for m in [*c.constructors, *(m for ms in c.methods.values() for m in ms)]
                   if m.node.child_by_field_name("body") is not None
                   and m.node.id in self.sink_methods]
        called = self.program.called
        samples = {p for p in {m.owner.path for m in methods}
                   if code_role(p) in ("test", "example")}
        self.mains = {m.node.id for m in methods if m.name == "main" and m.static and any(
            other is not m and other.node.id in self.sink_methods
            and self.program.only(name, len(other.params)) is other
            and called.get((name, len(other.params)), set()) - {m.owner.path}
            for name, ms in m.owner.methods.items() for other in ms)}
        methods.sort(key=lambda m: m.owner.path in samples or m.node.id in self.mains)
        roots = [m for m in methods if m.node.type == "method_declaration"
                 and (m.name, len(m.params)) not in called]
        # callers first, so a helper is judged with the arguments it really receives;
        # whatever no caller reached is then analysed on its own with unknown arguments
        def product(found: list[Method]) -> list[Method]:
            return [m for m in found if m.owner.path not in samples and m.node.id not in self.mains]

        tried: set[int] = set()
        # a large project can use up the budget: files that call the libraries themselves come first
        near = {m.owner.path for m in methods if m.node.id in self.direct}
        own = sorted([*product(roots), *product(methods)], key=lambda m: m.owner.path not in near)
        for method in [*own, *roots, *methods]:
            if method.node.id not in self.visited and method.node.id not in tried:
                tried.add(method.node.id)
                # `main` of a class that others call is where its author tried it out
                self.sample = method.owner.path in samples or method.node.id in self.mains
                self._root(f"{method.owner.path}:{method.name}", method.node.id in self.direct,
                           lambda m=method: self._run_root(m))
        for key in sorted(self.sink_classes - self.started):
            self._root(key, key in self.direct, lambda k=key: self._run_class(self.program.by_key[k]))

    def _root(self, label: str, direct: bool, action: Callable) -> None:
        # over budget: once more without following calls, so the rest of the method is still read
        exhausted = self.total_steps > STEPS_FOLLOWING_CALLS
        if exhausted and not direct:
            return  # nothing in this body can raise a finding without following a call
        for self.max_depth in (1,) if exhausted else (MAX_DEPTH, 1):
            self.steps = self.helpers = 0
            self.functions, self.born = {}, []
            self.stack = []
            try:
                action()
                done = True
            except STOPPED:
                done = False
            self._settle()
            self.total_steps += self.steps
            if done:
                break
            self.without_calls += self.max_depth > 1
            if not direct:
                break
        else:
            self.incomplete.append(label)
        self.without_calls += exhausted

    def _run_class(self, info: ClassInfo) -> None:
        state = State()
        self.statics(info, state)
        self.opaque(info, state)

    # ------------------------------------------------------------------ deferred reports
    def defer(self, value: Value, report: Callable) -> None:
        """Hold a report about an object until it is known whether the object is ever used."""
        for atom in value:
            if atom[0] == "o":
                self.pending.setdefault(atom[1], {"reports": [], "used": False, "lost": False})[
                    "reports"].append(report)

    def use(self, value: Value) -> None:
        for atom in value:
            if atom[0] == "o" and atom[1] in self.pending:
                self.pending[atom[1]]["used"] = True

    def _settle(self) -> None:
        # `c = getInstance("DES"); if (true) c = getInstance("AES/GCM/..."); c.init(...)`:
        # an object replaced before any use does no harm; every other one is reported
        for item in self.pending.values():
            if item["used"] or not item["lost"]:
                for report in item["reports"]:
                    report()
        self.pending.clear()

    def _run_root(self, method: Method) -> None:
        state = State()
        this = UNKNOWN if method.static else self.opaque(method.owner, state)
        args = [self.typed_unknown(t, method.owner, state) for _, t in method.params]
        self.born = []
        self.invoke(method, this, args, state)
        self._use_built(state)

    def _use_built(self, state: State) -> None:
        """`Signer.random()` hands out an object that holds its key: what do its methods do?

        Only fields that nothing but the constructor sets are known by then.
        """
        if not state.alive:
            return
        for info, value in list(self.born):
            methods = [m for ms in info.methods.values() for m in ms
                       if m.node.id in self.sink_methods
                       and m.node.child_by_field_name("body") is not None]
            if not methods or not self.objects(value, state):
                continue
            changed, fixed = self._changed(info), self._kept(info, value, state)
            if not fixed or (info.key, fixed) in self.examined:
                continue
            self.examined.add((info.key, fixed))
            for method in methods:
                branch = state.copy()
                branch.env = {}
                for obj in self.objects(value, branch):
                    obj.fields.update({n: self.typed_unknown(info.types.get(n, ""), info, branch)
                                       for n in changed})
                args = [self.typed_unknown(t, info, branch) for _, t in method.params]
                self.invoke(method, value, args, branch)

    def _changed(self, info: ClassInfo) -> set[str]:
        return {n for c in self.program.lineage(info) for n in c.changed - c.static_names}

    def _kept(self, info: ClassInfo, value: Value, state: State) -> frozenset:
        """Fields fixed by the constructor that hold constant or weakly random bytes."""
        changed = self._changed(info)
        fields = {n: v for o in self.objects(value, state) for n, v in o.fields.items()
                  if n not in changed}
        return frozenset(
            [(n, k) for n, v in fields.items() if self._holds_bytes(v, state)
             for k in origins(v, state.heap) & {"const", "prng"}]
            # what a function returns is known only once it is called
            + [(n, self.functions[a[1]][1].id) for n, v in fields.items() for a in v
               if a[0] == "o" and a[1] in self.functions])

    def _holds_bytes(self, value: Value, state: State, depth: int = 0) -> bool:
        """An array, a function that may return one, or an object that holds one."""
        return depth < 3 and any(
            obj.cls in ("[]", FUNCTION) or obj.cls in self.program.by_key and any(
                self._holds_bytes(v, state, depth + 1) for v in obj.fields.values())
            for obj in (state.heap[a[1]] for a in value if a[0] == "o" and a[1] in state.heap))

    # ------------------------------------------------------------------ objects
    def new(self, cls: str, state: State, fields: dict | None = None) -> Value:
        key = next(self.ids)
        state.heap[key] = Obj(cls, fields or {})
        return frozenset({("o", key)})

    def objects(self, value: Value, state: State) -> list[Obj]:
        return [state.writable(a[1]) for a in value if a[0] == "o" and a[1] in state.heap]

    def typed_unknown(self, type_name: str, scope: ClassInfo, state: State) -> Value:
        """Unknown value of a declared type: library objects keep their type."""
        # a `Random` received from outside is often a SecureRandom, so its type says nothing
        if type_name in ("SecureRandom", "Cipher", "MessageDigest", "KeyStore",
                         "KeyPairGenerator", "KeyGenerator"):
            return self.new(type_name, state)
        return UNKNOWN

    def opaque(self, info: ClassInfo, state: State) -> Value:
        """An instance built elsewhere: fields that other methods write are unknown."""
        value = self.new(info.key, state)
        self._init_fields(info, value, state, static=False)
        constructors = [m for c in self.program.lineage(info)[:1] for m in c.constructors]
        if constructors:
            before = state.copy()
            ends = []
            for constructor in constructors:
                branch = before.copy()
                args = [self.typed_unknown(t, info, branch) for _, t in constructor.params]
                self.invoke(constructor, value, args, branch)
                ends.append(branch)
            merged = merge(ends)
            if merged.alive:
                state.become(merged)
        for cls in self.program.lineage(info):
            for obj in self.objects(value, state):
                for name in cls.changed - cls.static_names:
                    # may still be null: `if (cipher == null) cipher = create();`
                    obj.fields[name] = UNKNOWN | self.typed_unknown(
                        cls.types.get(name, ""), cls, state)
        return value

    def _init_fields(self, info: ClassInfo, this: Value, state: State, static: bool) -> None:
        alive = state.alive  # False inside an expression whose first part always throws
        for cls in reversed(self.program.lineage(info)) if not static else [info]:
            self.started.add(cls.key)
            frame = Frame(None, cls, this)
            for name, type_name, node, is_static in cls.members:
                if is_static != static:
                    continue
                saved, state.env = state.env, {}
                before = dict(state.heap)
                if name is None:
                    self.block(node, state, frame)
                    self._revive(state, before, alive)
                else:
                    value = (self.initial(node, type_name, state, frame) if node is not None
                             else self.default(type_name) if static or name in cls.changed
                             # nothing here sets it: a framework, or reflection, does
                             else self.typed_unknown(type_name, cls, state))
                    self._revive(state, before, alive)
                    target = (state.writable(("static", cls.key)) if static
                              else next(iter(self.objects(this, state)), None))
                    if target is not None:
                        target.fields[name] = value
                state.env = saved

    @staticmethod
    def _revive(state: State, before: dict, alive: bool) -> None:
        """An initialiser that always throws leaves no state: go on with what was there."""
        if not (state.alive and alive):
            state.heap, state.alive = {**before, **state.heap}, alive
            state.owned = set()

    def statics(self, info: ClassInfo, state: State) -> Obj:
        key = ("static", info.key)
        if key not in state.heap:
            state.heap[key] = Obj(info.key)
            self._init_fields(info, UNKNOWN, state, static=True)
            for name in info.changed & info.static_names:
                unknown = UNKNOWN | self.typed_unknown(info.types[name], info, state)
                state.writable(key).fields[name] = unknown
        return state.writable(key)

    @staticmethod
    def default(type_name: str) -> Value:
        if type_name in INTEGERS:
            return const(0)
        return const(False) if type_name == "boolean" else NULL

    # ------------------------------------------------------------------ calls
    def invoke(self, method: Method, this: Value, args: list[Value], state: State) -> Value:
        body = method.node.child_by_field_name("body")
        if not state.alive:
            return UNKNOWN  # an earlier part of the same expression always throws
        if body is None:  # native or abstract: it may write to the arrays it receives
            return self._skip(method, this, args, state)
        if method.node.id in self.stack or len(self.stack) >= self.max_depth:
            return self._skip(method, this, args, state)
        helper = method.node.id not in self.sink_methods
        if helper and self.helpers >= MAX_HELPER_DEPTH:
            return self._skip(method, this, args, state)
        self.helpers += helper
        new = method.node.id not in self.visited
        self.visited.add(method.node.id)
        self.stack.append(method.node.id)
        self.method_names[method.node.id] = method.name
        frame = Frame(method, method.owner, this)
        caller_env = state.env
        if method.varargs and (len(args) != len(method.params)
                               or "[]" not in self.kinds(args[-1], state)):
            split = len(method.params) - 1
            rest = {i: v for i, v in enumerate(args[split:])}
            args = [*args[:split], self.new("[]", state, {**rest, REST: NULL})]
        state.env = dict(zip([n for n, _ in method.params], args, strict=False))
        frame.types.update(dict(method.params))
        try:
            self.block(body, state, frame)
        except STOPPED:
            if new:  # not read to its end: it still needs a run of its own
                self.visited.discard(method.node.id)
            raise
        finally:
            self.stack.pop()
            self.helpers -= helper
        ends = [s for _, s in frame.returns if s.alive]
        result = join(*[v for v, _ in frame.returns]) if frame.returns else UNKNOWN
        if state.alive:
            ends.append(state)
        merged = merge([State({}, s.heap, owned=s.owned) for s in ends])
        state.become(State(caller_env, merged.heap, merged.alive))
        return result

    def _skip(self, method: Method, this: Value, args: list[Value], state: State) -> Value:
        """A call that is not followed: whatever it may write becomes unknown."""
        for obj in self.objects(join(this, *args), state):
            if obj.cls == "[]":
                obj.fields = {REST: UNKNOWN}
        for cls in self.program.lineage(method.owner):
            for obj in self.objects(this, state):
                obj.fields.update(dict.fromkeys(cls.changed - cls.static_names, UNKNOWN))
        return UNKNOWN

    def names(self) -> list[str]:
        """Methods being followed, outermost first."""
        return [self.method_names[i] for i in self.stack if i > 0]

    def kinds(self, value: Value, state: State) -> set[str]:
        return {o.cls for o in self.objects(value, state)}

    def instantiate(self, info: ClassInfo, args: list[Value], state: State) -> Value:
        value = self.new(info.key, state)
        self._init_fields(info, value, state, static=False)
        fits = [m for m in info.constructors if len(m.params) == len(args)]
        if fits:
            self.invoke(self._overload(fits, args, state), value, args, state)
        elif not info.constructors:
            self._super_constructor(info, value, [], state)
        if state.alive and len(self.born) < MAX_BUILT and self._kept(info, value, state):
            self.born.append((info, value))
        return value

    def _super_constructor(self, info: ClassInfo, this: Value, args: list, state: State,
                           node: Node | None = None, frame: Frame | None = None) -> None:
        parent = self.program.resolve(info.parent, info)
        if parent is None and info.parent and node is not None:  # class MyKey extends SecretKeySpec
            self.library(self, None, info.parent, "new", args, node, state, frame)
        fits = [m for m in parent.constructors if len(m.params) == len(args)] if parent else []
        if fits:
            self.invoke(self._overload(fits, args, state), this, args, state)

    def arg_types(self, args: list[Value], state: State) -> list[str | None]:
        out = []
        for value in args:
            known = concrete(value)
            kinds = self.kinds(value, state)
            if known and all(isinstance(k, str) for k in known):
                out.append("String")
            elif known and all(isinstance(k, int) and not isinstance(k, bool) for k in known):
                out.append("int")
            else:
                name = next(iter(kinds)) if len(kinds) == 1 else None
                info = self.program.by_key.get(name or "")
                out.append(info.name if info else name)
        return out

    def _overload(self, methods: list[Method], args: list[Value], state: State) -> Method:
        from .program import pick_overload
        return pick_overload(methods, self.arg_types(args, state))

    def promised(self, name: str, value: Value, node: Node, state: State, frame: Frame,
                 returned: bool = False) -> None:
        """`String generateResetToken()` or `String otp = ...` made by java.util.Random, or
        `byte[] generateSalt()` that forgets to draw."""
        source = node.named_children[0] if returned else node.child_by_field_name("value")
        if source.type == "method_invocation" and secret_name(
                text(source.child_by_field_name("name"))):
            return  # said where that method draws it
        if source.type == "field_access" or source.type == "identifier" \
                and text(source) not in state.env:
            return  # `getSessionId()` hands out a field: said where the field gets its value
        made = returned and makes_secret(name) and self.arrays(value, state)
        if not (made or secret_name(name)):
            return
        kinds, place = origins(value, state.heap) - {"null"}, (frame.cls.key, frame.name)
        if place in self.told:
            return
        if made and kinds == {"const"}:
            self.told.add(place)
            self.report("KN002", "SECURITY_VALUE_CONSTANT", name, node, frame, name=name)
        elif "prng" in kinds and not kinds & {"unknown", "strong"}:
            self.told.add(place)
            self.report("KN002", "SECURITY_VALUE_FROM_PRNG", "java.util.Random", node, frame,
                        name=name)

    def arrays(self, value: Value, state: State) -> bool:
        """Only arrays (or null), none of them empty or made from a text."""
        found = self.objects(value - NULL, state)
        return bool(found) and len(found) == len(value - NULL) and all(
            o.cls == "[]" and CONTENT not in o.fields and o.fields.get("length") != const(0)
            for o in found)

    # ------------------------------------------------------------------ statements
    def tick(self) -> None:
        self.steps += 1
        if self.steps > STEPS_PER_ROOT:
            raise BudgetExceeded

    def block(self, node: Node, state: State, frame: Frame) -> None:
        for child in node.named_children:
            if not state.alive:
                return
            self.statement(child, state, frame)

    def statement(self, node: Node, state: State, frame: Frame) -> None:
        self.tick()
        handler = getattr(self, f"_s_{node.type}", None)
        if handler:
            handler(node, state, frame)
        elif node.type not in TYPE_NODES and node.is_named:
            self.expr(node, state, frame)

    def _s_block(self, node: Node, state: State, frame: Frame) -> None:
        self.block(node, state, frame)

    def _s_expression_statement(self, node: Node, state: State, frame: Frame) -> None:
        self.block_expr(node, state, frame)

    def block_expr(self, node: Node, state: State, frame: Frame) -> Value:
        return self.expr(node.named_children[0], state, frame) if node.named_children else UNKNOWN

    def _s_local_variable_declaration(self, node: Node, state: State, frame: Frame) -> None:
        type_name = simple_type(node.child_by_field_name("type"))
        for declarator in node.children_by_field_name("declarator"):
            name = text(declarator.child_by_field_name("name"))
            full = type_name + ("[]" if declarator.child_by_field_name("dimensions") else "")
            value = declarator.child_by_field_name("value")
            frame.types[name] = full
            state.env[name] = (self.initial(value, full, state, frame) if value is not None
                               else self.default(full))
            if value is not None:
                self.promised(name, state.env[name], declarator, state, frame)

    def initial(self, node: Node, type_name: str, state: State, frame: Frame) -> Value:
        value = self.expr(node, state, frame)
        if value == UNKNOWN:
            return self.typed_unknown(type_name, frame.cls, state)
        return value

    def _s_if_statement(self, node: Node, state: State, frame: Frame) -> None:
        yes, no = self.split(node.child_by_field_name("condition"), state, frame)
        if yes.alive:
            self.statement(node.child_by_field_name("consequence"), yes, frame)
        other = node.child_by_field_name("alternative")
        if other is not None and no.alive:
            self.statement(other, no, frame)
        state.become(merge([yes, no]))

    def split(self, condition: Node, state: State, frame: Frame) -> tuple[State, State]:
        known = concrete(self.expr(condition, state, frame))
        if known is not None and len(set(map(bool, known))) == 1:
            dead = State(alive=False)
            return (state.copy(), dead) if known[0] else (dead, state.copy())
        return state.copy(), state.copy()

    def _loop(self, condition: Node | None, body: Node, update: list[Node], state: State,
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
                    self._loop_once(condition, body, update, state, frame)
                    break
                first = False
                self._iteration(body, update, state, frame)
                if not state.alive:
                    break
            else:
                self._loop_once(condition, body, update, state, frame)
        finally:
            frame.breaks.pop()
        state.become(merge([state, *exits]))

    def _iteration(self, body: Node, update: list[Node], state: State, frame: Frame) -> None:
        skipped: list[State] = []
        frame.continues.append(skipped)
        self.statement(body, state, frame)
        frame.continues.pop()
        state.become(merge([state, *skipped]))
        for node in update:
            if state.alive:
                self.expr(node, state, frame)

    def _loop_once(self, condition: Node | None, body: Node, update: list[Node], state: State,
                   frame: Frame) -> None:
        """Unknown iteration count: counters become unknown and the body runs once."""
        for root in [body, *update]:
            for node in walk(root):
                target = None
                if node.type == "update_expression":
                    target = node.named_children[0]
                elif node.type == "assignment_expression" and text(
                        node.child_by_field_name("operator")) != "=":
                    target = node.child_by_field_name("left")
                if target is not None and text(target) in state.env and not self.objects(
                        state.env[text(target)], state):
                    state.env[text(target)] = UNKNOWN
        self._iteration(body, update, state, frame)

    def _s_for_statement(self, node: Node, state: State, frame: Frame) -> None:
        for init in node.children_by_field_name("init"):
            self.statement(init, state, frame)
        self._loop(node.child_by_field_name("condition"), node.child_by_field_name("body"),
                   node.children_by_field_name("update"), state, frame)

    def _s_while_statement(self, node: Node, state: State, frame: Frame) -> None:
        self._loop(node.child_by_field_name("condition"), node.child_by_field_name("body"), [],
                   state, frame)

    def _s_do_statement(self, node: Node, state: State, frame: Frame) -> None:
        self._loop(node.child_by_field_name("condition"), node.child_by_field_name("body"), [],
                   state, frame, first=True)

    def _s_enhanced_for_statement(self, node: Node, state: State, frame: Frame) -> None:
        items = self.expr(node.child_by_field_name("value"), state, frame)
        name = text(node.child_by_field_name("name"))
        objects = [o for o in self.objects(items, state) if o.cls in ("[]", "List")]
        values = [v for o in objects for k, v in o.fields.items() if k not in ("length", CONTENT)]
        state.env[name] = join(*values) if values else UNKNOWN
        frame.types[name] = simple_type(node.child_by_field_name("type"))
        self._loop(None, node.child_by_field_name("body"), [], state, frame)

    def _s_return_statement(self, node: Node, state: State, frame: Frame) -> None:
        value = self.block_expr(node, state, frame)
        if frame.method is not None and node.named_children:
            self.promised(frame.method.name, value, node, state, frame, returned=True)
        frame.returns.append((value, state.copy()))
        state.alive = False

    def _s_throw_statement(self, node: Node, state: State, frame: Frame) -> None:
        self.block_expr(node, state, frame)
        state.alive = False

    def _s_break_statement(self, _: Node, state: State, frame: Frame) -> None:
        if frame.breaks:
            frame.breaks[-1].append(state.copy())
        state.alive = False

    def _s_continue_statement(self, _: Node, state: State, frame: Frame) -> None:
        if frame.continues:
            frame.continues[-1].append(state.copy())
        state.alive = False

    def _s_yield_statement(self, node: Node, state: State, frame: Frame) -> None:
        value = self.block_expr(node, state, frame)
        if frame.yields:
            frame.yields[-1].append((value, state.copy()))
        state.alive = False

    def _s_labeled_statement(self, node: Node, state: State, frame: Frame) -> None:
        self.statement(node.named_children[-1], state, frame)

    def _s_synchronized_statement(self, node: Node, state: State, frame: Frame) -> None:
        self.block(node.child_by_field_name("body"), state, frame)

    def _s_explicit_constructor_invocation(self, node: Node, state: State, frame: Frame) -> None:
        args = self.args(node.child_by_field_name("arguments"), state, frame)
        if text(node.child_by_field_name("constructor")) == "super":
            self._super_constructor(frame.cls, frame.this, args, state, node, frame)
        else:
            fits = [m for m in frame.cls.constructors if len(m.params) == len(args)]
            if fits:
                self.invoke(self._overload(fits, args, state), frame.this, args, state)

    def _s_try_statement(self, node: Node, state: State, frame: Frame) -> None:
        before = state.copy()
        resources = node.child_by_field_name("resources")
        for resource in resources.named_children if resources is not None else []:
            value = resource.child_by_field_name("value")
            if value is not None:
                name = text(resource.child_by_field_name("name"))
                frame.types[name] = simple_type(resource.child_by_field_name("type"))
                state.env[name] = self.expr(value, state, frame)
        self.block(node.child_by_field_name("body"), state, frame)
        ends = [state.copy()]
        for clause in [c for c in node.children if c.type == "catch_clause"]:
            # a handler starts from the completed body when there is one: assuming the body did
            # nothing would keep every "= null / new byte[16]" default alive
            branch = (state if state.alive else before).copy()
            self.block(clause.child_by_field_name("body"), branch, frame)
            ends.append(branch)
        state.become(merge(ends))
        final = next((c for c in node.children if c.type == "finally_clause"), None)
        if final is not None:
            self.block(final.named_children[0], state if state.alive else before, frame)

    _s_try_with_resources_statement = _s_try_statement

    def _s_switch_expression(self, node: Node, state: State, frame: Frame) -> None:
        self._e_switch_expression(node, state, frame)

    def _e_switch_expression(self, node: Node, state: State, frame: Frame) -> Value:
        subject = concrete(self.expr(node.child_by_field_name("condition"), state, frame))
        groups = [g for g in node.child_by_field_name("body").named_children
                  if g.type in ("switch_block_statement_group", "switch_rule")]
        start, default, possible, sure = state.copy(), None, [], False
        for index, group in enumerate(groups):
            for label in [c for c in group.named_children if c.type == "switch_label"]:
                if not label.named_children:
                    default = index
                    continue
                values = [concrete(self.expr(v, start.copy(), frame)) or [text(v)]
                          for v in label.named_children]
                hit = subject is None or any(set(v) & set(subject) for v in values)
                if hit:
                    possible.append(index)
                    sure = sure or (subject is not None and len(subject) == 1)
        if not sure and default is not None:
            possible.append(default)
        exits: list[State] = []
        frame.breaks.append(exits)
        frame.yields.append([])
        ends, results = [], []
        for index in dict.fromkeys(possible):
            branch = start.copy()
            for group in groups[index:]:
                parts = [c for c in group.named_children if c.type != "switch_label"]
                for part in parts:
                    if not branch.alive:
                        break
                    if group.type == "switch_rule" and part.type == "expression_statement":
                        results.append(self.block_expr(part, branch, frame))
                    else:
                        self.statement(part, branch, frame)
                if group.type == "switch_rule" or not branch.alive:
                    break
            ends.append(branch)
        frame.breaks.pop()
        yielded = frame.yields.pop()
        if not sure and default is None:
            ends.append(start)
        state.become(merge([*ends, *exits, *[s for _, s in yielded]]))
        results += [v for v, _ in yielded]
        return join(*results) if results else UNKNOWN

    # ------------------------------------------------------------------ expressions
    def args(self, node: Node | None, state: State, frame: Frame) -> list[Value]:
        return [self.expr(a, state, frame) for a in node.named_children
                if a.type not in ("line_comment", "block_comment")] if node is not None else []

    def expr(self, node: Node | None, state: State, frame: Frame) -> Value:
        if node is None:
            return UNKNOWN
        self.tick()
        handler = getattr(self, f"_e_{node.type}", None)
        return handler(node, state, frame) if handler else UNKNOWN

    def _e_parenthesized_expression(self, node: Node, state: State, frame: Frame) -> Value:
        return self.block_expr(node, state, frame)

    def _e_string_literal(self, node: Node, *_: object) -> Value:
        raw = text(node)
        if raw.startswith('"""'):
            return const(raw[3:-3].strip())
        parts = [text(c) for c in node.named_children]
        return const("".join(parts))

    def _e_character_literal(self, node: Node, *_: object) -> Value:
        body = text(node)[1:-1]
        return const(ord(body)) if len(body) == 1 else DATA

    def _e_decimal_integer_literal(self, node: Node, *_: object) -> Value:
        raw = text(node).replace("_", "").rstrip("lL")
        return const(int(raw, 8) if len(raw) > 1 and raw[0] == "0" and set(raw) <= set("01234567")
                     else int(raw))

    def _e_hex_integer_literal(self, node: Node, *_: object) -> Value:
        return const(int(text(node).replace("_", "").rstrip("lL"), 16))

    def _e_binary_integer_literal(self, node: Node, *_: object) -> Value:
        return const(int(text(node).replace("_", "").rstrip("lL"), 2))

    _e_octal_integer_literal = _e_decimal_integer_literal

    def _e_decimal_floating_point_literal(self, node: Node, *_: object) -> Value:
        try:
            return const(float(text(node).replace("_", "").rstrip("fFdD")))
        except ValueError:
            return DATA

    def _e_true(self, *_: object) -> Value:
        return const(True)

    def _e_false(self, *_: object) -> Value:
        return const(False)

    def _e_null_literal(self, *_: object) -> Value:
        return NULL

    def _e_this(self, _: Node, __: State, frame: Frame) -> Value:
        return frame.this

    def _e_identifier(self, node: Node, state: State, frame: Frame) -> Value:
        name = text(node)
        if name in state.env:
            return state.env[name]
        return self.field(frame.this, frame.cls, name, state)

    def field(self, this: Value, cls: ClassInfo, name: str, state: State) -> Value:
        values = [o.fields[name] for o in self.objects(this, state) if name in o.fields]
        if values and name in cls.counters:
            return UNKNOWN  # `nonceFor(sequence++)`: another value each time, not a fixed one
        if values:
            return join(*values)
        scope: ClassInfo | None = cls
        while scope is not None:
            for info in self.program.lineage(scope):
                if name in info.static_names:
                    return self.statics(info, state).fields.get(name, UNKNOWN)
            scope = scope.outer
        # import static javax.crypto.Cipher.ENCRYPT_MODE
        return const(CIPHER_MODES[name]) if name in CIPHER_MODES else UNKNOWN

    def _e_field_access(self, node: Node, state: State, frame: Frame) -> Value:
        target, name = node.child_by_field_name("object"), text(node.child_by_field_name("field"))
        info = self.type_reference(target, state, frame)
        if info is not None:
            for cls in self.program.lineage(info):
                if name in cls.static_names:
                    return self.statics(cls, state).fields.get(name, UNKNOWN)
            return UNKNOWN
        if name in CIPHER_MODES and text(target).rsplit(".", 1)[-1] == "Cipher":
            return const(CIPHER_MODES[name])
        value = self.expr(target, state, frame)
        if name == "length":
            sizes = [o.fields.get("length") for o in self.objects(value, state) if o.cls == "[]"]
            return join(*sizes) if sizes and None not in sizes else UNKNOWN
        if target.type == "this":
            return self.field(value, frame.cls, name, state)
        found = [o.fields[name] for o in self.objects(value, state) if name in o.fields]
        return join(*found) if found else UNKNOWN

    def type_reference(self, node: Node | None, state: State, frame: Frame) -> ClassInfo | None:
        if node is None or node.type not in ("identifier", "field_access", "scoped_identifier"):
            return None
        name = text(node).rsplit(".", 1)[-1]
        if node.type == "identifier" and (name in state.env or name in frame.cls.types):
            return None
        return self.program.resolve(name, frame.cls)

    def _e_array_access(self, node: Node, state: State, frame: Frame) -> Value:
        array = self.expr(node.child_by_field_name("array"), state, frame)
        index = node.child_by_field_name("index")
        position = self.expr(index, state, frame)
        value = self.read_index(array, concrete(position), state)
        if concrete(position) is None and (
                origins(position, state.heap) & {"strong", "prng", "time"}
                or re.search(r">>|&", text(index))):
            # LETTERS[random.nextInt(26)], HEX[b >> 4]: the index is the data, not the table
            return derive([value, position], state.heap)
        return value

    def read_index(self, array: Value, index: list | None, state: State) -> Value:
        out = []
        for obj in self.objects(array, state):
            fields = {k: v for k, v in obj.fields.items() if k not in ("length", CONTENT)}
            if index is None:
                out += fields.values()
            else:
                out += [fields.get(i, fields.get(REST, UNKNOWN)) for i in index]
        if not out:
            return derive([array], state.heap)
        return written(join(*out))

    def write_index(self, array: Value, index: list | None, value: Value, state: State) -> None:
        for obj in self.objects(array, state):
            if obj.cls not in ("[]", "List", "Map"):
                continue
            obj.fields.pop(CONTENT, None)
            if index is not None and len(index) == 1:
                obj.fields[index[0]] = value
            else:  # typically a fill loop: treat the whole array as rewritten
                if ("u",) in value:  # a decoding table with constant entries, or padding
                    value = UNKNOWN
                # padding written into the rest of an array that already holds copied bytes:
                # the array keeps those bytes, it does not become constant
                held = frozenset().union(*(v for k, v in obj.fields.items() if k != "length"))
                if origins(value, state.heap) <= {"const"} and \
                        origins(held, state.heap) - {"const", "null"}:
                    value = held | value
                size = obj.fields.get("length")
                obj.fields = {REST: value, **({"length": size} if size else {})}

    def _e_array_initializer(self, node: Node, state: State, frame: Frame) -> Value:
        values = self.args(node, state, frame)
        fields: dict = dict(enumerate(values))
        return self.new("[]", state, {**fields, REST: NULL, "length": const(len(values))})

    def _e_array_creation_expression(self, node: Node, state: State, frame: Frame) -> Value:
        value = node.child_by_field_name("value")
        if value is not None:
            return self.expr(value, state, frame)
        sizes = [self.expr(d.named_children[0], state, frame)
                 for d in node.children_by_field_name("dimensions")
                 if d.type == "dimensions_expr" and d.named_children]
        element = self.default(simple_type(node.child_by_field_name("type")))
        for size in reversed(sizes):
            element = self.new("[]", state, {REST: element, "length": size})
        return element

    def _e_cast_expression(self, node: Node, state: State, frame: Frame) -> Value:
        value = self.expr(node.child_by_field_name("value"), state, frame)
        return self.narrow(value, simple_type(node.child_by_field_name("type")))

    @staticmethod
    def narrow(value: Value, type_name: str) -> Value:
        bits = INTEGERS.get(type_name)
        known = concrete(value)
        if bits is None or known is None or not all(type(k) in (int, float) for k in known):
            return value
        half = 0 if type_name == "char" else 1 << (bits - 1)
        return frozenset(("c", (int(k) + half) % (1 << bits) - half) for k in known)

    def _e_ternary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        condition = node.child_by_field_name("condition")
        yes, no = self.split(condition, state, frame)
        if (empty := _EMPTY.search(text(condition))) and node.child_by_field_name(
                "consequence").type == "array_creation_expression" and text(
                node.child_by_field_name("alternative")) == empty.group(1) and no.alive:
            yes = State(alive=False)  # `k.length == 0 ? new byte[1] : k`, as RFC 2104 allows
        values = []
        for branch, part in ((yes, "consequence"), (no, "alternative")):
            if branch.alive:
                values.append(self.expr(node.child_by_field_name(part), branch, frame))
        state.become(merge([yes, no]))
        return join(*values) if values else UNKNOWN

    def _e_unary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        op = text(node.child_by_field_name("operator"))
        value = self.expr(node.child_by_field_name("operand"), state, frame)
        known = concrete(value)
        if known and op == "!" and all(isinstance(k, bool) for k in known):
            return frozenset(("c", not k) for k in known)
        if known and op in "-+~" and all(type(k) in (int, float) for k in known):
            if op == "~":
                return frozenset(("c", ~int(k)) for k in known)
            return frozenset(("c", -k if op == "-" else k) for k in known)
        return UNKNOWN if op == "!" else derive([value], state.heap)

    def _e_binary_expression(self, node: Node, state: State, frame: Frame) -> Value:
        op = text(node.child_by_field_name("operator"))
        left = self.expr(node.child_by_field_name("left"), state, frame)
        if op in ("&&", "||"):
            known = concrete(left)
            if known is not None and all(k is (op == "||") for k in known):
                return const(op == "||")
            right = self.expr(node.child_by_field_name("right"), state, frame)
            if known is not None and all(k is (op == "&&") for k in known):
                return right
            other = concrete(right)
            if other is not None and all(k is (op == "||") for k in other):
                return const(op == "||")
            return UNKNOWN
        return self.binary(op, left, self.expr(node.child_by_field_name("right"), state, frame),
                           state)

    def binary(self, op: str, left: Value, right: Value, state: State) -> Value:
        a, b = concrete(left), concrete(right)
        if a is not None and b is not None and len(a) * len(b) <= 16:
            out = [self._compute(op, x, y) for x, y in product(a, b)]
            if None not in out:
                return frozenset(("c", o[0]) for o in out)
        if op in _COMPARE:
            # a freshly created object is never null
            if op in ("==", "!=") and NULL in (left, right):
                other = right if left == NULL else left
                if other and all(atom[0] in "ods" for atom in other):
                    return const(op == "!=")
            return UNKNOWN
        return derive([left, right], state.heap)

    @staticmethod
    def _compute(op: str, x: object, y: object) -> tuple | None:
        numbers = all(type(v) in (int, float) for v in (x, y))
        if op in ("==", "!="):
            return (_COMPARE[op](x, y),)
        if op in _COMPARE:
            return (_COMPARE[op](x, y),) if numbers else None
        if op == "+" and (isinstance(x, str) or isinstance(y, str)):
            show = [{True: "true", False: "false", None: "null"}.get(v, str(v))
                    if isinstance(v, bool) or v is None else str(v) for v in (x, y)]
            return ("".join(show),) if len(show[0]) + len(show[1]) < 4096 else None
        if not numbers:
            return None
        try:
            if op in ("/", "%"):
                whole = isinstance(x, int) and isinstance(y, int)
                quotient = int(x / y) if whole else x / y
                return (quotient if op == "/" else x - y * int(x / y),)
            if op in ("<<", ">>") and not 0 <= y < 64:
                return None
            result = _MATH[op](x, y)
            return (result,) if abs(result) < 1 << 63 else None
        except (ArithmeticError, KeyError, TypeError):
            return None

    def _e_update_expression(self, node: Node, state: State, frame: Frame) -> Value:
        target = node.named_children[0]
        old = self.expr(target, state, frame)
        new = self.binary("+" if "++" in text(node) else "-", old, const(1), state)
        self.assign(target, new, state, frame)
        return new if text(node).startswith(("++", "--")) else old

    def _e_assignment_expression(self, node: Node, state: State, frame: Frame) -> Value:
        left, op = node.child_by_field_name("left"), text(node.child_by_field_name("operator"))
        value = self.expr(node.child_by_field_name("right"), state, frame)
        if op != "=":
            value = self.binary(op[:-1], self.expr(left, state, frame), value, state)
        self.assign(left, value, state, frame)
        return value

    def assign(self, target: Node, value: Value, state: State, frame: Frame) -> None:
        if target.type == "array_access":
            array = self.expr(target.child_by_field_name("array"), state, frame)
            index = concrete(self.expr(target.child_by_field_name("index"), state, frame))
            self.write_index(array, index, value, state)
            return
        name = text(target)
        if target.type == "identifier" and name in state.env:
            if value == UNKNOWN:
                value = self.typed_unknown(frame.types.get(name, ""), frame.cls, state)
            self._replaced(state.env[name], value)
            state.env[name] = value
            return
        if target.type == "field_access":
            name = text(target.child_by_field_name("field"))
            owner = target.child_by_field_name("object")
            info = self.type_reference(owner, state, frame)
            if info is not None:
                self._assign_static(info, name, value, state)
                return
            objects = self.objects(self.expr(owner, state, frame), state)
        else:
            objects = self.objects(frame.this, state)
            if not any(name in c.types and name not in c.static_names
                       for c in self.program.lineage(frame.cls)):
                scope: ClassInfo | None = frame.cls
                while scope is not None:
                    if self._assign_static(scope, name, value, state):
                        return
                    scope = scope.outer
        for obj in objects:
            self._replaced(obj.fields.get(name, UNKNOWN), value)
            obj.fields[name] = value

    def _replaced(self, old: Value, new: Value) -> None:
        for atom in old - new:
            if atom[0] == "o" and atom[1] in self.pending:
                self.pending[atom[1]]["lost"] = True

    def _assign_static(self, info: ClassInfo, name: str, value: Value, state: State) -> bool:
        for cls in self.program.lineage(info):
            if name in cls.static_names:
                self.statics(cls, state).fields[name] = value
                return True
        return False

    def _e_lambda_expression(self, node: Node, state: State, frame: Frame) -> Value:
        """The body is examined where it is written, with unknown parameters."""
        inner = state.copy()
        params = node.child_by_field_name("parameters")
        for name in [params, *params.named_children] if params is not None else []:
            target = name.child_by_field_name("name") if name.type == "formal_parameter" else name
            if target is not None and target.type == "identifier":
                inner.env[text(target)] = UNKNOWN
        sub = Frame(frame.method, frame.cls, frame.this)
        body = node.child_by_field_name("body")
        if body.type == "block":
            self.block(body, inner, sub)
        else:
            self.expr(body, inner, sub)
        # `text.chars().forEach(c -> out.append(c))`: it may run now and change what it closes over
        after = merge([s for s in (state, inner, *(r for _, r in sub.returns)) if s.alive])
        state.become(State(state.env, after.heap, state.alive))
        return self.function(("lambda", node, dict(state.env), frame), state)

    def function(self, what: tuple, state: State) -> Value:
        value = self.new(FUNCTION, state, {"captured": UNKNOWN})
        key = next(iter(value))[1]
        self.functions[key] = what
        if what[0] == "lambda":  # what the body closes over decides where its result comes from
            names = {text(n) for n in walk(what[1]) if n.type == "identifier"}
            held = [v for n, v in what[2].items() if n in names and self.objects(v, state)]
            state.heap[key].fields["captured"] = join(*held) if held else UNKNOWN
        return value

    def _e_method_reference(self, node: Node, state: State, frame: Frame) -> Value:
        return self.function(("reference", node, dict(state.env), frame), state)

    def apply(self, key: int, args: list[Value], state: State) -> Value:
        """Runs a lambda or a method reference that reached this call as a value."""
        kind, node, env, frame = self.functions[key]
        if len(self.stack) >= self.max_depth or self.stack.count(-key):
            return UNKNOWN
        self.stack.append(-key)
        caller, state.env = state.env, dict(env)
        try:
            if kind == "reference":
                return self._reference(node, args, state, frame)
            params = node.child_by_field_name("parameters")
            names = [text(p.child_by_field_name("name")) if p.type == "formal_parameter" else text(p)
                     for p in (params.named_children if params.named_children else [params])
                     ] if params is not None else []
            state.env.update(zip(names, args, strict=False))
            sub, body = Frame(frame.method, frame.cls, frame.this), node.child_by_field_name("body")
            sub.types = dict(frame.types)
            if body.type != "block":
                return self.expr(body, state, sub)
            self.block(body, state, sub)
            ends = [s for _, s in sub.returns if s.alive] + ([state.copy()] if state.alive else [])
            merged = merge(ends)
            state.become(State(state.env, merged.heap, merged.alive))
            return join(*[v for v, _ in sub.returns]) if sub.returns else UNKNOWN
        finally:
            self.stack.pop()
            state.env = caller

    def _reference(self, node: Node, args: list[Value], state: State, frame: Frame) -> Value:
        target, name = node.children[0], text(node.children[-1])
        if name == "new":
            type_name = simple_type(target)
            info = self.program.resolve(type_name, frame.cls)
            if type_name.endswith("[]") or target.type == "array_type":
                return self.new("[]", state, {REST: const(0)})
            return self.instantiate(info, args, state) if info else self.library(
                self, None, type_name, "new", args, node, state, frame)
        info = frame.cls if target.type == "this" else self.type_reference(target, state, frame)
        if info is not None:
            method = self.program.find_method(info, name, len(args), self.arg_types(args, state))
            this = frame.this if target.type == "this" else UNKNOWN
            return self._call(method, this, args, state) if method else UNKNOWN
        if target.type == "identifier" and text(target) not in state.env \
                and text(target)[:1].isupper():
            return self.library(self, None, text(target), name, args, node, state, frame)
        return self.library(self, self.expr(target, state, frame), "", name, args, node, state,
                            frame)

    def _e_object_creation_expression(self, node: Node, state: State, frame: Frame) -> Value:
        type_name = simple_type(node.child_by_field_name("type"))
        args = self.args(node.child_by_field_name("arguments"), state, frame)
        body = next((c for c in node.children if c.type == "class_body"), None)
        info = self.program.resolve(type_name, frame.cls)
        if body is not None:
            info = self.program.add_anonymous(node, type_name, frame.cls)
            value = self.instantiate(info, args, state)
            for methods in list(info.methods.values()):
                for method in methods:
                    unknown = [self.typed_unknown(t, info, state) for _, t in method.params]
                    self.invoke(method, value, unknown, state.copy())
            return value
        if info is not None:
            return self.instantiate(info, args, state)
        return self.library(self, None, type_name, "new", args, node, state, frame)

    def _e_method_invocation(self, node: Node, state: State, frame: Frame) -> Value:
        name = text(node.child_by_field_name("name"))
        target = node.child_by_field_name("object")
        if target is None or target.type in ("this", "super"):
            args = self.args(node.child_by_field_name("arguments"), state, frame)
            types = self.arg_types(args, state)
            scope: ClassInfo | None = frame.cls
            this = frame.this
            if target is None or target.type == "this":
                dynamic = [self.program.by_key[k] for k in self.kinds(this, state)
                           if k in self.program.by_key]
                scope = dynamic[0] if len(dynamic) == 1 else scope
            else:
                scope = self.program.resolve(frame.cls.parent, frame.cls)
            for start in (scope, frame.cls):
                while start is not None:
                    method = self.program.find_method(start, name, len(args), types)
                    if method:
                        return self._call(method, this, args, state)
                    start = start.outer
            return self.library(self, None, "", name, args, node, state, frame)
        info = self.type_reference(target, state, frame)
        if info is not None:
            args = self.args(node.child_by_field_name("arguments"), state, frame)
            method = self.program.find_method(info, name, len(args), self.arg_types(args, state))
            return self._call(method, UNKNOWN, args, state) if method else UNKNOWN
        is_type = (target.type in ("identifier", "field_access", "scoped_identifier")
                   and text(target).rsplit(".", 1)[-1][:1].isupper()
                   and text(target) not in state.env and text(target) not in frame.cls.types)
        if is_type and target.type != "identifier":  # Config.KEY.getBytes(): a field, not a type
            is_type = self._e_field_access(target, state, frame) == UNKNOWN
        receiver = None if is_type else self.expr(target, state, frame)
        args = self.args(node.child_by_field_name("arguments"), state, frame)
        functions = [a[1] for a in receiver or () if a[0] == "o" and a[1] in self.functions]
        if functions and len(functions) == len(receiver) and name not in _COMBINES:
            return join(*[self.apply(key, args, state) for key in functions])
        if is_type:
            return self.library(self, None, text(target).rsplit(".", 1)[-1], name, args, node,
                                state, frame)
        methods = []
        types = self.arg_types(args, state)
        for kind in sorted(self.kinds(receiver, state)):
            method = self.program.find_method(self.program.by_key.get(kind), name, len(args),
                                              types)
            if method and method.node.child_by_field_name("body") is not None:
                methods.append((method, receiver))
        if not methods and not self.kinds(receiver, state):
            declared = self.program.resolve(self.declared(target, frame), frame.cls)
            method = self.program.find_method(declared, name, len(args), types)
            if method and method.node.child_by_field_name("body") is not None:
                methods.append((method, self.opaque(declared, state)
                                if len(self.stack) < 6 else UNKNOWN))
            elif method:
                found = self.program.implementations(declared, name, len(args))
                if len(found) <= 3 and len(self.stack) < 6:
                    methods += [(m, self.opaque(m.owner, state)) for m in found]
            elif self.declared(target, frame) in (None, "var") and receiver == UNKNOWN:
                # `ciphers.get(id).seal(nonce, ...)`: the type is not written here
                method = None if name in PURE or self.from_library(target, state, frame) \
                    else self.program.only(name, len(args))
                if method and method.node.id in self.sink_methods and len(self.stack) < 6:
                    methods.append((method, self.opaque(method.owner, state)))
        if not methods:
            return self.library(self, receiver, "", name, args, node, state, frame)
        if len(methods) == 1:
            return self._call(methods[0][0], methods[0][1], args, state)
        ends, values = [], []
        for method, this in methods:
            branch = state.copy()
            values.append(self._call(method, this, args, branch))
            ends.append(branch)
        state.become(merge(ends))
        return join(*values)

    def _call(self, method: Method, this: Value, args: list[Value], state: State) -> Value:
        return self.invoke(method, UNKNOWN if method.static else this, list(args), state)

    def from_library(self, target: Node, state: State, frame: Frame) -> bool:
        """`Base64.getDecoder()`: a chain that starts at a type outside the project."""
        while target.type in ("method_invocation", "field_access"):
            inner = target.child_by_field_name("object")
            if inner is None:
                return False
            target = inner
        name = text(target)
        if target.type == "object_creation_expression":
            name = simple_type(target.child_by_field_name("type"))
        elif target.type != "identifier" or not name[:1].isupper() or name in state.env:
            return False
        return self.program.resolve(name, frame.cls) is None

    def declared(self, target: Node, frame: Frame) -> str | None:
        if target.type == "field_access" and target.child_by_field_name("object").type == "this":
            target = target.child_by_field_name("field")
        if target.type != "identifier":
            return None
        name = text(target)
        return frame.types.get(name) or next(
            (c.types[name] for c in self.program.lineage(frame.cls) if name in c.types), None)
