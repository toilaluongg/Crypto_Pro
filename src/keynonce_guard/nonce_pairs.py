"""One IV handed to two encryptions under one key, in Java (JCA) and JavaScript (node:crypto).

The interpreters follow what an IV is made of; here only its name matters. Two encryptions in one
function that name the same key and the same IV variable reuse it, unless something between them may
have changed the variable or only one of the two can run. A call that receives the IV and is not known
to leave it alone counts as a change, so an unknown helper gives nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from tree_sitter import Node, Parser

from .java.program import _LANGUAGE as _JAVA
from .js.program import _JS, _TS, _TSX

WANTED = {"java": re.compile(r"\bENCRYPT_MODE\b"), "js": re.compile(r"\bcreateCipheriv\b")}
FUNCTIONS = {"method_declaration", "constructor_declaration", "lambda_expression",
             "function_declaration", "function_expression", "arrow_function", "method_definition",
             "generator_function_declaration", "generator_function", "static_initializer"}
LOOPS = {"for_statement", "enhanced_for_statement", "for_in_statement", "while_statement",
         "do_statement"}
BRANCHES = {"if_statement", "ternary_expression", "switch_statement", "switch_expression",
            "switch_body", "switch_block", "try_statement", "try_with_resources_statement"}
LEAVES = {"return_statement", "throw_statement", "continue_statement", "break_statement"}
CALLS = {"call_expression", "method_invocation", "object_creation_expression", "new_expression"}
# these read the IV and leave it as it is
READERS = re.compile(r"^(?:concat|push|put|write|send|append|add|set\w*|update|encode\w*|toString|print\w*|"
                     r"log|from|equals|copyOf\w*|clone|init|arraycopy|slice|subarray|"
                     r"createCipheriv|createDecipheriv|GCMParameterSpec|IvParameterSpec|"
                     r"ByteArrayInputStream|wrap|join|digest|Uint8Array)$")
EACH = {"map", "forEach", "flatMap"}
SPECS = {"GCMParameterSpec": 1, "IvParameterSpec": 0}


@dataclass
class Site:
    node: Node
    key: str
    iv: str


def _text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None and node.text else ""


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def _above(node: Node) -> Iterator[Node]:
    while node.parent is not None:
        node = node.parent
        yield node


def _name(call: Node) -> str:
    part = call.child_by_field_name("name") or call.child_by_field_name("function") \
        or call.child_by_field_name("constructor") or call.child_by_field_name("type")
    return re.split(r"[.\s<]", _text(part))[-1] if part is not None else ""


def _arguments(call: Node) -> list[Node]:
    given = call.child_by_field_name("arguments")
    return [c for c in given.named_children if "comment" not in c.type] if given is not None else []


def _each(node: Node) -> bool:
    """The function given to `items.map(...)` or `items.forEach(...)`: it runs once per item."""
    call = node.parent.parent if node.type in FUNCTIONS and node.parent is not None else None
    return call is not None and call.type in CALLS and _name(call) in EACH


def _home(node: Node) -> Node:
    last = node
    for last in _above(node):
        if last.type in FUNCTIONS and not _each(last):
            break
    return last


def _names(key: str, iv: str) -> set[str]:
    return {iv, *re.findall(r"[A-Za-z_$][\w$]*", key)}


def _plain(node: Node) -> str:
    return _text(node) if node.type == "identifier" else ""


def _spec_iv(node: Node, home: Node) -> str:
    """The IV of `new GCMParameterSpec(128, iv)`, given directly or through one local variable."""
    if node.type == "identifier":
        made = [d.child_by_field_name("value") for d in _walk(home) if d.type == "variable_declarator"
                and _text(d.child_by_field_name("name")) == _text(node)]
        if len(made) != 1 or made[0] is None:
            return ""
        node = made[0]
    at = SPECS.get(_name(node)) if node.type == "object_creation_expression" else None
    given = _arguments(node) if at is not None else []
    return _plain(given[at]) if at is not None and len(given) > at else ""


def _sites(root: Node, language: str) -> Iterator[Site]:
    for node in _walk(root):
        if node.type not in CALLS:
            continue
        given = _arguments(node)
        if language == "js" and _name(node) == "createCipheriv" and len(given) >= 3:
            if "ecb" not in _text(given[0]).lower() and _plain(given[2]):
                yield Site(node, _text(given[1]), _plain(given[2]))
        elif language == "java" and _name(node) == "init" and len(given) >= 3 \
                and _text(given[0]).endswith("ENCRYPT_MODE") \
                and (iv := _spec_iv(given[2], _home(node))):
            yield Site(node, _text(given[1]), iv)


def _changes(node: Node, name: str) -> bool:
    """The node may give the variable, or the bytes it holds, another value."""
    def is_it(part: Node | None) -> bool:
        return part is not None and _text(part) == name

    if node.type in ("assignment_expression", "augmented_assignment_expression"):
        left = node.child_by_field_name("left")
        return left is not None and re.match(rf"{re.escape(name)}\s*(?:\[|$)", _text(left)) is not None
    if node.type in ("variable_declarator", "formal_parameter"):
        return is_it(node.child_by_field_name("name"))
    if node.type == "update_expression":
        return re.search(rf"\b{re.escape(name)}\b", _text(node)) is not None
    if node.type in CALLS:
        called = _name(node)
        owner = node.child_by_field_name("object")
        function = node.child_by_field_name("function")
        if function is not None:
            owner = function.child_by_field_name("object")
        if is_it(owner):  # iv.fill(0), iv.writeUInt32BE(n)
            return re.match(r"^(?:fill|write\w*|set|copyWithin|reverse|swap\w*)$", called) is not None
        given = _arguments(node)
        if called == "arraycopy":
            return len(given) == 5 and is_it(given[2])
        return any(is_it(a) for a in given) and not READERS.match(called)
    return False


def _follows(first: Node, second: Node) -> bool:
    """Both can run in one call of the function, the first one before the second."""
    over = {n.id for n in _above(second)}
    child = first
    for node in _above(first):
        if node.id in over:
            return node.type not in BRANCHES
        if node.type in LEAVES:
            return False
        if "block" in node.type:
            last = [c for c in node.named_children if "comment" not in c.type]
            if last and last[-1].type in LEAVES:
                return False
        child = node
    return child is None


def _loop(site: Site, home: Node) -> Node | None:
    """What runs the call again and again: the nearest loop it does not leave, or `items.map(...)`."""
    child, leaves = site.node, False
    for node in _above(site.node):
        leaves = leaves or child.type in LEAVES
        if _each(node):  # its `return` only gives the item
            return node
        if node.id == home.id:
            return None
        if node.type in LOOPS:
            return None if leaves else node
        if "block" in node.type:
            last = [c for c in node.named_children if "comment" not in c.type]
            leaves = leaves or bool(last) and last[-1].type in LEAVES - {"continue_statement"}
        child = node
    return None


def _all_zeros(name: str, home: Node, changed: list[Node]) -> bool:
    """`iv = Buffer.alloc(16)` that nobody fills: a constant IV is KN003's question, and AES key wrap
    (RFC 3394) runs single blocks that way on purpose."""
    writes = [n for n in changed if _changes(n, name)]
    made = writes[0].child_by_field_name("value") if len(writes) == 1 else None
    return made is not None and re.match(
        r"(?:Buffer\.alloc\s*\(\s*\w+\s*\)|new\s+(?:Uint8Array\s*\(\s*\w+\s*\)|byte\s*\[\s*\w+\s*\])"
        r"|['\"])", _text(made)) is not None


def scan(path: str, text: str, language: str) -> list[int]:
    """Lines of the encryptions that use an IV already used under the same key."""
    if language not in WANTED or not WANTED[language].search(text):
        return []
    name = path.lower()
    grammar = _JAVA if language == "java" else _TS if name.endswith((".ts", ".mts", ".cts")) \
        else _TSX if name.endswith(".tsx") else _JS
    root = Parser(grammar).parse(text.encode("utf-8")).root_node
    groups: dict[tuple[int, str, str], list[Site]] = {}
    homes: dict[int, Node] = {}
    for site in _sites(root, language):
        home = _home(site.node)
        homes[home.id] = home
        groups.setdefault((home.id, site.key, site.iv), []).append(site)
    lines = set()
    for (home_id, key, iv), sites in groups.items():
        home, names = homes[home_id], _names(key, iv)
        changed = [n for n in _walk(home) for v in names if _changes(n, v)]
        if _all_zeros(iv, home, changed):
            continue
        for i, site in enumerate(sites):
            loop = _loop(site, home)
            if loop is not None and not any(
                    loop.start_byte <= c.start_byte < loop.end_byte for c in changed) \
                    and not _bound_by(loop, names) \
                    or any(_follows(first.node, site.node) and not any(
                        first.node.end_byte <= c.start_byte < site.node.start_byte for c in changed)
                        for first in sites[:i]):
                lines.add(site.node.start_point[0] + 1)
    return sorted(lines)


def _bound_by(loop: Node, names: set[str]) -> bool:
    """`for (const key of keys)`: the loop itself gives a new value."""
    heads = [loop.child_by_field_name(f) for f in ("left", "name", "parameter", "parameters")]
    return any(re.search(rf"\b{re.escape(n)}\b", _text(h)) for h in heads if h is not None
               for n in names if n)
