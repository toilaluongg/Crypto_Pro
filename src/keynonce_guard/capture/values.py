"""What a captured login value is not: an attack string or a placeholder opens no account."""

from __future__ import annotations

import re

# Log4Shell lookups, SQL injection, script tags, path traversal and shell commands. Scanners put
# them in every field, and a server that answers them has not accepted a password.
ATTACK = re.compile(
    r"(?is)\$\{[^}]{0,200}[:$]|"
    r"['\"]\s*\)*\s*(?:\bor\b|\band\b|\bunion\b|\bhaving\b|order\s+by\b|--|\|\||;\s*(?:drop|select|exec)\b)"
    r"|\bunion\s+(?:all\s+)?select\b|\bwaitfor\s+delay\b|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|"
    r"<\s*script\b|<\w+[^>]{0,80}\son\w+\s*=|\bjavascript:|(?:\.\.[/\\]){2}|"
    r"(?:[;|&`]|\$\()\s*(?:cat|id|whoami|wget|curl|ping|nc|bash|sh|uname)\b[^a-z0-9]")
# What a program sends when nobody configured a token.
PLACEHOLDER = re.compile(
    r"(?i)(?:null|undefined|none|nil|empty|true|false|dummy|no-?key|not[-_ ]?(?:needed|required|used|set)|"
    r"no[-_ ]?(?:key|token)(?:[-_ ]?required)?|change[-_]?me|x{3,}|\*{3,}|"
    r"your[-_ ].{0,60}|<[^>]*>|\{\{[^}]*\}\}|\[?redacted\]?)")


def is_attack(*values: str | bytes) -> bool:
    return any(ATTACK.search(v.decode("latin-1") if isinstance(v, bytes) else v) for v in values)


def is_placeholder(value: str | bytes) -> bool:
    text = value.decode("latin-1") if isinstance(value, bytes) else value
    return PLACEHOLDER.fullmatch(text.strip().strip("\"'")) is not None
