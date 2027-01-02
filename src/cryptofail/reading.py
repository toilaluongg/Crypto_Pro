"""Turn any input into named columns of values, and show those columns to a model briefly.

Nothing here knows cryptography. JSON, CSV, XML, YAML-like and log text all become the same thing:
an ordered mapping from a path such as `sigs.*.r` to the list of values found there.
"""

from __future__ import annotations

import csv
import io
import json
import re

Table = dict[str, list[str]]

MAX_INPUT = 64 * 1024
PEM = re.compile(r"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----", re.DOTALL)
TOKEN = re.compile(r"[\w-]{8,}\.[\w-]{4,}\.[\w-]*")


class InputError(ValueError):
    """The input cannot be read; the message is meant for the person who sent it."""


def read_table(text: str) -> Table:
    if len(text.encode()) > MAX_INPUT:
        raise InputError("Đầu vào lớn hơn 64 KB.")
    text = text.strip()
    table: Table = {}
    if text[:1] in ("{", "["):
        try:
            _walk(json.loads(text), "", table)
        except (json.JSONDecodeError, RecursionError) as error:
            raise InputError("JSON không hợp lệ.") from error
    elif text.startswith("<"):
        _xml(text, table)
    else:
        _lines(text, table)
    table = {k: v for k, v in _merge_numbered(table).items() if v}
    if not table:
        raise InputError("Không tìm thấy trường dữ liệu nào.")
    return table


def _put(table: Table, path: str, value: object) -> None:
    written = json.dumps(value) if isinstance(value, bool) or value is None else str(value)
    table.setdefault(path, []).append(written.strip())


def _walk(node: object, path: str, table: Table) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _walk(value, f"{path}.{key}" if path else str(key), table)
    elif isinstance(node, list):
        for value in node:
            _walk(value, f"{path}.*" if path else "*", table)
    else:
        _put(table, path, node)


def _xml(text: str, table: Table) -> None:
    """Tags only. Entities and DTDs are not expanded, so there is nothing to abuse."""
    path: list[str] = []
    for closing, name, rest in re.findall(r"<(/?)([\w.-]+)[^>]*>([^<]*)", text):
        if closing:
            if path and path[-1] == name:
                path.pop()
            continue
        path.append(name)
        if rest.strip():
            _put(table, ".".join(path[1:] or path), rest)


def _lines(text: str, table: Table) -> None:
    blocks: list[str] = []

    def park(match: re.Match[str]) -> str:
        blocks.append("\n".join(line.strip() for line in match[0].splitlines()))
        return f"\0{len(blocks) - 1}\0"

    def put(key: str, value: str) -> None:
        value = value.strip()
        if value[:1] == value[-1:] == '"' and len(value) > 1:
            value = value[1:-1].replace('\\"', '"')
        if stored := re.fullmatch(r"\0(\d+)\0", value):
            value = blocks[int(stored[1])]
        _put(table, key, value)

    lines = [line for line in PEM.sub(park, text).splitlines() if line.strip()]
    header = _csv_header([line for line in lines if not line.startswith("#")])
    last, rows = "pem", []
    for line in lines:
        bare = line.strip()
        if header and not line.startswith("#"):
            rows.append(line)
        elif re.fullmatch(r"\0\d+\0", bare):
            put(last, bare)
        elif pairs := re.findall(r'(?<![^\s=,;"])([^\s=,;"]+)=("(?:[^"\\]|\\.)*"|[^\s;]+)', bare):
            if re.match(r"[#\-\s]*[\w.]+:\s", bare) and not re.match(r"\S+=", bare):
                pairs = []
            for key, value in pairs:
                put(key, value)
                last = key
            if not pairs:
                last = _key_value(bare, put) or last
        else:
            last = _key_value(bare, put) or last
    if header:
        for row in list(csv.reader(io.StringIO("\n".join(rows))))[1:]:
            for name, value in zip(header, row, strict=False):
                put(name, value)


def _key_value(line: str, put) -> str | None:
    found = re.match(r"[#\-\s]*([^\s:]+)\s*:\s*(.*)$", line)
    if found is None:
        return None
    if found[2] and found[2] != "|":
        put(found[1], found[2])
    return found[1]


def _csv_header(lines: list[str]) -> list[str] | None:
    if len(lines) < 2:
        return None
    rows = list(csv.reader(io.StringIO("\n".join(lines))))
    same = len({len(row) for row in rows}) == 1 and len(rows[0]) > 1
    return (
        [name.strip() for name in rows[0]]
        if same and all(re.fullmatch(r"[^\s=]+", n.strip()) for n in rows[0])
        else None
    )


def _merge_numbered(table: Table) -> Table:
    """r1, r2, r3 are one column r*, but sha256 on its own keeps its name."""
    stems: dict[str, list[str]] = {}
    for path in table:
        if found := re.fullmatch(r"(.*?[^\d_-])[_-]?\d+", path):
            stems.setdefault(found[1], []).append(path)
    joined = {path: f"{stem}*" for stem, paths in stems.items() if len(paths) > 1 for path in paths}
    out: Table = {}
    for path, values in table.items():
        out.setdefault(joined.get(path, path), []).extend(values)
    return out


# --- the brief view ---------------------------------------------------------------------------


def _open_containers(path: str, value: str) -> Table:
    """What a certificate or a token says when it is decoded. This is decoding, not judging."""
    out: Table = {}
    if "BEGIN CERTIFICATE" in value:
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm

        from .attacks.pki import is_ca, load

        try:
            cert = load(value)
            out[f"{path}.subject"] = [cert.subject.rfc4514_string()]
            out[f"{path}.issuer"] = [cert.issuer.rfc4514_string()]
            out[f"{path}.not_after"] = [cert.not_valid_after_utc.strftime("%Y-%m-%d")]
            out[f"{path}.ca"] = [str(is_ca(cert)).lower()]
            for extension in cert.extensions:
                if isinstance(extension.value, x509.SubjectAlternativeName):
                    names = extension.value.get_values_for_type(x509.DNSName)
                    out[f"{path}.san"] = [",".join(names)]
                if isinstance(extension.value, x509.ExtendedKeyUsage):
                    out[f"{path}.eku"] = [",".join(u._name for u in extension.value)]
        except (ValueError, UnsupportedAlgorithm):
            pass
    elif TOKEN.fullmatch(value):
        from .attacks.hashes import token_parts

        try:
            header, _, signature = token_parts(value)
            out[f"{path}.alg"] = [str(header.get("alg"))]
            out[f"{path}.signature_bytes"] = [str(len(signature))]
        except (ValueError, AttributeError):
            pass
    return out


def brief(table: Table, budget: int = 400, per_column: int = 9) -> str:
    """One line per column. Long values keep their head, tail and length, so equal values still
    look equal; the budget is shared among the long ones."""
    shown: list[tuple[str, list[str], int]] = []
    for path, values in table.items():
        opened: Table = {}
        for value in values[:per_column]:
            for name, inner in _open_containers(path, value).items():
                opened.setdefault(name, []).extend(inner)
        if opened:
            shown += [(name, inner, len(inner)) for name, inner in opened.items()]
        else:
            shown.append((path, values[:per_column], len(values)))
    shown = shown[:24]
    long = sum(len(v) > 40 for _, values, _ in shown for v in values)
    head = max(18, min(150, budget // max(1, long) - 10))

    def cut(value: str) -> str:
        value = re.sub(r"\s+", " ", value)
        if len(value) <= max(40, head + 12):
            return value
        return f"{value[:head]}…{value[-6:]}({len(value)})"

    lines = []
    for path, values, count in shown:
        more = f" +{count - len(values)}" if count > len(values) else ""
        lines.append(f"{path}: " + " | ".join(map(cut, values)) + more)
    return "\n".join(lines)
