"""Write a case as text in one of many formats, and say which column got which role.

Names, encodings and layouts come in two pools. Training uses only the first; the second pool is
what the test set T2 is made of.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import random
import string
from dataclasses import dataclass, field

from .cases import Case, Value

# role -> (names seen in training, names kept for T2)
NAMES: dict[str, tuple[str, str]] = {
    "text": ("text ciphertext cipher_text message enc", "encoded_note letter_text van_ban_ma"),
    "ct": ("ct ciphertext c data enc payload cipher_text", "sealed body_enc ban_ma encrypted_blob"),
    "pt": ("pt plaintext known_plain p known", "clear_text ban_ro guessed_body"),
    "nonce": ("nonce iv n_once nonce_hex counter_block", "init_vec unique_value so_mot_lan"),
    "iv": ("iv init_vector iv_hex ivec", "starting_block vector_dau first_xor"),
    "tag": ("tag auth_tag mac gcm_tag", "seal authenticator nhan_xac_thuc"),
    "aad": ("aad associated_data header ad", "bound_context extra_auth du_lieu_kem"),
    "keyid": ("key_id kid key_name", "key_slot ma_khoa"),
    "second_bytes": ("second_bytes byte2 z2_samples ct_byte_2", "pos2_stream byte_thu_hai"),
    "query": ("query prev_block forged_iv sent_iv", "probe tampered_block khoi_sua"),
    "status": ("status response result reply", "outcome server_said tra_loi"),
    "target": ("target target_block ct_block block", "victim_block khoi_dich"),
    "n": ("n modulus N rsa_n", "public_mod so_mo_dun key_product"),
    "e": ("e exponent pub_exp rsa_e", "public_power so_mu"),
    "c": ("c ciphertext ct enc", "sealed ban_ma boxed"),
    "msg": ("msg message m body request", "signed_text noi_dung content_bytes"),
    "sig": ("sig signature sign rsa_sig", "chu_ky endorsement"),
    "p": ("p prime dh_p modulus_p", "field_prime so_nguyen_to"),
    "g": ("g generator gen base", "group_base phan_tu_sinh"),
    "dh_public": ("A public_a ga client_pub", "alice_share khoa_cong_khai_a"),
    "peer": ("B public_b gb server_pub", "bob_share khoa_cong_khai_b"),
    "y": ("y public_key pub y_pub", "verify_value khoa_cong_khai"),
    "public": ("Q pub public_key pubkey", "verifier point_bytes khoa_cong_khai"),
    "r": ("r sig_r R r_hex", "first_half nua_dau r_part"),
    "s": ("s sig_s S s_hex", "second_half nua_sau s_part"),
    "z": ("z hash digest h msg_hash", "message_digest bam_thong_diep e_value"),
    "h": ("h hash m_hash digest", "message_digest bam_thong_diep"),
    "token": ("token jwt access_token bearer", "session_ticket id_ticket the_truy_cap"),
    "key": ("public_key verify_key pem pub", "issuer_key khoa_kiem_tra"),
    "leaf": ("cert leaf server_cert certificate", "end_entity chung_chi"),
    "chain": ("intermediate chain ca_cert issuer_cert", "middle_link chung_chi_trung_gian"),
    "root": ("root root_ca trust_anchor ca_root", "trusted_store goc_tin_cay"),
    "host": ("host hostname server_name domain", "dialed_name ten_may_chu"),
    "time": ("time now checked_at date", "clock_reading thoi_diem"),
    "signature": ("sig_alg cert_sig signature_algorithm cert_alg", "auth_scheme thuat_toan_ky"),
    "group": ("group named_group kex key_share", "agreement nhom_trao_khoa"),
    "suite": ("cipher_suite suite cipher", "record_protection bo_ma"),
    "first": ("leaves tx_ids list_a block_a", "original_set danh_sach_1st"),
    "second": ("leaves_alt tx_ids_alt list_b block_b", "submitted_set danh_sach_khac"),
    "merkle_root": ("root merkle_root tree_root root_hash", "commitment goc_cay"),
    "algorithm": ("alg algorithm cipher scheme", "mechanism thuat_toan"),
}
GROUPS = ("items records messages entries samples list", "batch su_kien captured")
WRAPPERS = ("params key meta context", "envelope thong_tin")
NOISE = (
    ["request_id", "client", "version", "region", "size", "seq"],
    ["trace", "may_gui", "build", "rack"],
)
CONCEPT = {("dh_smooth_group", "public"): "dh_public", ("merkle_duplicate", "root"): "merkle_root"}

LAYOUTS = (["json_rows", "json_columns", "numbered", "log"], ["csv", "xml", "yaml", "json_deep"])
ENCODINGS = (["hex", "0x", "dec", "b64"], ["colon", "b64url", "0XUP"])


@dataclass
class Written:
    text: str
    columns: dict[str, str] = field(default_factory=dict)  # role -> path of its column
    layout: str = ""
    encoding: str = ""
    new_names: bool = False
    new_layout: bool = False


def write_value(value: Value, encoding: str, as_text: bool) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes) and as_text:
        return value.decode()
    if isinstance(value, int) and value < 1 << 26:
        return hex(value) if encoding.lower() == "0x" else str(value)
    data = value.to_bytes((value.bit_length() + 7) // 8) if isinstance(value, int) else value
    if encoding == "dec":
        return str(value) if isinstance(value, int) else data.hex()
    if encoding == "b64":
        return base64.b64encode(data).decode()
    if encoding == "b64url":
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    if encoding == "colon":
        return data.hex(":").upper()
    return {"hex": "", "0x": "0x", "0XUP": "0x"}[encoding] + (
        data.hex().upper() if encoding == "0XUP" else data.hex()
    )


def _plain(values: list[Value]) -> bool:
    return all(isinstance(v, bytes) and v.isascii() and v.decode().isprintable() for v in values)


def write(
    case: Case,
    rng: random.Random,
    new_names: bool = False,
    new_layout: bool = False,
    made_up: bool = False,
) -> Written:
    """`made_up` replaces the field names by random letters, so that a model trained on such rows
    has to look at the values."""
    names: dict[str, str] = {}

    def name(role: str) -> str:
        if role not in names:
            pool = NAMES[CONCEPT.get((case.failure, role), role)][new_names].split()
            free = [n for n in pool if n not in names.values()]
            names[role] = rng.choice(free or [f"{n}_x" for n in pool])
            while made_up and (names[role] in pool or list(names.values()).count(names[role]) > 1):
                letters = rng.choices(string.ascii_lowercase, k=rng.randrange(2, 8))
                names[role] = "".join(letters)
        return names[role]

    pem = any("BEGIN" in v for v in case.single.values() if isinstance(v, str))
    layouts = [
        x
        for x in LAYOUTS[new_layout]
        if not (x == "csv" and (pem or not case.rows or len(case.rows[0]) < 2))
        and not (x == "yaml" and case.lists)
        and not (x == "json_columns" and not case.rows)
    ]
    layout = rng.choice(layouts)
    messages = [row[k] for row in case.rows for k in ("msg",) if k in row] + [
        case.single[k] for k in ("aad", "pt") if k in case.single
    ]
    as_text = _plain(messages) and (rng.random() < 0.7 or "pt" in case.single)
    encodings = [x for x in ENCODINGS[new_layout] if x != "dec" or as_text or not messages]
    encoding = rng.choice(encodings)

    def out(role: str, value: Value) -> str:
        return write_value(value, encoding, as_text and role in ("msg", "aad", "pt"))

    single = {role: out(role, v) for role, v in case.single.items()}
    rows = [{role: out(role, v) for role, v in row.items()} for row in case.rows]
    lists = {role: [out(role, v) for v in vs] for role, vs in case.lists.items()}
    extra = {
        k: str(rng.randrange(1, 9999))
        if k in ("size", "seq", "build")
        else "".join(rng.choices(string.ascii_lowercase + string.digits, k=6))
        for k in rng.sample(NOISE[new_names], rng.randrange(0, 3))
    }
    if case.algorithm and rng.random() < 0.5:
        extra[name("algorithm")] = case.algorithm
    made = Written("", {}, layout, encoding, new_names, new_layout)
    made.text = _LAYOUTS[layout](rng, name, single, rows, lists, extra, made.columns, new_names)
    return made


def _shuffled(rng: random.Random, data: dict) -> dict:
    keys = list(data)
    rng.shuffle(keys)
    return {k: data[k] for k in keys}


def _json_rows(rng, name, single, rows, lists, extra, columns, new, deep=False) -> str:
    prefix = ("result.data." if rng.random() < 0.5 else "response.") if deep else ""
    wrap = rng.choice(WRAPPERS[new].split()) + "." if rng.random() < 0.3 and len(single) > 1 else ""
    flat = {name(role): value for role, value in single.items()}
    columns.update({role: prefix + wrap + name(role) for role in single})
    body = {wrap[:-1]: flat} if wrap else dict(flat)
    body |= extra
    for role, values in lists.items():
        body[name(role)] = values
        columns[role] = f"{prefix}{name(role)}.*"
    if rows:
        group = rng.choice(GROUPS[new].split())
        body[group] = [{name(k): v for k, v in row.items()} for row in rows]
        columns.update({role: f"{prefix}{group}.*.{name(role)}" for row in rows for role in row})
    body = _shuffled(rng, body)
    for part in reversed(prefix.split(".")[:-1]):
        body = {part: body}
    return json.dumps(body, ensure_ascii=False, indent=rng.choice([None, 2]))


def _json_deep(*arguments) -> str:
    return _json_rows(*arguments, deep=True)


def _json_columns(rng, name, single, rows, lists, extra, columns, new) -> str:
    body = {name(role): value for role, value in single.items()} | extra
    columns.update({role: name(role) for role in single})
    for role in rows[0]:
        body[name(role)] = [row[role] for row in rows]
        columns[role] = f"{name(role)}.*"
    return json.dumps(_shuffled(rng, body), ensure_ascii=False, indent=rng.choice([None, 1]))


def _numbered(rng, name, single, rows, lists, extra, columns, new) -> str:
    join = rng.choice([" = ", ": "])
    lines = [f"{k}: {v}" for k, v in extra.items()]
    for role, value in single.items():
        lines.append(f"{name(role)}: {value}")
        columns[role] = name(role)
    table = dict(lists) | ({role: [row[role] for row in rows] for role in rows[0]} if rows else {})
    numbered = []
    for role, values in table.items():
        numbered.append([f"{name(role)}{i}{join}{v}" for i, v in enumerate(values, 1)])
        columns[role] = f"{name(role)}*" if len(values) > 1 else f"{name(role)}1"
    if lists:
        lines += [line for column in numbered for line in column]
    else:
        lines += [line for row in zip(*numbered, strict=True) for line in row]
    return "\n".join(lines).replace(" = ", ": ")


def _quoted(value: str) -> str:
    plain = value and not any(c in value for c in ' ;"') and "=" not in value[:-2]
    return value if plain else '"' + value.replace('"', '\\"') + '"'


def _log(rng, name, single, rows, lists, extra, columns, new) -> str:
    lines = [f"{k}: {v}" for k, v in extra.items()]
    for role, value in single.items():
        lines.append(f"{name(role)}: {value}")
        columns[role] = name(role)
    for role, values in lists.items():
        lines += [f"{name(role)}: {v}" for v in values]
        columns[role] = name(role)
    minute, verb = rng.randrange(50), rng.choice(["INFO", "api", "audit", "DEBUG"])
    for i, row in enumerate(rows):
        lines.append(
            f"2026-03-0{rng.randrange(1, 9)}T10:{minute + i:02}:07Z {verb} "
            + " ".join(f"{name(k)}={_quoted(v)}" for k, v in row.items())
        )
        columns.update({role: name(role) for role in row})
    return "\n".join(lines)


def _yaml(rng, name, single, rows, lists, extra, columns, new) -> str:
    lines = [f"{k}: {v}" for k, v in extra.items()]
    for role, value in single.items():
        block = "\n  ".join(["|", *value.strip().splitlines()]) if "BEGIN" in value else value
        lines.append(f"{name(role)}: {block}")
        columns[role] = name(role)
    if rows:
        lines.append(f"{rng.choice(GROUPS[new].split())}:")
    for row in rows:
        for i, (role, value) in enumerate(row.items()):
            lines.append(("  - " if i == 0 else "    ") + f"{name(role)}: {value}")
            columns[role] = name(role)
    return "\n".join(lines)


def _xml(rng, name, single, rows, lists, extra, columns, new) -> str:
    top, lines = rng.choice(["report", "capture", "doc"]), []
    for key, value in extra.items():
        lines.append(f"  <{key}>{value}</{key}>")
    for role, value in single.items():
        lines.append(f"  <{name(role)}>{value}</{name(role)}>")
        columns[role] = name(role)
    for role, values in lists.items():
        lines.append(
            f"  <{name(role)}>" + "".join(f"<i>{v}</i>" for v in values) + f"</{name(role)}>"
        )
        columns[role] = f"{name(role)}.i"
    group = rng.choice(GROUPS[new].split())
    for row in rows:
        lines.append(
            f"  <{group}>"
            + "".join(f"<{name(k)}>{v}</{name(k)}>" for k, v in row.items())
            + f"</{group}>"
        )
        columns.update({role: f"{group}.{name(role)}" for role in row})
    return f"<{top}>\n" + "\n".join(lines) + f"\n</{top}>"


def _csv(rng, name, single, rows, lists, extra, columns, new) -> str:
    lines = [f"# {k}: {v}" for k, v in extra.items()]
    for role, value in single.items():
        lines.append(f"# {name(role)}: {value}")
        columns[role] = name(role)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow([name(role) for role in rows[0]])
    writer.writerows([list(row.values()) for row in rows])
    columns.update({role: name(role) for role in rows[0]})
    return "\n".join([*lines, out.getvalue().strip()])


_LAYOUTS = {
    "json_rows": _json_rows,
    "json_columns": _json_columns,
    "numbered": _numbered,
    "log": _log,
    "csv": _csv,
    "xml": _xml,
    "yaml": _yaml,
    "json_deep": _json_deep,
}
