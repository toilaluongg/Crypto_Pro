"""Second opinion on capture findings, from someone who did not build the tool.

make   scan captures, draw findings by seed from every exploitability class, write
       page.html (offline, for the reviewer: packets with secrets masked, no verdict of the tool or
       of the team) and key.json (for the team, never handed to the reviewer).
score  read the CSV the page saves, report agreement, Cohen's kappa and the disagreements.

The page holds excerpts of third-party captures, so give it to the reviewer; do not commit it."""

from __future__ import annotations

import argparse
import csv
import html
import json
import random
import re
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

from keynonce_guard.metrics import bootstrap_ci, wilson_interval

ANSWERS = ("yes", "no", "unsure")
WELL_KNOWN = {"public", "private", "cisco"}  # vendor defaults: the value is the finding, not a secret
NAME = (r"[\w.\-\[\]]*(?:pass|pwd|pswrd|secret|token|key|auth|session|sess|sid|cookie|credential|nonce|"
        r"response|hash|signature|code|pin|otp)[\w.\-\[\]]*")
MASKS = [
    re.compile(r"(?im)((?:^|\b)(?:PASS|Pass:|Password:?)[ \t]+)(?!required|for\b)([^\s]+)"),
    re.compile(r"(?i)(\bLOGIN\s+\S+\s+)(\S+)"),
    re.compile(r"(?i)(\bAUTH(?:ENTICATE)?\s+[A-Z0-9-]+\s+)(\S+)"),
    re.compile(r"(?i)((?:Proxy-)?Authorization:\s*\w+\s+)([^\r\n]+)"),
    re.compile(r"(?i)((?:Set-)?Cookie:\s*)([^\r\n]+)"),
    re.compile(r"(?i)(\bX-[\w-]*(?:key|token|auth)[\w-]*:\s*)([^\r\n]+)"),
    re.compile(rf"(?i)(\b{NAME}=)([^&\s\"';,]+)"),
    re.compile(rf"(?i)(\"{NAME}\"\s*:\s*\")([^\"]+)"),
    re.compile(rf"(?i)(<{NAME}>)([^<]+)"),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)([\s\S]*?)(?=-----END|\Z)"),
    re.compile(r"(\beyJ)([\w-]{8,}\.[\w-]+\.[\w-]*)"),
    re.compile(r"(\b(?:AKIA|ASIA))([A-Z0-9]{16})\b"),
]
FIELDS = ("snmp.community", "hsrp.auth_data", "tls.handshake.version", "tls.handshake.ciphersuite",
          "tls.alert_message.desc", "smb2.nt_status", "smb.nt_status", "ntlmssp.auth.username")


def hidden(value: str) -> str:
    """Length and kind only: enough to tell an empty or placeholder value from a real one."""
    kinds = [name for name, test in (("chữ", str.isalpha), ("số", str.isdigit)) if any(map(test, value))]
    if any(not c.isalnum() for c in value):
        kinds.append("ký hiệu")
    return f"[đã che: {len(value)} ký tự, {'+'.join(kinds) or 'trống'}]"


EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
LETTER = re.compile(r"(?im)^(?:from|to|cc|subject|message-id):\s*\S")
MAIL_INFO = re.compile(r"(?i)\b(from|subject): .*")


def readable(data: bytes) -> str:
    """Text of one packet. Letters of real people and SOCKS5 logons (RFC 1929) are only named."""
    if len(data) > 4 and data[0] == 1 and len(data) == 3 + data[1] + data[2 + data[1] :][0]:
        return f"[SOCKS5 gửi tên và mật khẩu {len(data) - 3 - data[1]} ký tự]"
    printable = sum(32 <= b < 127 or b in b"\r\n\t" for b in data)
    if not data or printable / len(data) <= 0.85:
        return f"[{len(data)} byte nhị phân]"
    text = data.decode("latin-1")
    return f"[nội dung thư, {len(data)} byte]" if len(LETTER.findall(text)) > 1 else text


def mask(text: str) -> str:
    text = EMAIL.sub("[email]", text)
    for pattern in MASKS:
        text = pattern.sub(lambda m: m[0] if m[2].startswith("[đã") else m[1] + hidden(m[2]), text)
    return text


def conversation(packets: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    """(frame, sender, text) → masked, also for secrets that only their context gives away: what is
    typed after a password prompt (one key per packet) and the lines sent after an SMTP 334."""
    shown, owed_by = [], None  # the prompting side, while its peer is still typing a secret
    for frame, sender, text in packets:
        prompt = re.search(r"(?i)(?:password|passcode|passphrase)[^\n:]*:\s*$|^334\b|^\+ ?\S*\s*$", text)
        if prompt:
            shown.append((frame, sender, mask(text)))
            owed_by = sender
        elif owed_by and sender != owed_by:
            body = text.strip("\r\n")
            shown.append((frame, sender, hidden(body) if body else "[xuống dòng]"))
            if text != body or len(body) > 1 and text.endswith("\n"):
                owed_by = None
        else:
            shown.append((frame, sender, mask(text)))
    return shown


def _tshark(path: Path, *args: str) -> str:
    done = subprocess.run(["tshark", "-n", "-r", str(path), *args], capture_output=True, text=True,
                          errors="replace", timeout=120, check=False)
    return done.stdout


def excerpt(path: Path, frame: int, lines: int = 14) -> dict:
    """What tshark shows around one frame; this is the only thing the reviewer judges from."""
    stream = _tshark(path, "-Y", f"frame.number=={frame}", "-T", "fields", "-e", "tcp.stream").strip()
    scope = (f"tcp.stream=={stream} && tcp.len>0" if stream.isdigit()
             else f"frame.number>={max(1, frame - 3)} && frame.number<={frame + lines}")
    numbers = _tshark(path, "-Y", scope, "-T", "fields", "-e", "frame.number").split()
    after = [n for n in numbers if int(n) >= frame][:lines]
    chosen = [n for n in numbers if int(n) < frame][-6:] + after
    if not chosen:
        return {"summary": [], "talk": [], "fields": []}
    only = f"frame.number in {{{','.join(chosen)}}}"
    summary = [mask(MAIL_INFO.sub(r"\1: …", row.strip())) for row in _tshark(path, "-Y", only).splitlines()]
    talk = []
    if stream.isdigit():
        raw = _tshark(path, "-Y", only, "-T", "fields", "-e", "frame.number", "-e", "ip.src",
                      "-e", "ipv6.src", "-e", "tcp.payload")
        for row in raw.splitlines():
            number, v4, v6, payload = (row.split("\t") + [""] * 4)[:4]
            try:
                data = bytes.fromhex(payload.replace(":", ""))
            except ValueError:
                continue
            talk.append((number, v4 or v6, readable(data)))
    fields = []
    rows = [row.split("\t") for row in _tshark(
        path, "-Y", only, "-T", "fields", *(part for name in FIELDS for part in ("-e", name))).splitlines()]
    for at, name in enumerate(FIELDS):
        got = [row[at] for row in rows if at < len(row)]
        for value in sorted({v for v in got if v}):
            secret = name in ("snmp.community", "hsrp.auth_data") and value.lower() not in WELL_KNOWN
            fields.append(f"{name} = {hidden(value) if secret else value}")
    # Info columns can show typed keys and AUTH blobs the context rules above hide.
    if any("[đã che" in text for _, _, text in conversation(talk)):
        summary = [re.sub(r"(?i)((?:SMTP|POP|IMAP|TELNET|FTP)\s+\d+\s+[CS]?:?\s*\w+:?\s).*", r"\1…", s)
                   for s in summary]
    return {"summary": summary, "fields": fields,
            "talk": [(n, s, t[:700]) for n, s, t in conversation(talk)]}


def draw(findings: list[dict], count: int, seed: int) -> list[dict]:
    """Equal share per class; a class too small for its share leaves the rest to the others."""
    rng, classes = random.Random(seed), {}
    for finding in sorted(findings, key=lambda f: json.dumps(f, sort_keys=True, ensure_ascii=False)):
        classes.setdefault(finding["class"], []).append(finding)
    for group in classes.values():
        rng.shuffle(group)
    chosen: list[dict] = []
    while len(chosen) < count and any(classes.values()):
        for name in sorted(classes):
            if classes[name] and len(chosen) < count:
                chosen.append(classes[name].pop())
    rng.shuffle(chosen)
    return [{**finding, "id": f"M{i:02d}"} for i, finding in enumerate(chosen, 1)]


GUIDE = """<p>Bạn xem từng đoạn gói tin và trả lời <b>một câu</b>: người nghe hoặc đứng giữa đường truyền này
có dùng được điểm yếu được nêu không, ngay lập tức hoặc sau khi thử offline?</p><ul>
<li><b>Có</b>: gói tin cho thấy đúng điều được nêu và người đó dùng được.</li>
<li><b>Không</b>: gói tin không cho thấy điều đó, hoặc có nhưng không dùng được. Ví dụ: máy chủ từ chối mật khẩu,
hai đầu cùng một máy (127.0.0.1), giá trị chỉ là dữ liệu thử.</li>
<li><b>Không đủ dữ liệu</b>: không thể nói từ những gì thấy ở đây.</li></ul>
<p>Mật khẩu và khóa đã được che, chỉ còn độ dài. Trang chạy offline và không gửi gì đi. Làm xong thì bấm
<b>Tải kết quả</b> rồi gửi lại tệp CSV. Đừng hỏi nhóm đáp án trước khi chấm xong.</p>"""
STYLE = """body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem;color:#1b2430;background:#fff}
section{border:1px solid #c9d1da;border-radius:8px;padding:1rem;margin:1rem 0}h2{margin:.2rem 0;font-size:1.1rem}
pre{background:#f4f6f8;padding:.7rem;overflow-x:auto;font-size:13px;white-space:pre-wrap;overflow-wrap:anywhere}
label{margin-right:1.2rem;display:inline-block;padding:.4rem 0}#bar{position:sticky;top:0;background:#fff;padding:.6rem 0;
border-bottom:1px solid #c9d1da}button{font:inherit;padding:.4rem 1rem}"""
SCRIPT = """const f=document.forms[0],n=document.querySelectorAll('section').length,K='label-kit';
const rows=()=>[...document.querySelectorAll('section')].map(s=>[s.id,(f.elements[s.id].value||''),f.elements[s.id+'-note'].value]);
const show=()=>{const r=rows();done.textContent=r.filter(x=>x[1]).length+'/'+n;try{localStorage[K]=JSON.stringify(r)}catch(e){}};
try{for(const [i,v,t] of JSON.parse(localStorage[K]||'[]'))if(f.elements[i]){f.elements[i].value=v;f.elements[i+'-note'].value=t}}catch(e){}
f.addEventListener('input',show);show();
save.onclick=()=>{const q=s=>'"'+s.replace(/"/g,'""')+'"';const a=document.createElement('a');
a.href=URL.createObjectURL(new Blob(['id,answer,note\\n'+rows().map(r=>r.map(q).join(',')).join('\\n')+'\\n'],{type:'text/csv'}));
a.download='ket-qua-cham.csv';a.click()};"""


def page(items: list[dict]) -> str:
    """Only id, claim, frame and excerpt go in: no class, severity, rule id, source or count per class."""
    parts = []
    for item in items:
        shown, e = item["excerpt"], html.escape
        talk = "\n".join(f"#{n} từ {s}:\n{t}" for n, s, t in shown["talk"])
        radios = "".join(f'<label><input type="radio" name="{item["id"]}" value="{v}"> {t}</label>'
                         for v, t in zip(ANSWERS, ("Có", "Không", "Không đủ dữ liệu"), strict=True))
        blocks = "".join(f"<h3>{title}</h3><pre>{e(body)}</pre>" for title, body in (
            ("Các gói tin", "\n".join(shown["summary"])), ("Nội dung", talk),
            ("Trường đọc được", "\n".join(shown["fields"]))) if body)
        parts.append(f'<section id="{item["id"]}"><h2>{item["id"]}. {e(item["claim"])}</h2>'
                     f'<p>Vị trí được nêu: gói số {item["frame"]}</p>{blocks}{radios}<br>'
                     f'<input name="{item["id"]}-note" placeholder="Ghi chú (không bắt buộc)" size="50"></section>')
    return (f'<!DOCTYPE html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content='
            f'"width=device-width"><title>Chấm độc lập</title><style>{STYLE}</style><h1>Chấm độc lập</h1>{GUIDE}'
            f'<form onsubmit="return false"><div id="bar">Đã chấm <b id="done"></b> '
            f'<button type="button" id="save">Tải kết quả</button></div>{"".join(parts)}</form>'
            f'<script>{SCRIPT}</script></html>\n')


def scan(path: Path) -> list[dict]:
    from keynonce_guard.capture.service import CaptureScanService
    from keynonce_guard.config import Settings
    from keynonce_guard.report import build_report
    from keynonce_guard.storage import EvidenceStore

    with tempfile.TemporaryDirectory() as folder:
        settings = replace(Settings.from_env(), db_path=Path(folder) / "k.sqlite", ai_enabled=False)
        store = EvidenceStore(settings.db_path)
        try:
            result = CaptureScanService(settings, store).scan_uploads([(path.name, path.read_bytes())])
        except Exception as error:  # noqa: BLE001 - one unreadable capture must not end the draw
            print(f"skipped {path.name}: {type(error).__name__}")
            return []
        return [{"capture": str(path), "frame": item["location"]["line"],
                 "claim": item["title"], "codes": item["reason_codes"],
                 "rule": item["rule_id"], "class": item["exploitability"]["class"]}
                for item in build_report(store, result.summary.scan_id, settings)["findings"]]


def _excerpt_of(item: dict) -> dict:
    return excerpt(Path(item["capture"]), item["frame"])


def kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Cohen's kappa for two raters; None when chance agreement is already certain."""
    if not pairs:
        return None
    n = len(pairs)
    labels = {label for pair in pairs for label in pair}
    observed = sum(a == b for a, b in pairs) / n
    chance = sum(sum(a == x for a, _ in pairs) * sum(b == x for _, b in pairs) for x in labels) / n**2
    return None if chance == 1 else (observed - chance) / (1 - chance)


def score(key: list[dict], answers: dict[str, str]) -> dict:
    """'unsure' counts as 'no': the tool may say 'exploitable' only when the capture shows it."""
    known = {item["id"]: item for item in key}
    if unknown := set(answers) - set(known):
        raise SystemExit(f"CSV không khớp key.json: {sorted(unknown)[:5]}")
    given = {i: a for i, a in answers.items() if a}
    if wrong := {a for a in given.values()} - set(ANSWERS):
        raise SystemExit(f"Câu trả lời không hợp lệ: {sorted(wrong)}")
    rows = [(i, "yes" if known[i]["class"] == "exploitable" else "no", "yes" if a == "yes" else "no")
            for i, a in sorted(given.items())]
    pairs = [(tool, person) for _, tool, person in rows]
    same = sum(a == b for a, b in pairs)
    claimed = [person for tool, person in pairs if tool == "yes"]
    value = kappa(pairs)
    return {
        "items": len(key), "answered": len(given),
        "unsure": sum(a == "unsure" for a in given.values()),
        "agreement": round(same / len(pairs), 4) if pairs else None,
        "agreement_ci95": wilson_interval(same, len(pairs)),
        "kappa": None if value is None else round(value, 4),
        "kappa_ci95": bootstrap_ci(pairs, kappa),
        "exploitable_confirmed": [claimed.count("yes"), len(claimed)],
        "exploitable_confirmed_ci95": wilson_interval(claimed.count("yes"), len(claimed)),
        "disagreements": [{"id": i, "tool": known[i]["class"], "reviewer": answers[i],
                           "codes": known[i]["codes"]} for i, tool, person in rows if tool != person],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("make")
    make.add_argument("captures", type=Path, nargs="+", help="capture files or folders")
    make.add_argument("--count", type=int, default=60)
    make.add_argument("--seed", type=int, default=219)
    make.add_argument("--out", type=Path, required=True)
    grade = sub.add_parser("score")
    grade.add_argument("key", type=Path)
    grade.add_argument("answers", type=Path)
    args = parser.parse_args()
    if args.command == "score":
        with args.answers.open(encoding="utf-8-sig", newline="") as stream:
            answers = {row["id"]: row["answer"].strip() for row in csv.DictReader(stream)}
        print(json.dumps(score(json.loads(args.key.read_text("utf-8")), answers), ensure_ascii=False, indent=1))
        return
    paths = sorted({p for root in args.captures for p in ([root] if root.is_file() else root.rglob("*"))
                    if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".cap"}})
    with ProcessPoolExecutor() as pool:
        found = [item for part in pool.map(scan, paths, chunksize=4) for item in part]
        items = draw(found, args.count, args.seed)
        for item, shown in zip(items, pool.map(_excerpt_of, items), strict=True):
            item["excerpt"] = shown
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "page.html").write_text(page(items), "utf-8")
    key = [{k: v for k, v in item.items() if k != "excerpt"} for item in items]
    (args.out / "key.json").write_text(json.dumps(key, ensure_ascii=False, indent=1) + "\n", "utf-8")
    print(f"{len(items)} mục từ {len(paths)} capture → {args.out / 'page.html'}")


if __name__ == "__main__":
    main()
