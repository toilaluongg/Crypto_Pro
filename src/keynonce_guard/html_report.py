"""One self-contained HTML page for a scan. Every value comes from the scan, escaped."""

from __future__ import annotations

from html import escape
from typing import Any

from .bundle import KINDS, load_traceability

STYLE = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1a1a19;--muted:#666;--line:#ddd;--card:#f6f6f4;
--found:#b3261e;--partly:#8a5a00;--blind:#5b5b66;--ok:#1d6b33}
@media(prefers-color-scheme:dark){:root{--bg:#191918;--fg:#eee;--muted:#aaa;--line:#3a3a38;
--card:#232322;--found:#ff8a80;--partly:#e6b450;--blind:#a9a9b8;--ok:#7fd39a}}
body{margin:0 auto;padding:24px;max-width:1000px;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,sans-serif}
h1{font-size:22px}h2{font-size:17px;margin-top:28px}table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
.muted{color:var(--muted)}.v{font-weight:600;white-space:nowrap}.found{color:var(--found)}
.partly{color:var(--partly)}.blind{color:var(--blind)}.not_seen{color:var(--ok)}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;
margin:10px 0}code{font-size:13px;word-break:break-all}.wrap{overflow-x:auto}
input,select,button,textarea{font:inherit;padding:6px 8px}
"""


def page(title: str, body: str) -> str:
    return ("<!doctype html><html lang='vi'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{escape(title)}</title><style>{STYLE}</style></head><body>{body}</body></html>")


def _e(value: Any) -> str:
    return escape(str(value))


def _finding(f: dict[str, Any], review_form: str) -> str:
    x = f["exploitability"]
    where = f"{f['location']['path']}:{f['location']['line']}"
    lines = [(f"<b>{_e(f['rule_id'])} · {_e(f['title'])}</b> "
             f"<span class='muted'>({_e(f['severity'])}, {_e(x['label'])})</span>"),
             f"<div><code>{_e(where)}</code> · {_e(', '.join(f['reason_codes']))}</div>"]
    if x["class"] == "exploitable":
        lines.append(f"<div>Ai khai thác: {_e(x['attacker'])}. Được gì: {_e(x['gain'])} "
                     f"Điều kiện: {_e(x['requires'])}</div>")
    elif x["question"]:
        lines.append(f"<div>Cần trả lời: {_e(x['question'])}</div>")
    if f["cves"]:
        lines.append(f"<div>CVE: {_e(', '.join(f['cves'][:12]))}</div>")
    if f["attack"]:
        lines.append(f"<div>ATT&amp;CK: {_e(f['attack'])}</div>")
    lines.append(f"<div>Sửa: {_e(f['recommendation'])}</div>")
    lines.append(f"<div class='muted'>Bằng chứng: {_e(', '.join(f['evidence_ids']))} · "
                 f"{_e(f['finding_id'])}</div>")
    if f["review"]:
        lines.append(f"<div class='muted'>Người duyệt {_e(f['review'].get('reviewer'))}: "
                     f"{_e(f['review'].get('decision'))}</div>")
    if review_form:
        lines.append(review_form.replace("{id}", _e(f["finding_id"])))
    return f"<div class='card'>{''.join(lines)}</div>"


def render(result: dict[str, Any], review_form: str = "") -> str:
    trace = load_traceability()
    gate = result["gate"]
    parts = "".join(
        f"<li>{_e(KINDS.get(kind, kind))}: {_e(len(part['files']))} tệp"
        + (f" — <span class='found'>{_e(part['error'])}</span>" if "error" in part else "")
        + "</li>" for kind, part in result["parts"].items())
    rows = []
    for row in result["rules"]:
        t = trace["rules"][row["group"]]
        detail = "".join(
            f"<li class='{s['verdict']}'>{_e(s['rule_id'])} {_e(s['title'])}"
            + (f" <span class='muted'>— cần: {_e(' hoặc '.join(s['provide']))}</span>"
               if s["provide"] else "") + "</li>" for s in row["signs"])
        rows.append(f"<tr><td><b>{_e(row['group'])}</b></td><td><details><summary>"
                    f"{_e(row['title'])}</summary><div class='muted'>{_e(row['meaning'])} "
                    f"{_e(t['threat'])} → {_e(t['requirement'])}, theo {_e(t['basis'])}</div>"
                    f"<ul>{detail}</ul></details></td>"
                    f"<td class='v {row['verdict']}'>{_e(row['label'])}</td></tr>")
    body = [f"<h1>KeyNonce Guard · {_e(result['bundle_id'])}</h1>",
            f"<div class='card'><b>Khuyến nghị: {_e(gate['decision'])}</b> (cần người ký)<ul>"
            + "".join(f"<li>{_e(r)}</li>" for r in gate["reasons"]) + "</ul></div>",
            f"<h2>Đầu vào</h2><ul>{parts}</ul>",
            ("<h2>13 luật mật mã</h2><div class='wrap'><table><tr><th>Mã</th><th>Luật</th>"
            f"<th>Kết quả</th></tr>{''.join(rows)}</table></div>"),
            ("<p class='muted'>“Không thấy” chỉ đúng trong phạm vi dữ liệu đã nộp. "
            "“Không kiểm được” nghĩa là dữ liệu này không cho biết.</p>")]
    if result["findings"]:
        body.append(f"<h2>Phát hiện ({len(result['findings'])})</h2>")
        body += [_finding(f, review_form) for f in result["findings"][:300]]
    if result["next_inputs"]:
        body.append("<h2>Nên thu thập tiếp</h2><ol>" + "".join(
            f"<li>{_e(n['provide'])} <span class='muted'>— mở thêm {len(n['opens'])} dấu hiệu: "
            f"{_e(', '.join(n['opens']))}</span></li>" for n in result["next_inputs"][:6])
            + "</ol>")
    if result["limitations"]:
        body.append("<h2>Giới hạn</h2><ul>" + "".join(
            f"<li>{_e(x)}</li>" for x in result["limitations"]) + "</ul>")
    return page(f"KeyNonce Guard {result['bundle_id']}", "".join(body))
