"""Text and HTML views of a release assessment. No verdict is computed here."""

from __future__ import annotations

from html import escape
from typing import Any

from .bundle import PART_LABELS
from .exploitability import LABELS
from .report import GATE_COLORS, _exploit_html

STATUS = {"passed": "đạt", "failed": "vi phạm", "review": "chờ duyệt",
          "missing_input": "thiếu đầu vào", "partial": "chưa đủ phủ",
          "not_applicable": "không áp dụng"}
VERDICT = {"supported": "có bằng chứng đạt", "violated": "vi phạm", "needs_review": "chờ duyệt",
           "partly_assessed": "đánh giá một phần", "not_assessed": "chưa đánh giá",
           "not_applicable": "không áp dụng"}
CONFIDENCE = {"observed": "quan sát trực tiếp", "corroborated": "nhiều nguồn cùng chỉ ra",
              "single_source": "một nguồn", "hypothesis": "giả thuyết, cần người xem"}
STATE = {"blocking": "chặn phát hành", "open": "còn mở", "resolved": "đã xử lý"}
RED, AMBER, GREEN, GREY = "#b42318", "#9a6700", "#13795b", "#52606d"
COLOR = {"passed": GREEN, "supported": GREEN, "resolved": GREEN, "failed": RED, "violated": RED,
         "blocking": RED, "not_applicable": GREY, "skipped": GREY, "done": GREEN, "error": RED}


def render_text(body: dict[str, Any]) -> str:
    out = [f"{body['assessment_id']}  GATE {body['gate']['decision']}", ""]
    out += [f"{s['step']:>2}. {s['name']}\n      vào: {s['input']}\n      ra:  {s['output']}"
            for s in body["steps"]]
    out += ["", "Yêu cầu bảo mật"]
    out += [f"  {r['sr']}  {VERDICT[r['verdict']]:<20} {r['text']}" for r in body["requirements"]]
    out += ["", "Vấn đề"]
    out += [f"  [{i['severity']}] {i['title']}: {STATE[i['state']]}, "
            f"{LABELS[i['exploitability']].lower()}, "
            f"{CONFIDENCE[i['confidence']]} ({', '.join(PART_LABELS[s] for s in i['sources'])})"
            for i in body["issues"]] or ["  không có"]
    if body["contradictions"]:
        out += ["", "Mâu thuẫn", *(f"  {x['id']}: {x['text']}" for x in body["contradictions"])]
    if body["gate"]["to_pass"]:
        out += ["", "Cần làm để đạt PASS", *(f"  - {x}" for x in body["gate"]["to_pass"])]
    return "\n".join(out)


def _e(value: Any) -> str:
    return escape("" if value is None else str(value))


def _tag(key: str, labels: dict[str, str]) -> str:
    return f"<b style='color:{COLOR.get(key, AMBER)}'>{_e(labels.get(key, key))}</b>"


def _table(head: list[str], rows: list[list[str]], empty: str) -> str:
    """Cells are ready-made HTML; callers escape every value."""
    if not rows:
        return f"<p>{_e(empty)}</p>"
    return ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head)
            + "</tr></thead><tbody>" + "".join(
                "<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
            + "</tbody></table></div>")


def _list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{_e(x)}</li>" for x in items) + "</ul>"


def render_html(body: dict[str, Any]) -> str:
    gate, target, sign = body["gate"], body["target"], body["signoff"]
    steps = _table(["Bước", "Đầu vào", "Đầu ra", "Trạng thái"], [
        [f"<b>{s['step']}. {_e(s['name'])}</b>", _e(s["input"]), _e(s["output"]),
         _tag(s["status"], {"done": "xong", "skipped": "bỏ qua", "partial": "một phần",
                            "error": "lỗi"})] for s in body["steps"]], "")
    requirements = _table(["Yêu cầu", "Kết luận", "Kiểm tra"], [
        [(f"<b>{_e(r['sr'])}</b> {_e(r['text'])}<br><small>{_e(r['cr'])} · {_e(r['threat'])}"
          "</small>"), _tag(r["verdict"], VERDICT), _e(", ".join(r["controls"]))]
        for r in body["requirements"]], "")
    controls = _table(["Mã", "Kiểm tra", "Kết quả", "Ghi chú", "Bằng chứng"], [
        [_e(c["control_id"]), f"{_e(c['title'])}<br><small>{_e(c['sr'])}</small>",
         _tag(c["status"], STATUS),
         _e("; ".join(c["notes"])) + (f"<br><small>Cần: {_e(c['provide'])}</small>"
                                      if c["provide"] else ""),
         (f"<small>{_e(', '.join(c['evidence_ids'][:6]))}"
          f"{' …' if len(c['evidence_ids']) > 6 else ''}</small>")] for c in body["controls"]], "")
    issues = "".join(
        f"<section><h3>{_e(i['title'])}</h3><p>{_tag(i['state'], STATE)} · "
        f"{_e(LABELS[i['exploitability']])} · {_e(i['severity'])} · "
        f"{_e(CONFIDENCE[i['confidence']])} · "
        f"{_e(', '.join(PART_LABELS[s] for s in i['sources']))}</p>"
        f"<p>{_e(', '.join(i['cwe'] + i['attack']))}"
        + (f"<br><small>CVE: {_e(', '.join(i['cve'][:12]))}"
           f"{' …' if len(i['cve']) > 12 else ''}</small>" if i["cve"] else "") + "</p>"
        + _table(["Phát hiện", "Nguồn", "Vị trí", "Trạng thái", "Bằng chứng"], [
            [(f"<b>{_e(f['rule_id'])}</b> {_e(f['title'])}<br><small>{_e(f['finding_id'])}</small>"
              f"<br>{_exploit_html(f['exploitability'])}"),
             _e(PART_LABELS[f["source"]]), _e(f"{f['location']['path']}:{f['location']['line']}"),
             _e(f["status"]) + (f"<br>Duyệt: {_e(f['review']['decision'])} "
                                f"({_e(f['review']['reviewer'])})" if f["review"] else ""),
             f"<small>{_e(', '.join(f['evidence_ids']))}</small>"] for f in i["findings"][:50]], "")
        + ("<h4>Cách sửa</h4>" + _list([f"{r['rule_id']}: {r['action']}" for r in i["remediation"]])
           + "<h4>Kiểm tra lại</h4>" + _list(i["retest"][:20]) if i["remediation"] else "")
        + "</section>" for i in body["issues"]) or "<p>Không có vấn đề nào.</p>"
    retest = body["retest"]
    retest_html = "" if not retest else (
        f"<h2>So với lần trước ({_e(body['baseline_id'])})</h2>" + _table(
            ["Kết quả", "Phát hiện", "Vị trí"], [
                [_e(label), _e(f"{x['rule_id']} · {x['severity']}"), _e(x["location"])]
                for key, label in (("fixed", "đã sửa"), ("persisting", "còn lại"), ("new", "mới"),
                                   ("not_rechecked", "chưa kiểm tra lại"))
                for x in retest[key][:100]], "Cả hai lần đều không có phát hiện."))
    signed = ("Chưa có người duyệt." if not sign else
              f"{sign['decision']} · {sign['reviewer']} · {sign['signed_at'][:16]} · {sign['reason']}"
              + (" · KHÔNG CÒN HIỆU LỰC: kết quả đã đổi sau khi ký" if sign.get("stale") else ""))
    name = f"{target['name']} {target['version']}" if target else "Chưa khai báo hệ thống"
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Đánh giá phát hành {_e(body['assessment_id'])}</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,sans-serif;color:#172033;margin:0;background:#f5f7fa}}
main{{max-width:1120px;margin:0 auto;padding:32px 24px}}
section{{background:#fff;border:1px solid #dde4ec;border-radius:8px;padding:4px 18px 14px;margin:14px 0}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:14px}}
th,td{{text-align:left;vertical-align:top;border-bottom:1px solid #dde4ec;padding:8px;overflow-wrap:anywhere}}
.scroll{{overflow-x:auto}} small{{color:#52606d}} h2{{margin-top:32px}}
.gate{{display:inline-block;color:#fff;border-radius:6px;padding:4px 16px;font-size:22px;font-weight:700;background:{GATE_COLORS[gate['decision']]}}}
</style></head><body><main>
<h1>{_e(name)}</h1>
<p><span class="gate">{_e(gate['decision'])}</span></p>
<p>Mã đánh giá {_e(body['assessment_id'])} · {_e(body['created_at'])} UTC<br>
Bản build: {_e((target or {}).get('commit') or (target or {}).get('image_digest') or 'chưa khai báo')}<br>
Bộ tệp: {_e(body['input_digest'])}<br>Người duyệt: {_e(signed)}</p>
{_list(gate['reasons'])}
{'<h2>Cần làm để đạt PASS</h2>' + _list(gate['to_pass']) if gate['to_pass'] else ''}
{'<h2>Mâu thuẫn giữa các nguồn</h2>' + _list([x['text'] for x in body['contradictions']])
 if body['contradictions'] else ''}
<h2>Yêu cầu bảo mật</h2>{requirements}
<h2>Vấn đề</h2>{issues}
{retest_html}
<h2>Các bước đã chạy</h2>{steps}
<h2>Từng kiểm tra</h2>{controls}
<h2>Rủi ro còn lại</h2>{_list(body['residual_risks']) if body['residual_risks'] else '<p>Không ghi nhận thêm.</p>'}
<p><small>{_e(gate['note'])}</small></p>
</main></body></html>"""
