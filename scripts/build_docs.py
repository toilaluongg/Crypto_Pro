"""Write docs/RULES.md and docs/TRACEABILITY.md from the code, so that they cannot drift.

    python scripts/build_docs.py
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from keynonce_guard import coverage
from keynonce_guard.bundle import load_traceability
from keynonce_guard.rules import GROUPS, RULES

ROOT = Path(__file__).resolve().parents[1]
NOTE = "<!-- Sinh bằng scripts/build_docs.py; đừng sửa tay. -->\n"


def signs(group: str):
    return [r for r in RULES.values() if r.group == group]


def rules_page() -> str:
    out = [NOTE, "# 13 luật mật mã\n",
           (f"{len(GROUPS)} luật, {len(RULES)} dấu hiệu. Mỗi dấu hiệu ghi rõ phải **nhìn thấy gì** "
           "thì mới được trả lời “không thấy”; thiếu thứ đó thì câu trả lời là “không kiểm được”.")]
    for group in GROUPS.values():
        out += [f"\n## {group.group_id}. {group.title_vi}\n", group.meaning_vi + "\n",
                "| Mã | Dấu hiệu | Mức | CWE | Phải nhìn thấy (một trong) |", "|---|---|---|---|---|"]
        for rule in signs(group.group_id):
            need = "; ".join(coverage.OBSERVATIONS[o].title for o in coverage.NEEDS[rule.rule_id])
            if also := coverage.ALSO.get(rule.rule_id):
                need += " (và " + ", ".join(coverage.OBSERVATIONS[o].title for o in also) + ")"
            out.append(f"| {rule.rule_id} | {rule.title_vi} | {rule.severity.value} | "
                       f"{rule.cwe_id or '—'} | {need} |")
    return "\n".join(out) + "\n"


def labelled() -> Counter:
    counts: Counter = Counter()
    for manifest in ("pcap", "hunt"):
        data = json.loads((ROOT / "corpus" / manifest / "manifest.json").read_text())
        for case in data["cases"]:
            counts.update({RULES[r].group for r in case["expected_rules"]})
    return counts


def trace_page() -> str:
    trace, counts = load_traceability(), labelled()
    out = [NOTE, "# Truy vết: mối đe dọa → yêu cầu → luật → bằng chứng\n", "## Mối đe dọa\n"]
    out += [f"- **{k}**: {v}" for k, v in trace["threats"].items()]
    out += ["\n## Yêu cầu bảo mật\n"]
    out += [f"- **{k}**: {v}" for k, v in trace["requirements"].items()]
    out += ["\n## Từng luật\n",
            ("Cột “ca có nhãn” đếm số ca trong `corpus/pcap` và `corpus/hunt` có lỗi của luật đó; "
            "0 nghĩa là luật chỉ có kiểm thử đơn vị hoặc phép đo riêng.\n"),
            ("| Đe dọa | Yêu cầu | Yêu cầu mật mã (căn cứ) | Luật | Kiểm thử | Ca có nhãn | "
            "Số đo (docs/evidence) | Rủi ro còn lại |"), "|---|---|---|---|---|---|---|---|"]
    for group, row in trace["rules"].items():
        ids = ", ".join(r.rule_id for r in signs(group))
        tests = ", ".join(f"`{Path(t).name}`" for t in row["tests"])
        out.append(f"| {row['threat']} | {row['requirement']} | {row['crypto_requirement']} "
                   f"({row['basis']}) | {ids} | {tests} | {counts[group]} | {row['evidence']} | "
                   f"{row['residual_risk']} |")
    out += [("\nMỗi phát hiện khi chạy có mã bằng chứng (`evidence_ids`) nối vào chuỗi băm trong cơ "
            "sở dữ liệu; `keynonce-guard review` ghi quyết định của người duyệt vào cùng chuỗi.")]
    return "\n".join(out) + "\n"


def main() -> None:
    (ROOT / "docs" / "RULES.md").write_text(rules_page(), encoding="utf-8")
    (ROOT / "docs" / "TRACEABILITY.md").write_text(trace_page(), encoding="utf-8")


if __name__ == "__main__":
    main()
