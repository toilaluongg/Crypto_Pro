"""Generate docs/RULES.md and docs/TRACEABILITY.md from the code's own data (no drift)."""

from __future__ import annotations

from pathlib import Path

from .intel import load_intel
from .report import load_traceability
from .rules import RULES


def _cell(text: object) -> str:
    return str(text if text is not None else "—").replace("|", "\\|").replace("\n", " ")


def render_rules() -> str:
    intel = load_intel()
    by_reason: dict[str, list[str]] = {}
    lines = [
        "# Danh mục rule",
        "",
        ("> Tệp sinh tự động bằng `keynonce-guard docs` từ `rules.py`, `intel_watchlist.json` và "
        "snapshot `threat_intel.json`. Không sửa tay."),
        "",
        "| Rule | Category | Mô tả | CWE | Severity | Confidence | Status mặc định | Khắc phục |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for rule in RULES.values():
        lines.append(
            f"| {rule.rule_id} | `{rule.category}` | {_cell(rule.title_vi)} | {_cell(rule.cwe_id)} "
            f"| {rule.severity.value} | {rule.confidence.value} | {rule.default_status.value} "
            f"| {_cell(rule.recommendation)} |"
        )
    lines += ["", "## CVE ứng viên (import từ CVE List chính thức)", "",
              (f"Snapshot `{intel['snapshot_id']}`, lấy lúc {intel['retrieved_at']}"
              f"{' (có NVD)' if intel.get('nvd_used') else ' (NVD chưa dùng)'}."), "",
              ("| CVE | CWE (từ bản ghi) | CVSS | Phiên bản bị ảnh hưởng | Reason code liên quan | "
              "Nguồn |"), "|---|---|---|---|---|---|"]
    for cve in intel["cves"]:
        cvss = cve.get("cvss") or {}
        ranges = "; ".join(f"{r['product']} < {r['fixed_in']} ({r['range_source']})"
                           for r in cve["affected_ranges"]) or "không có dải phiên bản máy đọc"
        for reason in cve["reasons"]:
            by_reason.setdefault(reason, []).append(cve["id"])
        lines.append(
            f"| {cve['id']} | {_cell(', '.join(cve['cwe']) or '—')} | "
            f"{_cell(cvss.get('base_score'))} {_cell(cvss.get('severity'))} | {_cell(ranges)} | "
            f"{_cell(', '.join(cve['reasons']))} | [record]({cve['provenance'][0]['url']}) |"
        )
    attack = intel["attack"]
    lines += ["", f"## MITRE ATT&CK (Enterprise {intel['attack_provenance']['version']})", "",
              "| Rule | Kỹ thuật | Tactic | Giả thuyết hunt | Loại trừ lành tính |",
              "|---|---|---|---|---|"]
    for rule_id, techniques in intel["rule_attack"].items():
        for tid in techniques:
            hunt = intel["hunts"].get(tid, {})
            lines.append(
                f"| {rule_id} | [{tid}]({attack[tid]['url']}) {_cell(attack[tid]['name'])} | "
                f"{_cell(attack[tid]['tactic'])} | {_cell(hunt.get('hypothesis'))} | "
                f"{_cell(hunt.get('benign_control'))} |"
            )
    lines += ["", ("Ánh xạ reason → CVE và rule → kỹ thuật là đánh giá phân tích của dự án; CVE chỉ "
              "là ứng viên trừ khi phiên bản sản phẩm quan sát được nằm trong dải phiên bản import "
              "từ bản ghi gốc. Enrichment không đổi status/severity/confidence."), ""]
    return "\n".join(lines)


def render_traceability() -> str:
    trace = load_traceability()
    lines = [
        "# Ma trận truy vết Threat → Requirement → Rule → Test → Evidence",
        "",
        ("> Tệp sinh tự động bằng `keynonce-guard docs` từ "
        "`src/keynonce_guard/resources/traceability.json`; "
        "`tests/test_traceability.py` kiểm tra mọi test được tham chiếu tồn tại và tệp này khớp "
        "dữ liệu."),
        "",
        "## Threat", "",
        *[f"- **{k}** — {v}" for k, v in trace["threats"].items()],
        "", "## Security requirement", "",
        *[f"- **{k}** — {v}" for k, v in trace["requirements"].items()],
        "", "## Rule", "",
        "| Rule | Threat | Requirement | Test (regression proof) | Evidence |",
        "|---|---|---|---|---|",
    ]
    for rule_id, row in trace["rules"].items():
        tests = "<br>".join(f"`{t}`" for t in row["tests"])
        lines.append(f"| {rule_id} | {row['threat']} | {row['requirement']} | {tests} | "
                     f"{_cell(row['evidence'])} |")
    lines += ["", "## Kiểm soát nền tảng", "",
              "| Threat | Requirement | Test | Evidence |", "|---|---|---|---|"]
    for row in trace["controls"]:
        tests = "<br>".join(f"`{t}`" for t in row["tests"])
        lines.append(f"| {row['threat']} | {row['requirement']} | {tests} | "
                     f"{_cell(row['evidence'])} |")
    lines += ["", ("Residual risk: kết quả chỉ áp dụng trên input đã cung cấp; nhãn held-out/public "
              "chưa có blind review độc lập (xem `Memory.md`)."), ""]
    if trace.get("topic_matrix"):
        lines += ["## Ma trận theo đề: Threat → SR → CR → Tool/Test → Evidence → Result → Residual risk",
                  "", ("SR-01–08 và CR-01–07 ở đây là mã của đề bài (Topic 03), khác với mã SR nội bộ "
                       "ở trên."), "", "### Cryptographic requirement (đề)", "",
                  *[f"- **{k}** — {v}" for k, v in trace["topic_crypto_requirements"].items()],
                  "", "| SR (đề) | Threat | CR | Tool | Test | Evidence | Result | Residual risk |",
                  "|---|---|---|---|---|---|---|---|"]
        for row in trace["topic_matrix"]:
            tests = "<br>".join(f"`{t}`" for t in row["tests"])
            evidence = "<br>".join(f"`{e}`" for e in row["evidence"])
            lines.append(f"| **{row['sr']}** {_cell(row['sr_text'])} | {', '.join(row['threat'])} | "
                         f"{', '.join(row['cr'])} | {_cell(row['tool'])} | {tests} | {evidence} | "
                         f"{_cell(row['result'])} | {_cell(row['residual'])} |")
        lines.append("")
    return "\n".join(lines)


def write_docs(root: Path) -> list[Path]:
    targets = {root / "docs" / "RULES.md": render_rules(),
               root / "docs" / "TRACEABILITY.md": render_traceability()}
    for path, text in targets.items():
        path.write_text(text, encoding="utf-8")
    from .validation import write

    return [*targets, write(root)]
