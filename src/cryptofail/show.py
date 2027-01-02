"""A result as JSON for the web page and as text for the terminal. Secrets never get here."""

from __future__ import annotations

from .analyze import NOTHING, PROVEN, Result
from .catalog import CATALOG, STEPS


def as_json(result: Result) -> dict:
    failure = CATALOG.get(result.failure or "")
    return {
        "state": result.state,
        "failure": failure and {
            "id": failure.id, "name": failure.name, "week": failure.week,
            "steps": [{"title": t, "text": s} for t, s in zip(STEPS, failure.steps, strict=True)]},
        "proof": result.proof and {"statement": result.proof.statement,
                                   "facts": result.proof.facts},
        "columns": result.columns,
        "by": result.by if result.state == PROVEN else None,
        "guesses": [{"name": CATALOG[g["failure"]].name, **g} for g in result.tried],
        "chance_of_none": dict(result.ranking).get("none"),
        "seconds": round(result.seconds, 2),
    }


def as_text(result: Result) -> str:
    lines = [f"Kết luận: {result.state}"]
    if result.failure:
        failure = CATALOG[result.failure]
        lines.append(f"Lỗi: {failure.name} (tuần {failure.week})")
    if result.proof:
        lines += [f"Chứng minh: {result.proof.statement}",
                  "Cột đã dùng: " + ", ".join(f"{r} = {p}" for r, p in result.columns.items()),
                  f"Tìm ra bởi: {result.by}"]
    elif result.failure:
        lines.append("Mô hình nêu lỗi này, nhưng phép tính chưa xác nhận. Cần người xem lại.")
    if result.failure:
        lines.append("")
        lines += [f"{i}. {title}: {text}" for i, (title, text) in
                  enumerate(zip(STEPS, CATALOG[result.failure].steps, strict=True), 1)]
    if result.state == NOTHING:
        lines.append("Điều này không có nghĩa là hệ thống an toàn.")
    if result.tried:
        lines += ["", "Mô hình đoán:"]
        lines += [f"  {g['chance']:>6.1%}  {CATALOG[g['failure']].name}: "
                  + ("đã chứng minh" if g["proven"] else "phép tính không khớp")
                  for g in result.tried]
    return "\n".join(lines)
