"""The whole tool in one function: the model proposes, the arithmetic decides."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .attacks import Proof, prove
from .catalog import NONE
from .reading import Table
from .search import by_force, search

if TYPE_CHECKING:
    from .model.infer import Finder

PROVEN, SUSPECTED, NOTHING = "Đã chứng minh", "Nghi ngờ", "Không thấy lỗi trong dữ liệu này"
TRIES = 3
SURE = 0.9  # below this the model's unproven guess is not worth reporting


@dataclass
class Result:
    state: str
    failure: str | None
    proof: Proof | None
    columns: dict[str, str]
    ranking: list[tuple[str, float]]
    tried: list[dict] = field(default_factory=list)
    by: str = "mô hình"  # or "vét cạn"
    seconds: float = 0.0


def analyze(table: Table, finder: Finder | None, fallback: bool = True,
            tries: int = TRIES, seconds: float = 30.0) -> Result:
    start = time.monotonic()
    ranking: list[tuple[str, float]] = []
    tried: list[dict] = []
    if finder is not None:
        ranking, cache = finder.rank(table)
        for failure, chance in [x for x in ranking if x[0] != NONE][:tries]:
            columns = finder.columns(failure, table, cache)
            proof = prove(failure, {role: table[path] for role, path in columns.items()})
            tried.append({"failure": failure, "chance": chance, "columns": columns,
                          "proven": proof is not None})
            if proof is not None:
                return Result(PROVEN, failure, proof, columns, ranking, tried,
                              seconds=time.monotonic() - start)
    if fallback:
        found = search(table, by_force(table), seconds)
        if found.proof is not None:
            return Result(PROVEN, found.failure, found.proof, found.columns, ranking, tried,
                          "vét cạn", time.monotonic() - start)
    spent = time.monotonic() - start
    if ranking and ranking[0][0] != NONE and ranking[0][1] >= SURE:
        return Result(SUSPECTED, ranking[0][0], None, tried[0]["columns"], ranking, tried,
                      seconds=spent)
    return Result(NOTHING, None, None, {}, ranking, tried, seconds=spent)
