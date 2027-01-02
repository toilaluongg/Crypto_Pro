"""Turn the lines in docs/evidence/cases into docs/evidence/results.json.

python -m cryptofail.summary [--main tuned-6000-s1]

Every number in the report and the slides is read from that file.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from .catalog import CATALOG, NONE
from .evaluate import load

EVIDENCE = Path("docs/evidence")
SETS = ("dev", "t1", "t2", "t3")


def wilson(right: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 1.0]
    p, d = right / n, 1 + z * z / n
    middle, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [max(0.0, (middle - half) / d), min(1.0, (middle + half) / d)]


def macro_f1(pairs: list[tuple[str, str]]) -> float:
    """Mean F1 over the labels that occur in the truth."""
    hit, said, truth = Counter(), Counter(), Counter()
    for wanted, given in pairs:
        truth[wanted] += 1
        said[given] += 1
        hit[wanted] += wanted == given
    return sum(2 * hit[x] / (truth[x] + said[x]) for x in truth) / len(truth)


def bootstrap(pairs: list, measure, rounds: int = 2000) -> list[float]:
    rng = random.Random(1)
    values = sorted(measure(rng.choices(pairs, k=len(pairs))) for _ in range(rounds))
    return [values[int(0.025 * rounds)], values[int(0.975 * rounds) - 1]]


def mcnemar(first: list[bool], second: list[bool]) -> dict:
    """Exact two-sided test on the cases where only one of the two methods is right."""
    a = sum(x and not y for x, y in zip(first, second, strict=True))
    b = sum(y and not x for x, y in zip(first, second, strict=True))
    n, k = a + b, min(a, b)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2**n) if n else 1.0
    return {"only_first": a, "only_second": b, "p": p}


def read(method: str, name: str, folder: Path) -> dict[str, dict] | None:
    files = [folder / f"{method}-{name}.jsonl", *sorted(folder.glob(f"{method}-{name}.*of*.jsonl"))]
    lines = [json.loads(x) for f in files if f.exists() for x in f.read_text().splitlines()]
    return {line["id"]: line for line in lines} or None


def answers(method: str, name: str, folder: Path) -> dict[str, dict] | None:
    """One of the methods as {case: answer, proven, tried, seconds}."""
    kind, _, run = method.partition(":")
    lines = read(run or kind, name, folder)
    if lines is None or kind in ("names", "force", "tfidf"):
        return lines
    if kind in ("base", "calibrated", "label"):
        return {i: {"answer": x["answer"], "proven": False, "tried": 0,
                    "seconds": x["label_seconds"]} for i, x in lines.items()}
    out = {i: {"answer": x["proven_as"], "proven": x["proven"], "tried": x["tried"],
               "seconds": x["seconds"]} for i, x in lines.items()}
    if kind == "both":
        force = read("force", name, folder)
        if force is None:
            return None
        for i, x in out.items():
            if not x["proven"]:
                y = force[i]
                out[i] = {"answer": y["answer"], "proven": y["proven"],
                          "tried": x["tried"] + y["tried"], "seconds": x["seconds"] + y["seconds"]}
    return out


def measure(rows: list[dict], said: dict[str, dict]) -> dict:
    pairs = [(row["failure"], said[row["id"]]["answer"]) for row in rows]
    bad = [(w, g) for w, g in pairs if w != NONE]
    good = [g for w, g in pairs if w == NONE]
    right, alarms = sum(w == g for w, g in pairs), sum(g != NONE for g in good)
    found = sum(w == g for w, g in bad)
    proven = sum(said[r["id"]]["proven"] and said[r["id"]]["answer"] == r["failure"]
                 for r in rows if r["failure"] != NONE)
    tried = [said[row["id"]]["tried"] for row in rows]
    seconds = [said[row["id"]]["seconds"] for row in rows]
    return {
        "n": len(rows), "right": right, "accuracy": right / len(rows),
        "accuracy_ci": wilson(right, len(rows)),
        "macro_f1": macro_f1(pairs), "macro_f1_ci": bootstrap(pairs, macro_f1),
        "controls": len(good), "false_alarms": alarms, "false_alarm_rate": alarms / len(good),
        "false_alarm_ci": wilson(alarms, len(good)),
        "failures": len(bad), "found": found, "found_rate": found / len(bad),
        "found_ci": wilson(found, len(bad)), "proven": proven,
        "tried_mean": sum(tried) / len(tried), "tried_median": median(tried),
        "seconds_mean": sum(seconds) / len(seconds), "seconds_median": median(seconds),
        "seconds_max": max(seconds)}


def by_failure(rows: list[dict], said: dict[str, dict]) -> dict:
    """For each failure, on its own failing cases and its own near misses."""
    groups: dict[str, list] = defaultdict(list)
    for row in rows:
        groups[row["about"]].append((row["failure"], said[row["id"]]["answer"]))
    out = {}
    for failure in CATALOG:
        fail = [g == w for w, g in groups[failure] if w != NONE]
        near = [g == NONE for w, g in groups[failure] if w == NONE]
        out[failure] = {"found": sum(fail), "failing": len(fail), "quiet": sum(near),
                        "near": len(near),
                        "balanced": (sum(fail) / len(fail) + sum(near) / len(near)) / 2}
    return out


FAMILIES = {
    "Mã cổ điển, mã dòng": "vigenere repeating_xor keystream_reuse rc4_bias",
    "Chế độ mã khối": "ecb_pattern cbc_iv_reuse padding_oracle",
    "AEAD lặp nonce": "gcm_nonce_reuse chacha_nonce_reuse",
    "RSA": "rsa_close_primes rsa_shared_prime rsa_common_modulus rsa_small_e rsa_small_d "
    "rsa_crt_fault",
    "Logarit rời rạc": "dh_smooth_group elgamal_k_reuse",
    "ECDSA": "ecdsa_k_reuse ecdsa_k_biased ecdsa_malleable",
    "Hàm băm, MAC": "length_extension crc_as_mac merkle_duplicate",
    "JWT": "jwt_alg_confusion jwt_weak_secret",
    "Chứng chỉ, hậu lượng tử": "cert_invalid pq_cert_classical_kex",
}


def by_family(results: dict) -> dict:
    """T1, T2 and T3 together, for the two methods that prove what they say."""
    return {title: {method: {"ids": len(names.split())} | {
        key: sum(results["by_failure"][s][method][f][key]
                 for s in ("t1", "t2", "t3") for f in names.split())
        for key in ("found", "failing", "quiet", "near")} for method in ("proof", "force")}
        for title, names in FAMILIES.items()}


def visible_or_not(each: dict) -> dict:
    out = {}
    for name, wanted in (("visible", True), ("computed", False)):
        chosen = [each[f] for f, entry in CATALOG.items() if entry.visible == wanted]
        scores = [x["balanced"] for x in chosen]
        out[name] = {
            "failures": len(chosen), "balanced": sum(scores) / len(scores),
            "ci": bootstrap(scores, lambda s: sum(s) / len(s)),
            "found": sum(x["found"] for x in chosen), "failing": sum(x["failing"] for x in chosen),
            "quiet": sum(x["quiet"] for x in chosen), "near": sum(x["near"] for x in chosen)}
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main", default="tuned-6000-s1", help="the run used in the main tables")
    parser.add_argument("--evidence", type=Path, default=EVIDENCE)
    options = parser.parse_args()
    folder, run = options.evidence / "cases", options.main
    runs = sorted({m[1] for f in folder.glob("tuned-*") if (m := re.match(r"(.+)-dev\b", f.name))})
    methods = ["names", "force", "tfidf", "base", "calibrated:calibrated",
               "baseproof:calibrated", f"label:{run}", f"proof:{run}", f"both:{run}"]
    results: dict = {"main": run, "sets": {}, "t2_parts": {}, "by_failure": {}, "visible": {},
                     "compare": {}, "runs": {}, "ranking": {}, "suspected": {}}
    rows = {name: load(name) for name in SETS}
    said = {(m, s): a for s in SETS for m in methods if (a := answers(m, s, folder))}

    for (method, name), given in said.items():
        kind = method.split(":")[0]
        results["sets"].setdefault(name, {})[kind] = measure(rows[name], given)
        if name != "dev":
            each = by_failure(rows[name], given)
            results["by_failure"].setdefault(name, {})[kind] = each
            results["visible"].setdefault(name, {})[kind] = visible_or_not(each)
        if name == "t2":
            for part, (names, layout) in {"names": (True, False), "layout": (False, True),
                                          "both": (True, True)}.items():
                some = [r for r in rows[name]
                        if (r["new_names"], r["new_layout"]) == (names, layout)]
                results["t2_parts"].setdefault(part, {})[kind] = measure(some, given)

    def right(method: str, name: str) -> list[bool]:
        return [said[method, name][r["id"]]["answer"] == r["failure"] for r in rows[name]]

    for name in ("t1", "t2", "t3"):
        for first, second in ((f"proof:{run}", "names"), (f"proof:{run}", "force"),
                              (f"proof:{run}", f"label:{run}"), (f"label:{run}", "tfidf"),
                              (f"label:{run}", "calibrated:calibrated"),
                              (f"proof:{run}", "baseproof:calibrated"), (f"both:{run}", "force")):
            if (first, name) in said and (second, name) in said:
                key = f"{first.split(':')[0]} vs {second.split(':')[0]}"
                results["compare"].setdefault(name, {})[key] = mcnemar(right(first, name),
                                                                       right(second, name))
        lines = read(run, name, folder)
        if lines:
            bad = [r for r in rows[name] if r["failure"] != NONE]
            places = [[f for f, _ in lines[r["id"]]["ranking"] if f != NONE] for r in bad]
            results["ranking"][name] = {
                f"top{k}": sum(r["failure"] in p[:k] for r, p in zip(bad, places, strict=True))
                / len(bad) for k in (1, 2, 3)}
            doubt = [r for r in rows[name] if not lines[r["id"]]["proven"]
                     and lines[r["id"]]["ranking"][0][0] != NONE
                     and lines[r["id"]]["ranking"][0][1] >= 0.9]
            results["suspected"][name] = {
                "cases": len(doubt), "right": sum(
                    lines[r["id"]]["ranking"][0][0] == r["failure"] for r in doubt)}
    for each in runs:
        results["runs"][each] = {
            name: {kind: measure(rows[name], given) for kind in ("label", "proof")
                   if (given := answers(f"{kind}:{each}", name, folder))} for name in SETS}

    if all("proof" in results["by_failure"].get(s, {}) for s in ("t1", "t2", "t3")):
        results["families"] = by_family(results)

    public = load("public")
    results["public"] = [{
        "id": case["id"], "source": case["source"], "failure": case["failure"],
        "about": case["about"],
        "answers": {m.split(":")[0]: {"answer": a[case["id"]]["answer"],
                                      "proven": a[case["id"]]["proven"]}
                    for m in methods if (a := answers(m, "public", folder))}} for case in public]
    file = options.evidence / "results.json"
    file.write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n")
    (options.evidence / "failures.json").write_text(json.dumps(
        [{"id": f.id, "name": f.name, "week": f.week, "visible": f.visible}
         for f in CATALOG.values()], ensure_ascii=False, indent=1) + "\n")
    for name, table in results["sets"].items():
        for method, x in table.items():
            print(f"{name:<4}{method:<7} right {x['accuracy']:.3f}  f1 {x['macro_f1']:.3f}  "
                  f"alarms {x['false_alarm_rate']:.3f}  found {x['found_rate']:.3f}  "
                  f"tried {x['tried_mean']:.1f}  s {x['seconds_mean']:.2f}")


if __name__ == "__main__":
    main()
