"""Write BAO_CAO.md and ON_BAO_VE.md from nguon/: python docs/report/fill.py

In nguon/ a number is written as {{...}}, which is worked out from docs/evidence. So a number in the
report cannot differ from the measurement. Edit the files in nguon/, not the ones written here.
"""

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptofail.catalog import CATALOG, STEPS  # noqa: E402
from cryptofail.summary import bootstrap, wilson  # noqa: E402,F401

EVIDENCE = ROOT / "docs" / "evidence"
R = json.loads((EVIDENCE / "results.json").read_text("utf-8"))
MANIFEST = json.loads((ROOT / "datasets" / "manifest.json").read_text("utf-8"))
RUNS = EVIDENCE / "training"

METHODS = {
    "names": "Theo tên",
    "force": "Vét cạn",
    "tfidf": "TF-IDF",
    "base": "Qwen gốc",
    "calibrated": "Qwen gốc, hiệu chỉnh",
    "baseproof": "Qwen gốc, hiệu chỉnh + chứng minh",
    "label": "Qwen tinh chỉnh",
    "proof": "**Qwen + chứng minh**",
    "both": "Qwen + chứng minh + vét cạn",
}
PROVED_BY = {
    "vigenere": "Bản rõ đọc được, mã hóa lại khớp",
    "repeating_xor": "Bản rõ đọc được",
    "keystream_reuse": "P₂ = C₂ ⊕ P₁ ⊕ C₁ đọc được",
    "rc4_bias": "Kiểm định tần số Z₂",
    "ecb_pattern": "Khối bản mã trùng nhau",
    "cbc_iv_reuse": "Cùng IV, cùng khối đầu",
    "gcm_nonce_reuse": "H tính đúng tag của bản tin khác",
    "chacha_nonce_reuse": "(r, s) tạo lại đúng hai tag",
    "padding_oracle": "Bản rõ từ các câu trả lời",
    "rsa_close_primes": "p · q = n",
    "rsa_shared_prime": "gcd chia hết cả hai n",
    "rsa_common_modulus": "mᵉ = c với cả hai e",
    "rsa_small_e": "mᵉ = c",
    "rsa_small_d": "p · q = n từ d",
    "rsa_crt_fault": "p · q = n",
    "dh_smooth_group": "gᵃ = A",
    "elgamal_k_reuse": "gˣ = y",
    "ecdsa_k_reuse": "[d]G = Q",
    "ecdsa_k_biased": "[d]G = Q",
    "ecdsa_malleable": "(r, s) và (r, n − s) đều hợp lệ",
    "length_extension": "Băm tiếp từ tag cho đúng tag mới",
    "crc_as_mac": "CRC tính lại khớp tag",
    "jwt_alg_confusion": "Chữ ký rỗng, hoặc HMAC bằng khóa công khai",
    "jwt_weak_secret": "Khóa đoán được tạo đúng chữ ký",
    "cert_invalid": "Các bước kiểm tra X.509",
    "pq_cert_classical_kex": "So chữ ký với nhóm trao khóa",
    "merkle_duplicate": "Hai danh sách, cùng gốc",
}


def number(x: float, digits: int = 0) -> str:
    return f"{x:,.{digits}f}".replace(",", " ").replace(".", ",").replace(" ", ".")


def pct(x: float, digits: int = 1) -> str:
    return number(100 * x, digits) + "%"


def cell(name: str, method: str) -> dict:
    return R["sets"][name][method]


def acc(name: str, method: str) -> str:
    return pct(cell(name, method)["accuracy"])


def ci(pair: list[float]) -> str:
    return f"{pct(pair[0])}–{pct(pair[1])}"


def frac(name: str, method: str, top: str = "right", bottom: str = "n") -> str:
    x = cell(name, method)
    return f"{x[top]}/{x[bottom]}"


def p_value(name: str, pair: str) -> str:
    p = R["compare"][name][pair]["p"]
    return "p < 0,001" if p < 0.001 else f"p = {number(p, 3)}"


def table(rows: list[list]) -> str:
    return "\n".join("| " + " | ".join(map(str, row)) + " |" for row in rows)


def five_steps(failure: str) -> str:
    return table(
        [
            [
                f"{i}. {t}",
                [
                    "C, I, A, xác thực hay chống chối bỏ?",
                    "Thấy gì, sửa gì, hỏi gì?",
                    "Thuật toán, cách dùng hay cách giữ khóa?",
                    "Hậu quả cụ thể",
                    "Tầng nào trong bảy tầng?",
                ][i - 1],
                s,
            ]
            for i, (t, s) in enumerate(zip(STEPS, CATALOG[failure].steps, strict=True), 1)
        ]
    )


def failure_table() -> str:
    return table(
        [
            [f.week, f.name, "thấy được" if f.visible else "phải tính", PROVED_BY[f.id]]
            for f in sorted(CATALOG.values(), key=lambda f: f.week)
        ]
    )


LAYERS = {
    "Nonce": (
        "Giá trị dùng một lần thì không lặp và không đoán được",
        "Bộ đếm lưu bền, RFC 6979, hoặc AES-GCM-SIV",
    ),
    "Giữ khóa": (
        "Khóa ngẫu nhiên, riêng cho từng bên",
        "Sinh khóa bằng CSPRNG đủ entropy, thay khóa đã lộ",
    ),
    "Toán học": ("Bài toán nền tảng là khó", "Dùng thuật toán, chế độ và nhóm chuẩn hiện hành"),
    "Hàm băm": (
        "Giá trị băm gắn với khóa và với đúng một dữ liệu",
        "HMAC hoặc KMAC; gắn nhãn lá và nút của cây",
    ),
    "Ngữ nghĩa giao thức": (
        "Hai bên hiểu giống nhau về thuật toán và danh tính",
        "Ghim thuật toán, kiểm đủ các bước của chứng chỉ",
    ),
    "Mã hóa biểu diễn": (
        "Mỗi giá trị có đúng một cách biểu diễn hợp lệ",
        "OAEP, PSS, quy tắc low-s",
    ),
    "Cài đặt": (
        "Chương trình không để lộ gì ngoài kết quả",
        "Kiểm MAC trước khi giải mã, kiểm lại chữ ký",
    ),
}


def layer_table() -> str:
    def count(layer: str) -> int:
        return sum(f.steps[4].startswith(f"Tầng {layer}") for f in CATALOG.values())

    assert sum(map(count, LAYERS)) == len(CATALOG)
    return table([[x, count(x), *LAYERS[x]] for x in sorted(LAYERS, key=count, reverse=True)])


def data_table() -> str:
    notes = {
        "train": ("Huấn luyện", "—"),
        "dev": ("Dev", "Cùng kiểu; dùng để chọn cấu hình"),
        "t1": ("T1", "Cùng kiểu, số ngẫu nhiên khác"),
        "t2": ("T2", "Tên trường mới, bố cục và cách mã hóa mới, hoặc cả hai"),
        "t3": ("T3", "Cỡ khóa, đường cong, hàm băm, số bản ghi mới"),
    }
    rows = [
        [t, number(MANIFEST[k]["rows"]), number(MANIFEST[k]["with_failure"]), n]
        for k, (t, n) in notes.items()
    ]
    public = [x["failure"] != "none" for x in R["public"]]
    return table(
        [
            *rows,
            [
                "T4",
                len(public),
                sum(public),
                "Dữ liệu đã công bố: Bitcoin 2012, CTF, NIST, RFC, chứng chỉ thật",
            ],
        ]
    )


def appendix_steps() -> str:
    out = []
    for f in sorted(CATALOG.values(), key=lambda f: f.week):
        out += [f"**{f.name}** (tuần {f.week})", ""]
        out += [f"{i}. {s}" for i, s in enumerate(f.steps, 1)] + [""]
    return "\n".join(out)


def log_of(run: str) -> list[dict]:
    return [json.loads(x) for x in (RUNS / run / "log.jsonl").read_text().splitlines()]


def training_table() -> str:
    c = json.loads((RUNS / R["main"] / "run.json").read_text())
    return table(
        [
            ["Mô hình gốc", "Qwen2.5-0.5B-Instruct [12], giấy phép Apache 2.0"],
            ["Cách tinh chỉnh", f"LoRA [13], hạng {c['lora_rank']}, mọi lớp tuyến tính của khối"],
            ["Dữ liệu", f"{number(c['rows'])} ca, {c['epochs']} vòng"],
            ["Số bước, cỡ lô", f"{number(c['steps'])} bước, {c['batch']} ca mỗi lô"],
            ["Tốc độ học", "2 · 10⁻⁴, khởi động 30 bước, giảm theo cosin"],
            ["Token mỗi vòng", number(c["tokens_per_epoch"])],
            ["Máy", "4 lõi CPU, 16 GB RAM, không có GPU"],
        ]
    )


def loss_sentence() -> str:
    dev = [x for x in log_of(R["main"]) if "dev_loss" in x]
    low = min(dev, key=lambda x: x["dev_loss"])
    end = (
        f"thấp nhất {number(low['dev_loss'], 3)} ở bước {number(low['step'])}, và là "
        f"{number(dev[-1]['dev_loss'], 3)} ở bước cuối"
    )
    return f"Mất mát trên Dev là {number(dev[0]['dev_loss'], 3)} ở bước {dev[0]['step']}, {end}."


def main_table(name: str) -> str:
    rows = []
    for m, title in METHODS.items():
        x = cell(name, m)
        rows.append(
            [
                title,
                f"{x['right']}/{x['n']}",
                f"{pct(x['accuracy'])} ({ci(x['accuracy_ci'])})",
                number(x["macro_f1"], 3),
                f"{x['false_alarms']}/{x['controls']}",
                number(x["tried_mean"], 1) if x["tried_mean"] else "—",
            ]
        )
    return table(rows)


def family_table() -> str:
    """The three test sets together, grouped the way chapter 3 groups the attacks."""

    def share(x: dict, top: str, bottom: str) -> str:
        return f"{x[top]}/{x[bottom]} ({pct(x[top] / x[bottom], 0)})"

    return table(
        [
            [
                title,
                x["proof"]["ids"],
                share(x["proof"], "found", "failing"),
                share(x["proof"], "quiet", "near"),
                share(x["force"], "found", "failing"),
            ]
            for title, x in R["families"].items()
        ]
    )


def parts_table() -> str:
    """T2 split by what is new, for the methods that can name columns."""
    titles = {
        "names": "Chỉ tên trường lạ",
        "layout": "Chỉ bố cục, cách mã hóa lạ",
        "both": "Cả hai",
    }
    return table(
        [
            [title, *(f"{x[m]['found']}/{x[m]['failures']}" for m in ("names", "force", "proof"))]
            for part, title in titles.items()
            for x in [R["t2_parts"][part]]
        ]
    )


def visible_table() -> str:
    rows = []
    for name in ("t1", "t2", "t3"):
        for kind, title in (("visible", "Thấy được"), ("computed", "Phải tính")):
            label, proof = (R["visible"][name][m][kind] for m in ("label", "proof"))
            rows.append(
                [
                    name.upper(),
                    title,
                    f"{label['found']}/{label['failing']}",
                    f"{label['quiet']}/{label['near']}",
                    pct(label["balanced"]),
                    f"{proof['found']}/{proof['failing']}",
                    pct(proof["balanced"]),
                ]
            )
    return table(rows)


def public_table() -> str:
    def said(answers: dict, method: str, wanted: str) -> str:
        given = answers[method]["answer"]
        return "đúng" if given == wanted else "bỏ sót" if given == "none" else "báo nhầm"

    return table(
        [
            [
                x["source"],
                CATALOG[x["failure"]].name if x["failure"] != "none" else "không có",
                *(said(x["answers"], m, x["failure"]) for m in ("label", "proof", "both")),
            ]
            for x in R["public"]
        ]
    )


def run_table() -> str:
    rows = []
    for run, x in sorted(R["runs"].items(), key=lambda r: (int(r[0].split("-")[1]), r[0])):
        size, seed = run.split("-")[1:]
        rows.append(
            [
                number(int(size)),
                seed[1:],
                *(
                    f"{x[s]['label']['right']} → {x[s]['proof']['right']}"
                    for s in ("t1", "t2", "t3")
                ),
            ]
        )
    return table(rows)


def fill(text: str) -> str:
    return re.sub(r"\{\{(.+?)\}\}", lambda m: str(eval(m[1], globals())), text)  # noqa: S307


def write_all() -> dict[str, str]:
    return {
        path.name: fill(path.read_text("utf-8")) for path in sorted((HERE / "nguon").glob("*.md"))
    }


if __name__ == "__main__":
    for name, text in write_all().items():
        (HERE / name).write_text(text, encoding="utf-8")
        print(name, len(text.split()), "từ")
