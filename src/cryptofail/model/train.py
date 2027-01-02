"""Fine-tune the base model with LoRA on the CPU.

python -m cryptofail.model.train --data DIR --out runs/NAME --rows 6000 [--epochs 3] [--seed 1]

Running the same command again continues from the last checkpoint.
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import random
import time
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from peft.utils import get_peft_model_state_dict, set_peft_model_state_dict
from safetensors.torch import save_file
from transformers import AutoModelForCausalLM, AutoTokenizer

from ..catalog import NONE
from . import prompt

RANK, ALPHA, BATCH, RATE = 16, 32, 8, 2e-4
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
PART_TOKENS = 2000  # a batch is worked through in parts of this size, to fit in 15 GB
EXPLAIN_EVERY = 16  # one row in 16 also teaches the five steps


def read_rows(path: Path) -> list[dict]:
    with gzip.open(path, "rt") as file:
        return [json.loads(line) for line in file]


def examples(rows: list[dict], tokenizer) -> list[tuple[list[int], int]]:
    """Token ids, and how many of them at the end are the answer."""
    out = []
    for i, row in enumerate(rows):
        pairs = [(prompt.find_prompt(row["text"]), prompt.find_answer(
            row["failure"], row["columns"] if row["failure"] != NONE else {}))]
        if row["failure"] != NONE and i % EXPLAIN_EVERY == 0:
            pairs.append((prompt.explain_prompt(row["text"], row["failure"]),
                          prompt.explain_answer(row["failure"])))
        for question, answer in pairs:
            head = tokenizer(question, add_special_tokens=False).input_ids
            tail = tokenizer(answer + prompt.END, add_special_tokens=False).input_ids
            out.append((head + tail, len(tail)))
    return out


def batches(items: list, epoch: int, seed: int) -> list[list]:
    """Examples of similar length together, in a random order of batches."""
    rng = random.Random(f"{seed}/{epoch}")
    order = sorted(items, key=lambda x: len(x[0]) + rng.random() * 40)
    groups = [order[i : i + BATCH] for i in range(0, len(order), BATCH)]
    rng.shuffle(groups)
    return groups


def parts(batch: list[tuple[list[int], int]]) -> list[list[tuple[list[int], int]]]:
    out: list[list] = []
    for item in sorted(batch, key=lambda x: len(x[0])):
        if not out or len(item[0]) * (len(out[-1]) + 1) > PART_TOKENS:
            out.append([])
        out[-1].append(item)
    return out


def loss_of(model, batch: list[tuple[list[int], int]]) -> torch.Tensor:
    """Summed cross entropy on the answers only; the output layer runs only where it is needed."""
    size = max(len(ids) for ids, _ in batch)
    ids = torch.zeros(len(batch), size, dtype=torch.long)
    mask = torch.zeros_like(ids)
    rows, places, goals = [], [], []
    for i, (tokens, answer) in enumerate(batch):
        ids[i, : len(tokens)] = torch.tensor(tokens)
        mask[i, : len(tokens)] = 1
        for at in range(len(tokens) - answer, len(tokens)):
            rows.append(i)
            places.append(at - 1)
            goals.append(tokens[at])
    inner = model.base_model.model
    hidden = inner.model(input_ids=ids, attention_mask=mask).last_hidden_state
    logits = inner.lm_head(hidden[rows, places]).float()
    return torch.nn.functional.cross_entropy(logits, torch.tensor(goals), reduction="sum")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base", default=prompt.BASE_MODEL)
    parser.add_argument("--rows", type=int, default=6000)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--stop-after", type=int, help="end early, to measure speed")
    options = parser.parse_args()
    options.out.mkdir(parents=True, exist_ok=True)
    torch.manual_seed(options.seed)
    tokenizer = AutoTokenizer.from_pretrained(options.base)
    base = AutoModelForCausalLM.from_pretrained(options.base, dtype=torch.bfloat16)
    model = get_peft_model(base, LoraConfig(r=RANK, lora_alpha=ALPHA, target_modules=TARGETS,
                                            task_type="CAUSAL_LM"))
    weights = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(weights, lr=RATE, weight_decay=0.0)

    train = examples(read_rows(options.data / "train.jsonl.gz")[: options.rows], tokenizer)
    dev = examples(read_rows(options.data / "dev.jsonl.gz"), tokenizer)
    plan = [b for epoch in range(options.epochs) for b in batches(train, epoch, options.seed)]
    tokens = sum(len(ids) for ids, _ in train)
    print(f"{len(train)} examples, {tokens} tokens per epoch, {len(plan)} steps", flush=True)

    state_file, log_file = options.out / "state.pt", options.out / "log.jsonl"
    done = 0
    if state_file.exists():
        state = torch.load(state_file)
        done = state["step"]
        optimizer.load_state_dict(state["optimizer"])
        set_peft_model_state_dict(model, state["adapter"])
        kept = [x for x in log_file.read_text().splitlines() if json.loads(x)["step"] <= done]
        log_file.write_text("".join(x + "\n" for x in kept))
        print("continuing after step", done, flush=True)

    def save(step: int) -> None:
        """One file holds all of it and replaces the last one whole, so a crash cannot spoil it."""
        adapter = {k: v.contiguous() for k, v in get_peft_model_state_dict(model).items()}
        fresh = state_file.with_suffix(".new")
        torch.save({"step": step, "adapter": adapter, "optimizer": optimizer.state_dict()}, fresh)
        fresh.replace(state_file)
        save_file(adapter, options.out / "adapter_model.safetensors")
        model.peft_config["default"].save_pretrained(options.out)

    def dev_loss() -> float:
        model.eval()
        with torch.no_grad():
            total = sum(loss_of(model, part).item() for part in parts(dev))
        model.train()
        return total / sum(answer for _, answer in dev)

    model.train()
    start, seen = time.time(), 0
    for step, batch in enumerate(plan[done:], done + 1):
        rate = RATE * min(1, step / 30) * (0.05 + 0.95 * (1 + math.cos(
            math.pi * step / len(plan))) / 2)
        for group in optimizer.param_groups:
            group["lr"] = rate
        answers = sum(answer for _, answer in batch)
        loss = 0.0
        for part in parts(batch):
            share = loss_of(model, part) / answers
            share.backward()
            loss += share.item()
        torch.nn.utils.clip_grad_norm_(weights, 1.0)
        optimizer.step()
        optimizer.zero_grad()
        seen += sum(len(ids) for ids, _ in batch)
        entry = {"step": step, "loss": round(loss, 4)}
        last = step == len(plan) or step == options.stop_after
        if step % 150 == 0 or last:
            entry["dev_loss"] = round(dev_loss(), 4)
            print(entry, f"{seen / (time.time() - start):.0f} tokens/s", flush=True)
        with log_file.open("a") as file:
            file.write(json.dumps(entry) + "\n")
        if step % 50 == 0 or last:
            save(step)
        if last:
            break
    (options.out / "run.json").write_text(json.dumps({
        "base": prompt.BASE_MODEL, "revision": prompt.BASE_REVISION, "rows": options.rows,
        "epochs": options.epochs, "seed": options.seed, "steps": len(plan), "batch": BATCH,
        "learning_rate": RATE, "lora_rank": RANK, "tokens_per_epoch": tokens}, indent=1) + "\n")


if __name__ == "__main__":
    main()
