"""Asking the model: how likely is each label, and which column plays which role."""

from __future__ import annotations

import copy
import warnings
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from transformers.utils import logging

from ..attacks import ATTACKS
from ..catalog import CATALOG, NONE
from ..reading import Table, brief
from . import prompt

warnings.filterwarnings("ignore", message="`past_key_values`")
logging.set_verbosity_error()


class Finder:
    def __init__(self, base: str = prompt.BASE_MODEL, adapter: Path | None = None,
                 system: str = prompt.FIND, shots: str = "",
                 calibrate_on: list[Table] | None = None) -> None:
        """The last three are only for the base model, which needs examples. It then favours a few
        labels whatever the data; the mean score of each label on `calibrate_on` is taken off."""
        which = {"revision": prompt.BASE_REVISION} if base == prompt.BASE_MODEL else {}
        self.tokenizer = AutoTokenizer.from_pretrained(base, **which)
        self.model = AutoModelForCausalLM.from_pretrained(base, dtype=torch.bfloat16, **which)
        if adapter is not None:
            from peft import PeftModel

            self.model = PeftModel.from_pretrained(self.model, str(adapter)).merge_and_unload()
        self.model.eval()
        self.system, self.shots = system, shots
        self._shots_read = None  # the same for every case, so it is read only once
        self._label_ids = [self._ids(f) for f in CATALOG] + [self._ids(NONE + prompt.END)]
        self._bias = torch.zeros(len(self._label_ids))
        if calibrate_on:
            self._bias = torch.stack([self._scores(brief(t))[0] for t in calibrate_on]).mean(0)

    def _ids(self, text: str) -> list[int]:
        return self.tokenizer(text, add_special_tokens=False).input_ids

    @torch.inference_mode()
    def _read(self, text: str):
        """Run the prompt once; everything after it starts from the returned cache."""
        known = None
        if self.shots:
            same, text = text[: text.index(self.shots) + len(self.shots)], text.split(self.shots)[1]
            if self._shots_read is None:
                self._shots_read = self.model(input_ids=torch.tensor([self._ids(same)]),
                                              use_cache=True, logits_to_keep=1).past_key_values
            known = copy.deepcopy(self._shots_read)
        out = self.model(input_ids=torch.tensor([self._ids(text)]), use_cache=True,
                         past_key_values=known, logits_to_keep=1)
        return out.past_key_values, out.logits[0, -1].float()

    def rank(self, table: Table) -> tuple[list[tuple[str, float]], object]:
        """All labels with their probabilities, likeliest first, and the cache to continue from."""
        scores, cache = self._scores(brief(table))
        chance = (scores - self._bias).softmax(0).tolist()
        ranking = sorted(zip(prompt.LABELS, chance, strict=True), key=lambda x: -x[1])
        return ranking, cache

    @torch.inference_mode()
    def _scores(self, shown: str) -> tuple[torch.Tensor, object]:
        """The log-likelihood of each label as the answer to this data."""
        question = prompt.chat(self.system, self.shots + shown)
        cache, first = self._read(question)
        size = max(map(len, self._label_ids))
        padded = torch.tensor([ids + [0] * (size - len(ids)) for ids in self._label_ids])
        many = copy.deepcopy(cache)
        many.batch_repeat_interleave(len(padded))
        logits = self.model(input_ids=padded[:, :-1], past_key_values=many).logits.float()
        logits = torch.cat([first.expand(len(padded), 1, -1), logits], 1).log_softmax(-1)
        each = logits.gather(2, padded.unsqueeze(2)).squeeze(2)
        total = torch.stack([row[: len(ids)].sum()
                             for row, ids in zip(each, self._label_ids, strict=True)])
        return total, cache

    @torch.inference_mode()
    def columns(self, failure: str, table: Table, cache) -> dict[str, str]:
        """The likeliest column for each role, chosen only among the columns that exist."""
        cache = copy.deepcopy(cache)
        roles = dict(ATTACKS[failure].roles)
        chosen: dict[str, str] = {}
        waiting = self._ids(failure)  # tokens already decided but not yet read by the model
        scores = None  # what the model expects after the last token it read
        while roles:
            options: dict[tuple[int, ...], tuple[str, str] | None] = {
                tuple(self._ids(f" {role}={path}")): (role, path)
                for role in roles for path in table if path not in chosen.values()}
            if all("?" in spec for spec in roles.values()):
                options[tuple(self._ids(prompt.END))] = None
            if not options:
                break
            at, left = 0, list(options)
            while True:
                following = {ids[at] for ids in left if len(ids) > at}
                if not following or len(left) == 1:
                    break
                if len(following) == 1 and all(len(ids) > at for ids in left):
                    token = following.pop()
                else:
                    if waiting:
                        out = self.model(input_ids=torch.tensor([waiting]), past_key_values=cache,
                                         logits_to_keep=1)
                        cache, waiting, scores = out.past_key_values, [], out.logits[0, -1]
                    allowed = sorted(following)
                    if any(len(ids) == at for ids in left):  # one path is the start of another
                        after = [self._ids(prompt.END)[0], *(self._ids(f" {r}")[0] for r in roles)]
                        space = scores[after].max()
                        if space > scores[allowed].max():
                            left = [ids for ids in left if len(ids) == at]
                            break
                        left = [ids for ids in left if len(ids) > at]
                    token = allowed[int(scores[allowed].argmax())]
                waiting.append(token)
                left = [ids for ids in left if len(ids) > at and ids[at] == token]
                at += 1
            waiting.extend(left[0][at:])
            picked = options[left[0]]
            if picked is None:
                break
            chosen[picked[0]] = picked[1]
            del roles[picked[0]]
        return chosen

    @torch.inference_mode()
    def explain(self, text: str, failure: str, limit: int = 420) -> str:
        """The five steps in the model's own words."""
        ids = self._ids(prompt.explain_prompt(text, failure))
        out = self.model.generate(torch.tensor([ids]), attention_mask=torch.ones(1, len(ids)),
                                  max_new_tokens=limit, do_sample=False, temperature=None,
                                  top_p=None, top_k=None,
                                  pad_token_id=self.tokenizer.eos_token_id)
        return self.tokenizer.decode(out[0, len(ids):], skip_special_tokens=True).strip()
