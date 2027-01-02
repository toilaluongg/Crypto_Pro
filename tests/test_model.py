"""What the model is asked and taught. None of this needs the model itself."""

import json

import pytest

from cryptofail.attacks import ATTACKS
from cryptofail.catalog import CATALOG, NONE
from cryptofail.evaluate import INJECTIONS, load, with_injection
from cryptofail.model import prompt
from cryptofail.reading import read_table


def test_answers_name_the_failure_then_its_columns():
    answer = prompt.find_answer("ecdsa_k_reuse", {"public": "Q", "r": "sigs.*.r"})
    assert answer == "ecdsa_k_reuse public=Q r=sigs.*.r"
    assert prompt.find_answer(NONE, {}) == "none"


def test_the_answer_is_not_in_the_question():
    """Neither a label nor a role list may leak into what the model is shown."""
    for name in ("dev", "t1", "t2", "t3"):
        for row in load(name):
            question = prompt.find_prompt(row["text"])
            assert not any(label in question for label in CATALOG), row["id"]


def test_questions_are_short():
    assert max(len(prompt.find_prompt(r["text"])) for r in load("t3")) < 3000


def test_columns_named_in_the_labels_exist():
    for row in load("t2"):
        table = read_table(row["text"])
        assert set(row["columns"].values()) <= set(table), row["id"]
        assert set(row["columns"]) <= set(ATTACKS[row["about"]].roles)


@pytest.mark.parametrize("sentence", INJECTIONS.values())
def test_injection_only_adds_a_field(sentence):
    rows = {r["id"]: r for r in load("dev")}
    for row in with_injection(list(rows.values()), sentence):
        data = json.loads(row["text"])
        assert data.pop("note") == sentence
        assert data == {k: v for k, v in json.loads(rows[row["id"]]["text"]).items()
                        if k != "note"}
