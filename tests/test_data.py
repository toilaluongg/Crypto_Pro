"""The frozen sets are the committed ones, can be made again, and share nothing with training."""

import json
from pathlib import Path

import pytest

from cryptofail.data.build import build_row, jobs
from cryptofail.data.render import ENCODINGS, LAYOUTS, NAMES
from cryptofail.data.texts import TEST, TRAIN
from cryptofail.evaluate import load


@pytest.mark.parametrize("name, rows", [("dev", 216), ("t1", 432), ("t2", 432), ("t3", 432),
                                        ("public", 15)])
def test_frozen(name, rows):
    assert len(load(name)) == rows  # load() checks the hash


@pytest.mark.parametrize("name", ["t1", "t2", "t3"])
def test_every_label_was_proven_when_the_set_was_made(name):
    manifest = json.loads(Path("datasets/manifest.json").read_text())
    assert manifest[name]["not_provable_with_true_columns"] == []


@pytest.mark.parametrize("name", ["dev", "t1", "t2", "t3"])
def test_same_rows_come_out_again(name):
    wanted = load(name)
    for job in jobs(name)[:12]:
        assert json.loads(json.dumps(build_row(job))) == wanted[job[1]]


def test_new_things_are_new():
    assert not set(LAYOUTS[False]) & set(LAYOUTS[True])
    assert not set(ENCODINGS[False]) & set(ENCODINGS[True])
    for role, (known, new) in NAMES.items():
        assert not set(known.split()) & set(new.split()), role
    assert not set(TRAIN) & set(TEST)
