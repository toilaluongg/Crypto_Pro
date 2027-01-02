"""Our own arithmetic against independent implementations and published numbers."""

import hashlib
import json
import random
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from cryptofail.attacks import ATTACKS, prove
from cryptofail.attacks.hashes import glue_padding, resume
from cryptofail.curves import CURVES
from cryptofail.numbers import integer_root, lll, probably_prime
from cryptofail.reading import read_table

PUBLIC = json.loads(Path("datasets/public.json").read_text())


@pytest.mark.parametrize("case", PUBLIC, ids=lambda c: c["id"])
def test_published_data(case):
    table = read_table(case["text"])
    about = case["about"]
    columns = {r: table.get(case["columns"].get(r, ""), []) for r in ATTACKS[about].roles}
    assert (prove(about, columns) is not None) == (case["failure"] != "none")


@pytest.mark.parametrize("name", ["md5", "sha1", "sha256", "sha512"])
def test_resumed_hash_is_the_real_hash(name):
    for size in (0, 1, 55, 56, 63, 64, 111, 112, 200):
        first = random.Random(size).randbytes(size)
        digest = hashlib.new(name, first).digest()
        glue = glue_padding(size, len(digest))
        whole = hashlib.new(name, first + glue + b"&admin=1").digest()
        assert resume(digest, size + len(glue), b"&admin=1") == whole


@pytest.mark.parametrize("ours, theirs", [
    ("P-256", ec.SECP256R1()), ("secp256k1", ec.SECP256K1()), ("P-384", ec.SECP384R1())])
def test_curves_agree_with_the_library(ours, theirs):
    curve = next(c for c in CURVES if c.name == ours)
    for seed in range(3):
        d = random.Random(seed).randrange(1, curve.n)
        public = ec.derive_private_key(d, theirs).public_key().public_numbers()
        assert curve.mul(d, curve.g) == (public.x, public.y)


def test_number_tools():
    assert integer_root(10**60, 3) == 10**20
    assert integer_root(10**60 - 1, 3) == 10**20 - 1
    assert probably_prime(2**127 - 1) and not probably_prime(561)
    short = lll([[1, 0, 1000], [0, 1, 1001], [0, 0, 10007]])
    assert min(sum(x * x for x in row) for row in short) <= 3000
