"""Every failure: a failing case is proven, a near miss is not, a changed proof is refused."""

import random

import pytest

from cryptofail.attacks import ATTACKS, prove
from cryptofail.attacks.common import SCHEMES, read_columns
from cryptofail.catalog import CATALOG
from cryptofail.data.cases import make
from cryptofail.data.render import write
from cryptofail.reading import read_table


def columns_of(failure: str, seed: str, fails: bool, hard: bool = False, strange: bool = False):
    rng = random.Random(f"test/{failure}/{seed}")
    made = write(make(failure, rng, fails, hard, test=strange), rng, strange, strange)
    table = read_table(made.text)
    return {r: table.get(made.columns.get(r, ""), []) for r in ATTACKS[failure].roles}


def test_catalog_and_attacks_are_the_same_list():
    assert set(CATALOG) == set(ATTACKS)
    assert len(CATALOG) == 27


@pytest.mark.parametrize("failure", CATALOG)
@pytest.mark.parametrize("strange", [False, True])
def test_failing_case_is_proven_and_near_miss_is_not(failure, strange):
    for seed in "ab":
        assert prove(failure, columns_of(failure, seed, False, strange=strange)) is None, seed
    proven = [prove(failure, columns_of(failure, seed, True, strange=strange)) for seed in "abc"]
    # RC4's bias is found by a statistical test, which misses about one case in fifty
    assert sum(p is not None for p in proven) >= (2 if failure == "rc4_bias" else 3)


@pytest.mark.parametrize("failure", CATALOG)
def test_proof_does_not_fit_other_data(failure):
    """The check is not a rubber stamp: a real proof is refused on a near miss."""
    proof = prove(failure, columns_of(failure, "a", True))
    near = columns_of(failure, "other", False)  # another seed, so other keys
    for scheme in SCHEMES:
        arguments = read_columns(ATTACKS[failure].roles, near, scheme)
        if arguments is None:
            continue
        try:
            assert not ATTACKS[failure].check(proof, **arguments)
        except (ValueError, IndexError, TypeError, KeyError, ZeroDivisionError):
            pass  # the proof points at data that is not there


@pytest.mark.parametrize("failure", CATALOG)
def test_the_secret_is_never_in_the_statement(failure):
    proof = prove(failure, columns_of(failure, "a", True))
    shown = proof.statement + " ".join(proof.facts.values())
    secrets = proof.secret.values() if isinstance(proof.secret, dict) else [proof.secret]
    for value in secrets:
        if isinstance(value, int) and value > 2**32:
            assert str(value) not in shown and f"{value:x}" not in shown.lower()
        if isinstance(value, bytes) and len(value) > 5:
            assert value.hex() not in shown.lower()
            assert value.decode("latin-1") not in shown


@pytest.mark.parametrize("failure", CATALOG)
def test_five_steps_are_complete(failure):
    entry = CATALOG[failure]
    assert len(entry.steps) == 5 and all(entry.steps) and 1 <= entry.week <= 15
    assert entry.steps[4].startswith("Tầng ")
