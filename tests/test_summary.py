"""The statistics, against values worked out by hand or published."""

import random

import pytest

from cryptofail.catalog import CATALOG
from cryptofail.summary import FAMILIES, bootstrap, macro_f1, mcnemar, wilson


def test_wilson():
    low, high = wilson(50, 100)
    assert low == pytest.approx(0.4038, abs=1e-4) and high == pytest.approx(0.5962, abs=1e-4)
    assert wilson(0, 10)[0] == 0 and wilson(10, 10)[1] == 1


def test_mcnemar_is_the_exact_binomial_test():
    first = [True] * 8 + [False] * 2 + [True] * 5
    second = [False] * 8 + [True] * 2 + [True] * 5
    assert mcnemar(first, second) == {"only_first": 8, "only_second": 2,
                                      "p": pytest.approx(112 / 1024)}
    assert mcnemar(first, first)["p"] == 1


def test_macro_f1_agrees_with_scikit_learn():
    metrics = pytest.importorskip("sklearn.metrics")
    rng = random.Random(1)
    pairs = [(rng.choice("abc"), rng.choice("abc")) for _ in range(200)]
    wanted = metrics.f1_score(*zip(*pairs, strict=True), average="macro")
    assert macro_f1(pairs) == pytest.approx(wanted)


def test_bootstrap_holds_the_value():
    pairs = [("a", "a")] * 80 + [("a", "b")] * 20
    low, high = bootstrap(pairs, lambda p: sum(x == y for x, y in p) / len(p), 500)
    assert low < 0.8 < high


def test_every_failure_belongs_to_one_family():
    ids = " ".join(FAMILIES.values()).split()
    assert sorted(ids) == sorted(CATALOG)
