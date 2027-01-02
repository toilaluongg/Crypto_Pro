"""The reader takes any input without failing in an unhelpful way, and quickly."""

import random
import time

import pytest

from cryptofail.reading import MAX_INPUT, InputError, brief, read_table


@pytest.mark.parametrize("text, wanted", [
    ('{"k": [{"r": "1a"}, {"r": "2b"}]}', {"k.*.r": ["1a", "2b"]}),
    ("r1=aa\nr2=bb\n", {"r*": ["aa", "bb"]}),
    ("r,s\naa,bb\ncc,dd\n", {"r": ["aa", "cc"], "s": ["bb", "dd"]}),
    ("<x><r>aa</r><r>bb</r></x>", {"r": ["aa", "bb"]}),
    ('time=1 msg="a b" ct=ff\n', {"time": ["1"], "msg": ["a b"], "ct": ["ff"]}),
    ("iv: aa\nct: bb\n", {"iv": ["aa"], "ct": ["bb"]}),
])
def test_formats(text, wanted):
    assert read_table(text) == wanted


@pytest.mark.parametrize("text", ["", "   ", "{", '{"a": [}', "[" * 50_000, "x" * (MAX_INPUT + 1)])
def test_bad_input_gets_a_message(text):
    with pytest.raises(InputError):
        read_table(text)


def test_noise_never_crashes():
    rng = random.Random(1)
    for _ in range(300):
        text = "".join(rng.choices('{}[]<>=:,;"\\\n ab01\0-BEGIN', k=rng.randrange(1, 300)))
        try:
            brief(read_table(text))
        except InputError:
            pass


@pytest.mark.parametrize("text", ["a" * 60_000, "ct=" + "f" * 60_000, "<" * 60_000,
                                  "a=" * 30_000, '"' * 60_000, "-----BEGIN A-----" * 3_000])
def test_long_input_is_read_in_linear_time(text):
    start = time.monotonic()
    try:
        read_table(text)
    except InputError:
        pass
    assert time.monotonic() - start < 2


def test_equal_values_still_look_equal():
    table = {"iv": ["ab" * 200, "ab" * 200, "cd" * 200]}
    first, second, third = brief(table).removeprefix("iv: ").split(" | ")
    assert first == second != third
    assert len(first) < 200
