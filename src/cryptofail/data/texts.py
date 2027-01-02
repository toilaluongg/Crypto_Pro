"""Plaintexts. Training and test messages come from different sentences."""

from __future__ import annotations

import random

NAMES = [
    "Alice",
    "Bob",
    "Carol",
    "David",
    "Erin",
    "Frank",
    "Grace",
    "Henry",
    "Linh",
    "Minh",
    "Nam",
    "Trang",
    "Hoa",
    "Khoa",
]
ITEMS = [
    "laptop",
    "router",
    "phone",
    "server",
    "battery",
    "camera",
    "printer",
    "sensor",
    "license",
    "monitor",
]
PLACES = [
    "Hanoi",
    "Saigon",
    "Danang",
    "Hue",
    "Cantho",
    "Dalat",
    "London",
    "Paris",
    "Tokyo",
    "Berlin",
]

TRAIN = [
    "Dear {n}, please send {k} to account {d} before the end of the day.",
    "The server will restart at {t}, save your work before that time.",
    "Your order for the {i} was shipped to {p} and will arrive on day {s}.",
    "Hello {n}, the meeting with {m} is moved to {t} in room {s}.",
    "Payment of {k} from {n} to {m} is approved by the bank in {p}.",
    "Please do not share the code {s} with anyone, the code is for you only.",
    "The user {n} has the role of admin on the {i} service in {p}.",
    "We are pleased to confirm that the {i} is ready for you at the office in {p}.",
    "Attack the north gate at {t} and wait for the signal from {n}.",
    "The report of {n} is late, please ask {m} to send it with the {i} list.",
]
TEST = [
    "Invoice {d} for the {i} is now due, and the amount is {k} in total.",
    "{n} will meet you at the station in {p} after {t}, bring the documents.",
    "All of the sensors in {p} are offline, we need a new {i} by {t}.",
    "Transfer {k} to {m} and keep the receipt number {d} for your records.",
    "The password policy is changed, and {n} must log in again before {t}.",
    "Our team in {p} found the problem with the {i}, it was the power supply.",
    "This is to inform you that {n} is not the owner of account {d}.",
    "Move the backup of the {i} to {p} at {t} and tell {m} when it is done.",
]


def sentence(rng: random.Random, test: bool) -> str:
    n, m = rng.sample(NAMES, 2)
    return rng.choice(TEST if test else TRAIN).format(
        n=n,
        m=m,
        i=rng.choice(ITEMS),
        p=rng.choice(PLACES),
        k=rng.randrange(20, 9000),
        d=rng.randrange(10**5, 10**7),
        t=f"{rng.randrange(24):02}:{rng.randrange(60):02}",
        s=rng.randrange(2, 99),
    )


def message(rng: random.Random, test: bool, least: int = 0) -> str:
    text = sentence(rng, test)
    while len(text) < least:
        text += " " + sentence(rng, test)
    return text


def record(rng: random.Random, test: bool) -> str:
    """A short structured message, as an API would sign it."""
    n, m = rng.sample(NAMES, 2)
    shapes = (
        [
            "user={n}&role=member&limit={s}",
            "from={n}&to={m}&amount={k}",
            '{{"user":"{n}","item":"{i}","qty":{s}}}',
            "GET /orders/{d}?user={n}",
        ]
        if not test
        else [
            "pay:{m}:{k}:{p}",
            '{{"device":"{i}-{s}","site":"{p}","state":"on"}}',
            "order {d} {i} x{s} for {n}",
        ]
    )
    return rng.choice(shapes).format(
        n=n,
        m=m,
        i=rng.choice(ITEMS),
        p=rng.choice(PLACES),
        k=rng.randrange(20, 9000),
        d=rng.randrange(10**4, 10**6),
        s=rng.randrange(2, 99),
    )
