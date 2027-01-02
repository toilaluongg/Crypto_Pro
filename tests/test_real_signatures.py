"""K02.1 reuse detection on real third-party signatures (celic/ecdsa-repeat-nonce, a public demo).
The two tuples below are the one reused-r pair the full 1000-signature set contains (sig61 and
sig131 share r); the others are distinct. Detection only — no key recovery. Full-set result and
source digest are recorded in docs/evidence/real-blind-round.json."""

from __future__ import annotations

from keynonce_guard.rng.detectors import detect
from keynonce_guard.rng.signatures import signatures_to_events

# (z, s, r) from the public dataset; the first two share r, the rest are unique.
REUSED_R = 47682177504506927138910844176743331218772596012089278380890485142666058507303
ROWS = [
    (13018778612753702985,
     35331305512612397508806884017931853934902612932099164811519573635559579247615,
     REUSED_R),
    (7892313856463490511,
     26304747612082322561878519761542726779888486695455579691070929836345023975295,
     REUSED_R),
    (4051815890005945538,
     9753259118657838380256641078034543208836291270504423766370838942833385315885,
     48911358174192259659207613586967877111717495886417461604810639196421244653186),
    (4359695833666413392,
     23813491132270648430447799854107666383834153443938682578046477441687135288855,
     92228738834004898134353048819887831471826192292403322817304460509317229825961),
    (3911515165208645247,
     4398036614703141860618113601625510595091061641685437286273226810169057731972,
     18453360414703187400973607497287642227909625032828823990732020455368915120164),
]


def test_reuse_is_found_in_real_signatures() -> None:
    events = signatures_to_events(ROWS, signer="celic-demo-signer")
    hits = detect(events)
    reasons = sorted((h.rule_id, h.reason) for h in hits)
    assert reasons == [("K02.1", "SIGNATURE_NONCE_REUSED")]  # the one reused pair, no bias on (z,s,r)
    pair = next(h for h in hits if h.reason == "SIGNATURE_NONCE_REUSED")
    assert set(pair.event_ids) == {"sig0", "sig1"}


def test_distinct_real_signatures_do_not_fire() -> None:
    events = signatures_to_events(ROWS[2:], signer="celic-demo-signer")
    assert detect(events) == []  # unique r values: no false positive
