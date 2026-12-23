import importlib.util
import json
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "label_kit", Path(__file__).parents[1] / "scripts" / "label_kit.py")
kit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kit)


def test_kappa_matches_a_worked_table():
    # 20 yes/yes, 5 yes/no, 10 no/yes, 15 no/no: p_o = 0.7, p_e = 0.5, kappa = 0.4
    pairs = [("yes", "yes")] * 20 + [("yes", "no")] * 5 + [("no", "yes")] * 10 + [("no", "no")] * 15
    assert kit.kappa(pairs) == pytest.approx(0.4)
    assert kit.kappa([("yes", "yes")] * 5) is None
    assert kit.kappa([("yes", "no"), ("no", "yes")]) == -1


@pytest.mark.parametrize("text", [
    "PASS hunter2zz", "331 ok\r\nPASS hunter2zz\r\n", "a1 LOGIN bob hunter2zz", "AUTH PLAIN hunter2zz",
    "Authorization: Basic hunter2zz", "Cookie: a=1; PHPSESSID=hunter2zz", "username=bob&password=hunter2zz",
    "GET /x?api_key=hunter2zz HTTP/1.1", '{"access_token": "hunter2zz"}', "<Password>hunter2zz</Password>",
    "X-Api-Key: hunter2zz", "-----BEGIN RSA PRIVATE KEY-----\nhunter2zz\n-----END RSA PRIVATE KEY-----"])
def test_secrets_are_masked(text):
    shown = kit.mask(text)
    assert "hunter2zz" not in shown and "đã che" in shown
    assert kit.mask(shown) == shown


def test_a_password_typed_one_key_per_packet_is_masked():
    talk = [("1", "srv", "login: "), ("2", "cli", "bob\r\n"), ("3", "srv", "Password: "),
            ("4", "cli", "Q"), ("5", "cli", "7"), ("6", "cli", "\r\n"), ("7", "srv", "Welcome")]
    shown = [text for _, _, text in kit.conversation(talk)]
    assert shown[1] == "bob\r\n" and shown[-1] == "Welcome"
    assert "Q" not in shown[3] and "7" not in shown[4]


def test_the_line_after_an_smtp_334_is_masked():
    talk = [("1", "srv", "334 UGFzc3dvcmQ6\r\n"), ("2", "cli", "c2VjcmV0\r\n"), ("3", "srv", "235 ok\r\n")]
    assert "c2VjcmV0" not in str(kit.conversation(talk)) and "235 ok" in str(kit.conversation(talk))


def _findings():
    return [{"capture": f"secret-dir/{c}{i}.pcap", "frame": i, "claim": "Mật khẩu đi qua kênh rõ",
             "codes": ["SOME_CODE"], "rule": "KN018", "class": c}
            for c, n in (("exploitable", 4), ("unproven", 30), ("informational", 30)) for i in range(n)]


def test_the_draw_covers_every_class_and_repeats_by_seed():
    chosen = kit.draw(_findings(), 24, 7)
    count = {c: sum(f["class"] == c for f in chosen) for c in ("exploitable", "unproven", "informational")}
    assert count == {"exploitable": 4, "unproven": 10, "informational": 10}
    assert chosen == kit.draw(_findings(), 24, 7) != kit.draw(_findings(), 24, 8)


def test_the_page_does_not_tell_the_reviewer_the_answer():
    items = [{**f, "excerpt": {"summary": ["1 a → b"], "talk": [("1", "a", "<b>x</b>")], "fields": []}}
             for f in kit.draw(_findings(), 9, 1)]
    text = kit.page(items)
    for leak in ("exploitable", "unproven", "informational", "KN018", "SOME_CODE", "secret-dir", "khai thác được"):
        assert leak not in text
    assert "<b>x</b>" not in text and text.count("<section") == 9


def test_score_reports_agreement_and_disagreements():
    key = kit.draw(_findings(), 12, 3)
    answers = {k["id"]: "yes" if k["class"] == "exploitable" else "no" for k in key}
    assert kit.score(key, answers)["kappa"] == 1
    first = next(k["id"] for k in key if k["class"] == "exploitable")
    result = kit.score(key, {**answers, first: "unsure"})
    assert result["exploitable_confirmed"] == [3, 4] and result["unsure"] == 1
    assert [d["id"] for d in result["disagreements"]] == [first]
    json.dumps(result)
    with pytest.raises(SystemExit):
        kit.score(key, {"M99": "yes"})
    assert kit.score(key, {})["agreement"] is None


def test_people_and_socks_logons_stay_out_of_the_page() -> None:
    letter = b"From: Ann Lee <ann@people.example>\r\nSubject: private\r\n\r\nhello"
    assert kit.readable(letter) == f"[nội dung thư, {len(letter)} byte]"
    assert "hunter2zz" not in kit.readable(b"\x01\x03bob\x09hunter2zz")
    assert kit.mask("RCPT TO:<ann@people.example>") == "RCPT TO:<[email]>"
    assert kit.readable(b"HTTP/1.1 200 OK\r\n") == "HTTP/1.1 200 OK\r\n"
