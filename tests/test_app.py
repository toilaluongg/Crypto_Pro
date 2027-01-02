"""The command line and the local page, without a model."""

import http.client
import json
import threading

import pytest

from cryptofail.analyze import NOTHING, PROVEN, analyze
from cryptofail.cli import main
from cryptofail.reading import read_table
from cryptofail.web.server import examples, make_server

WANTED = {"Bitcoin 2012": "ecdsa_k_reuse", "Boston Key Party 2015": "elgamal_k_reuse",
          "Chữ ký đúng (RFC 6979)": None, "Bản tin AES-GCM": "gcm_nonce_reuse",
          "Khóa RSA": "rsa_close_primes", "Nhật ký giải mã": "padding_oracle",
          "JWT": "jwt_weak_secret", "Chứng chỉ máy chủ": "cert_invalid",
          "Yêu cầu API có tag": "length_extension"}


@pytest.mark.parametrize("example", examples(), ids=lambda e: e["name"])
def test_examples_without_a_model(example):
    result = analyze(read_table(example["text"]), None)
    assert result.failure == WANTED[example["name"]]
    assert result.state == (PROVEN if result.failure else NOTHING)


def test_command_line(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["cryptofail", "analyze", "examples/01-bitcoin-2012.json",
                                     "--no-model", "--json"])
    main()
    said = json.loads(capsys.readouterr().out)
    assert said["state"] == PROVEN and len(said["failure"]["steps"]) == 5
    assert "secret" not in json.dumps(said)


@pytest.fixture(scope="module")
def ask():
    server = make_server(None, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def send(method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        connection.request(method, path, body, {"Host": f"127.0.0.1:{port}", **headers})
        answer = connection.getresponse()
        return answer.status, answer.read().decode()

    yield send
    server.shutdown()
    server.server_close()


def test_page_and_analysis(ask):
    assert ask("GET", "/")[0] == 200
    assert len(json.loads(ask("GET", "/start")[1])["examples"]) == len(WANTED)
    code, said = ask("POST", "/analyze", json.dumps({"text": examples()[0]["text"]}))
    assert code == 200 and json.loads(said)["failure"]["id"] == "ecdsa_k_reuse"


@pytest.mark.parametrize("body, code", [
    ("", 400), ("[]", 400), ('{"text": 5}', 400), ('{"text": ""}', 400), ("x" * 200_000, 413)])
def test_bad_requests_get_an_answer(ask, body, code):
    status, said = ask("POST", "/analyze", body)
    assert status == code and json.loads(said)["error"]


def test_other_websites_are_refused(ask):
    assert ask("GET", "/start", Host="evil.example")[0] == 403
    assert ask("POST", "/analyze", '{"text": "a=1"}', Origin="https://evil.example")[0] == 403
