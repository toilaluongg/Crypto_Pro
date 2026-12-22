"""Release checks against the running Barbican; run by barbican_run.py inside Barbican's virtualenv."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pymysql
import requests

BASE, STATE, DATABASE = (os.environ[n] for n in ("LAB_URL", "LAB_STATE", "LAB_DB"))
HEAD = {"X-Project-Id": "project-a", "X-User-Id": "lab-client", "X-Roles": "admin,manager,member,reader",
        "X-Identity-Status": "Confirmed"}


def call(method, path, **kwargs):
    url = path if path.startswith("https://") else BASE + path
    kwargs["headers"] = HEAD | kwargs.get("headers", {})
    return requests.request(method, url, verify=os.environ["LAB_CA"], timeout=30, **kwargs)


def store(text):
    reply = call("POST", "/v1/secrets", json={"name": "check", "payload": text,
                                               "payload_content_type": "text/plain"})
    assert reply.status_code == 201, reply.text
    return reply.json()["secret_ref"]


def read(ref):
    return call("GET", ref + "/payload", headers={"Accept": "text/plain"})


def test_fernet_specification_vector():
    """github.com/fernet/spec verify.json, through the plugin that Barbican uses."""
    from barbican.plugin.crypto import base, simple_crypto
    from cryptography.fernet import Fernet
    kek = b"cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4="
    token = (b"gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jV"
             b"mpU4IwqDA==")
    plugin = simple_crypto.SimpleCryptoPlugin()
    row = SimpleNamespace(plugin_name=None, kek_label=None, algorithm=None, bit_length=None,
                          mode=None, plugin_meta=None)
    meta = base.KEKMetaDTO(row)
    meta.plugin_meta = Fernet(plugin.master_keys[0]).encrypt(kek)
    assert plugin.decrypt(base.DecryptDTO(token), meta, None, "p") == b"hello"


def test_secrets_survive_a_restart():
    with open(STATE) as handle:
        saved = json.load(handle)
    assert saved
    for ref, text in saved:
        assert read(ref).text == text


def test_parallel_writers_do_not_mix_secrets():
    texts = [f"parallel {n}" for n in range(24)]
    with ThreadPoolExecutor(8) as pool:
        refs = list(pool.map(store, texts))
        assert [r.text for r in pool.map(read, refs)] == texts
    assert len(set(refs)) == 24


def test_modified_ciphertext_is_rejected():
    ref = store("do not touch")
    port, password = DATABASE.split(":")
    with pymysql.connect(host="127.0.0.1", port=int(port), user="barbican", password=password,
                         database="barbican", autocommit=True) as link, link.cursor() as db:
        db.execute("select id, cypher_text from encrypted_data where secret_id = %s",
                   (ref.rsplit("/", 1)[1],))
        row, text = db.fetchone()
        old = text if isinstance(text, bytes) else text.encode()
        # cypher_text is base64 of the token; change one character in the middle
        spot = len(old) // 2
        new = old[:spot] + (b"A" if old[spot:spot + 1] != b"A" else b"B") + old[spot + 1:]
        db.execute("update encrypted_data set cypher_text = %s where id = %s",
                   (new if isinstance(text, bytes) else new.decode(), row))
    reply = read(ref)
    assert reply.status_code >= 400 and "do not touch" not in reply.text
