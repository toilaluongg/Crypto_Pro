"""Normalize application-layer traffic into secret-free crypto observations.

Raw key, nonce and ciphertext bytes are decoded only long enough to measure them and compute a
per-scan HMAC fingerprint. Observations never hold the raw bytes.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from ..evidence import Fingerprinter
from .http import HttpMessage
from .secret_stores import SecretStores, StoredValue
from .values import is_attack, is_placeholder

# Field names are compared after normalize(): lowercase with "_", "-" and spaces removed, so
# keyId / key_id / key-id / X-Key-Id all match.
NONCE_FIELDS = {"nonce", "iv", "nonceb64", "ivb64", "noncehex", "ivhex", "initvector",
                "initializationvector", "xnonce", "xiv", "salt_iv"}
CIPHERTEXT_FIELDS = {"ciphertext", "ct", "ciphertextb64", "ciphertexthex", "encrypteddata",
                     "encrypted", "encryptedpayload", "cipherblob", "xciphertext"}
KEY_ID_FIELDS = {"keyid", "kid", "keyref", "keyalias", "keyname", "keyversion", "xkeyid"}
ALG_FIELDS = {"alg", "algorithm", "enc", "cipher", "mode", "ciphersuite", "xalg"}
KEY_FIELDS = {"key", "rawkey", "secret", "secretkey", "privatekey", "dek", "datakey",
              "plaintextkey", "symmetrickey", "masterkey", "aeskey", "hmackey",
              "encryptionkey", "sessionkey", "signingkey", "keymaterial"}
CREDENTIAL_FIELDS = {"password", "passwd", "pwd", "apikey", "accesstoken", "refreshtoken",
                     "clientsecret", "secretaccesskey", "xapikey"}
PASSWORDS = {"password", "passwd", "pwd"}
LOGIN_PART = re.compile(r"user|login|mail|name|account|pass|pwd|secret|token|^id$|^uid$|apikey")
# A header that carries the caller's credential is named after it: X-Vault-Token, X-Auth-Token,
# X-Amz-Security-Token, Private-Token, Api-Key. CSRF, paging and tracing tokens grant no access.
CREDENTIAL_HEADER = re.compile(r"(?:token|apikey|secret|password|authkey)$")
HARMLESS_HEADER = re.compile(r"csrf|xsrf|continuation|page|paging|next|sync|request|trace|push")
# A token is one string (token68, RFC 9110). "a; b" is a parameter list, such as the X-Token with
# which Gnutella programs state their version.
PARAMETER_LIST = re.compile(r";\s")
PUBLIC_KEY_FIELDS = {"clientpub", "serverpub", "publickey", "pub", "ephemeralpub",
                     "ephemeralkey", "y", "clientpublickey", "serverpublickey"}
PRIME_FIELDS = {"p", "prime", "dhp", "modulusp"}
EXPIRY_FIELDS = {"expiresat", "notafter", "expiry", "expiration", "validuntil"}


def normalize(name: object) -> str:
    return re.sub(r"[\s_\-]+", "", str(name).lower())[:64]


MAX_DEPTH = 5


@dataclass(frozen=True)
class Context:
    file: str
    flow: str
    server: str
    transport: str  # cleartext | tls-decrypted
    frame: int
    ts: float
    path: str
    path_id: str = ""  # fingerprint of the real path when a key was cut out of ``path``


@dataclass(frozen=True)
class AeadMessage:
    ctx: Context
    key_ref: str
    algorithm: str
    nonce_fp: str
    nonce_len: int
    ciphertext_fp: str
    time_hint: str | None  # "seconds" / "milliseconds" when nonce prefix matches capture time


@dataclass(frozen=True)
class CiphertextBlob:
    ctx: Context
    key_ref: str
    algorithm: str
    ciphertext_fp: str
    length: int
    repeated_blocks: int


@dataclass(frozen=True)
class KeyMaterial:
    ctx: Context
    field_name: str
    kind: str  # symmetric | named_in_url | named_in_form | pem_private | jwk_private
    length: int
    value_fp: str


@dataclass(frozen=True)
class KeyExchangeValue:
    ctx: Context
    role: str
    group: str
    public_fp: str | None
    prime_bits: int | None


@dataclass(frozen=True)
class KeyExpiry:
    ctx: Context
    key_ref: str
    expires_at: float


@dataclass(frozen=True)
class DecryptFailure:
    ctx: Context
    status: int
    label: str


@dataclass(frozen=True)
class FieldCredential:
    ctx: Context
    field_name: str
    value_fp: str
    doubt: str = ""  # why the value may open nothing: refused, form, back, attack, signed or page
    answered: bool = True  # the capture holds the server's answer


@dataclass(frozen=True)
class SessionCookie:
    ctx: Context
    name: str
    value_fp: str
    logged_in: bool  # only a finished login gets this cookie, and the server took it


@dataclass(frozen=True)
class StoredSecret:
    ctx: Context
    store: str
    name: str
    side: str  # request | response
    value_fp: str


@dataclass
class ObservationSet:
    aead: list[AeadMessage] = field(default_factory=list)
    ciphertexts: list[CiphertextBlob] = field(default_factory=list)
    key_material: list[KeyMaterial] = field(default_factory=list)
    key_exchange: list[KeyExchangeValue] = field(default_factory=list)
    expiries: list[KeyExpiry] = field(default_factory=list)
    decrypt_failures: list[DecryptFailure] = field(default_factory=list)
    field_credentials: list[FieldCredential] = field(default_factory=list)
    stored_secrets: list[StoredSecret] = field(default_factory=list)
    session_cookies: list[SessionCookie] = field(default_factory=list)
    credentials: list[Any] = field(default_factory=list)  # cleartext.Credential
    url_secrets: list[Any] = field(default_factory=list)  # urls.UrlSecret
    tokens: list[Any] = field(default_factory=list)  # cleartext.TokenObservation


def decode_bytes(value: Any) -> bytes | None:
    if not isinstance(value, str) or not value or len(value) > 1_000_000:
        return None
    text = value.strip()
    # Lowercase hex is the dominant hex convention; uppercase-only strings such as
    # "AAAAAAAAAAAAAAAB" are valid base64 as well and are decoded as base64.
    if re.fullmatch(r"(?:[0-9a-f]{2})+", text) and len(text) >= 16:
        return bytes.fromhex(text)
    try:
        padded = text + "=" * (-len(text) % 4)
        if re.fullmatch(r"[A-Za-z0-9+/_-]+=*", padded):
            return base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return None


def _decode_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        try:
            if text.startswith("0x"):
                return int(text, 16)
            if text.isdigit():
                return int(text)
        except ValueError:
            return None
        raw = decode_bytes(value)
        if raw:
            return int.from_bytes(raw, "big")
    return None


def _parse_time(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    return None


def _time_hint(nonce: bytes, ts: float) -> str | None:
    if len(nonce) >= 4 and abs(int.from_bytes(nonce[:4], "big") - ts) <= 600:
        return "seconds"
    if len(nonce) >= 8 and abs(int.from_bytes(nonce[:8], "big") - ts * 1000) <= 600_000:
        return "milliseconds"
    return None


def _repeated_blocks(data: bytes, size: int = 16) -> int:
    blocks = [data[i : i + size] for i in range(0, len(data) - len(data) % size, size)]
    return len(blocks) - len(set(blocks))


class Extractor:
    def __init__(self, fingerprinter: Fingerprinter) -> None:
        self.fp = fingerprinter
        self.result = ObservationSet()
        self.stores = SecretStores()
        self.issued: set[str] = set()  # cookies that a server handed out in these captures
        # (context, answered with keys, token header sent) of calls for role keys to the metadata
        # service of a virtual machine
        self.metadata_calls: list[tuple[Any, bool, bool]] = []

    def add_exchange(
        self,
        request: HttpMessage,
        response: HttpMessage | None,
        base: Context,
    ) -> None:
        req_ctx = Context(**{**base.__dict__, "frame": request.frame, "ts": request.ts})
        first = len(self.result.field_credentials)
        self._message(request, req_ctx, "request")
        doubt = "" if response is None else _login_doubt(request, response)
        if response is not None:
            for _, value in COOKIE_PAIR.findall(response.headers.get("set-cookie", "")):
                self.issued.add(self.fp.fingerprint("source", value.encode()))
        signed = any(normalize(h).endswith("signature") and len(v) >= 20
                     for h, v in request.headers.items())
        self.result.field_credentials[first:] = [
            replace(c, answered=response is not None, doubt=c.doubt or doubt or _token_doubt(c.field_name, signed, request)
                    or _password_unused(c.field_name, request, response))
            for c in self.result.field_credentials[first:]]
        resp_ctx = req_ctx if response is None else Context(
            **{**base.__dict__, "frame": response.frame, "ts": response.ts})
        if base.transport == "cleartext":
            contexts = {"request": req_ctx, "response": resp_ctx}
            self._cookies(request, response, req_ctx)
            for value in self.stores.exchange(request, response, base.server, contexts):
                self._stored(value, contexts)
        if response is None:
            return
        self._message(response, resp_ctx, "response")
        if (
            "decrypt" in (request.path or "").lower()
            and response.status is not None
            and response.status >= 400
        ):
            label = "unknown"
            body = _json(response.body)
            if isinstance(body, dict):
                raw = body.get("error") or body.get("code") or body.get("message")
                if isinstance(raw, str):
                    label = re.sub(r"[^a-z0-9_]+", "_", raw.lower())[:48]
            self.result.decrypt_failures.append(DecryptFailure(resp_ctx, response.status, label))

    def _cookies(self, request: HttpMessage, response: HttpMessage | None, ctx: Context) -> None:
        taken = response is not None and _cookie_taken(response)
        for name, value in COOKIE_PAIR.findall(request.headers.get("cookie", "")):
            login = LOGIN_COOKIE.match(name)
            if len(value) >= SESSION_VALUE and (login or SESSION_COOKIE.fullmatch(name)):
                self.result.session_cookies.append(SessionCookie(
                    ctx, name[:40], self.fp.fingerprint("source", value.encode()),
                    bool(login) and taken))

    def finish(self) -> None:
        """Settle what could only be judged once every connection had been read."""
        for contexts, value in self.stores.pending():
            self._stored(value, contexts)
        # Scanners send a made-up rememberMe to every host to find Apache Shiro.
        self.result.session_cookies = [
            replace(c, logged_in=False)
            if c.name.lower() == "rememberme" and c.value_fp not in self.issued else c
            for c in self.result.session_cookies]

    def _stored(self, value: StoredValue, contexts: dict[str, Context]) -> None:
        ctx, fingerprint = contexts[value.side], self.fp.fingerprint
        if value.token:
            self.result.field_credentials.append(FieldCredential(
                ctx, value.name, fingerprint("source", value.value)))
            return
        self.result.stored_secrets.append(StoredSecret(
            ctx, value.store, value.name, value.side, fingerprint("source", value.value)))
        if value.key_length:
            self.result.key_material.append(KeyMaterial(
                ctx, value.name, "symmetric", value.key_length, fingerprint("key", value.value)))

    def _message(self, message: HttpMessage, ctx: Context, direction: str) -> None:
        # PEM blocks, JWTs and Authorization headers are handled by cleartext.scan_stream.
        payload = _json(message.body)
        if payload is not None:
            self._walk(payload, ctx, direction, 0)
        content_type = message.headers.get("content-type", "")
        if "x-www-form-urlencoded" in content_type or _looks_like_form(message.body):
            fields = _form(message.body.decode("latin-1"))
            self._named_key(fields, "named_in_form", ctx)
            self._walk(fields, ctx, direction, 0)
        if message.path and "?" in message.path:
            query = _form(message.path.split("?", 1)[1])
            self._named_key(query, "named_in_url", ctx)
            self._walk(query, ctx, direction, 0)
        if message.is_request and ctx.transport == "cleartext":
            for header, value in message.headers.items():
                name = normalize(header)
                if name in CREDENTIAL_FIELDS and header.lower().startswith("x-"):
                    continue  # _walk below reports it
                if len(value) >= 8 and not is_placeholder(value) and CREDENTIAL_HEADER.search(name) \
                        and not HARMLESS_HEADER.search(name) \
                        and not (name.endswith("token") and PARAMETER_LIST.search(value)):
                    self.result.field_credentials.append(FieldCredential(
                        ctx, name, self.fp.fingerprint("source", value.encode()),
                        "attack" if is_attack(value) else ""))
        headers = {k: v for k, v in message.headers.items() if k.startswith("x-")}
        if headers:
            self._walk(headers, ctx, direction, 0)

    def _named_key(self, fields: dict[str, str], kind: str, ctx: Context) -> None:
        """`key=` may be an access code, a public key, a payload or a secret: the name does not tell."""
        named = next((k for k in fields if normalize(k) == "key"), None)
        raw = decode_bytes(fields.pop(named)) if named else None
        if raw and len(raw) >= 16:
            self.result.key_material.append(KeyMaterial(
                ctx, "key", kind, len(raw), self.fp.fingerprint("key", raw)))

    def _walk(self, node: Any, ctx: Context, direction: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        if isinstance(node, list):
            for item in node[:1000]:
                self._walk(item, ctx, direction, depth + 1)
            return
        if not isinstance(node, dict):
            return
        lowered = {normalize(k): v for k, v in list(node.items())[:200]}
        key_ref_raw = next((lowered[k] for k in KEY_ID_FIELDS if isinstance(lowered.get(k), str)),
                           None)
        key_ref = (
            self.fp.fingerprint("key_id", key_ref_raw.encode())
            if key_ref_raw
            else f"endpoint:{ctx.server}{ctx.path}{ctx.path_id}"
        )
        algorithm = next(
            (str(lowered[k])[:40] for k in ALG_FIELDS if isinstance(lowered.get(k), str)), ""
        )
        nonce = next((decode_bytes(lowered[k]) for k in NONCE_FIELDS if k in lowered), None)
        ciphertext = next(
            (decode_bytes(lowered[k]) for k in CIPHERTEXT_FIELDS if k in lowered), None
        )
        if ciphertext:
            ct_fp = self.fp.fingerprint("ciphertext", ciphertext)
            if nonce:
                self.result.aead.append(
                    AeadMessage(
                        ctx, key_ref, algorithm, self.fp.fingerprint("nonce", nonce), len(nonce),
                        ct_fp, _time_hint(nonce, ctx.ts),
                    )
                )
            else:
                self.result.ciphertexts.append(
                    CiphertextBlob(
                        ctx, key_ref, algorithm, ct_fp, len(ciphertext),
                        _repeated_blocks(ciphertext),
                    )
                )
        self._key_material(lowered, ctx)
        self._key_exchange(lowered, ctx)
        if ctx.transport == "cleartext":
            names = CREDENTIAL_FIELDS & lowered.keys()
            if "roleid" in lowered:  # Vault AppRole login; alone, AWS SecretId is only a name
                names |= {"secretid"} & lowered.keys()
            attack = bool(names) and is_attack(*(
                v[:2000] for k, v in lowered.items() if isinstance(v, str) and LOGIN_PART.search(k)))
            for name in names:
                value = lowered[name]
                if isinstance(value, str) and len(value) >= 4 and not (
                        name not in PASSWORDS and is_placeholder(value)):
                    self.result.field_credentials.append(FieldCredential(
                        ctx, name, self.fp.fingerprint("source", value.encode()),
                        "attack" if attack else ""))
        if key_ref_raw:
            expiry = next((_parse_time(lowered[k]) for k in EXPIRY_FIELDS if k in lowered), None)
            if expiry is not None:
                self.result.expiries.append(KeyExpiry(ctx, key_ref, expiry))
        for value in lowered.values():
            if isinstance(value, (dict, list)):
                self._walk(value, ctx, direction, depth + 1)

    def _key_material(self, node: dict[str, Any], ctx: Context) -> None:
        if node.get("kty") and isinstance(node.get("d"), str):
            raw = decode_bytes(node["d"])
            if raw:
                self.result.key_material.append(
                    KeyMaterial(ctx, "jwk.d", "jwk_private", len(raw),
                                self.fp.fingerprint("key", raw))
                )
        if node.get("kty") == "oct" and isinstance(node.get("k"), str):
            raw = decode_bytes(node["k"])
            if raw:
                self.result.key_material.append(
                    KeyMaterial(ctx, "jwk.k", "symmetric", len(raw),
                                self.fp.fingerprint("key", raw))
                )
        for name in KEY_FIELDS & node.keys():
            raw = decode_bytes(node[name])
            if raw and len(raw) >= 16:
                self.result.key_material.append(
                    KeyMaterial(ctx, name, "symmetric", len(raw), self.fp.fingerprint("key", raw))
                )

    def _key_exchange(self, node: dict[str, Any], ctx: Context) -> None:
        group = str(node.get("group") or node.get("curve") or node.get("kx") or "")[:40]
        prime = next((_decode_int(node[k]) for k in PRIME_FIELDS if k in node), None)
        # `p` also names page numbers and advertising slots: a modulus is long and really prime
        prime_bits = prime.bit_length() if prime and _is_modulus(prime) else None
        found = False
        for name in PUBLIC_KEY_FIELDS & node.keys():
            raw = decode_bytes(node[name]) if not isinstance(node[name], int) else None
            if raw is None and isinstance(node[name], (int, str)):
                as_int = _decode_int(node[name])
                raw = as_int.to_bytes((as_int.bit_length() + 7) // 8 or 1, "big") if as_int else None
            if raw and len(raw) >= 16:
                found = True
                role = "server" if name.startswith("server") else (
                    "client" if name.startswith("client") else "peer"
                )
                self.result.key_exchange.append(
                    KeyExchangeValue(ctx, role, group, self.fp.fingerprint("public_key", raw),
                                     prime_bits)
                )
        if prime_bits and not found:
            self.result.key_exchange.append(KeyExchangeValue(ctx, "params", group, None, prime_bits))


def _is_modulus(number: int) -> bool:
    """A prime of a size that a Diffie-Hellman group could have (Miller-Rabin, fixed bases)."""
    if not 64 <= number.bit_length() <= 16384 or number % 2 == 0:
        return False
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for base in (2, 3, 5, 7, 11, 13):
        x = pow(base, odd, number)
        if x in (1, number - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % number
            if x == number - 1:
                break
        else:
            return False
    return True


def _looks_like_form(body: bytes) -> bool:
    return bool(re.fullmatch(rb"[A-Za-z0-9_.\-]+=[^&\s]*(?:&[A-Za-z0-9_.\-]+=[^&\s]*)*",
                             body.strip()[:65536]))


def _form(text: str) -> dict[str, str]:
    from urllib.parse import parse_qsl

    return dict(parse_qsl(text[:65536], keep_blank_values=False)[:200])


WRONG_PASSWORD = re.compile(
    rb"(?i)(?:invalid|incorrect|wrong|bad)[ _-]?(?:user ?name|password|credential|login)|"
    rb"password[^.<\"]{0,30} (?:incorrect|invalid|wrong)|(?:login|authentication)[ _-]?failed|"
    rb"(?:mot de passe|contrase(?:\xc3\xb1|n)a|wachtwoord|passwort|senha|password)[^.<\"]{0,30} "
    rb"(?:invalide|incorrecte?|inv(?:\xc3\xa1|a)lida|incorrecta|ongeldig|onjuist|falsch|errata)|"
    rb"falsches passwort|sai m(?:\xe1\xba\xad|a)t kh(?:\xe1\xba\xa9|a)u")
JSON_REFUSAL = re.compile(
    rb'(?i)"(?:error|errors)"\s*:\s*(?:"[^"]|true|\[\s*["{])|"success"\s*:\s*false|'
    rb'"(?:code|status|status_?code|err_?code)"\s*:\s*"?[45]\d\d\b')
# The answer describes the visitor: nobody is logged in.
NOBODY = re.compile(rb'(?i)"(?:is_?)?(?:logged_?in|authenticated)"\s*:\s*false')
# The program behind the page failed before it could check a password.
BROKEN = re.compile(rb"(?i)(?:unable to|could not|can(?:no|')t|failed to) connect to\b[^<\r\n]{0,60}"
                    rb"(?:database|server|mysql|localhost)|mysqli?_(?:connect|query)\(|SQLSTATE\[|"
                    rb"error in your SQL syntax")
PASSWORD_INPUT = re.compile(rb"(?i)<input[^>]{0,300}type\s*=\s*[\"']?password")
FORM_PAGE = 200_000
# A good login goes on to a page of the account, not back to the form or to an error page.
SENT_BACK = re.compile(r"(?i)(?:^|[/_-])(?:(?:log|sign)[_-]?(?:in|on)|error|denied|fail(?:ed|ure)?|"
                       r"invalid|unauthori[sz]ed)(?:\.\w{2,5})?/?$")
SENT_BACK_QUERY = re.compile(r"(?i)(?:^|[&_-])(?:error|err|fail(?:ed|ure)?|invalid|denied)(?:=|&|$)")


COOKIE_PAIR = re.compile(r"([^=;\s]+)=\"?([^;\"\s]+)")
SESSION_VALUE = 16
# Set by these products only after a good login: WordPress, ASP.NET, Laravel, Spring, Keycloak.
LOGIN_COOKIE = re.compile(
    r"(?i)wordpress_(?:logged_in|sec)_|\.aspxauth$|\.aspnet\.applicationcookie$|"
    r"\.aspnetcore\.(?:identity\.application|cookies)$|remember_(?:web_|me$|token$|user_token$)|"
    r"remember-me$|rememberme$|keycloak_identity$")
# Every visitor gets one of these, logged in or not.
SESSION_COOKIE = re.compile(
    r"(?i)phpsessid|jsessionid|asp\.net_sessionid|aspsessionid\w+|connect\.sid|laravel_session|"
    r"ci_session|_?session_?(?:id)?|sid|cgisessid|cfid|\w+_session(?:_id)?")
# These names stand for a login by themselves. Any other token beside a cookie guards a form.
LOGIN_TOKEN = re.compile(r"(?:access|refresh|auth|id|api|bearer|user|login|private|security)token$")


def _cookie_taken(response: HttpMessage) -> bool:
    """A server that does not know the cookie sends the visitor to log in, or deletes it."""
    if (response.status or 500) >= 400 or PASSWORD_INPUT.search(response.body[:FORM_PAGE]):
        return False
    target = response.headers.get("location", "").split("?", 1)[0]
    deleted = re.search(r"(?i)=(?:deleteme|deleted)?;", response.headers.get("set-cookie", ""))
    return not deleted and not re.search(r"(?i)(?:log|sign)[_-]?in", target)


def _token_doubt(name: str, signed: bool, request: HttpMessage) -> str:
    if not name.endswith("token"):
        return ""
    if signed:
        return "signed"
    return "page" if "cookie" in request.headers and not LOGIN_TOKEN.search(name) else ""


def _password_unused(name: str, request: HttpMessage, response: HttpMessage | None) -> str:
    """A login that ends in 400, 404, 405 or 422 opened nothing. A token was taken all the same."""
    used = response is None or not 400 <= (response.status or 0) < 500
    password = name in PASSWORDS and request.method == "POST"
    return "refused" if password and not used else ""


def _login_doubt(request: HttpMessage, response: HttpMessage) -> str:
    """"refused" when the server says so, "form" when it only shows a password form again,
    "error" when the program behind the page failed."""
    if _login_refused(request, response):
        return "refused"
    if BROKEN.search(response.body[:FORM_PAGE]):
        return "error"
    path, _, query = response.headers.get("location", "").partition("?")
    if request.method == "POST" and response.status in (301, 302, 303, 307, 308) and (
            SENT_BACK.search(path.split("#", 1)[0]) or SENT_BACK_QUERY.search(query)):
        return "back"
    form = response.status == 200 and PASSWORD_INPUT.search(response.body[:FORM_PAGE])
    return "form" if request.method == "POST" and form else ""


def _login_refused(request: HttpMessage, response: HttpMessage) -> bool:
    body = response.body[:FORM_PAGE]
    if response.status in (401, 403):
        return True
    if len(body) <= 400 and (WRONG_PASSWORD.search(body) or (
            body.lstrip()[:1] == b"{" and JSON_REFUSAL.search(body))):
        return True
    if body.lstrip()[:1] == b"{" and NOBODY.search(body):
        return True
    if WRONG_PASSWORD.search(body) and PASSWORD_INPUT.search(body):
        return True  # the login form again, with the reason
    # WordPress answers a good login with a redirect and shows the form again after a bad one
    path = (request.path or "").split("?", 1)[0]
    return (request.method == "POST" and path.endswith("/wp-login.php")
            and response.status == 200)


def _json(body: bytes) -> Any:
    stripped = body.strip()
    if not stripped[:1] in (b"{", b"[") or len(stripped) > 2 * 1024 * 1024:
        return None
    try:
        return json.loads(stripped.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
