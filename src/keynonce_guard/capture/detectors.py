"""Deterministic detectors over secret-free capture observations.

Every finding states its evidence scope: it was observed in the supplied captures only.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from ..evidence import Fingerprinter
from ..models import Finding, FindingStatus, Location
from ..rules import RULES
from .dtls import DTLS_NAMES
from .keyexchange import WeakExchange
from .observations import Context, ObservationSet
from .reader import EARLIEST_CLOCK
from .ssh import STRICT_KEX_CLIENT, STRICT_KEX_SERVER, SshSession, weak_reasons
from .tls import EXT_RENEGOTIATION_INFO, VERSION_NAMES, suite_info
from .tls_session import TlsSession, public_digest

SCOPE = "observed_in_supplied_capture_only"
MAX_OCCURRENCES = 12
GCM_LIKE = ("GCM", "CHACHA", "POLY1305", "CCM")


@dataclass
class _Group:
    rule_id: str
    status: FindingStatus
    reason_codes: set[str] = field(default_factory=set)
    occurrences: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    total: int = 0
    files: set[str] = field(default_factory=set)  # of all occurrences, also those not listed

    def add(self, file: str, frame: int, flow: str, **extra: Any) -> None:
        self.total += 1
        self.files.add(file)
        if len(self.occurrences) < MAX_OCCURRENCES:
            self.occurrences.append({"file": file, "frame": frame, "flow": flow, **extra})


class FindingBuilder:
    def __init__(self) -> None:
        self.groups: dict[tuple[str, str], _Group] = {}

    def group(self, rule_id: str, key: str, status: FindingStatus | None = None) -> _Group:
        ident = (rule_id, key)
        if ident not in self.groups:
            self.groups[ident] = _Group(rule_id, status or RULES[rule_id].default_status)
        return self.groups[ident]

    def add_ctx(self, rule_id: str, key: str, ctx: Context, reason: str,
                status: FindingStatus | None = None, **extra: Any) -> _Group:
        group = self.group(rule_id, key, status)
        group.reason_codes.add(reason)
        group.details.setdefault("transport", set()).add(ctx.transport)
        group.details.setdefault("endpoints", set()).add(f"{ctx.server}{ctx.path}"[:200])
        group.add(ctx.file, ctx.frame, ctx.flow, **extra)
        return group

    def findings(self, scan_id: str) -> list[Finding]:
        results: list[Finding] = []
        for (rule_id, _), group in sorted(self.groups.items()):
            rule = RULES[rule_id]
            first = group.occurrences[0]
            files = sorted(group.files)
            details = {
                k: sorted(v) if isinstance(v, set) else v for k, v in group.details.items()
            }
            results.append(
                Finding(
                    scan_id=scan_id,
                    rule_id=rule_id,
                    category=rule.category,
                    cwe_id=rule.cwe_id,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    status=group.status,
                    location=Location(path=first["file"], line=max(1, first["frame"]), column=0),
                    evidence={
                        "reason_codes": sorted(group.reason_codes),
                        "evidence_scope": SCOPE,
                        "occurrence_count": group.total,
                        "files": files,
                        "cross_file": len(files) > 1,
                        "occurrences": group.occurrences,
                        **details,
                    },
                    recommendation=rule.recommendation,
                )
            )
        return results


def detect_application(obs: ObservationSet, builder: FindingBuilder) -> None:
    _nonce_rules(obs, builder)
    _deterministic(obs, builder)
    for item in obs.key_material:
        status = (
            FindingStatus.DYNAMIC_CONFIRMED
            if item.ctx.transport == "cleartext" or item.kind not in (
                "symmetric", "named_in_url", "named_in_form")
            else FindingStatus.NEEDS_REVIEW
        )
        reason = {
            "pem_private": "PRIVATE_KEY_PEM_ON_WIRE",
            "pem_unreadable": "PRIVATE_KEY_PEM_THAT_DOES_NOT_DECODE",
            "jwk_private": "JWK_PRIVATE_COMPONENT_ON_WIRE",
        }.get(item.kind, "RAW_SYMMETRIC_KEY_ON_WIRE")
        if item.kind == "named_in_url":
            reason = "VALUE_NAMED_KEY_IN_URL"
        elif item.kind == "named_in_form":
            reason, status = "VALUE_NAMED_KEY_IN_FORM", FindingStatus.NEEDS_REVIEW
        elif item.kind == "pem_unreadable":
            status = FindingStatus.NEEDS_REVIEW
        elif item.ctx.transport == "cleartext":
            reason += "_CLEARTEXT"
        builder.add_ctx(
            "KN009", f"{item.ctx.server}:{item.kind}:{item.ctx.transport}",
            item.ctx, reason, status, field=item.field_name, key_length=item.length,
            key_fingerprint=item.value_fp,
        )
    _key_exchange(obs, builder)
    _decrypt_oracle(obs, builder)
    _expired_keys(obs, builder)
    _credentials(obs, builder)
    _urls(obs, builder)
    _tokens(obs, builder)


FIELD_DOUBTS = {"attack": "ATTACK_STRING_SENT_AS_LOGIN", "back": "LOGIN_SENT_BACK_BY_SERVER",
                "refused": "PASSWORD_REFUSED_BY_SERVER", "form": "PASSWORD_FORM_SHOWN_AGAIN",
                "error": "LOGIN_ANSWERED_WITH_AN_ERROR",
                "signed": "TOKEN_OF_A_SIGNED_REQUEST", "page": "TOKEN_BESIDE_A_COOKIE"}


def _credentials(obs: ObservationSet, builder: FindingBuilder) -> None:
    for cred in obs.credentials:
        # Digest shows a hash, not the password: it can be guessed offline (RFC 7616, 5.12).
        digest = cred.kind == "HTTP_DIGEST_AUTH_CLEARTEXT"
        kind = ("HTTP_DIGEST_HASH_OPEN_TO_GUESSING" if digest else
                "ATTACK_STRING_SENT_AS_LOGIN" if cred.attack else
                "PASSWORD_REFUSED_BY_SERVER" if cred.refused else
                "PASSWORD_WITHOUT_ITS_ACCOUNT" if cred.nameless else cred.kind)
        doubted = cred.attack or cred.refused or cred.nameless
        open_question = digest or doubted or kind.endswith("_WITHOUT_ANSWER")
        part = (":digest" if digest else ":attack" if cred.attack else
                ":refused" if cred.refused else ":nameless" if cred.nameless else
                ":prompt" if open_question else "")
        builder.add_ctx("KN018", f"{cred.ctx.server}:{cred.protocol}{part}", cred.ctx, kind,
                        FindingStatus.NEEDS_REVIEW if open_question else None,
                        protocol=cred.protocol, credential_fingerprint=cred.value_fp,
                        **({} if cred.answered else {"login_answer": "none"}))
    for item in obs.field_credentials:
        # web pages carry the API keys of maps, weather and social widgets for all to read
        api_key = item.field_name == "apikey"
        part, kind = (("api-key", "API_KEY_FIELD_IN_CLEARTEXT_MESSAGE") if api_key else
                      (item.doubt, FIELD_DOUBTS[item.doubt]) if item.doubt else
                      ("", "CREDENTIAL_FIELD_IN_CLEARTEXT_MESSAGE"))
        builder.add_ctx("KN018", f"{item.ctx.server}:field{part and ':' + part}", item.ctx, kind,
                        FindingStatus.NEEDS_REVIEW if part else None, field=item.field_name,
                        credential_fingerprint=item.value_fp,
                        **({} if item.answered else {"login_answer": "none"}))
    for item in obs.session_cookies:
        part, kind = (("login", "LOGIN_COOKIE_IN_CLEARTEXT") if item.logged_in else
                      ("session", "SESSION_COOKIE_IN_CLEARTEXT"))
        builder.add_ctx("KN018", f"{item.ctx.server}:cookie:{part}", item.ctx, kind,
                        None if item.logged_in else FindingStatus.NEEDS_REVIEW, field=item.name,
                        credential_fingerprint=item.value_fp)
    for item in obs.stored_secrets:
        builder.add_ctx("KN018", f"{item.ctx.server}:stored:{item.store}", item.ctx,
                        "STORED_SECRET_SENT_IN_CLEARTEXT" if item.side == "request"
                        else "STORED_SECRET_RETURNED_IN_CLEARTEXT", store=item.store,
                        field=item.name, value_fingerprint=item.value_fp)


URL_REASONS = {
    "key_proven": ("KEY_IN_URL_OPENS_CAPTURED_DATA", FindingStatus.DYNAMIC_CONFIRMED),
    "named_field": ("SECRET_FIELD_IN_URL_QUERY", FindingStatus.DYNAMIC_CONFIRMED),
    "api_key": ("API_KEY_IN_URL_QUERY", FindingStatus.NEEDS_REVIEW),
    "key_shaped": ("KEY_SIZED_VALUE_IN_URL", FindingStatus.NEEDS_REVIEW),
}


def _urls(obs: ObservationSet, builder: FindingBuilder) -> None:
    for item in obs.url_secrets:
        reason, status = URL_REASONS["api_key" if item.kind == "named_field"
                                     and item.field_name == "apikey" else item.kind]
        builder.add_ctx("KN037", f"{item.ctx.server}:{item.kind}", item.ctx, reason, status,
                        field=item.field_name, value_fingerprint=item.value_fp,
                        transport=item.ctx.transport)


WEAK_JWT_ALGS = {"none": "JWT_ALG_NONE_UNSIGNED"}


def _tokens(obs: ObservationSet, builder: FindingBuilder) -> None:
    for token in obs.tokens:
        reason = WEAK_JWT_ALGS.get(token.algorithm.lower())
        if reason:
            builder.add_ctx("KN017", f"{token.ctx.server}:{token.algorithm.lower()}", token.ctx,
                            reason, algorithm=token.algorithm, token_fingerprint=token.value_fp)
        if token.ctx.transport == "cleartext":
            builder.add_ctx("KN018", f"{token.ctx.server}:bearer-token{':refused' * token.refused}",
                            token.ctx, "TOKEN_REFUSED_BY_SERVER" if token.refused
                            else "JWT_BEARER_TOKEN_IN_CLEARTEXT" if token.names_somebody
                            else "JWT_WITHOUT_IDENTITY_IN_CLEARTEXT",
                            FindingStatus.NEEDS_REVIEW if token.refused else None,
                            algorithm=token.algorithm, token_fingerprint=token.value_fp,
                            **({} if token.answered else {"login_answer": "none"}))


def _nonce_rules(obs: ObservationSet, builder: FindingBuilder) -> None:
    by_key: dict[str, list] = defaultdict(list)
    for message in obs.aead:
        by_key[message.key_ref].append(message)
    for key_ref, messages in by_key.items():
        # Identical (nonce, ciphertext) pairs are the same message re-sent (e.g. decrypt request).
        unique = {}
        for message in messages:
            unique.setdefault((message.nonce_fp, message.ciphertext_fp), message)
        distinct = list(unique.values())
        nonces = defaultdict(list)
        for message in distinct:
            nonces[message.nonce_fp].append(message)
        if len(distinct) >= 2 and len(nonces) == 1:
            for message in distinct:
                builder.add_ctx(
                    "KN003", key_ref, message.ctx, "SINGLE_NONCE_FOR_ALL_MESSAGES",
                    FindingStatus.DYNAMIC_CONFIRMED, algorithm=message.algorithm,
                    nonce_fingerprint=message.nonce_fp,
                )
            builder.group("KN003", key_ref).details["key_ref"] = key_ref
        else:
            for nonce_fp, group in nonces.items():
                if len(group) < 2:
                    continue
                for message in group:
                    builder.add_ctx(
                        "KN004", key_ref, message.ctx, "KEY_NONCE_PAIR_REPEATED_ON_WIRE",
                        FindingStatus.DYNAMIC_CONFIRMED, algorithm=message.algorithm,
                        nonce_fingerprint=nonce_fp,
                    )
                builder.group("KN004", key_ref).details["key_ref"] = key_ref
        hinted = [m for m in distinct if m.time_hint]
        if len(hinted) >= 2:
            for message in hinted:
                builder.add_ctx(
                    "KN002", key_ref, message.ctx, f"NONCE_PREFIX_MATCHES_CAPTURE_TIME_"
                    f"{message.time_hint.upper()}", FindingStatus.STATIC_SUSPICION,
                )
        for message in distinct:
            alg = message.algorithm.upper()
            expected = 12 if any(tag in alg for tag in GCM_LIKE) else (
                16 if "CBC" in alg else None
            )
            if "XCHACHA" in alg:
                expected = 24
            if expected and message.nonce_len != expected:
                builder.add_ctx(
                    "KN008", f"{key_ref}:{alg}", message.ctx, "NONCE_LENGTH_PROFILE_MISMATCH",
                    FindingStatus.DYNAMIC_CONFIRMED, algorithm=message.algorithm,
                    nonce_length=message.nonce_len, expected_length=expected,
                )


def _deterministic(obs: ObservationSet, builder: FindingBuilder) -> None:
    seen: dict[tuple[str, str], list] = defaultdict(list)
    for blob in obs.ciphertexts:
        if blob.repeated_blocks > 0:
            builder.add_ctx(
                "KN013", blob.key_ref, blob.ctx, "REPEATED_CIPHERTEXT_BLOCKS",
                algorithm=blob.algorithm, repeated_blocks=blob.repeated_blocks,
                ciphertext_length=blob.length,
            )
        seen[(blob.key_ref, blob.ciphertext_fp)].append(blob)
    for (key_ref, _), blobs in seen.items():
        # Same plaintext encrypted twice to the same ciphertext (no nonce/IV on the wire).
        # Decrypt requests legitimately echo stored ciphertext, so they are excluded.
        senders = [b for b in blobs if "decrypt" not in b.ctx.path.lower()]
        messages = {(b.ctx.file, b.ctx.flow, b.ctx.frame) for b in senders}
        if len(messages) >= 2 and len({b.ctx.path for b in senders}) == 1:
            for blob in senders:
                builder.add_ctx(
                    "KN013", key_ref, blob.ctx, "IDENTICAL_CIPHERTEXT_ACROSS_MESSAGES",
                    algorithm=blob.algorithm,
                )


def _key_exchange(obs: ObservationSet, builder: FindingBuilder) -> None:
    by_public: dict[str, list] = defaultdict(list)
    for item in obs.key_exchange:
        if item.prime_bits is not None and item.prime_bits < 2048:
            builder.add_ctx(
                "KN012", f"dh-params:{item.ctx.server}", item.ctx, "DH_PRIME_BELOW_2048",
                prime_bits=item.prime_bits, group=item.group,
            )
        if item.public_fp:
            by_public[f"{item.role}:{item.public_fp}"].append(item)
    for key, items in by_public.items():
        sessions = {(i.ctx.file, i.ctx.flow, i.ctx.frame) for i in items}
        if len(sessions) >= 2:
            for item in items:
                builder.add_ctx(
                    "KN012", f"reuse:{key}", item.ctx, "EPHEMERAL_PUBLIC_KEY_REUSED",
                    role=item.role, group=item.group, public_key_fingerprint=item.public_fp,
                )


def _decrypt_oracle(obs: ObservationSet, builder: FindingBuilder) -> None:
    by_endpoint: dict[str, list] = defaultdict(list)
    for failure in obs.decrypt_failures:
        by_endpoint[f"{failure.ctx.server}{failure.ctx.path}"].append(failure)
    for endpoint, failures in by_endpoint.items():
        labels = {f.label for f in failures}
        statuses = {f.status for f in failures}
        padding = any("pad" in label for label in labels)
        if (padding and len(labels) >= 2) or len(statuses) >= 2:
            for failure in failures:
                builder.add_ctx(
                    "KN014", endpoint, failure.ctx, "DISTINGUISHABLE_DECRYPTION_ERRORS",
                    http_status=failure.status, error_label=failure.label,
                )
            group = builder.group("KN014", endpoint)
            group.details["distinct_error_labels"] = sorted(labels)
            group.details["distinct_status_codes"] = sorted(statuses)


def _expired_keys(obs: ObservationSet, builder: FindingBuilder) -> None:
    expiry = {}
    for item in obs.expiries:
        expiry[item.key_ref] = min(expiry.get(item.key_ref, item.expires_at), item.expires_at)
    for message in obs.aead:
        limit = expiry.get(message.key_ref)
        if limit is not None and message.ctx.ts > limit:
            builder.add_ctx(
                "KN006", message.key_ref, message.ctx, "KEY_USED_AFTER_DECLARED_EXPIRY",
                expired_at=datetime.fromtimestamp(limit, UTC).isoformat(),
            )


def detect_tls(sessions: list[TlsSession], fp: Fingerprinter, builder: FindingBuilder,
               judge_clients: bool = True) -> None:
    server_keys: dict[str, list[TlsSession]] = defaultdict(list)
    randoms: dict[str, list[TlsSession]] = defaultdict(list)
    for session in sessions:
        conn = session.connection
        hello_c, hello_s = session.client_hello, session.server_hello
        if session.sslv2_server:
            group = builder.group("KN010", f"{conn.server[0]}:{conn.server[1]}:version")
            group.reason_codes.add("SSLV2_VERSION_BELOW_1_2")
            group.details.setdefault("server", f"{conn.server[0]}:{conn.server[1]}")
            group.add(conn.file, session.server_hello_frame, conn.flow, protocol="SSLv2")
            continue
        if hello_s is None:
            # No answer in the capture, but the client itself says that it cannot do better.
            if judge_clients and hello_c is not None and hello_c.max_version < 0x0303:
                name = VERSION_NAMES.get(hello_c.max_version, "unknown")
                group = builder.group("KN010", f"{conn.client[0]}:client-version",
                                      FindingStatus.NEEDS_REVIEW)
                group.reason_codes.add("CLIENT_SUPPORTS_ONLY_VERSIONS_BELOW_1_2")
                group.details.setdefault("endpoints", set()).add(
                    f"{conn.server[0]}:{conn.server[1]}")
                group.add(conn.file, session.client_hello_frame, conn.flow,
                          protocol=session.protocol, client_max_version=name)
            continue
        server = f"{conn.server[0]}:{conn.server[1]}"
        frame = session.server_hello_frame
        version = hello_s.version
        suite = suite_info(hello_s.suite)
        # RFC 5246, 7.4.1.3: the client drops a handshake whose suite it did not offer
        agreed = hello_c is None or not hello_c.suites or hello_s.suite in hello_c.suites
        version_name = VERSION_NAMES.get(version, f"0x{version:04X}")
        if session.protocol == "DTLS":
            version_name = DTLS_NAMES.get(session.dtls_version or 0,
                                          f"DTLS-0x{session.dtls_version or 0:04X}")
        tls_details = {
            "protocol": session.protocol,
            "version": version_name,
            "cipher_suite": suite.name,
        }

        def add(
            rule_id: str,
            key: str,
            reason: str,
            frame_no: int = frame,
            *,
            _server: str = server,
            _conn: Any = conn,
            _details: dict[str, str] = tls_details,
            _unfinished: bool = session.unfinished,
            status: FindingStatus | None = None,
            **extra: Any,
        ) -> None:
            if _unfinished and key in ("anon", "export", "cipher", "dh"):
                # scanners ask for a weak suite and hang up: kept apart from real sessions
                key, extra = f"{key}:unfinished", {**extra, "handshake": "not_finished"}
            group = builder.group(rule_id, f"{_server}:{key}", status)
            group.reason_codes.add(reason)
            group.details.setdefault("server", _server)
            group.add(_conn.file, frame_no, _conn.flow, **_details, **extra)

        if version < 0x0303:
            add("KN010", "version", f"{session.protocol}_VERSION_BELOW_1_2")
        if agreed and suite.kx == "ANON":
            add("KN010", "anon", "ANONYMOUS_KEY_EXCHANGE_NO_SERVER_AUTHENTICATION")
        if agreed and suite.export:
            add("KN010", "export", "EXPORT_GRADE_CIPHER_SUITE")
        if agreed and suite.cipher in ("NULL", "RC4", "RC2", "3DES", "DES", "IDEA"):
            add("KN010", "cipher", f"WEAK_CIPHER_{suite.cipher.replace('-', '_')}")
        if agreed and suite.kx == "RSA":
            add("KN010", "pfs", "NO_FORWARD_SECRECY_RSA_KEY_TRANSPORT")
        if agreed and suite.kx in ("DH", "ECDH"):  # RFC 9325 4.1: the key of the certificate, every time
            add("KN010", "pfs", "NO_FORWARD_SECRECY_STATIC_DH")
        if hello_c is not None and hello_c.max_version >= 0x0303 and version < 0x0303:
            add(
                "KN011", "downgrade", "SERVER_SELECTED_LOWER_VERSION",
                client_max_version=VERSION_NAMES.get(hello_c.max_version, "unknown"),
            )
        if (
            hello_c is not None and version < 0x0304 and version >= 0x0301
            and hello_c.offers_secure_renegotiation
            and EXT_RENEGOTIATION_INFO not in hello_s.extensions
        ):
            add("KN010", "renegotiation", "SERVER_LACKS_SECURE_RENEGOTIATION_RFC5746")
        for direction, nonce_frame in session.explicit_nonce_repeats:
            add("KN004", "tls-gcm-explicit-nonce", "TLS_GCM_EXPLICIT_NONCE_REPEATED",
                nonce_frame, direction=direction)
        ske = session.server_key_exchange
        if ske and ske.prime_bits is not None and ske.prime_bits < 2048:
            add("KN012", "dh", "TLS_DHE_PRIME_BELOW_2048", session.ske_frame or frame,
                prime_bits=ske.prime_bits)
        public = hello_s.key_share_public or (ske.public if ske else None)
        if public:
            server_keys[f"{server}:{fp.fingerprint('public_key', public)}"].append(session)
        randoms[fp.fingerprint("random", hello_s.random)].append(session)
        _point_checks(session, add)
        _certificate_checks(session, server, add)

    for key, items in server_keys.items():
        if len(items) >= 2:
            for session in items:
                group = builder.group("KN012", f"tls-reuse:{key}")
                group.reason_codes.add("TLS_SERVER_EPHEMERAL_KEY_REUSED")
                group.details["public_key_fingerprint"] = key.rsplit(":", 1)[-1]
                group.add(session.connection.file, session.server_hello_frame,
                          session.connection.flow)
    for key, items in randoms.items():
        if len(items) >= 2:
            for session in items:
                group = builder.group("KN012", f"random:{key}")
                group.reason_codes.add("TLS_SERVER_RANDOM_REPEATED")
                group.add(session.connection.file, session.server_hello_frame,
                          session.connection.flow)


CLASSICAL_GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519",
                    0x001E: "x448", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096"}

# Short Weierstrass curves need the peer to check that a point satisfies the curve equation. A point
# off the curve lies on another curve whose order can be smooth, which leaks the static private key
# one small factor at a time (Biehl-Meyer-Mueller). X25519/X448 accept any string by design, and the
# hybrid ML-KEM groups carry their own encoding, so neither is checked here.
WEIERSTRASS = {0x0017: ec.SECP256R1, 0x0018: ec.SECP384R1, 0x0019: ec.SECP521R1,
               0x0015: ec.SECP192R1, 0x0016: ec.SECP224R1}


def _off_curve(group: int, point: bytes) -> bool:
    """True when `point` is an uncompressed point of the right length that is NOT on the curve."""
    curve = WEIERSTRASS.get(group)
    if curve is None or not point or point[0] != 4:
        return False  # another group, a compressed point, or the identity: no claim
    size = (curve().key_size + 7) // 8
    if len(point) != 1 + 2 * size:
        return False  # truncated or padded: the parser, not the peer, may be at fault
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(curve(), point)
    except ValueError:
        return True
    return False


def _point_checks(session: TlsSession, add) -> None:
    """An EC point that is not on its named curve, and who accepted it."""
    seen: list[tuple[str, int, bytes, int | None]] = []
    hello_c, hello_s = session.client_hello, session.server_hello
    if hello_s is not None and hello_s.key_share_group is not None and hello_s.key_share_public:
        seen.append(("server", hello_s.key_share_group, hello_s.key_share_public,
                     session.server_hello_frame))
    if hello_c is not None:
        seen += [("client", group, point, session.client_hello_frame)
                 for group, point in hello_c.key_shares]
    ske = session.server_key_exchange
    if ske is not None and ske.kind == "ECDHE" and ske.group.startswith("0x"):
        seen.append(("server", int(ske.group, 16), ske.public, session.ske_frame))
    if session.client_public is not None and ske is not None and ske.kind == "ECDHE" \
            and ske.group.startswith("0x"):
        seen.append(("client", int(ske.group, 16), session.client_public,
                     session.client_public_frame))
    for who, group, point, frame_no in seen:
        if not _off_curve(group, point):
            continue
        peer = "server" if who == "client" else "client"
        # The handshake finishing means the peer derived a shared secret from the bad point.
        reason = "EC_POINT_NOT_ON_CURVE_ACCEPTED" if not session.unfinished \
            else "EC_POINT_NOT_ON_CURVE_REJECTED"
        add("KN012", f"point:{who}:{group:04x}", reason, frame_no or 0,
            status=FindingStatus.NEEDS_REVIEW, sent_by=who, checked_by=peer,
            group=f"0x{group:04X}")


def _certificate_checks(session: TlsSession, server: str, add) -> None:
    if not session.certificates:
        return
    try:
        cert = x509.load_der_x509_certificate(session.certificates[0])
        _quantum_check(cert, session, add)
        public_key = cert.public_key()
        not_before = cert.not_valid_before_utc.timestamp()
        not_after_dt = cert.not_valid_after_utc
    except (ValueError, UnsupportedAlgorithm, TypeError):
        return  # malformed / unsupported certificate: no claim either way
    try:
        hash_alg = cert.signature_hash_algorithm
    except (UnsupportedAlgorithm, ValueError):
        hash_alg = None
    frame = session.certificate_frame or session.server_hello_frame
    observed_at = session.connection.start_ts
    digest = public_digest(session.certificates[0])
    bits = None
    if isinstance(public_key, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
        bits = public_key.key_size
        if bits < 2048:
            add("KN015", f"cert:{digest}", "CERT_RSA_KEY_BELOW_2048", frame, key_bits=bits,
                certificate_digest=digest)
    elif isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.key_size < 224:
        add("KN015", f"cert:{digest}", "CERT_EC_KEY_TOO_SMALL", frame,
            key_bits=public_key.key_size, certificate_digest=digest)
    if hash_alg is not None and hash_alg.name in ("sha1", "md5"):
        add("KN015", f"cert:{digest}", f"CERT_SIGNED_WITH_{hash_alg.name.upper()}", frame,
            certificate_digest=digest)
    if observed_at < EARLIEST_CLOCK:
        pass  # the capture has no real clock (anonymised or a device without time)
    elif not_after_dt.timestamp() < observed_at:
        add("KN015", f"cert:{digest}", "CERT_EXPIRED_AT_CAPTURE_TIME", frame,
            not_after=not_after_dt.isoformat(), certificate_digest=digest)
    if EARLIEST_CLOCK < observed_at < not_before:
        add("KN015", f"cert:{digest}", "CERT_NOT_YET_VALID_AT_CAPTURE_TIME", frame,
            certificate_digest=digest)
    # OpenSSL error 26: a certificate whose EKU leaves out serverAuth (a client certificate) must not
    # end a server's chain. A finished handshake with it shows the client does not check purpose.
    try:
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except (x509.ExtensionNotFound, ValueError):
        usage = None
    if usage is not None and x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in usage \
            and x509.oid.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in usage:
        add("KN015", f"cert-purpose:{digest}", "SERVER_CERT_WITHOUT_SERVER_AUTH", frame,
            status=FindingStatus.NEEDS_REVIEW, certificate_digest=digest,
            handshake="finished" if not session.unfinished else "not_finished")
    sni = session.client_hello.sni if session.client_hello else None
    # An IP literal in SNI is invalid (RFC 6066) and tells us nothing about the intended name.
    if sni and not _is_ip(sni) and not _name_matches(cert, sni):
        add("KN015", f"cert-name:{digest}", "CERT_NAME_DOES_NOT_MATCH_SNI", frame,
            status=FindingStatus.NEEDS_REVIEW, certificate_digest=digest, sni=sni[:100])


# ML-DSA and SLH-DSA, pure and pre-hashed (NIST CSOR sigAlgs 17-46)
_PQ_SIGNATURE = re.compile(r"2\.16\.840\.1\.101\.3\.4\.3\.(?:1[7-9]|[23]\d|4[0-6])$")


def _quantum_check(cert: x509.Certificate, session: TlsSession, add) -> None:
    """A post-quantum certificate stops a future forger; only the key exchange protects what is
    recorded today. The two are chosen separately, so one does not show the other."""
    group = session.server_hello.key_share_group if session.server_hello else None
    if group in CLASSICAL_GROUPS and _PQ_SIGNATURE.match(cert.public_key_algorithm_oid.dotted_string):
        add("KN010", "quantum", "PQ_CERTIFICATE_WITH_CLASSICAL_KEY_EXCHANGE",
            session.server_hello_frame, status=FindingStatus.NEEDS_REVIEW,
            key_exchange_group=CLASSICAL_GROUPS[group])


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _name_matches(cert: x509.Certificate, host: str) -> bool:
    host = host.lower().rstrip(".")
    names: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = [n.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
        names += [str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress)]
    except (x509.ExtensionNotFound, ValueError):
        pass
    if not names:
        try:
            names = [str(a.value).lower()
                     for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
        except ValueError:
            return True  # unreadable subject: no claim
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return not names


def detect_exchanges(found: list[WeakExchange], builder: FindingBuilder,
                     rule_id: str = "KN038") -> None:
    for item in found:
        group = builder.group(rule_id, f"{item.server}:{item.reason}",
                              None if item.confirmed else FindingStatus.NEEDS_REVIEW)
        group.reason_codes.add(item.reason)
        group.details.setdefault("server", item.server)
        group.details.setdefault("protocol", item.protocol)
        group.add(item.file, item.frame, item.flow, **item.details)


def detect_ssh(sessions: list[SshSession], builder: FindingBuilder) -> None:
    for session in sessions:
        conn = session.connection
        server = f"{conn.server[0]}:{conn.server[1]}"
        banner = session.server_banner or ""

        def add(key: str, reason: str, frame: int, status: FindingStatus | None = None,
                *, _server: str = server, _conn: Any = conn, _banner: str = banner,
                **extra: Any) -> None:
            group = builder.group("KN016", f"{_server}:{key}", status)
            group.reason_codes.add(reason)
            group.details.setdefault("server", _server)
            group.details.setdefault("protocol", "SSH")
            group.add(_conn.file, frame, _conn.flow, server_banner=_banner[:80], **extra)

        for label, value in (("server", session.server_banner), ("client", session.client_banner)):
            if value and re.match(r"SSH-1\.\d", value) and not value.startswith("SSH-1.99"):
                add("version", f"SSH_PROTOCOL_1_{label.upper()}", session.server_banner_frame)
        if banner.startswith("SSH-1.99"):  # RFC 4253, 5.1: version 2, and version 1 as well
            add("version-1-kept", "SSH_SERVER_STILL_ACCEPTS_PROTOCOL_1",
                session.server_banner_frame, FindingStatus.NEEDS_REVIEW)
        server_kex = session.server_kex
        if server_kex is None:
            continue
        negotiated_any = session.client_kex is not None
        for kind, names in (("kex", ("kex",)), ("hostkey", ("hostkey",)),
                            ("enc", ("enc_c2s", "enc_s2c")), ("mac", ("mac_c2s", "mac_s2c"))):
            for name in names:
                chosen = session.negotiated(name)
                if chosen:
                    if kind == "mac" and _aead(session.negotiated(name.replace("mac", "enc"))):
                        continue  # MAC is implicit for AEAD ciphers
                    reason = weak_reasons(chosen, kind)
                    if reason:
                        add(f"negotiated:{kind}", f"SSH_NEGOTIATED_{reason}", server_kex.frame,
                            algorithm=chosen)
                offered = [a for a in server_kex.lists.get(name, []) if weak_reasons(a, kind)]
                if offered and not (chosen and weak_reasons(chosen, kind)):
                    add(f"offered:{kind}", f"SSH_SERVER_OFFERS_WEAK_{kind.upper()}",
                        server_kex.frame, FindingStatus.NEEDS_REVIEW,
                        algorithms=sorted(offered)[:8])
        if negotiated_any:
            enc = session.negotiated("enc_c2s") or ""
            mac = session.negotiated("mac_c2s") or ""
            exposed = enc == "chacha20-poly1305@openssh.com" or (
                enc.endswith(CBC_LIKE) and mac.endswith("-etm@openssh.com"))
            strict = (STRICT_KEX_SERVER in server_kex.lists.get("kex", [])
                      and STRICT_KEX_CLIENT in session.client_kex.lists.get("kex", []))
            if exposed and not strict:
                add("terrapin", "SSH_PREFIX_TRUNCATION_EXPOSURE_NO_STRICT_KEX", server_kex.frame,
                    FindingStatus.NEEDS_REVIEW, algorithm=enc, candidate_cve="CVE-2023-48795")


CBC_LIKE = "-cbc"


def _aead(alg: str | None) -> bool:
    return bool(alg) and ("gcm" in alg or "chacha20-poly1305" in alg)
