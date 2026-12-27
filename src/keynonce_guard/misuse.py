"""Misuses of cryptographic APIs that one line of source shows, in Python, Java and JavaScript.

The engines that follow values (analyzer.py, java/, js/) answer "where does this key or nonce come
from". This pass answers a different question: is a protocol step switched off or built by hand?
Each pattern names the exact call and the literal value that makes it unsafe; a variable or an
expression instead of that literal is unknown and gives nothing.

Python, Java and JavaScript comments and strings are blanked first, so a pattern in a comment or in
documentation text never fires.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import tree_logic
from .ingest import JS_SUFFIXES

MAX_TEXT = 2 * 1024 * 1024


@dataclass(frozen=True)
class Misuse:
    rule_id: str
    reason: str
    path: str
    line: int
    snippet: str
    guarded: str = ""  # the condition the line runs under, when it has one


# read from the names of two statements: a person decides
TO_REVIEW = {"NONCE_REUSED_IN_FUNCTION", "NONCE_FIXED_PER_PROCESS", "NONCE_FIXED_PER_OBJECT",
             "IV_TAKEN_FROM_KEY", "TOKEN_ALGORITHM_FROM_TOKEN", "UNVERIFIED_DATA_RETURNED",
             "SHARED_SECRET_USED_AS_KEY"}


def language(path: str) -> str:
    name = path.lower()
    if name.endswith(".java"):
        return "java"
    if name.endswith(JS_SUFFIXES):
        return "js"
    if name.endswith(".sol"):
        return "solidity"
    return "python"


_STRING = {
    "python": re.compile(r"(?s)(\"\"\"|\'\'\')(?:.*?)\1|#[^\n]*"),
    "java": re.compile(r"(?s)/\*.*?\*/|//[^\n]*"),
    "js": re.compile(r"(?s)/\*.*?\*/|(?<![:\\])//[^\n]*"),
    "solidity": re.compile(r"(?s)/\*.*?\*/|//[^\n]*"),
}


def _blank(text: str, language: str) -> str:
    """Comments (and Python docstrings) become spaces; line numbers stay the same."""
    return _STRING[language].sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)


P = re.compile
# names of a secret that authenticates; a bare `key` is as often the key of a cache entry
MAC_SECRET = (r"(?i:\w*secret\w*|\w*(?:mac|auth|shared|sign\w*|private|api|session|master)_?key|"
              r"key_?bytes|secret_?key)")
# (rule, reason, pattern); a pattern must match the unsafe literal itself
PATTERNS: dict[str, list[tuple[str, str, re.Pattern[str]]]] = {
    "python": [
        ("KN040", "REQUESTS_VERIFY_FALSE",
         P(r"\b(?:requests|session|httpx|s|client)\s*\.\s*(?:get|post|put|patch|delete|head|request"
           r"|options|Client|AsyncClient|stream)\s*\([^()]*(?:\([^()]*\)[^()]*)*\bverify\s*=\s*False\b")),
        ("KN040", "SSL_CERT_NONE", P(r"\bverify_mode\s*=\s*(?:ssl\.)?CERT_NONE\b")),
        ("KN040", "SSL_CHECK_HOSTNAME_OFF", P(r"\.check_hostname\s*=\s*False\b")),
        ("KN040", "SSL_UNVERIFIED_CONTEXT", P(r"\bssl\._create_unverified_context\s*\(")),
        ("KN040", "URLLIB3_CERT_NONE", P(r"\bcert_reqs\s*=\s*['\"]?(?:ssl\.)?CERT_NONE\b")),
        ("KN040", "PARAMIKO_ACCEPTS_ANY_HOST_KEY",
         P(r"\.set_missing_host_key_policy\s*\(\s*(?:paramiko\.)?(?:AutoAddPolicy|WarningPolicy)\b")),
        ("KN041", "RSA_PKCS1V15_ENCRYPTION",
         P(r"\.(?:encrypt|decrypt)\s*\([^()]*(?:\([^()]*\)[^()]*)*\bpadding\.PKCS1v15\s*\(")),
        ("KN041", "RSA_PKCS1V15_ENCRYPTION", P(r"\bPKCS1_v1_5\s*\.\s*new\s*\(")),
        ("KN041", "RSA_SMALL_PUBLIC_EXPONENT",
         P(r"\bgenerate_private_key\s*\([^)]*\bpublic_exponent\s*=\s*(?:3|5|17)\b")),
        ("KN041", "RSA_SMALL_PUBLIC_EXPONENT", P(r"\bRSA\.generate\s*\(\s*\d+\s*,\s*e\s*=\s*(?:3|5|17)\b")),
        ("KN041", "RSA_TEXTBOOK", P(r"\bpow\s*\(\s*\w+\s*,\s*\w*\.?e\s*,\s*\w*\.?n\s*\)")),
        ("KN042", "MAC_COMPARED_WITH_EQUALS",
         P(r"\bhmac\.(?:new|digest)\s*\([^\n]*?\)(?:\.(?:hex)?digest\s*\(\s*\))?\s*(?:==|!=)|"
           r"(?:==|!=)\s*hmac\.(?:new|digest)\s*\(")),
        ("KN043", "HASH_OF_SECRET_AND_MESSAGE",
         P(r"\bhashlib\.(?:md5|sha1|sha256|sha512)\s*\(\s*(?:\w+\.)?\w*(?:secret|key)\w*\s*\+",
           re.IGNORECASE)),
        ("KN043", "REPEATING_KEY_XOR",
         P(r"\^\s*\w*key\w*\s*\[\s*\w+\s*%\s*len\s*\(\s*\w*key\w*\s*\)\s*\]|"
           r"\^\s*\w+\s+for\s+\w+\s*,\s*\w+\s+in\s+zip\s*\([^)]*\bcycle\s*\(", re.IGNORECASE)),
        ("KN043", "CRC_AS_INTEGRITY_CHECK",
         P(r"\b(?:zlib|binascii)\.crc32\s*\([^\n]*\)\s*(?:==|!=)|(?:==|!=)\s*(?:zlib|binascii)\.crc32\s*\(")),
    ],
    "java": [
        ("KN040", "TRUST_MANAGER_ACCEPTS_ALL",
         P(r"(?s)void\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}")),
        ("KN040", "HOSTNAME_VERIFIER_ALWAYS_TRUE",
         P(r"(?s)boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}"
           r"|(?:setHostnameVerifier\s*\(|setDefaultHostnameVerifier\s*\(|HostnameVerifier\s+\w+\s*=)\s*"
           r"\(?\s*\w+\s*,\s*\w+\s*\)?\s*->\s*true\b")),
        ("KN040", "HOSTNAME_VERIFIER_ALLOW_ALL",
         P(r"\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)\b")),
        ("KN040", "TRUST_ALL_STRATEGY", P(r"\b(?:TrustAllStrategy|TrustSelfSignedStrategy)\b")),
        ("KN040", "INSECURE_TRUST_MANAGER_FACTORY", P(r"\bInsecureTrustManagerFactory\.INSTANCE\b")),
        ("KN041", "RSA_PKCS1V15_ENCRYPTION", P(r"\"RSA/(?:ECB|NONE)/PKCS1Padding\"|\bCipher\.getInstance\s*\(\s*\"RSA\"\s*[,)]")),
        ("KN041", "RSA_TEXTBOOK", P(r"\"RSA/(?:ECB|NONE)/NoPadding\"")),
        ("KN041", "RSA_SMALL_PUBLIC_EXPONENT",
         P(r"new\s+RSAKeyGenParameterSpec\s*\(\s*\d+\s*,\s*(?:BigInteger\.(?:valueOf\(\s*[35]\s*\)|ONE|TWO|"
           r"THREE)|RSAKeyGenParameterSpec\.F0)")),
        ("KN042", "MAC_COMPARED_WITH_EQUALS",
         P(r"\bArrays\.equals\s*\([^;\n]*(?:doFinal|mac|hmac|tag|signature)\w*", re.IGNORECASE)),
        ("KN043", "REPEATING_KEY_XOR",
         P(r"\^\s*\w*key\w*\s*\[\s*\w+\s*%\s*\w*key\w*\.length\s*\]", re.IGNORECASE)),
        ("KN003", "IV_TAKEN_FROM_KEY",
         P(r"\bnew\s+SecretKeySpec\s*\(\s*(\w+)\s*,[^;{}]*[;,)](?:(?!\b\1\s*=)[^{}]){0,400}?"
           r"\bnew\s+IvParameterSpec\s*\(\s*(?:Arrays\.copyOf(?:Range)?\s*\(\s*)?\1\s*[,)]")),
        ("KN043", "CRC_AS_INTEGRITY_CHECK", P(r"\bnew\s+CRC32\s*\(\s*\)(?=[\s\S]{0,400}getValue\s*\(\s*\)\s*(?:==|!=))")),
    ],
    "js": [
        ("KN040", "REJECT_UNAUTHORIZED_FALSE",
         P(r"(?m)(?:^|[{,(])\s*['\"]?(?:rejectUnauthorized|strictSSL)['\"]?\s*:\s*false\b|"
           r"\.rejectUnauthorized\s*=\s*false\b")),
        ("KN040", "NODE_TLS_REJECT_UNAUTHORIZED_0",
         P(r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0")),
        ("KN040", "CHECK_SERVER_IDENTITY_SKIPPED",
         P(r"\bcheckServerIdentity\s*:\s*(?:\(\s*\)\s*=>\s*(?:undefined|null|\{\s*\})|function\s*\(\s*\)\s*\{\s*\})")),
        ("KN041", "RSA_PKCS1V15_ENCRYPTION",
         P(r"\b(?:publicEncrypt|privateDecrypt)\s*\([\s\S]{0,200}?padding\s*:\s*(?:crypto\.)?(?:constants\.)?"
           r"RSA_PKCS1_PADDING\b")),
        ("KN041", "RSA_TEXTBOOK",
         P(r"\b(?:publicEncrypt|privateDecrypt)\s*\([\s\S]{0,200}?padding\s*:\s*(?:crypto\.)?(?:constants\.)?"
           r"RSA_NO_PADDING\b")),
        ("KN041", "RSA_PKCS1V15_ENCRYPTION", P(r"\bRSAES-PKCS1-V1_5\b|\.encrypt\s*\([^)]*['\"]RSAES-PKCS1-V1_5")),
        ("KN041", "RSA_SMALL_PUBLIC_EXPONENT",
         P(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"][\s\S]{0,200}?publicExponent\s*:\s*(?:3|5|17)\b")),
        ("KN042", "MAC_COMPARED_WITH_EQUALS",
         P(r"\bcreateHmac\s*\([^\n]*\.digest\s*\(\s*['\"]?\w*['\"]?\s*\)\s*(?:===?|!==?)|"
           r"(?:===?|!==?)\s*(?:crypto\.)?createHmac\s*\([^\n]*\.digest\s*\(")),
        ("KN043", "HASH_OF_SECRET_AND_MESSAGE",
         P(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)\s*\.update\s*\(\s*"
           r"(?:\w+\.)*\w*(?:secret|key)\w*\s*\+", re.IGNORECASE)),
        ("KN043", "HASH_OF_SECRET_AND_MESSAGE",
         P(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)\s*\.update\s*\(\s*"
           rf"(?:\w+\.)*(?:{MAC_SECRET})\s*(?:,\s*['\"]\w+['\"]\s*)?\)\s*\.update\s*\(\s*[^'\"\s)]"
           rf"(?!(?:[^;]*\.update\s*\(\s*(?:\w+\.)*(?:{MAC_SECRET})\s*\)))")),
        ("KN035", "TOKEN_ALGORITHM_FROM_TOKEN",
         P(r"\bverify\s*\([^;]*\balgorithms\s*:\s*\[\s*(?:\w+(?:\.|\?\.))*header(?:\.|\?\.)alg\b")),
        ("KN043", "REPEATING_KEY_XOR",
         P(r"\^\s*\w*key\w*\s*(?:\.charCodeAt\s*\(|\[)\s*\w+\s*%\s*\w*key\w*\.length\s*[\])]",
           re.IGNORECASE)),
    ],
}

PATTERNS["solidity"] = [
    # block values are known to the validator and to any contract that calls in the same block
    ("KN054", "SOL_RANDOMNESS_FROM_BLOCK",
     P(r"keccak256\s*\(\s*abi\.encode(?:Packed)?\s*\([^;]*\b(?:block\.(?:timestamp|prevrandao|difficulty|"
       r"number|coinbase)|blockhash\s*\()[^;]*\)\s*\)\s*\)?\s*%|"
       r"\b(?:block\.(?:timestamp|prevrandao|difficulty)|uint256\s*\(\s*blockhash\s*\([^;]*\)\s*\))\s*%")),
]
SOL_RECOVER = P(r"\becrecover\s*\(")
SOL_ANY_RECOVER = P(r"\becrecover\s*\(|\bECDSA\.(?:recover|tryRecover)\s*\(|\.recover\s*\(")
SOL_ZERO_CHECK = P(r"address\s*\(\s*0\s*\)")
SOL_LOW_S = P(r"(?i)0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0")
SOL_REPLAY_GUARD = P(r"(?i)\bnonces?\b|\bchainid\b|DOMAIN_SEPARATOR|_hashTypedDataV4|\bEIP712\b|"
                     r"\busedSignatures?\b|\bused\s*\[|\bexecuted\s*\[|\bdeadline\b|\bexpir\w*|"
                     r"\bvalidUntil\b|blockhash")
# a file of library functions only: replay and malleability are the caller's to handle
SOL_LIBRARY_ONLY = (P(r"\blibrary\s+\w+"), P(r"\b(?:abstract\s+)?contract\s+\w+"))
SOL_DYNAMIC = P(r"\b(?:string|bytes)\s+(?:memory|calldata|storage)?\s*(\w+)\s*[,)=;]")
SOL_PACKED = P(r"\b(?:keccak256|sha256)\s*\(\s*abi\.encodePacked\s*\(([^;]*?)\)\s*\)")  # hashed only


def _solidity(clean: str, lines: list[str], path: str) -> list[Misuse]:
    """Checks that need the whole contract file: what a signature check leaves out, and packed
    encodings of two values of variable length (a,bc and ab,c give the same bytes)."""
    out = []

    def add(reason: str, at: int) -> None:
        line = _line(clean, at)
        out.append(Misuse("KN054", reason, path, line, lines[line - 1].strip()[:160]))

    library, contract = SOL_LIBRARY_ONLY
    signatures = not (library.search(clean) and not contract.search(clean))
    if signatures and (first := SOL_RECOVER.search(clean)):
        if not SOL_ZERO_CHECK.search(clean):
            add("SOL_ECRECOVER_ZERO_UNCHECKED", first.start())
        if not SOL_LOW_S.search(clean):
            add("SOL_SIGNATURE_MALLEABLE", first.start())
    if signatures and (first := SOL_ANY_RECOVER.search(clean)) and not SOL_REPLAY_GUARD.search(clean):
        add("SOL_SIGNATURE_REPLAYABLE", first.start())
    dynamic = {m[1] for m in SOL_DYNAMIC.finditer(clean)}
    for match in SOL_PACKED.finditer(clean):
        names = [a.strip() for a in match[1].split(",")]
        if sum(n in dynamic for n in names) >= 2:
            add("SOL_PACKED_DYNAMIC_COLLISION", match.start())
    if SOL_MERKLE_VERIFY.search(clean):
        for match in SOL_MERKLE_LEAF.finditer(clean):
            names = [a.strip() for a in match[1].split(",")]
            # abi.encode pads two static values to exactly 64 bytes: the size of an inner node
            # wrapped in another hash or concat (`keccak256(bytes.concat(keccak256(...)))`): hashed twice
            inside = re.search(r"\(\s*$", clean[max(0, match.start() - 40):match.start()])
            if len(names) == 2 and not inside and not any(n in dynamic for n in names):
                add("SOL_MERKLE_LEAF_64_BYTES", match.start())
    return out


# a Merkle leaf hashed once from abi.encode of two values; double hashing is the usual fix
SOL_MERKLE_VERIFY = P(r"\bMerkleProof\s*\.\s*(?:verify|verifyCalldata|processProof|multiProofVerify)\b")
SOL_MERKLE_LEAF = P(r"\bkeccak256\s*\(\s*abi\.encode\s*\(([^()]*)\)\s*\)")


# encryption whose result is never authenticated in the same file
UNAUTHENTICATED = {
    "python": (P(r"\bmodes\.(?:CBC|CTR|CFB8?|OFB)\s*\(|\bAES\.MODE_(?:CBC|CTR|CFB|OFB)\b|"
                 r"\balgorithms\.ChaCha20\s*\(|\b(?:ChaCha20|Salsa20)\.new\s*\("),
               P(r"\bhmac\b|\bHMAC\b|Poly1305|\bGCM\b|\bmodes\.GCM|ChaCha20Poly1305|AESGCM|\bCMAC\b"
                 r"|\.sign\s*\(|\bFernet\b|\bsecretbox\b|\bverify\s*\(")),
    "java": (P(r"\"AES/(?:CBC|CTR|CFB8?|OFB)/|\bgetInstance\s*\(\s*\"ChaCha20\""),
             P(r"\bMac\.getInstance\b|\bHmac|GCM|Poly1305|\bSignature\.getInstance\b")),
    "js": (P(r"\bcreateCipheriv\s*\(\s*['\"](?:aes-(?:128|192|256)-(?:cbc|ctr|cfb8?|ofb)|chacha20)['\"]|\bAES-(?:CBC|CTR)\b"),
           P(r"\bcreateHmac\b|\bHMAC\b|-gcm|GCM|poly1305|\.sign\s*\(|\bsubtle\.verify\b")),
}


# a MAC kept in a variable, then compared with == in the same file
MAC_VALUE = {
    "python": P(r"\b(\w+)\s*=\s*hmac\.(?:new\s*\([^\n]*\)\s*\.\s*(?:hex)?digest\s*\(\s*\)|digest\s*\()"),
    "js": P(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:crypto\.)?createHmac\s*\([^\n]*\.digest\s*\("),
    "java": P(r"\bbyte\s*\[\s*\]\s*(\w+)\s*=\s*\w+\.doFinal\s*\("),
}
COMPARE = {"python": r"\b{0}\s*(?:==|!=)(?!=)|(?<![=!<>])(?:==|!=)\s*{0}\b",
           "js": r"\b{0}\s*(?:===?|!==?)|(?:===?|!==?)\s*{0}\b",
           "java": r"\bArrays\.equals\s*\(\s*{0}\s*,|\bArrays\.equals\s*\([^,;]+,\s*{0}\s*\)"}


# a digest object that takes the secret first and the message after it: H(k || m) in two calls
DIGEST = {
    "python": P(r"\b(\w+)\s*=\s*hashlib\.(?:md5|sha1|sha256|sha512)\s*\(([^()\n]*)\)"),
    "java": P(r"\b(\w+)\s*=\s*MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?:MD5|SHA-?1|SHA-?256|SHA-?512)\"()"
              r"[^;]*;", re.IGNORECASE),
    "js": P(r"\b(\w+)\s*=\s*(?:crypto\.)?createHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)()\s*(?:;|\n)"),
}
NEXT_FUNCTION = {
    "python": P(r"(?m)^\s*(?:async\s+)?def\s|^\s*class\s"),
    "java": P(r"(?m)^\s*(?:(?:public|private|protected|static|final|synchronized)\s+)+[\w<>\[\],\s.]+\("),
    "js": P(r"\bfunction\b|=>\s*\{"),
}
SECRET_ARGUMENT = P(rf"^(?:\w+\.)*(?:{MAC_SECRET})(?:\.(?:encode|getBytes)\s*\(.*)?$", re.DOTALL)
# `self._encryption_key = sha256(master_key + name)`: a key nobody else sees, not a MAC
KEY_FROM_HASH = P(r"(?i)^\s*(?:const\s+|let\s+|var\s+)?(?:\w+\.)*\w*key\s*=(?!=)")
# deriving a key, or a digest that names a protocol: the output is not a MAC that others check
NOT_A_MAC = P(r"(?i)hkdf|kdf|derive|expand|fingerprint|cache|websocket")


def _absorbed(clean: str, at: int, end: int, name: str) -> list[tuple[int, str]]:
    """(position, argument) of each `name.update(x)`, and of a closing `name.digest(x)`."""
    out = []
    for call in re.finditer(rf"\b{re.escape(name)}\s*\.\s*(update|digest)\s*\(", clean[at:end]):
        depth, i = 1, at + call.end()
        while i < end and depth:
            depth += {"(": 1, ")": -1}.get(clean[i], 0)
            i += 1
        argument = clean[at + call.end():i - 1].strip()
        if argument and not (call[1] == "digest" and argument[:1] in "'\""):
            out.append((at + call.start(), argument))
        if call[1] == "digest":
            break
    return out


def _secret_first(clean: str, lang: str) -> list[int]:
    out = []
    for made in DIGEST[lang].finditer(clean):
        stop = NEXT_FUNCTION[lang].search(clean, made.end())
        again = re.compile(rf"\b{re.escape(made[1])}\s*=(?!=)").search(clean, made.end())
        end = min(len(clean), made.end() + 3000, *(m.start() for m in (stop, again) if m))
        parts = _absorbed(clean, made.end(), end, made[1])
        if made[2].strip():
            parts.insert(0, (made.start(), made[2].strip()))
        secret = [bool(SECRET_ARGUMENT.match(text)) for _, text in parts]
        # secret first, then data; a secret again at the end stops the extension
        if len(parts) >= 2 and secret[0] and not secret[-1] and not all(
                text[:1] in "'\"" or text[:2] in ("b'", 'b"') for _, text in parts[1:]):
            # the function's own name and lines, not the imports above it
            starts = [m.start() for m in NEXT_FUNCTION[lang].finditer(clean, 0, made.start())]
            before = clean[starts[-1] if starts else 0:made.start()].splitlines()[-6:]
            if not NOT_A_MAC.search("\n".join(before)):
                out.append(parts[0][0])
    return out


HEADER = {"python": P(r"^\s*(?:if|elif|else|case)\b"),
          "solidity": P(r"^\s*(?:\}\s*)?(?:else\b|if\s*\()"),
          "java": P(r"^\s*(?:\}\s*)?(?:else\b|if\s*\(|case\b)"),
          "js": P(r"^\s*(?:\}\s*)?(?:else\b|if\s*\(|case\b)")}


# a condition that reads as a setting of the caller, not a branch of the protocol
OPTION = P(r"(?i)verif|strict|insecure|reject|validat|unauthori|ssl|tls|cert|option|opts|config|"
           r"setting|allow|skip|ignore|trust|secure|unsafe|debug|\bdev|\btest")
ELSE = P(r"^\s*(?:\}\s*)?else\b(?!\s*if)")


def _header(lines: list[str], at: int, indent: int, lang: str) -> str:
    """The condition of the `if` that an `else` at this indentation belongs to."""
    for back in range(at - 1, max(-1, at - 60), -1):
        text = lines[back]
        if text.strip() and len(text) - len(text.lstrip()) == indent and \
                HEADER[lang].match(text) and not ELSE.match(text):
            return text
    return ""


def _guard(lines: list[str], line: int, lang: str) -> str:
    """The `if`/`else` header that the line sits in, found by indentation (nearest lines first),
    when its condition is a setting: such a line is the caller's option, not a fixed choice."""
    def indent(text: str) -> int:
        return len(text) - len(text.lstrip())

    here = indent(lines[line - 1])
    for back in range(line - 2, max(-1, line - 9), -1):
        text = lines[back]
        if not text.strip():
            continue
        if indent(text) < here:
            if not HEADER[lang].match(text):
                return ""
            condition = _header(lines, back, indent(text), lang) if ELSE.match(text) else text
            return text.strip()[:120] if OPTION.search(condition) else ""
    return ""


# the file checks the peer certificate itself after a handshake made with verification off
CHECKS_BY_HAND = {"js": P(r"\.authorized\b|\bauthorizationError\b|\bcheckServerIdentity\s*\(|"
                          r"getPeerCertificate\s*\(")}
# Sec-WebSocket-Accept: SHA-1 of the client's key and a fixed GUID, a handshake, not a MAC
CIPHER_WAY = P(r"\b(ENCRYPT|DECRYPT)_MODE\b")
WEBSOCKET_ACCEPT = P(r"258EAFA5-E914-47DA-95CA-C5AB0DC85B11|\bGUID\b|websocket", re.IGNORECASE)


def _start(clean: str, match: re.Match) -> int:
    """Where the finding starts: past the separator a pattern may match before the key."""
    at = match.start()
    while at < match.end() - 1 and clean[at] in "{,( \t\r\n":
        at += 1
    return at


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def scan(path: str, text: str) -> list[Misuse]:
    if len(text) > MAX_TEXT:
        return []
    lang = language(path)
    clean = _blank(text, lang)
    lines = text.splitlines()
    blank_lines = clean.splitlines()
    out: dict[tuple[str, str, int], Misuse] = {}
    # a check that reads the flag it follows (opts.rejectUnauthorized && !authorized) never runs
    by_hand = lang in CHECKS_BY_HAND and any(
        CHECKS_BY_HAND[lang].search(text) and "rejectUnauthorized" not in text
        for text in clean.splitlines())
    for rule_id, reason, pattern in PATTERNS[lang]:
        for match in pattern.finditer(clean):
            line = _line(clean, _start(clean, match))
            if reason == "HASH_OF_SECRET_AND_MESSAGE" and (
                    WEBSOCKET_ACCEPT.search("\n".join(lines[max(0, line - 10):line + 1]))
                    or KEY_FROM_HASH.search(blank_lines[line - 1])):
                continue
            if reason == "IV_TAKEN_FROM_KEY" and lang == "java" and (
                    way := CIPHER_WAY.search(clean, match.end(), match.end() + 400)) \
                    and way[1] == "DECRYPT":
                continue  # the side that encrypts chose the IV
            guard = _guard(blank_lines, line, lang) if line <= len(blank_lines) else ""
            if rule_id == "KN040" and by_hand and not guard:
                guard = "tệp tự kiểm chứng chỉ sau bắt tay (authorized/checkServerIdentity)"
            out.setdefault((rule_id, reason, line), Misuse(
                rule_id, reason, path, line, lines[line - 1].strip()[:160] if line <= len(lines) else "",
                guard))
    for match in MAC_VALUE[lang].finditer(clean) if lang in MAC_VALUE else ():
        compare = P(COMPARE[lang].format(re.escape(match[1])))
        for use in compare.finditer(clean, match.end()):
            line = _line(clean, use.start())
            out.setdefault(("KN042", "MAC_COMPARED_WITH_EQUALS", line), Misuse(
                "KN042", "MAC_COMPARED_WITH_EQUALS", path, line, lines[line - 1].strip()[:160]))
            break
    for at in _secret_first(clean, lang) if lang in DIGEST else ():
        line = _line(clean, at)
        out.setdefault(("KN043", "HASH_OF_SECRET_AND_MESSAGE", line), Misuse(
            "KN043", "HASH_OF_SECRET_AND_MESSAGE", path, line, lines[line - 1].strip()[:160]))
    for rule_id, reason, line in tree_logic.scan(path, clean, lang):
        out.setdefault((rule_id, reason, line), Misuse(
            rule_id, reason, path, line, lines[line - 1].strip()[:160]))
    if lang == "solidity":
        for item in _solidity(clean, lines, path):
            out.setdefault((item.rule_id, item.reason, item.line), item)
        return sorted(out.values(), key=lambda m: (m.line, m.rule_id, m.reason))
    encrypts, authenticates = UNAUTHENTICATED[lang]
    if not authenticates.search(clean):
        for match in encrypts.finditer(clean):
            line = _line(clean, match.start())
            out.setdefault(("KN044", "NO_MAC_IN_FILE", line), Misuse(
                "KN044", "NO_MAC_IN_FILE", path, line, lines[line - 1].strip()[:160]))
            break
    return sorted(out.values(), key=lambda m: (m.line, m.rule_id, m.reason))
