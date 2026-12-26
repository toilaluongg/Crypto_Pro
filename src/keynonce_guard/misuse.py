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


def language(path: str) -> str:
    name = path.lower()
    if name.endswith(".java"):
        return "java"
    if name.endswith(JS_SUFFIXES):
        return "js"
    return "python"


_STRING = {
    "python": re.compile(r"(?s)(\"\"\"|\'\'\')(?:.*?)\1|#[^\n]*"),
    "java": re.compile(r"(?s)/\*.*?\*/|//[^\n]*"),
    "js": re.compile(r"(?s)/\*.*?\*/|(?<![:\\])//[^\n]*"),
}


def _blank(text: str, language: str) -> str:
    """Comments (and Python docstrings) become spaces; line numbers stay the same."""
    return _STRING[language].sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)


P = re.compile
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
        ("KN043", "REPEATING_KEY_XOR",
         P(r"\^\s*\w*key\w*\s*(?:\.charCodeAt\s*\(|\[)\s*\w+\s*%\s*\w*key\w*\.length\s*[\])]",
           re.IGNORECASE)),
    ],
}

# encryption whose result is never authenticated in the same file
UNAUTHENTICATED = {
    "python": (P(r"\bmodes\.(?:CBC|CTR)\s*\(|\bAES\.MODE_(?:CBC|CTR)\b"),
               P(r"\bhmac\b|\bHMAC\b|Poly1305|\bGCM\b|\bmodes\.GCM|ChaCha20Poly1305|AESGCM|\bCMAC\b"
                 r"|\.sign\s*\(|\bFernet\b|\bsecretbox\b|\bverify\s*\(")),
    "java": (P(r"\"AES/(?:CBC|CTR)/"),
             P(r"\bMac\.getInstance\b|\bHmac|GCM|Poly1305|\bSignature\.getInstance\b")),
    "js": (P(r"\bcreateCipheriv\s*\(\s*['\"]aes-(?:128|192|256)-(?:cbc|ctr)['\"]|\bAES-(?:CBC|CTR)\b"),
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


HEADER = {"python": P(r"^\s*(?:if|elif|else|case)\b"),
          "java": P(r"^\s*(?:\}\s*)?(?:else\b|if\s*\(|case\b)"),
          "js": P(r"^\s*(?:\}\s*)?(?:else\b|if\s*\(|case\b)")}


def _guard(lines: list[str], line: int, lang: str) -> str:
    """The `if`/`else` header that the line sits in, found by indentation (nearest lines first).
    A setting written only under a condition is the caller's option, not a fixed choice."""
    def indent(text: str) -> int:
        return len(text) - len(text.lstrip())

    here = indent(lines[line - 1])
    for back in range(line - 2, max(-1, line - 9), -1):
        text = lines[back]
        if not text.strip():
            continue
        if indent(text) < here:
            return text.strip()[:120] if HEADER[lang].match(text) else ""
    return ""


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
    for rule_id, reason, pattern in PATTERNS[lang]:
        for match in pattern.finditer(clean):
            line = _line(clean, match.start())
            out.setdefault((rule_id, reason, line), Misuse(
                rule_id, reason, path, line, lines[line - 1].strip()[:160] if line <= len(lines) else "",
                _guard(blank_lines, line, lang) if line <= len(blank_lines) else ""))
    for match in MAC_VALUE[lang].finditer(clean):
        compare = P(COMPARE[lang].format(re.escape(match[1])))
        for use in compare.finditer(clean, match.end()):
            line = _line(clean, use.start())
            out.setdefault(("KN042", "MAC_COMPARED_WITH_EQUALS", line), Misuse(
                "KN042", "MAC_COMPARED_WITH_EQUALS", path, line, lines[line - 1].strip()[:160]))
            break
    encrypts, authenticates = UNAUTHENTICATED[lang]
    if not authenticates.search(clean):
        for match in encrypts.finditer(clean):
            line = _line(clean, match.start())
            out.setdefault(("KN044", "NO_MAC_IN_FILE", line), Misuse(
                "KN044", "NO_MAC_IN_FILE", path, line, lines[line - 1].strip()[:160]))
            break
    return sorted(out.values(), key=lambda m: (m.line, m.rule_id, m.reason))
