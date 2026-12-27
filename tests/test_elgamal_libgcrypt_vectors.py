"""Cross-validate the ElGamal implementation against a second, independent implementation's real
signatures: the ElGamal signing test vectors from PyCrypto (dlitz/pycrypto,
lib/Crypto/SelfTest/PublicKey/test_ElGamal.py), which PyCrypto generated with libgcrypt 1.5.0.

Each vector is a full (p, g, y, x, k, h, sig1, sig2) produced by libgcrypt - not by our code. We
check that elgamal_sign reproduces libgcrypt's (sig1, sig2) exactly, which pins our scheme to an
independent implementation, and that a reused ephemeral on libgcrypt's own real key recovers that
real private key. The only synthetic step is the second signature under the reused k, because
libgcrypt's published vectors each use a fresh k (no public ElGamal signature corpus has a reused
nonce - PyCrypto's own note records that no public ElGamal vectors exist, so it generated these).

Vectors are read as data; no outside code is imported or executed (AGENTS.md)."""

from __future__ import annotations

from keynonce_guard.rng.hnp import ElGamalSig, elgamal_recover_key, elgamal_sign

# PyCrypto ElGamal signing vectors, generated with libgcrypt 1.5.0 (MIT/public-domain test suite).
# h = 0x48656C6C6F207468657265 = b"Hello there".
_LIBGCRYPT_VECTORS = (
    {
        "p": 0xD2F3C41EA66530838A704A48FFAC9334F4701ECE3A97CEE4C69DD01AE7129DD7,
        "g": 0x05,
        "y": 0xC3F9417DC0DAFEA6A05C1D2333B7A95E63B3F4F28CC962254B3256984D1012E7,
        "x": 0x165E4A39BE44D5A2D8B1332D416BC559616F536BC735BB,
        "k": 0xC7F0C794A7EAD726E25A47FF8928013680E73C51DD3D7D99BFDA8F492585928F,
        "h": 0x48656C6C6F207468657265,
        "sig1": 0x35CA98133779E2073EF31165AFCDEB764DD54E96ADE851715495F9C635E1E7C2,
        "sig2": 0x0135B88B1151279FE5D8078D4FC685EE81177EE9802AB123A73925FC1CB059A7,
    },
    {
        "p": 0xE24CF3A4B8A6AF749DCA6D714282FE4AABEEE44A53BB6ED15FBE32B5D3C3EF9CC4124A2ECA331F3C1C1B667ACA3766825217E7B5F9856648D95F05330C6A19CF,
        "g": 0x0B,
        "y": 0x2AD3A1049CA5D4ED207B2431C79A8719BB4073D4A94E450EA6CEE8A760EB07ADB67C0D52C275EE85D7B52789061EE45F2F37D9B2AE522A51C28329766BFE68AC,
        "x": 0x16CBB4F46D9ECCF24FF9F7E63CAA3BD8936341555062AB,
        "k": 0x8A3D89A4E429FD2476D7D717251FB79BF900FFE77444E6BB8299DC3F84D0DD57ABAB50732AE158EA52F5B9E7D8813E81FD9F79470AE22F8F1CF9AEC820A78C69,
        "h": 0x48656C6C6F207468657265,
        "sig1": 0xBE001AABAFFF976EC9016198FBFEA14CBEF96B000CCC0063D3324016F9E91FE80D8F9325812ED24DDB2B4D4CF4430B169880B3CE88313B53255BD4EC0378586F,
        "sig2": 0x5E266F3F837BA204E3BBB6DBECC0611429D96F8C7CE8F4EFDF9D4CB681C2A954468A357BF4242CEC7418B51DFC081BCD21299EF5B5A0DDEF3A139A1817503DDE,
    },
)


def test_elgamal_sign_matches_libgcrypt_signatures() -> None:
    for v in _LIBGCRYPT_VECTORS:
        sig = elgamal_sign(v["p"], v["g"], v["x"], v["h"], v["k"])
        assert sig.r == v["sig1"]  # same r = g^k mod p as libgcrypt
        assert sig.s == v["sig2"]  # same s as libgcrypt, byte for byte


def test_reused_k_on_libgcrypt_keys_recovers_the_real_private_key() -> None:
    for v in _LIBGCRYPT_VECTORS:
        first = elgamal_sign(v["p"], v["g"], v["x"], v["h"], v["k"])
        assert first.r == v["sig1"] and first.s == v["sig2"]
        h2 = int.from_bytes(b"second message", "big")
        second = elgamal_sign(v["p"], v["g"], v["x"], h2, v["k"])  # same k: the misuse
        recovered = elgamal_recover_key(
            v["p"], v["g"], v["y"], ElGamalSig(first.r, first.s, v["h"]),
            ElGamalSig(second.r, second.s, h2))
        assert recovered == v["x"]  # recovers libgcrypt's own published private key
