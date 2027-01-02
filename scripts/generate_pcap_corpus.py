"""Generate the labeled capture corpus (SecureVault lab) and register public captures.

Usage:
    python scripts/generate_pcap_corpus.py [--public-dir DIR]

Lab ground truth is the flaw injected into the project-owned lab. TLS bytes are not
byte-reproducible (OpenSSL randomness), so the generated files are committed and pinned by
sha256 in corpus/pcap/manifest.json; re-running regenerates equivalent, equally-labeled traffic.
Public captures come from the Wireshark test suite (GPL-2.0-or-later) and are labeled from
protocol facts with independent review still pending.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.securevault.scenarios import HANDCRAFTED, SCENARIOS, expected_rules, generate_scenario

CORPUS = ROOT / "corpus" / "pcap"
GENERATOR_VERSION = "1.0.0"
START = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
WIRESHARK_COMMIT = "160c0700ac282367129f5ca6afaa7e6ae5fd3598"
WIRESHARK_RAW = f"https://gitlab.com/wireshark/wireshark/-/raw/{WIRESHARK_COMMIT}/test"

# (case_id, capture, keylogs, expected_rules, note)
PUBLIC_CASES = [
    ("ws-rsasnakeoil2", "rsasnakeoil2.pcap", [], ["KN010", "KN015"],
     "SSLv3, RSA key transport, 3DES, MD5-signed RSA certificate below 2048 bits"),
    ("ws-rsa-p-lt-q", "rsa-p-lt-q.pcap", [], ["KN010", "KN015"],
     "TLS1.2 RSA key transport, 1024-bit RSA certificate"),
    ("ws-dhe1", "dhe1.pcapng", ["dhe1_keylog.dat"], ["KN010"], "TLS1.0 resumed DHE session"),
    ("ws-tls-renegotiation", "tls-renegotiation.pcap", [], ["KN010", "KN015"],
     "TLS1.2 RSA key transport, 1024-bit RSA certificate"),
    ("ws-tls-coverage", "tls_coverage.pcapng", [], ["KN010", "KN015"],
     "Mixed sessions incl. SSLv3 RC4, TLS1.0, small RSA certificates"),
    ("ws-tls12-aes256gcm", "tls12-aes256gcm.pcap", [], [], "TLS1.2 PSK AES-256-GCM"),
    ("ws-tls12-aes128ccm", "tls12-aes128ccm.pcap", [], [], "TLS1.2 PSK AES-128-CCM"),
    ("ws-tls12-chacha20poly1305", "tls12-chacha20poly1305.pcap",
     ["tls12-chacha20poly1305.keys"], [], "TLS1.2 ChaCha20 suites, decryptable"),
    ("ws-tls12-dsb", "tls12-dsb.pcapng", ["tls12-dsb-1.keys", "tls12-dsb-2.keys"], [],
     "TLS1.2 ECDHE AES-GCM, decryptable"),
    ("ws-tls13-rfc8446", "tls13-rfc8446.pcap", ["tls13-rfc8446.keys"], [],
     "RFC 8448 TLS1.3 example traffic, decryptable"),
    ("ws-tls13-draft20-chacha", "tls13-20-chacha20poly1305.pcap",
     ["tls13-20-chacha20poly1305.keys"], [], "TLS1.3 draft-20 ChaCha20, decryptable"),
    ("ws-tls-fragmented-handshakes", "tls-fragmented-handshakes.pcap", [], [],
     "Robustness: fragmented handshakes"),
    ("ws-tls-handshake-robustness", "tls_handshake_robustness.pcap", [], [],
     "Robustness: malformed handshakes"),
    ("ws-redis-cluster-tls", "redis_cluster_tls.pcapng", [], [], "TLS1.3 service traffic"),
    ("ws-retrans-tls", "retrans-tls.pcap", [], [], "Robustness: TCP retransmission"),
    ("ws-http", "http.pcap", [], [], "Cleartext HTTP"),
    ("ws-http-ooo", "http-ooo.pcap", [], [], "Robustness: out-of-order TCP"),
    ("ws-http-ooo2", "http-ooo2.pcap", [], [], "Robustness: out-of-order TCP"),
]


# Foreign captures that played no role in building the analyzer (protocol coverage files of the
# Wireshark test suite). gz=True means the upstream file is gzip-compressed; it is stored
# decompressed. Labels were assigned after the first run from documented protocol facts, so
# this split is a regression/coverage check, not a blind accuracy measurement.
# (case_id, capture, gz, expected_rules, note)
UNSEEN_CASES = [
    ("wsu-ssh-coverage", "ssh_coverage.pcap", True, ["KN016"],
     "SSH sessions negotiating 3DES-CBC, none cipher, DSA host keys, HMAC-MD5"),
    ("wsu-ssh-robustness", "ssh_robustness.pcapng", True, ["KN016"],
     "SSH robustness set incl. none cipher/MAC and SHA-1 DH"),
    ("wsu-ftp-coverage", "ftp_coverage.pcap", True, ["KN010", "KN018"],
     "FTP USER/PASS in cleartext; AUTH TLS with RSA key transport"),
    ("wsu-pop-coverage", "pop_coverage.pcap", True, ["KN018"], "POP3 PASS in cleartext"),
    ("wsu-imap-coverage", "imap_coverage.pcap", True, ["KN018"], "IMAP LOGIN in cleartext"),
    ("wsu-smtp-coverage", "smtp_coverage.pcap", True, ["KN018", "KN039"],
     "SMTP AUTH PLAIN in cleartext; AUTH NTLM with a 24-byte response"),
    ("wsu-telnet-coverage", "telnet_coverage.pcap", True, ["KN018"],
     "Telnet login and password prompt"),
    ("wsu-ldap-coverage", "ldap_coverage.pcap", True, ["KN018"], "LDAP simple bind"),
    ("wsu-mysql-coverage", "mysql_coverage.pcap", True, ["KN018", "KN039"],
     "MySQL auth switch to mysql_clear_password; mysql_native_password without TLS"),
    ("wsu-pgsql-coverage", "pgsql_coverage.pcapng", True, ["KN018", "KN039"],
     "PostgreSQL AuthenticationCleartextPassword and AuthenticationMD5Password"),
    ("wsu-mqtt-coverage", "mqtt_coverage.pcap", True, ["KN018"],
     "MQTT CONNECT with username/password"),
    ("wsu-snakeoil-dtls", "snakeoil-dtls.pcap", False, ["KN010", "KN015"],
     "Pre-RFC DTLS, RSA key transport, 1024-bit MD5-signed certificate"),
    ("wsu-dtls12-aes128ccm8", "dtls12-aes128ccm8.pcap", False, [], "DTLS1.2 PSK AES-CCM8"),
    ("wsu-tds-tls", "tds_tls.pcapng", True, [], "TDS with embedded TLS"),
    ("wsu-quic-with-secrets", "quic-with-secrets.pcapng", False, [], "QUIC (inventory only)"),
    ("wsu-http2-data-reassembly", "http2-data-reassembly.pcap", False, [], "HTTP/2 over TLS"),
    ("wsu-smb311-aes128gcm", "smb311-aes-128-gcm.pcap", True, ["KN039"],
     "SMB 3.1.1 encrypted; the logon is NTLMv2 instead of Kerberos"),
    ("wsu-kerberos-login-alias", "kerberos-login-alias.pcap", False, [],
     "Kerberos over UDP (inventory only)"),
    ("wsu-ikev1-certs", "ikev1-certs.pcap", False, ["KN038"],
     "IKEv1 answered with 3DES, MD5 and DH group 2"),
    ("wsu-openvpn-coverage", "openvpn_coverage.pcap", True, [], "OpenVPN (inventory only)"),
    ("wsu-redis-cluster", "redis_cluster.pcap", False, [], "Redis cluster bus"),
    ("wsu-sip", "sip.pcapng", False, [], "SIP over UDP (inventory only)"),
    ("wsu-tftp", "tftp.pcap", False, [], "Single TFTP packet"),
]


def unseen_cases(public_dir: Path | None) -> list[dict]:
    target = CORPUS / "public" / "wireshark-unseen"
    target.mkdir(parents=True, exist_ok=True)
    cases = []
    for case_id, capture, gz, expected, note in UNSEEN_CASES:
        if public_dir is not None and (public_dir / capture).exists():
            shutil.copyfile(public_dir / capture, target / capture)
        if not (target / capture).exists():
            raise SystemExit(f"missing unseen capture {capture}; pass --public-dir")
        path = target / capture
        cases.append(
            {
                "case_id": case_id,
                "family_id": case_id,
                "split": "public-unseen",
                "origin_type": "public",
                "captures": [path.relative_to(CORPUS).as_posix()],
                "keylogs": [],
                "expected_rules": sorted(expected),
                "label_source": "protocol_facts_post_hoc_pending_independent_review",
                "note": note,
                "source_url": [f"{WIRESHARK_RAW}/captures/{capture}{'.gz' if gz else ''}"],
                "license": "GPL-2.0-or-later (Wireshark test suite)",
                "sha256": {path.relative_to(CORPUS).as_posix(): sha256(path)},
            }
        )
    return cases


def sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def lab_cases(regenerate: bool) -> list[dict]:
    """Existing captures are kept (TLS bytes are not reproducible) unless --regenerate."""
    cases = []
    names = list(SCENARIOS) + list(HANDCRAFTED)
    for split, base_seed in (("development", 1000), ("heldout", 5000)):
        for index, name in enumerate(names):
            case_id = f"lab-{name}-{split[:3]}"
            outdir = CORPUS / "lab" / split / name
            existing = outdir.exists() and any(outdir.glob("*.pcapng"))
            if regenerate or not existing:
                if outdir.exists():
                    shutil.rmtree(outdir)
                expected = generate_scenario(name, outdir, base_seed + index, START)
            else:
                expected = expected_rules(name)
            files = sorted(p for p in outdir.iterdir() if p.suffix == ".pcapng")
            keylogs = sorted(p for p in outdir.iterdir() if p.name == "sslkeylog.txt")
            cases.append(
                {
                    "case_id": case_id,
                    "family_id": f"lab-{name}",
                    "split": split,
                    "origin_type": "lab-handcrafted" if name in HANDCRAFTED else "lab-generated",
                    "captures": [p.relative_to(CORPUS).as_posix() for p in files],
                    "keylogs": [p.relative_to(CORPUS).as_posix() for p in keylogs],
                    "expected_rules": sorted(expected),
                    "label_source": "injected_lab_flaw",
                    "sha256": {p.relative_to(CORPUS).as_posix(): sha256(p)
                               for p in files + keylogs},
                    "generator_version": GENERATOR_VERSION,
                    "seed": base_seed + index,
                }
            )
    return cases


def public_cases(public_dir: Path | None) -> list[dict]:
    target = CORPUS / "public" / "wireshark"
    target.mkdir(parents=True, exist_ok=True)
    cases = []
    for case_id, capture, keylogs, expected, note in PUBLIC_CASES:
        for name in [capture, *keylogs]:
            if public_dir is not None and (public_dir / name).exists():
                shutil.copyfile(public_dir / name, target / name)
            if not (target / name).exists():
                raise SystemExit(f"missing public capture {name}; pass --public-dir")
        paths = [target / capture] + [target / k for k in keylogs]
        cases.append(
            {
                "case_id": case_id,
                "family_id": case_id,
                "split": "public-regression",
                "origin_type": "public",
                "captures": [f"public/wireshark/{capture}"],
                "keylogs": [f"public/wireshark/{k}" for k in keylogs],
                "expected_rules": sorted(expected),
                "label_source": "protocol_facts_pending_independent_review",
                "note": note,
                "source_url": [
                    f"{WIRESHARK_RAW}/captures/{capture}",
                    *[f"{WIRESHARK_RAW}/keys/{k}" for k in keylogs],
                ],
                "license": "GPL-2.0-or-later (Wireshark test suite)",
                "sha256": {p.relative_to(CORPUS).as_posix(): sha256(p) for p in paths},
            }
        )
    return cases


def demo_bundles(cases: list[dict]) -> None:
    demo = CORPUS / "demo"
    demo.mkdir(exist_ok=True)
    bundles = {
        "vulnerable-system.zip": [c for c in cases if c["split"] == "development"
                                  and c["expected_rules"]],
        "hardened-system.zip": [c for c in cases if c["split"] == "development"
                                and not c["expected_rules"]],
    }
    for name, selected in bundles.items():
        keylog_lines: list[bytes] = []
        with zipfile.ZipFile(demo / name, "w", zipfile.ZIP_DEFLATED) as archive:
            for case in selected:
                prefix = case["family_id"].removeprefix("lab-")
                for capture in case["captures"]:
                    info = zipfile.ZipInfo(f"{prefix}/{Path(capture).name}", (2026, 12, 1, 9, 0, 0))
                    archive.writestr(info, (CORPUS / capture).read_bytes())
                for keylog in case["keylogs"]:
                    keylog_lines.append((CORPUS / keylog).read_bytes())
            if keylog_lines:
                info = zipfile.ZipInfo("sslkeylog.txt", (2026, 12, 1, 9, 0, 0))
                archive.writestr(info, b"\n".join(keylog_lines))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--public-dir", type=Path)
    parser.add_argument("--regenerate", action="store_true",
                        help="rebuild every lab capture instead of only missing scenarios")
    args = parser.parse_args()
    cases = lab_cases(args.regenerate) + public_cases(args.public_dir) + unseen_cases(
        args.public_dir)
    demo_bundles(cases)
    manifest = {
        "schema_version": "1.0",
        "generator_version": GENERATOR_VERSION,
        "notes": [
            "Lab keylogs and keys are synthetic secrets of throw-away lab sessions.",
            "Public keylogs are published Wireshark test vectors.",
            "Only lab splits have ground truth; public labels await independent review.",
            "public-unseen labels were assigned after the first run (not blind).",
        ],
        "cases": cases,
    }
    (CORPUS / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases")


if __name__ == "__main__":
    main()
