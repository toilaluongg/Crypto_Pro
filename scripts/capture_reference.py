"""What Wireshark (tshark) sees in a capture: the independent reference of the capture scorers.

This module imports nothing from the project, so the answers cannot depend on the code they judge.
"""

from __future__ import annotations

import re
import resource
import subprocess
from pathlib import Path

WEAK_SUITE = re.compile(r"RC4|3DES|_DES|EXPORT|NULL|_anon_|^TLS_RSA_WITH_")
KINDS = ("cleartext_credentials", "legacy_tls", "weak_cipher", "weak_kerberos", "weak_ike")
FIELDS = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport", "tls.handshake.type", "tls.handshake.version", "dtls.handshake.version", "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite", "dtls.handshake.ciphersuite", "kerberos.msg_type", "kerberos.etype", "isakmp.version", "isakmp.tf.id.encr", "isakmp.tf.id.dh", "isakmp.tf.id.integ", "isakmp.flag_r", "isakmp.rspi", "snmp.version", "snmp.community", "ftp.request.command", "ftp.request.arg", "pop.request.command", "http.authbasic", "imap.request.password", "smtp.auth.password", "ldap.simple", "mqtt.passwd", "socks.password", "telnet.data", "tcp.stream", "dtls.handshake.type", "http.request.method"]
FILTER = ("tls.handshake.type==2 || dtls.handshake.type==2 || kerberos.msg_type || isakmp || snmp"
          " || ftp.request || pop.request || imap || smtp || ldap || mqtt || socks || telnet"
          " || http.request")
WEAK_ETYPES = {1, 2, 3, 5, 7, 16, 23, 24}


def _numbers(row: dict[str, list[str]], *names: str) -> list[int]:
    return [int(v, 0) for n in names for v in row[n] if v]


class NoAnswer(Exception):
    """Wireshark itself ran out of time or memory: there is nothing to compare with."""


def _tshark(command: list[str]) -> subprocess.CompletedProcess:
    limit = 3 * 1024**3
    try:
        done = subprocess.run(
            command, capture_output=True, check=False, timeout=180,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (limit, limit)))
    except subprocess.TimeoutExpired as exc:
        raise NoAnswer("timeout") from exc
    if done.returncode < 0:
        raise NoAnswer(f"signal {-done.returncode}")
    return done


def _suites() -> dict[int, str]:
    out = subprocess.run(["tshark", "-G", "values"], capture_output=True, text=True, check=False)
    found = {}
    for line in out.stdout.splitlines():
        part = line.split("\t")
        if len(part) >= 4 and part[1] == "tls.handshake.ciphersuite":
            found[int(part[2], 0)] = part[3]
    return found


SUITES = _suites()


def reference(path: Path) -> dict[tuple[str, str], bool]:
    """(kind, service) -> weak or not, for every service that tshark could judge."""
    command = ["tshark", "-n", "-r", str(path), "-Y", FILTER, "-T", "fields", "-E", "separator=/t",
               "-E", "aggregator=|"]
    for name in FIELDS:
        command += ["-e", name]
    out = _tshark(command)
    seen: dict[tuple[str, str], bool] = {}
    users: dict[str, str] = {}

    def add(kind: str, service: str, weak: bool) -> None:
        seen[kind, service] = seen.get((kind, service), False) or weak

    for line in out.stdout.decode("utf-8", "replace").splitlines():
        cells = line.split("\t")
        if len(cells) != len(FIELDS):
            continue
        row = {n: c.split("|") if c else [] for n, c in zip(FIELDS, cells, strict=True)}

        def end(side: str, row=row) -> str:  # the innermost address of a tunnel comes last
            address = (row[f"ip.{side}"] or row[f"ipv6.{side}"] or [""])[-1]
            return f"{address}:{(row[f'tcp.{side}port'] or row[f'udp.{side}port'] or ['0'])[-1]}"

        source, target = end("src"), end("dst")
        if "2" in row["tls.handshake.type"] + row["dtls.handshake.type"]:
            old = _numbers(row, "tls.handshake.version", "dtls.handshake.version")
            new = _numbers(row, "tls.handshake.extensions.supported_version")
            if old:
                add("legacy_tls", source, not new and old[-1] in (0x2, 0x300, 0x301, 0x302, 0xFEFF))
            for number in _numbers(row, "tls.handshake.ciphersuite",
                                   "dtls.handshake.ciphersuite")[-1:]:
                if number in SUITES:
                    add("weak_cipher", source, bool(WEAK_SUITE.search(SUITES[number])))
        kinds, etypes = _numbers(row, "kerberos.msg_type"), _numbers(row, "kerberos.etype")
        if kinds and kinds[0] in (11, 13):
            add("weak_kerberos", source, bool(WEAK_ETYPES & set(etypes[-2:])))
        elif kinds and kinds[0] == 14 and len(etypes) >= 2:
            add("weak_kerberos", target, etypes[-2] in WEAK_ETYPES)
        if row["isakmp.version"]:
            answer = "1" in row["isakmp.flag_r"] or "True" in row["isakmp.flag_r"]
            if row["isakmp.version"][0] in ("0x10", "16"):
                for service in (source, target):
                    add("weak_ike", service, True)
            elif answer and row["isakmp.tf.id.encr"]:
                add("weak_ike", source, bool(
                    {1, 2, 3, 11} & set(_numbers(row, "isakmp.tf.id.encr"))
                    or {1, 2, 5, 22} & set(_numbers(row, "isakmp.tf.id.dh"))
                    or {1, 3} & set(_numbers(row, "isakmp.tf.id.integ"))))
        for version in _numbers(row, "snmp.version"):
            service = source if source.endswith((":161", ":162")) else target
            add("cleartext_credentials", service, version in (0, 1) and any(row["snmp.community"]))
        stream = (row["tcp.stream"] or [""])[0]
        for command_, value in zip(row["ftp.request.command"], row["ftp.request.arg"] or [""],
                                   strict=False):
            if command_.upper() == "USER":
                users[stream] = value.lower()
            # RFC 1635: the password of an anonymous login is not a secret
            add("cleartext_credentials", target, command_.upper() == "PASS"
                and users.get(stream) not in ("anonymous", "ftp"))
        if "PASS" in [c.upper() for c in row["pop.request.command"]] or any(
                any(row[n]) for n in ("http.authbasic", "imap.request.password",
                                      "smtp.auth.password", "ldap.simple", "mqtt.passwd",
                                      "socks.password")):
            add("cleartext_credentials", target, True)
        elif row["http.request.method"]:
            add("cleartext_credentials", target, False)
        if re.search(r"(?i)password:", "".join(row["telnet.data"])):
            add("cleartext_credentials", source, True)
    return seen


# Older protocols. The unit is one capture, because either end may be named, and the reference
# may count each logon or each neighbour. The meaning of each field was fixed before the first run.
LEGACY_FIELDS = [
    "ntlmssp.auth.ntresponse", "smb.unicode_password", "smb.sm.password", "smb.ansi_password",
    "vnc.auth_response", "rdp.encryptionMethod", "wlan.wep.iv", "tacplus.flags.unencrypted",
    "tacplus.packet_len", "radius.code", "radius.Message_Authenticator", "ospf.auth.simple",
    "ospf.auth.type", "ospf.auth.crypt.data_length", "rip.auth.passwd", "hsrp.auth_data",
    "hsrp2.auth_data", "vrrp.auth_type", "vrrp.auth_string", "glbp.auth.plainpass",
    "bfd.auth.password", "bfd.auth.type", "pap.password", "chap.value_size", "chap.code",
    "pgsql.authtype", "mysql.passwd", "exec.password", "rsh.command", "rlogin.server_user_name",
    "eigrp.auth.type", "dns.dnskey.algorithm", "dns.rrsig.algorithm", "tcp.options.md5.digest",
    "sip.auth.digest.response", "wlan.rsn.pcs.type", "wlan.wfa.ie.wpa.ucs.type", "ssh.protocol",
    "mysql.auth_switch_request.name", "pgsql.password", "hsrp2.md5_auth_tlv", "glbp.auth.md5hash",
    "rip.auth.type", "eap.leap.peer_response", "eap.md5.value", "eap.code",
]
LEGACY_FILTER = (
    "ntlmssp.auth.ntresponse || smb.sm.password || smb.ansi_password || smb.unicode_password"
    " || vnc.auth_response || rdp.encryptionMethod || wlan.wep.iv || tacplus || radius.code==1"
    " || ospf.auth.type>0 || rip.auth.passwd || hsrp.auth_data || hsrp2.auth_data"
    " || vrrp.auth_type==1 || glbp.auth.plainpass || bfd.auth.type || pap.password || chap.code==2"
    " || pgsql.authtype || mysql.passwd || exec.password || rsh.command || rlogin.server_user_name"
    " || eigrp.auth.type || dns.dnskey.algorithm || dns.rrsig.algorithm || tcp.options.md5.digest"
    " || sip.auth.digest.response || wlan.rsn.pcs.type || wlan.wfa.ie.wpa.ucs.type || ssh.protocol"
    " || mysql.auth_switch_request.name || pgsql.password || hsrp2.md5_auth_tlv"
    " || glbp.auth.md5hash || rip.auth.type || eap.leap.peer_response"
    " || eap.code==2 && eap.md5.value")
OLD_DNSSEC = {1, 3, 5, 6, 7, 12}


def _size(value: str) -> int:
    return len(value.replace(":", "")) // 2


def legacy(path: Path) -> set[str]:
    """The kinds of old authentication or link protection that tshark sees in a capture."""
    command = ["tshark", "-n", "-r", str(path), "-Y", LEGACY_FILTER, "-T", "fields",
               "-E", "separator=/t", "-E", "aggregator=|"]
    for name in LEGACY_FIELDS:
        command += ["-e", name]
    out = _tshark(command)
    if b"aren't valid" in out.stderr:  # a field this version of tshark does not know
        raise SystemExit(out.stderr.decode("utf-8", "replace"))
    found: set[str] = set()
    plain_smb = asked_md5 = False
    for line in out.stdout.decode("utf-8", "replace").splitlines():
        cells = line.split("\t")
        if len(cells) != len(LEGACY_FIELDS):
            continue
        row = {n: [v for v in c.split("|") if v]
               for n, c in zip(LEGACY_FIELDS, cells, strict=True)}
        for value in row["ntlmssp.auth.ntresponse"] + row["smb.unicode_password"]:
            if _size(value) == 24:
                found.add("ntlmv1")
            elif _size(value) > 24 and row["ntlmssp.auth.ntresponse"]:
                found.add("ntlmv2")
        plain_smb |= "0" in row["smb.sm.password"] or "False" in row["smb.sm.password"]
        if plain_smb and any(re.search("[1-9a-f]", v)
                             for v in row["smb.ansi_password"] + row["smb.unicode_password"]):
            found.add("smb_password")
        simple = {"vnc": "vnc.auth_response", "wep": "wlan.wep.iv", "ospf": "ospf.auth.simple",
                  "rip": "rip.auth.passwd", "glbp": "glbp.auth.plainpass", "bfd":
                  "bfd.auth.password", "pap": "pap.password", "rexec": "exec.password", "rsh": "rsh.command",
                  "rlogin": "rlogin.server_user_name", "tcp_md5": "tcp.options.md5.digest",
                  "sip_digest": "sip.auth.digest.response"}
        found |= {kind for kind, name in simple.items() if row[name]}
        if any(n in (1, 2, 8, 16) for n in _numbers(row, "rdp.encryptionMethod")):
            found.add("rdp")
        if row["tacplus.packet_len"]:
            clear = {"1", "True"} & set(row["tacplus.flags.unencrypted"])
            found.add("tacacs_password" if clear else "tacacs")
        if row["radius.code"] and not row["radius.Message_Authenticator"]:
            found.add("radius")
        if row["hsrp.auth_data"] or row["hsrp2.auth_data"]:
            found.add("hsrp")
        if "1" in row["vrrp.auth_type"] and row["vrrp.auth_string"]:
            found.add("vrrp")
        if ("2" in row["ospf.auth.type"] and "16" in row["ospf.auth.crypt.data_length"]
                or {2, 3} & set(_numbers(row, "bfd.auth.type"))
                or 2 in _numbers(row, "eigrp.auth.type") or row["hsrp2.md5_auth_tlv"]
                or row["glbp.auth.md5hash"] or "3" in row["rip.auth.type"]):
            found.add("routing_md5")
        if row["chap.code"] and row["chap.value_size"]:
            found.add("ms_chap" if "49" in row["chap.value_size"] else "chap_md5")
        if row["eap.leap.peer_response"]:
            found.add("leap")
        if row["eap.md5.value"] and "2" in row["eap.code"]:
            found.add("eap_md5")
        asked_md5 |= "5" in row["pgsql.authtype"]
        if asked_md5 and row["pgsql.password"]:
            found.add("pgsql_md5")
        if any(_size(v) == 20 for v in row["mysql.passwd"]) or (
                "mysql_native_password" in row["mysql.auth_switch_request.name"]):
            found.add("mysql")
        if OLD_DNSSEC & set(_numbers(row, "dns.dnskey.algorithm", "dns.rrsig.algorithm")):
            found.add("dnssec")
        for name in ("wlan.rsn.pcs.type", "wlan.wfa.ie.wpa.ucs.type"):
            found |= {"tkip"} if 2 in _numbers(row, name) else set()
        if any(re.search(r"SSH-1\.[0-8]", v) for v in row["ssh.protocol"]):
            found.add("ssh1")
    return found
