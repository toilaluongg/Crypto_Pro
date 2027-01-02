"""What can be said about each rule from the inputs that were handed in.

A scan of part of a system must not read as a clean bill for the rest. Every sign therefore names
the observations it needs; without any of them its verdict is ``blind`` ("không kiểm được"), never
``not_seen``. A sign is ``partly`` checked when some place it can live in was not visible: TLS
sessions that were not decrypted hide application data, and a weak key exchange can be in the
handshake or inside that data. A capture that does not hold everything that was sent (packets cut
short, one direction only, missing pieces, joined late) cannot rule anything out either. The observations come from the content that was parsed, not from the file names: a
TLS 1.3 capture without a key log holds no certificate and no plaintext, whatever it is called.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .rules import GROUPS, RULES

FOUND, NOT_SEEN, PARTLY, BLIND = "found", "not_seen", "partly", "blind"
VERDICTS = {FOUND: "Phát hiện", NOT_SEEN: "Không thấy", PARTLY: "Mới kiểm một phần",
            BLIND: "Không kiểm được"}


@dataclass(frozen=True)
class Observation:
    title: str
    provide: str  # what to hand in to get it


OBSERVATIONS: dict[str, Observation] = {
    "packets": Observation("Gói tin của phiên thật", "PCAP bắt trên đường truyền"),
    "tls": Observation("Bắt tay TLS/DTLS", "PCAP có cả phần bắt tay"),
    "tls_old": Observation("Bắt tay TLS 1.2 trở xuống (thấy nonce tường minh)",
                           "PCAP của client cũ, hoặc telemetry nonce"),
    "certificate": Observation("Chứng chỉ máy chủ", "Tệp chứng chỉ, hoặc PCAP kèm TLS key log"),
    "plaintext": Observation("Nội dung tầng ứng dụng", "TLS key log của phiên trong PCAP"),
    "nonce": Observation("Nonce và bản mã của dữ liệu ứng dụng",
                         "TLS key log, nếu dữ liệu mã hóa nằm trong phiên TLS"),
    "ssh": Observation("Bắt tay SSH", "PCAP có phiên SSH"),
    "vpn": Observation("Bắt tay IKE, Kerberos hoặc OpenVPN", "PCAP có phiên VPN hoặc Kerberos"),
    "whole_capture": Observation(
        "Bản bắt gói đầy đủ",
        "PCAP không cắt gói (tcpdump -s 0), đủ hai chiều, bắt từ trước khi kết nối"),
    "config": Observation("Cấu hình TLS/SSH", "sshd_config, nginx, Apache hoặc openssl.cnf"),
    "cert_file": Observation("Chứng chỉ, CSR hoặc khóa công khai dạng tệp",
                             "Tệp .pem, .crt, .csr, .pub"),
    "key_inventory": Observation("Kho khóa", "Bản export KMS hoặc inventory.yaml"),
    "key_events": Observation("Sự kiện sinh và dùng khóa/nonce",
                              "Telemetry JSONL (chỉ dấu vân tay HMAC)"),
    "restarts": Observation("Sự kiện qua nhiều lần khởi động hoặc nhiều worker",
                            "Telemetry có ít nhất hai boot_id hoặc worker_id"),
    "lifecycle": Observation("Trạng thái và hạn của khóa trong sự kiện",
                             "Telemetry có lifecycle_state hoặc expires_at"),
    "access_log": Observation("Log truy cập khóa/secret", "CloudTrail, Key Vault hoặc GCP audit"),
    "baseline": Observation("Mô tả hành vi bình thường",
                            "Log truy cập kèm baseline.yaml do người vận hành viết"),
    "host_log": Observation("Log tiến trình và tệp trên máy", "auditd hoặc Sysmon"),
    "components": Observation("Danh sách thư viện có phiên bản", "SBOM hoặc lockfile"),
}

# sign -> any one of these observations lets it be checked
NEEDS: dict[str, tuple[str, ...]] = {
    "K01.1": ("nonce",), "K01.2": ("nonce", "tls_old", "key_events"), "K01.3": ("nonce",),
    "K01.4": ("restarts",), "K02.1": ("key_events",),
    "K03.1": ("nonce",), "K03.2": ("key_events",), "K03.3": ("key_events",),
    "K03.4": ("key_events",), "K04.1": ("cert_file",),
    "K05.1": ("key_events", "cert_file"), "K05.2": ("plaintext",),
    "K06.1": ("key_inventory", "plaintext"), "K06.2": ("lifecycle",), "K06.3": ("key_events",),
    "K07.1": ("tls", "config"), "K07.2": ("ssh", "config"), "K07.3": ("vpn",),
    "K07.4": ("packets",), "K07.5": ("tls",), "K08.1": ("tls",),
    "K09.1": ("certificate",), "K09.2": ("cert_file", "config"),
    "K10.1": ("plaintext",), "K10.2": ("plaintext",), "K11.1": ("plaintext",),
    "K12.1": ("baseline",), "K12.2": ("access_log",), "K12.3": ("access_log",),
    "K12.4": ("access_log",), "K12.5": ("host_log",), "K13.1": ("components",),
}
# places a sign can live besides the ones in NEEDS; all must be visible before it is "not seen"
ALSO: dict[str, tuple[str, ...]] = {"K08.1": ("plaintext",)}
APPLICATION_DATA = {"plaintext", "nonce"}
UNREAD_TLS = "unread_tls"  # a marker: at least one TLS session was not decrypted
INCOMPLETE = "incomplete_capture"  # a marker: the capture does not hold all that was sent
FROM_CAPTURE = {"packets", "tls", "tls_old", "certificate", "plaintext", "nonce", "ssh", "vpn"}
COMPLETENESS = ("cut_packets", "one_sided_connections", "connections_without_start",
                "stream_gaps", "connections_with_unseen_bytes")
ATTACK = {"K12.1": "T1555.006", "K12.2": "T1555.006", "K12.3": "T1555.006",
          "K12.4": "T1485", "K12.5": "T1552.004"}
HOST_SOURCES = {"auditd", "sysmon"}


def observed(metadata: dict[str, dict[str, Any]]) -> set[str]:
    """`metadata`: part kind -> what that analyser stored about what it read."""
    seen: set[str] = set()
    capture = (metadata.get("capture") or {}).get("stats") or {}
    if capture.get("packets"):
        seen.add("packets")
    if capture.get("tls_sessions") or capture.get("dtls_sessions"):
        seen.add("tls")
    if any(capture.get(name) for name in COMPLETENESS):
        seen.add(INCOMPLETE)
    if capture.get("tls_not_decrypted"):
        seen.add(UNREAD_TLS)
    if capture.get("tls_before_13"):
        seen.add("tls_old")
    if capture.get("server_certificates"):
        seen.add("certificate")
    if capture.get("tls_decrypted") or capture.get("http_connections"):
        seen.add("plaintext")
    if capture.get("aead_files"):
        seen.add("nonce")
    if capture.get("ssh_sessions"):
        seen.add("ssh")
    if {"ike", "kerberos", "openvpn"} & {p.split("/")[-1] for p in capture.get("protocols") or {}}:
        seen.add("vpn")
    if "config" in metadata:
        seen.add("config")
    if "certificates" in metadata:
        seen |= {"cert_file", "certificate"}
    if "keys" in metadata:
        seen.add("key_inventory")
    telemetry = metadata.get("telemetry") or {}
    if telemetry.get("events"):
        seen.add("key_events")
        if telemetry.get("restart_or_worker_seen"):
            seen.add("restarts")
        if telemetry["events"] > telemetry.get("events_without_key_lifetime", 0):
            seen.add("lifecycle")
    hunt = (metadata.get("log") or {}).get("hunt") or {}
    sources = set(hunt.get("sources") or ())
    if sources and (hunt.get("baseline") or {}).get("source") not in (None, "learned"):
        seen.add("baseline")
    if sources - HOST_SOURCES:
        seen.add("access_log")
    if sources & HOST_SOURCES:
        seen.add("host_log")
    if "inventory" in metadata:
        seen.add("components")
    return seen


def table(seen: set[str], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per rule, one entry per sign."""
    by_sign: dict[str, list[str]] = {}
    for finding in findings:
        if (finding.get("review") or {}).get("decision") != "false_positive":
            by_sign.setdefault(finding["rule_id"], []).append(finding["finding_id"])
    rows = []
    for group in GROUPS.values():
        signs = []
        for rule in (r for r in RULES.values() if r.group == group.group_id):
            hits = by_sign.get(rule.rule_id, [])
            needs, also = NEEDS[rule.rule_id], ALSO.get(rule.rule_id, ())
            hidden = [o for o in also if o not in seen]
            if UNREAD_TLS in seen and APPLICATION_DATA & {*needs, *also}:
                hidden = hidden or ["plaintext"]
            if INCOMPLETE in seen and FROM_CAPTURE & {*needs, *also}:
                hidden = [*hidden, "whole_capture"]
            if hits:
                verdict, missing = FOUND, []
            elif not seen & set(needs):
                verdict, missing = BLIND, list(needs)
            else:
                verdict, missing = (PARTLY, hidden) if hidden else (NOT_SEEN, [])
            signs.append({"rule_id": rule.rule_id, "title": rule.title_vi, "finding_ids": hits,
                          "verdict": verdict,
                          "provide": [OBSERVATIONS[o].provide for o in missing]})
        verdicts = {s["verdict"] for s in signs}
        verdict = (FOUND if FOUND in verdicts else BLIND if verdicts == {BLIND} else
                   PARTLY if verdicts & {BLIND, PARTLY} else NOT_SEEN)
        rows.append({"group": group.group_id, "title": group.title_vi, "meaning": group.meaning_vi,
                     "verdict": verdict, "label": VERDICTS[verdict], "signs": signs})
    return rows


def next_inputs(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The inputs that would open the most signs that are still blind or partly checked, best
    first. This is the plan of the next collection step; a person decides and runs it."""
    opens: dict[str, set[str]] = {}
    for row in rows:
        for sign in row["signs"]:
            for provide in sign["provide"]:
                opens.setdefault(provide, set()).add(sign["rule_id"])
    return [{"provide": provide, "opens": sorted(signs)}
            for provide, signs in sorted(opens.items(), key=lambda x: (-len(x[1]), x[0]))]
