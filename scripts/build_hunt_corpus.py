"""Build the labelled hunting corpus (experiment E5) in real vendor log formats.

Every case is synthetic but follows the documented record schemas:

* AWS CloudTrail record contents (docs.aws.amazon.com/awscloudtrail/latest/userguide/
  cloudtrail-event-reference-record-contents.html)
* Azure Key Vault logging (learn.microsoft.com/azure/key-vault/general/logging)
* GCP Cloud Audit Logs LogEntry/AuditLog (cloud.google.com/logging/docs/audit/understanding-audit-logs)
* Linux audit SYSCALL/PATH records (auditd, ``ausearch --raw`` format)
* Sysmon event schema EID 1/11 (learn.microsoft.com/sysinternals/downloads/sysmon)

Each positive case has a benign control that differs only in the property the analytic keys on
(known principal, automation role, below threshold, expected process). Labels are written
before running the analytics and are not edited to fit results.

Run: python scripts/build_hunt_corpus.py   (deterministic; overwrites corpus/hunt)
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "corpus" / "hunt"
T0 = datetime(2026, 11, 2, 1, 0, tzinfo=UTC)
ACCOUNT = "111122223333"
APP_ROLE = f"arn:aws:iam::{ACCOUNT}:role/payments-api"
ROTATION_ROLE = f"arn:aws:iam::{ACCOUNT}:role/key-rotation-automation"
DEPLOY_ROLE = f"arn:aws:iam::{ACCOUNT}:role/ci-deploy"
MALLORY = f"arn:aws:iam::{ACCOUNT}:user/mallory"
OPS_USER = f"arn:aws:iam::{ACCOUNT}:user/ops-oncall"


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ CloudTrail
def ct(t: datetime, n: int, source: str, name: str, principal: str, *, kind: str = "AssumedRole",
       error: str | None = None, region: str = "ap-southeast-1", resource: str = "") -> dict:
    identity: dict = {"type": kind, "accountId": ACCOUNT}
    if kind == "AssumedRole":
        identity |= {"arn": principal.replace(":role/", ":assumed-role/").replace(
            "iam::", "sts::") + "/session-1", "principalId": f"AROAEXAMPLE{n}:session-1",
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": principal}}}
    elif kind == "AWSService":
        identity = {"type": "AWSService", "invokedBy": principal}
    else:
        identity |= {"arn": principal, "principalId": f"AIDAEXAMPLE{n}", "userName":
                     principal.rsplit("/", 1)[-1]}
    params = ({"secretId": resource} if "secretsmanager" in source else {"keyId": resource})
    record = {"eventVersion": "1.09", "userIdentity": identity, "eventTime": iso(t),
              "eventSource": source, "eventName": name, "awsRegion": region,
              "sourceIPAddress": "10.0.1.15", "userAgent": "aws-sdk-go-v2/1.30",
              "requestParameters": params, "responseElements": None,
              "eventID": f"00000000-0000-4000-8000-{n:012d}", "readOnly": name.startswith(
                  ("Get", "Decrypt")), "eventType": "AwsApiCall", "managementEvent": True,
              "recipientAccountId": ACCOUNT, "eventCategory": "Management"}
    if error:
        record |= {"errorCode": error, "errorMessage": "User is not authorized"}
    return record


SM, KMS = "secretsmanager.amazonaws.com", "kms.amazonaws.com"


def secret(i: int) -> str:
    return f"arn:aws:secretsmanager:ap-southeast-1:{ACCOUNT}:secret:prod/app-{i:02d}-AbCdEf"


KEY = f"arn:aws:kms:ap-southeast-1:{ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"


def routine(n0: int = 0, hours: int = 12) -> list[dict]:
    """Normal traffic: the app role reads its DB secret and decrypts with KMS every hour."""
    out = []
    for h in range(hours):
        t = T0 + timedelta(hours=h)
        out.append(ct(t, n0 + 2 * h, SM, "GetSecretValue", APP_ROLE, resource=secret(1)))
        out.append(ct(t + timedelta(seconds=5), n0 + 2 * h + 1, KMS, "Decrypt", APP_ROLE,
                      resource=KEY))
    return out


def cloudtrail_cases() -> dict[str, tuple[dict, list[str], str | None]]:
    late = T0 + timedelta(hours=10, minutes=30)
    cases: dict[str, tuple[dict, list[str], str | None]] = {}
    cases["ct-new-principal"] = (
        {"Records": [*routine(), ct(late, 900, SM, "GetSecretValue", MALLORY, kind="IAMUser",
                                    resource=secret(1))]}, ["KN021"], None)
    cases["ct-new-principal-benign"] = (
        {"Records": [*routine(), ct(late, 900, SM, "GetSecretValue", APP_ROLE,
                                    resource=secret(1))]}, [], None)
    cases["ct-unusual-region"] = (
        {"Records": [*routine(), ct(late, 900, KMS, "Decrypt", APP_ROLE, region="sa-east-1",
                                    resource=KEY)]}, ["KN021"], None)
    burst = [ct(late + timedelta(seconds=4 * i), 1000 + i, SM, "GetSecretValue", OPS_USER,
                kind="IAMUser", resource=secret(i)) for i in range(25)]
    baseline = ("principals:\n"
                f"  - {APP_ROLE}\n  - {OPS_USER}\n  - {DEPLOY_ROLE}\n"
                "automation_principals:\n"
                f"  - arn:aws:iam::{ACCOUNT}:role/ci-*\n"
                f"  - arn:aws:iam::{ACCOUNT}:role/key-rotation-*\n"
                "regions: [ap-southeast-1]\nburst_threshold: 10\nburst_window_seconds: 300\n")
    cases["ct-burst"] = ({"Records": [*routine(), *burst]}, ["KN022"], baseline)
    deploy_burst = [ct(late + timedelta(seconds=4 * i), 1000 + i, SM, "GetSecretValue",
                       DEPLOY_ROLE, resource=secret(i)) for i in range(25)]
    cases["ct-burst-benign-automation"] = ({"Records": [*routine(), *deploy_burst]}, [], baseline)
    denied = [ct(late + timedelta(seconds=20 * i), 1100 + i, SM, "GetSecretValue", OPS_USER,
                 kind="IAMUser", error="AccessDenied", resource=secret(7)) for i in range(4)]
    success = ct(late + timedelta(minutes=3), 1110, SM, "GetSecretValue", OPS_USER,
                 kind="IAMUser", resource=secret(7))
    cases["ct-denied-then-success"] = ({"Records": [*routine(), *denied, success]}, ["KN023"],
                                       baseline)
    cases["ct-denied-then-success-benign"] = (
        {"Records": [*routine(), denied[0], success]}, [], baseline)
    cases["ct-schedule-key-deletion"] = (
        {"Records": [*routine(), ct(late, 1200, KMS, "ScheduleKeyDeletion", MALLORY,
                                    kind="IAMUser", resource=KEY)]}, ["KN024"], baseline)
    cases["ct-disable-key-benign-rotation"] = (
        {"Records": [*routine(), ct(late, 1200, KMS, "DisableKey", ROTATION_ROLE,
                                    resource=KEY)]}, [], baseline)
    return cases


# ------------------------------------------------------------------ Azure Key Vault
VAULT = ("/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/PROD/PROVIDERS/"
         "MICROSOFT.KEYVAULT/VAULTS/PAYMENTS-KV")
APP_ID = "11111111-2222-3333-4444-555555555555"


def az(t: datetime, n: int, op: str, *, upn: str | None = None, appid: str | None = APP_ID,
       status: str = "OK", obj: str = "secrets/db-password") -> dict:
    claim = {"upn": upn} if upn else {"appid": appid, "oid": f"oid-{appid}"}
    return {"time": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "resourceId": VAULT,
            "operationName": op, "operationVersion": "7.4", "category": "AuditEvent",
            "resultType": "Success" if status == "OK" else "Failure",
            "resultSignature": status, "durationMs": "12", "callerIpAddress": "10.1.2.3",
            "correlationId": f"aaaaaaaa-0000-4000-8000-{n:012d}", "identity": {"claim": claim},
            "properties": {"id": f"https://payments-kv.vault.azure.net/{obj}/0123456789abcdef",
                           "clientInfo": "azsdk-python-keyvault-secrets/4.8.0",
                           "httpStatusCode": 200 if status == "OK" else 403},
            "location": "southeastasia"}


def azure_cases() -> dict[str, tuple[dict, list[str], str | None]]:
    normal = [az(T0 + timedelta(hours=h), h, "SecretGet") for h in range(12)]
    late = T0 + timedelta(hours=10, minutes=45)
    return {
        "az-new-principal": ({"records": [*normal, az(late, 500, "SecretGet",
                                                       upn="eve@contoso.example")]},
                             ["KN021"], None),
        "az-new-principal-benign": ({"records": [*normal, az(late, 500, "SecretGet")]}, [],
                                    None),
        "az-key-purge": ({"records": [*normal, az(late, 501, "KeyDelete",
                                                   upn="eve@contoso.example", obj="keys/cmk"),
                                      az(late + timedelta(minutes=1), 502, "KeyPurge",
                                         upn="eve@contoso.example", obj="keys/cmk")]},
                         ["KN024"], None),
        "az-key-delete-benign-automation": (
            {"records": [*normal, az(late, 501, "KeyDelete", appid="rotation-automation-app",
                                     obj="keys/old-cmk")]}, [],
            ("automation_principals:\n  - 'app:rotation-automation-*'\n"
             f"principals:\n  - 'app:{APP_ID}'\n")),
    }


# ------------------------------------------------------------------ GCP audit
SA_APP = "payments-api@prod-project.iam.gserviceaccount.com"


def gcp(t: datetime, n: int, method: str, principal: str, *, code: int = 0,
        resource: str = "projects/prod-project/secrets/db-password/versions/latest") -> dict:
    service = "secretmanager.googleapis.com" if "secret" in method.lower() else \
        "cloudkms.googleapis.com"
    entry = {"protoPayload": {
        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
        "status": {"code": code} if code else {},
        "authenticationInfo": {"principalEmail": principal},
        "requestMetadata": {"callerIp": "10.2.0.7",
                            "callerSuppliedUserAgent": "grpc-go/1.64"},
        "serviceName": service, "methodName": method, "resourceName": resource},
        "insertId": f"gcp-{n:08d}", "resource": {"type": "audited_resource",
                                                 "labels": {"location": "asia-southeast1"}},
        "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "severity": "INFO",
        "logName": "projects/prod-project/logs/cloudaudit.googleapis.com%2Fdata_access"}
    if code:
        entry["severity"] = "ERROR"
    return entry


ACCESS_M = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"


def gcp_cases() -> dict[str, tuple[str, list[str], str | None]]:
    normal = [gcp(T0 + timedelta(hours=h), h, ACCESS_M, SA_APP) for h in range(12)]
    late = T0 + timedelta(hours=10, minutes=20)
    intruder = "build-runner@prod-project.iam.gserviceaccount.com"

    def secret_res(i: int) -> str:
        return f"projects/prod-project/secrets/svc-{i:02d}/versions/latest"

    burst = [gcp(late + timedelta(seconds=3 * i), 100 + i, ACCESS_M, SA_APP,
                 resource=secret_res(i)) for i in range(15)]
    small = burst[:5]
    denied = [gcp(late + timedelta(seconds=30 * i), 200 + i, ACCESS_M, intruder, code=7)
              for i in range(3)]
    ok = gcp(late + timedelta(minutes=4), 210, ACCESS_M, intruder)

    def jsonl(items: list[dict]) -> str:
        return "\n".join(json.dumps(i, sort_keys=True) for i in items) + "\n"

    base = f"principals:\n  - {SA_APP}\n  - {intruder}\nburst_threshold: 10\n"
    return {
        "gcp-burst": (jsonl([*normal, *burst]), ["KN022"], base),
        "gcp-burst-benign-below-threshold": (jsonl([*normal, *small]), [], base),
        "gcp-denied-then-success": (jsonl([*normal, *denied, ok]), ["KN023"], base),
        "gcp-denied-benign-no-success": (jsonl([*normal, *denied]), [], base),
    }


# ------------------------------------------------------------------ auditd
def audit_record(t: datetime, serial: int, exe: str, path: str, uid: int = 0,
                 syscall: int = 257, flags: str = "80000") -> str:
    stamp = f"{t.timestamp():.3f}"
    comm = exe.rsplit("/", 1)[-1]
    return (f'type=SYSCALL msg=audit({stamp}:{serial}): arch=c000003e syscall={syscall} '
            f'success=yes exit=3 a0=ffffff9c a1=7ffd2a1b a2={flags} a3=0 items=1 ppid=1201 '
            f'pid={4000 + serial} auid={uid} uid={uid} gid=0 euid={uid} tty=pts0 ses=3 '
            f'comm="{comm}" exe="{exe}" key="tls_private_keys"\n'
            f'type=CWD msg=audit({stamp}:{serial}): cwd="/root"\n'
            f'type=PATH msg=audit({stamp}:{serial}): item=0 name="{path}" inode=393218 '
            f'dev=08:01 mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL\n')


def auditd_cases() -> dict[str, tuple[str, list[str], str | None]]:
    key = "/etc/ssl/private/payments.key"
    normal = "".join(audit_record(T0 + timedelta(hours=h), 100 + h, "/usr/sbin/nginx", key)
                     for h in range(12))
    late = T0 + timedelta(hours=10, minutes=5)
    return {
        "auditd-key-read-unexpected": (
            normal + audit_record(late, 900, "/usr/bin/python3.12", key, uid=1001),
            ["KN025"], None),
        "auditd-key-read-benign-nginx": (normal + audit_record(late, 900, "/usr/sbin/nginx", key),
                                         [], None),
        "auditd-public-cert-benign": (
            normal + audit_record(late, 900, "/usr/bin/cat", "/etc/ssl/certs/fullchain.pem",
                                  uid=1001), [], None),
    }


# ------------------------------------------------------------------ Sysmon
def sysmon_xml(events: list[tuple[int, datetime, dict[str, str]]]) -> str:
    out = ['<?xml version="1.0" encoding="utf-8"?>\n<Events>']
    for n, (eid, t, data) in enumerate(events, 1):
        fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
        out.append(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            '<Provider Name="Microsoft-Windows-Sysmon" '
            'Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>'
            f"<EventID>{eid}</EventID><Version>5</Version><Level>4</Level>"
            f'<TimeCreated SystemTime="{t.strftime("%Y-%m-%dT%H:%M:%S.%f0Z")}"/>'
            f"<EventRecordID>{1000 + n}</EventRecordID>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
            "<Computer>WEB01.corp.example</Computer></System>"
            f"<EventData><Data Name=\"UtcTime\">{t.strftime('%Y-%m-%d %H:%M:%S.000')}</Data>"
            f"{fields}</EventData></Event>")
    out.append("</Events>\n")
    return "\n".join(out)


def sysmon_cases() -> dict[str, tuple[str, list[str], str | None]]:
    late = T0 + timedelta(hours=10)
    proc = {"ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice"}
    noise = [(1, T0 + timedelta(hours=h), {"Image": r"C:\Windows\System32\ipconfig.exe",
                                           "CommandLine": "ipconfig /all", **proc})
             for h in range(12)]
    export = (1, late, {"Image": r"C:\Windows\System32\certutil.exe",
                        "CommandLine": r"certutil -p P@ss -exportPFX My 7a3c C:\Users\Public\w.pfx",
                        **proc})
    drop = (11, late, {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                       "TargetFilename": r"C:\Users\Public\Downloads\server.key",
                       "User": r"CORP\alice"})
    benign_file = (11, late, {"Image": r"C:\Windows\explorer.exe",
                              "TargetFilename": r"C:\Users\alice\Documents\notes.txt",
                              "User": r"CORP\alice"})
    winlogbeat = [{"@timestamp": iso(T0 + timedelta(hours=h)), "winlog": {
        "event_id": 1, "record_id": 50 + h, "computer_name": "WEB02",
        "event_data": {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami",
                       "User": "CORP\\bob", "UtcTime": (T0 + timedelta(hours=h)).strftime(
                           "%Y-%m-%d %H:%M:%S.000")}}} for h in range(12)]
    pkcs = {"@timestamp": iso(late), "winlog": {"event_id": 1, "record_id": 99,
            "event_data": {"Image": "C:\\Program Files\\OpenSSL\\bin\\openssl.exe",
                           "CommandLine": "openssl pkcs12 -in C:\\certs\\web.pfx -nodes -out "
                                          "C:\\Temp\\web.pem", "User": "CORP\\bob",
                           "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                           "UtcTime": late.strftime("%Y-%m-%d %H:%M:%S.000")}}}

    def jsonl(items: list[dict]) -> str:
        return "\n".join(json.dumps(i, sort_keys=True) for i in items) + "\n"

    return {
        "sysmon-certutil-export": (sysmon_xml([*noise, export]), ["KN025"], None),
        "sysmon-key-file-dropped": (sysmon_xml([*noise, drop]), ["KN025"], None),
        "sysmon-benign-file-create": (sysmon_xml([*noise, benign_file]), [], None),
        "sysmon-winlogbeat-openssl-pkcs12": (jsonl([*winlogbeat, pkcs]), ["KN025"], None),
        "sysmon-winlogbeat-benign": (jsonl(winlogbeat), [], None),
    }


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "cases").mkdir(parents=True)
    manifest = {"schema_version": "1.0", "experiment": "E5 hunting analytics",
                "note": "Synthetic records in documented vendor schemas; each positive has a "
                        "benign control. Labels fixed before running analytics. Controlled "
                        "corpus only: not evidence of accuracy on production logs.",
                "rules": ["KN021", "KN022", "KN023", "KN024", "KN025"], "cases": []}
    groups = [
        ("cloudtrail.json", cloudtrail_cases(), "cloudtrail"),
        ("keyvault-audit.json", azure_cases(), "azure-keyvault"),
        ("gcp-audit.jsonl", gcp_cases(), "gcp-audit"),
        ("audit.log", auditd_cases(), "auditd"),
        (None, sysmon_cases(), "sysmon"),
    ]
    for filename, cases, source in groups:
        for case_id, (content, expected, baseline) in cases.items():
            folder = OUT / "cases" / case_id
            folder.mkdir()
            name = filename or ("sysmon.jsonl" if "winlogbeat" in case_id else "sysmon.xml")
            text = content if isinstance(content, str) else json.dumps(content, indent=1,
                                                                       sort_keys=True)
            (folder / name).write_text(text, encoding="utf-8")
            if baseline:
                (folder / "baseline.yaml").write_text(baseline, encoding="utf-8")
            manifest["cases"].append({"case_id": case_id, "source": source, "files": [name],
                                      "baseline": "baseline.yaml" if baseline else None,
                                      "expected_rules": sorted(expected),
                                      "label": "positive" if expected else "benign_control"})
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(manifest['cases'])} cases to {OUT}")


if __name__ == "__main__":
    main()
