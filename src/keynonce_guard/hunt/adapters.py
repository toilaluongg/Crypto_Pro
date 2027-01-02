"""Normalise real audit-log formats into one secret-free event schema.

Supported inputs (auto-detected, parsed strictly as data):

* AWS CloudTrail: ``{"Records": [...]}`` files or JSON Lines of records (KMS, Secrets Manager).
* Azure Key Vault diagnostic logs: ``{"records": [...]}`` with ``category: AuditEvent``.
* GCP Cloud Audit Logs: JSON array or JSON Lines of LogEntry with ``protoPayload``.
* HashiCorp Vault audit device (file): JSON Lines; KV and transit engines.
* Linux auditd: raw ``type=SYSCALL``/``type=PATH`` text from ``/var/log/audit/audit.log``.
* Sysmon: JSON (Winlogbeat/Elastic/OTRF ``EventID`` style) or ``<Events><Event>`` XML.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePosixPath, PureWindowsPath
from xml.etree import ElementTree as ET  # DOCTYPE/ENTITY rejected before parsing

# canonical operations
SECRET_READ = "secret.read"
SECRET_CREATE = "secret.create"  # context for KN022, raises nothing by itself
KEY_USE = "key.use"
KEY_DESTROY = "key.destroy"
KEYFILE_READ = "keyfile.read"
KEYFILE_WRITE = "keyfile.write"
OTHER = "other"

SUCCESS, DENIED, ERROR = "success", "denied", "error"


class AdapterError(ValueError):
    pass


@dataclass
class AuditEvent:
    source: str            # cloudtrail | azure-keyvault | gcp-audit | vault | auditd | sysmon
    timestamp: datetime
    operation: str         # canonical operation above
    raw_operation: str     # vendor name, e.g. kms:Decrypt
    principal: str
    principal_type: str    # human | service | automation | unknown
    result: str            # success | denied | error
    resource: str          # resource identifier (fingerprinted before it leaves the scan)
    resource_type: str     # secret | kms-key | key-file | other
    event_id: str          # vendor event id, so a reviewer can find the raw record
    path: str              # input file
    line: int
    region: str | None = None
    source_ip: str | None = None
    process: str | None = None
    parent: str | None = None
    extra: dict[str, str] = field(default_factory=dict)
    more: tuple[str, ...] = ()  # the other resources of a call that names several

    @property
    def resources(self) -> tuple[str, ...]:
        return (self.resource, *self.more)


def _ts(value: object) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), UTC)
    text = str(value or "").strip()
    if not text:
        raise AdapterError("missing timestamp")
    text = text.replace("Z", "+00:00")
    if re.fullmatch(r".*\.\d{7,}\+00:00", text):  # Windows 100ns precision
        head, _, tail = text.partition(".")
        text = f"{head}.{tail[:6]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AdapterError(f"bad timestamp {text[:40]!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _s(value: object, limit: int = 300) -> str:
    return str(value if value is not None else "")[:limit]


# ------------------------------------------------------------------ CloudTrail
CLOUDTRAIL_OPS = {
    ("secretsmanager.amazonaws.com", "GetSecretValue"): SECRET_READ,
    ("secretsmanager.amazonaws.com", "BatchGetSecretValue"): SECRET_READ,
    ("secretsmanager.amazonaws.com", "DeleteSecret"): KEY_DESTROY,
    ("secretsmanager.amazonaws.com", "CreateSecret"): SECRET_CREATE,
    ("ssm.amazonaws.com", "PutParameter"): SECRET_CREATE,
    ("ssm.amazonaws.com", "GetParameter"): SECRET_READ,
    ("ssm.amazonaws.com", "GetParameters"): SECRET_READ,
    ("kms.amazonaws.com", "Decrypt"): KEY_USE,
    ("kms.amazonaws.com", "GenerateDataKey"): KEY_USE,
    ("kms.amazonaws.com", "GenerateDataKeyWithoutPlaintext"): KEY_USE,
    ("kms.amazonaws.com", "GenerateDataKeyPair"): KEY_USE,
    ("kms.amazonaws.com", "ReEncrypt"): KEY_USE,
    ("kms.amazonaws.com", "Sign"): KEY_USE,
    ("kms.amazonaws.com", "DisableKey"): KEY_DESTROY,
    ("kms.amazonaws.com", "ScheduleKeyDeletion"): KEY_DESTROY,
    ("kms.amazonaws.com", "DeleteImportedKeyMaterial"): KEY_DESTROY,
}


def _cloudtrail(record: dict, path: str, line: int) -> AuditEvent:
    source, name = record.get("eventSource", ""), record.get("eventName", "")
    operation = CLOUDTRAIL_OPS.get((source, name), OTHER)
    identity = record.get("userIdentity") or {}
    id_type = identity.get("type", "")
    principal = (identity.get("arn") or identity.get("invokedBy")
                 or identity.get("principalId") or "unknown")
    session_issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    if id_type == "AssumedRole" and session_issuer:
        principal = session_issuer  # stable role identity instead of per-session ARN
    ptype = {"AWSService": "automation", "AssumedRole": "service", "IAMUser": "human",
             "Root": "human", "FederatedUser": "human"}.get(id_type, "unknown")
    error = record.get("errorCode")
    result = SUCCESS if not error else DENIED if "AccessDenied" in error or \
        "Unauthorized" in error else ERROR
    params = record.get("requestParameters") or {}
    resource = (params.get("secretId") or params.get("keyId") or params.get("name")
                or next((r.get("ARN") for r in record.get("resources") or [] if r.get("ARN")), "")
                or "")
    # one GetParameters call reads up to 10 parameters, one BatchGetSecretValue up to 20
    several = params.get("names") or params.get("secretIdList") or []
    several = [n for n in several[:100] if isinstance(n, str)] if isinstance(several, list) else []
    if several:
        resource = several[0]
    if operation == SECRET_CREATE:  # later calls may name the secret by its ARN
        if params.get("overwrite") is True:
            operation = OTHER  # the parameter can be older than this log
        arn = (record.get("responseElements") or {}).get("arn")
        several = [resource, arn] if isinstance(arn, str) and arn else []
    rtype = "secret" if "secret" in source or "ssm" in source else (
        "kms-key" if "kms" in source else "other")
    return AuditEvent("cloudtrail", _ts(record.get("eventTime")), operation,
                      f"{source.split('.')[0]}:{name}", _s(principal), ptype, result,
                      _s(resource), rtype, _s(record.get("eventID") or f"line-{line}", 100),
                      path, line, region=record.get("awsRegion"),
                      source_ip=record.get("sourceIPAddress"),
                      extra={"user_agent": _s(record.get("userAgent"), 120)},
                      more=tuple(map(_s, several[1:])))


# ------------------------------------------------------------------ Azure Key Vault
AZURE_OPS = {
    "SecretGet": SECRET_READ, "SecretList": OTHER, "SecretBackup": SECRET_READ,
    "KeyDecrypt": KEY_USE, "KeyUnwrap": KEY_USE, "KeySign": KEY_USE, "KeyGet": OTHER,
    "KeyBackup": SECRET_READ, "CertificateGet": OTHER,
    "KeyDelete": KEY_DESTROY, "KeyPurge": KEY_DESTROY, "SecretDelete": KEY_DESTROY,
    "SecretPurge": KEY_DESTROY, "CertificateDelete": KEY_DESTROY, "VaultDelete": KEY_DESTROY,
}


def _azure(record: dict, path: str, line: int) -> AuditEvent:
    name = record.get("operationName", "")
    identity = (record.get("identity") or {}).get("claim") or {}
    upn = identity.get("upn") or identity.get(
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
    appid = identity.get("appid")
    principal = upn or (f"app:{appid}" if appid else identity.get("oid") or "unknown")
    status = str(record.get("resultSignature") or record.get("httpStatusCode") or "")
    result = SUCCESS if status in ("OK", "200", "Accepted", "202", "NoContent", "204") else (
        DENIED if status in ("Forbidden", "403", "Unauthorized", "401") else ERROR)
    props = record.get("properties") or {}
    resource = props.get("id") or record.get("resourceId") or ""
    rtype = "secret" if "/secrets/" in resource.lower() or name.startswith("Secret") else (
        "kms-key" if name.startswith("Key") else "other")
    return AuditEvent("azure-keyvault", _ts(record.get("time")), AZURE_OPS.get(name, OTHER),
                      f"keyvault:{name}", _s(principal), "human" if upn else "service", result,
                      _s(resource), rtype,
                      _s(record.get("correlationId") or record.get("id") or f"line-{line}", 100),
                      path, line, region=record.get("location"),
                      source_ip=record.get("callerIpAddress"),
                      extra={"client": _s(props.get("clientInfo"), 120)})


# ------------------------------------------------------------------ GCP audit
def _gcp_operation(method: str) -> str:
    short = method.rsplit(".", 1)[-1]
    if short in ("AccessSecretVersion",):
        return SECRET_READ
    if short in ("Decrypt", "AsymmetricDecrypt", "AsymmetricSign", "MacSign", "RawDecrypt"):
        return KEY_USE
    if short in ("DestroyCryptoKeyVersion", "DeleteSecret", "DestroySecretVersion",
                 "DisableSecretVersion"):
        return KEY_DESTROY
    return OTHER


def _gcp(entry: dict, path: str, line: int) -> AuditEvent:
    payload = entry.get("protoPayload") or {}
    method = payload.get("methodName", "")
    auth = payload.get("authenticationInfo") or {}
    principal = auth.get("principalEmail") or auth.get("principalSubject") or "unknown"
    code = (payload.get("status") or {}).get("code", 0) or 0
    result = SUCCESS if code == 0 else DENIED if code in (7, 16) else ERROR
    resource = payload.get("resourceName") or ""
    service = payload.get("serviceName", "")
    rtype = "secret" if "secretmanager" in service else "kms-key" if "kms" in service else "other"
    meta = payload.get("requestMetadata") or {}
    region = (((entry.get("resource") or {}).get("labels") or {}).get("location"))
    return AuditEvent("gcp-audit", _ts(entry.get("timestamp")), _gcp_operation(method),
                      f"{service.split('.')[0]}:{method.rsplit('.', 1)[-1]}", _s(principal),
                      "service" if principal.endswith("gserviceaccount.com") else "human",
                      result, _s(resource), rtype, _s(entry.get("insertId") or f"line-{line}", 100),
                      path, line, region=region, source_ip=meta.get("callerIp"),
                      extra={"user_agent": _s(meta.get("callerSuppliedUserAgent"), 120)})


# ------------------------------------------------------------------ HashiCorp Vault
VAULT_PEOPLE = ("userpass", "ldap", "oidc", "github", "okta", "root")


def _vault_operation(engine: str, verb: str, route: str) -> tuple[str, str]:
    """Canonical operation and resource type; ``route`` is the path below the mount."""
    head = route.split("/", 1)[0]
    if engine == "kv":
        if verb == "read" and head != "metadata":
            return SECRET_READ, "secret"
        if verb == "create" and head != "metadata":
            return SECRET_CREATE, "secret"
        if verb == "delete" or (verb == "update" and head == "destroy"):
            return KEY_DESTROY, "secret"
        return OTHER, "secret"
    if engine == "transit":
        if verb == "update" and head in ("decrypt", "rewrap", "sign", "hmac", "datakey"):
            return KEY_USE, "kms-key"
        if verb == "read" and head == "export":
            return SECRET_READ, "kms-key"
        if verb == "delete" and head == "keys":
            return KEY_DESTROY, "kms-key"
        return OTHER, "kms-key"
    return OTHER, "other"


def _vault(record: dict, path: str, line: int) -> AuditEvent | None:
    # Vault writes a request line and a response line for each operation, denied ones included;
    # only the response has the outcome, so only it becomes an event.
    if record["type"] != "response":
        return None
    request, auth = record["request"], record.get("auth") or {}
    where, verb = _s(request.get("path")), _s(request.get("operation"), 20)
    engine = _s(request.get("mount_type"), 40)
    route = where.removeprefix(request.get("mount_point") or "")
    operation, rtype = _vault_operation(engine, verb, route)
    name = _s(auth.get("display_name"))
    role = (auth.get("metadata") or {}).get("role_name")
    person = name.split("-", 1)[0] in VAULT_PEOPLE
    principal = f"{name}:{role}" if role else name or "unknown"
    error = record.get("error") or ""
    result = SUCCESS if not error else DENIED if "permission denied" in error else ERROR
    if operation == SECRET_READ and result == SUCCESS and not record.get("response"):
        result = ERROR  # nothing stored under this path, so nothing was read
    return AuditEvent("vault", _ts(record.get("time")), operation,
                      f"{engine or 'vault'}:{verb}:{route.split('/', 1)[0]}"[:80], principal,
                      "human" if person else "service" if name else "unknown", result, where,
                      rtype, _s(request.get("id") or f"line-{line}", 100), path, line,
                      source_ip=request.get("remote_address"),
                      extra={"user_agent": _s(((request.get("headers") or {}).get("user-agent")
                                               or [""])[0], 120)})


# ------------------------------------------------------------------ key-file heuristics
KEY_FILE = re.compile(
    r"(\.(key|pem|p12|pfx|jks|keystore|ppk|kdbx)$)|(^|/)(id_(rsa|dsa|ecdsa|ed25519))$|"
    r"(^|/)(private|secrets?)/", re.IGNORECASE)
PUBLIC_PEM = re.compile(r"(cert|chain|fullchain|ca-bundle|\.crt|\.pub|public)", re.IGNORECASE)


def is_private_key_path(path: str) -> bool:
    normalised = path.replace("\\", "/")
    return bool(KEY_FILE.search(normalised)) and not (
        normalised.lower().endswith(".pem") and PUBLIC_PEM.search(normalised.rsplit("/", 1)[-1]))


def _proc_name(image: str | None) -> str | None:
    if not image:
        return None
    return (PureWindowsPath(image).name if "\\" in image else PurePosixPath(image).name)[:80]


# ------------------------------------------------------------------ auditd
AUDIT_LINE = re.compile(r"^type=(\w+) msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$")
AUDIT_FIELD = re.compile(r'(\w+)=("([^"]*)"|\S+)')
OPENAT = {"257", "openat", "56"}  # x86_64 / aarch64 openat: flags in a2; open(2): flags in a1


def _open_for_write(syscall: dict[str, str]) -> bool:
    raw = syscall.get("a2" if syscall.get("syscall") in OPENAT else "a1", "0")
    try:
        flags = int(raw, 16)
    except ValueError:
        return False
    return bool(flags & 0o3) or bool(flags & 0o100)  # O_WRONLY/O_RDWR or O_CREAT


def _auditd(text: str, path: str) -> Iterator[AuditEvent]:
    groups: dict[str, dict] = {}
    order: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        match = AUDIT_LINE.match(raw.strip())
        if not match:
            continue
        kind, stamp, serial, rest = match.groups()
        fields = {k: (q if q is not None and v.startswith('"') else v)
                  for k, v, q in AUDIT_FIELD.findall(rest)}
        group = groups.get(serial)
        if group is None:
            group = groups[serial] = {"stamp": stamp, "line": number, "paths": [], "syscall": {}}
            order.append(serial)
        if kind == "SYSCALL":
            group["syscall"] = fields
        elif kind == "PATH" and fields.get("name"):
            group["paths"].append(fields["name"])
        elif kind == "CWD" and fields.get("cwd"):
            group["cwd"] = fields["cwd"]
    for serial in order:
        group = groups[serial]
        sc = group["syscall"]
        if not sc:
            continue
        key_paths = [p for p in group["paths"] if is_private_key_path(p)]
        if not key_paths:
            continue
        writing = _open_for_write(sc)
        uid = sc.get("auid") if sc.get("auid") not in (None, "4294967295", "-1") else sc.get("uid")
        yield AuditEvent(
            "auditd", _ts(float(group["stamp"])), KEYFILE_WRITE if writing else KEYFILE_READ,
            f"syscall:{sc.get('syscall', '?')}", f"uid:{uid}",
            "service" if uid and uid.isdigit() and int(uid) < 1000 else "human",
            SUCCESS if sc.get("success", "yes") == "yes" else DENIED,
            _s(key_paths[0]), "key-file", f"audit:{group['stamp']}:{serial}", path,
            group["line"], process=_proc_name(sc.get("exe") or sc.get("comm")),
            parent=f"ppid:{sc.get('ppid')}" if sc.get("ppid") else None,
            extra={"audit_key": _s(sc.get("key"), 60)})


# ------------------------------------------------------------------ Sysmon
KEY_EXPORT_CMD = re.compile(
    r"(certutil(\.exe)?\s+.*-exportpfx)|(export-pfxcertificate)|(crypto::(certificates|capi|cng))"
    r"|(openssl\s+(pkcs12|rsa|pkey|ec)\b.*-(in|out)\s)|(\bcat|\btype|\bcopy|\bxcopy|\bscp|\bcurl)"
    r"\s+[^|]*\.(key|pem|pfx|p12|ppk)\b", re.IGNORECASE)


def _sysmon_event(data: dict, event_id: int, timestamp: object, record_id: str, path: str,
                  line: int, host: str | None) -> AuditEvent | None:
    image = data.get("Image") or data.get("SourceImage")
    user = data.get("User") or "unknown"
    if event_id == 1:
        cmd = data.get("CommandLine", "")
        if not KEY_EXPORT_CMD.search(cmd):
            return None
        target = next((t for t in re.findall(r"[\w:\\/.\-]+\.(?:key|pem|pfx|p12|ppk)", cmd,
                                             re.IGNORECASE)), "key-export-command")
        operation, resource = KEYFILE_READ, target
    elif event_id == 11:
        target = data.get("TargetFilename", "")
        if not is_private_key_path(target):
            return None
        operation, resource = KEYFILE_WRITE, target
    else:
        return None
    return AuditEvent("sysmon", _ts(data.get("UtcTime") or timestamp), operation,
                      f"sysmon:{event_id}", _s(user),
                      "service" if user.upper().startswith(("NT AUTHORITY", "SYSTEM")) else "human",
                      SUCCESS, _s(resource), "key-file", _s(record_id, 100), path, line,
                      process=_proc_name(image), parent=_proc_name(data.get("ParentImage")),
                      extra={"host": _s(host, 80)})


def _sysmon_json(obj: dict, path: str, line: int) -> AuditEvent | None:
    winlog = obj.get("winlog") or {}
    event_id = obj.get("EventID") or winlog.get("event_id") or (obj.get("event") or {}).get("code")
    data = winlog.get("event_data") or obj.get("EventData") or obj
    return _sysmon_event(data, int(event_id), obj.get("@timestamp") or obj.get("TimeCreated"),
                         str(obj.get("RecordNumber") or winlog.get("record_id") or f"line-{line}"),
                         path, line, obj.get("Hostname") or obj.get("Computer")
                         or (obj.get("host") or {}).get("name"))


def _sysmon_xml(text: str, path: str) -> Iterator[AuditEvent]:
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise AdapterError("XML DOCTYPE/ENTITY is not accepted")
    root = ET.fromstring(text)  # DOCTYPE/ENTITY rejected above
    for index, event in enumerate(root.iter(), 1):
        if not event.tag.endswith("Event") or event.tag.endswith("EventData"):
            continue
        system = next((c for c in event if c.tag.endswith("System")), None)
        data_el = next((c for c in event if c.tag.endswith("EventData")), None)
        if system is None or data_el is None:
            continue
        values = {c.tag.rsplit("}", 1)[-1]: (c.text or "") for c in system}
        created = next((c.get("SystemTime") for c in system if c.tag.endswith("TimeCreated")), None)
        data = {d.get("Name"): (d.text or "") for d in data_el if d.get("Name")}
        item = _sysmon_event(data, int(values.get("EventID", "0") or 0), created,
                             values.get("EventRecordID") or f"event-{index}", path, index,
                             values.get("Computer"))
        if item is not None:
            yield item


# ------------------------------------------------------------------ detection
def _json_items(text: str) -> tuple[list[dict], bool]:
    """Return (objects, jsonl) for a JSON document, JSON array or JSON Lines."""
    stripped = text.lstrip()
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        items = []
        for number, raw in enumerate(text.splitlines(), 1):
            if raw.strip():
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise AdapterError(f"line {number}: invalid JSON") from exc
                if isinstance(value, dict):
                    items.append(value)
        return items, True
    if isinstance(doc, dict):
        for key in ("Records", "records", "entries", "events"):
            if isinstance(doc.get(key), list):
                return [i for i in doc[key] if isinstance(i, dict)], False
        return [doc], False
    if isinstance(doc, list):
        return [i for i in doc if isinstance(i, dict)], False
    raise AdapterError("unsupported JSON document")


def detect(obj: dict) -> str | None:
    if "eventSource" in obj and "eventName" in obj:
        return "cloudtrail"
    if obj.get("category") == "AuditEvent" or ("operationName" in obj and "identity" in obj):
        return "azure-keyvault"
    if "protoPayload" in obj:
        return "gcp-audit"
    if obj.get("type") in ("request", "response") and isinstance(obj.get("request"), dict) \
            and "path" in obj["request"]:
        return "vault"
    if "EventID" in obj or "winlog" in obj or ((obj.get("event") or {}).get("module") == "sysmon"):
        return "sysmon"
    return None


PARSERS = {"cloudtrail": _cloudtrail, "azure-keyvault": _azure, "gcp-audit": _gcp, "vault": _vault,
           "sysmon": _sysmon_json}


def parse_log(name: str, data: bytes) -> tuple[list[AuditEvent], dict[str, int]]:
    """Parse one file. Returns events and per-format counts of records seen."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AdapterError(f"{name}: not UTF-8 text") from exc
    stripped = text.lstrip()
    if stripped.startswith("type=") or AUDIT_LINE.match(stripped.split("\n", 1)[0]):
        events = list(_auditd(text, name))
        return events, {"auditd": sum(1 for ln in text.splitlines() if "type=SYSCALL" in ln)}
    if stripped.startswith("<"):
        events = list(_sysmon_xml(text, name))
        return events, {"sysmon": text.count("</Event>")}
    items, _ = _json_items(text)
    events: list[AuditEvent] = []
    seen: dict[str, int] = {}
    for line, obj in enumerate(items, 1):
        kind = detect(obj)
        if kind is None:
            seen["unrecognized"] = seen.get("unrecognized", 0) + 1
            continue
        seen[kind] = seen.get(kind, 0) + 1
        try:
            event = PARSERS[kind](obj, name, line)
        except (AdapterError, TypeError, ValueError, AttributeError) as exc:
            seen["malformed"] = seen.get("malformed", 0) + 1
            if seen["malformed"] > 1000:
                raise AdapterError(f"{name}: too many malformed records") from exc
            continue
        if event is not None:
            events.append(event)
    return events, seen
