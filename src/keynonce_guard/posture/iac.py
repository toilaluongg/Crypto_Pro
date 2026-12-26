"""Cloud, Kubernetes and service-mesh settings that weaken key custody or service identity.

Files are parsed as data and never applied. A value that is a variable or an expression is unknown,
and an unknown value is never reported.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import tree_sitter_hcl
import yaml
from tree_sitter import Language, Parser

HCL = Language(tree_sitter_hcl.language())
WORLD = {"0.0.0.0/0", "::/0", "*", "Internet", "Any", "any"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 2375: "Docker", 2379: "etcd",
               6443: "Kubernetes API", 10250: "kubelet", 8200: "Vault", 3306: "MySQL",
               5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
SECRET_NAME = re.compile(r"(?i)(?:pass(?:word|wd)|secret|private_?key|api_?key|access_?key|token)$")
PLACEHOLDER = re.compile(r"(?i)^(?:|change_?(?:me|it).*|x{3,}|\*+|<.*>|\$[({].*|todo|your[-_].*|password|"
                         r"secret|dummy.*|placeholder.*|replace.*|(.)\1*|.*example.*)$")
SECRET_ASSIGN = re.compile(r"(?im)^\s*(?:export\s+)?([A-Z][A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|"
                           r"API_KEY|ACCESS_KEY|PRIVATE_KEY))=[\"']?([^\s\"'$`]{6,})")


@dataclass
class Resource:
    kind: str
    name: str
    path: str
    line: int
    body: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Risk:
    reason: str
    path: str
    line: int
    resource: str
    detail: str


class Unknown:
    """A value that only exists when the configuration is applied. Keeps the text for references."""

    def __init__(self, text: str) -> None:
        self.text = text


# ---- reading


def _hcl_value(node: Any) -> Any:
    text = node.text.decode("utf-8", "replace")
    if node.type in ("expression", "literal_value", "collection_value", "template_expr") and (
            len(node.named_children) == 1):
        return _hcl_value(node.named_children[0])
    if node.type == "bool_lit":
        return text == "true"
    if node.type == "numeric_lit":
        return int(text) if text.isdigit() else Unknown(text)
    if node.type == "string_lit":
        return text[1:-1]
    if node.type == "quoted_template" or node.type == "heredoc_template":
        return Unknown(text)
    if node.type == "tuple":
        return [_hcl_value(c) for c in node.named_children if c.type == "expression"]
    if node.type == "object":
        out = {}
        for item in node.named_children:
            parts = [c for c in item.named_children if c.type == "expression"]
            if item.type == "object_elem" and len(parts) == 2:
                out[parts[0].text.decode().strip('"')] = _hcl_value(parts[1])
        return out
    if node.type == "function_call" or text.startswith("jsonencode"):
        match = re.match(r"jsonencode\s*\(", text)
        inner = [c for c in _walk(node) if c.type == "object"] if match else []
        if inner:
            return _hcl_value(inner[0])
    return Unknown(text)


def _walk(node: Any) -> Iterator[Any]:
    stack = [node]
    while stack:
        item = stack.pop(0)
        yield item
        stack[:0] = item.named_children


def _hcl_body(node: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for child in node.named_children:
        if child.type == "attribute":
            name, value = child.named_children[0], child.named_children[-1]
            out[name.text.decode()] = _hcl_value(value)
        elif child.type == "block":
            head = child.named_children[0].text.decode()
            body = next((c for c in child.named_children if c.type == "body"), None)
            out.setdefault(head, [])
            if isinstance(out[head], list):
                out[head].append(_hcl_body(body) if body else {})
    return out


def read_terraform(path: str, text: str) -> list[Resource]:
    root = Parser(HCL).parse(text.encode()).root_node
    out = []
    for block in (n for top in root.named_children if top.type == "body"
                  for n in top.named_children if n.type == "block"):
        words = [c.text.decode().strip('"') for c in block.named_children
                 if c.type in ("identifier", "string_lit")]
        body = next((c for c in block.named_children if c.type == "body"), None)
        if len(words) == 3 and words[0] in ("resource", "data") and body:
            kind = words[1] if words[0] == "resource" else "data." + words[1]
            out.append(Resource(kind, words[2], path, block.start_point[0] + 1, _hcl_body(body)))
    return out


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda loader, suffix, node: Unknown(suffix))


TEMPLATE_BLANK = re.compile(r"\{\{[^{}\n]*\}\}")


def _yaml(text: str) -> Any:
    try:
        return yaml.load(text, Loader=_Loader)
    except (yaml.YAMLError, RecursionError, ValueError):
        return None


def read_kubernetes(path: str, text: str) -> list[Resource]:
    out, line = [], 1
    for part in re.split(r"(?m)^---.*$", text):
        doc = _yaml(part)
        if doc is None and "{{" in part:  # a template: read it with its blanks left as blanks
            doc = _yaml(TEMPLATE_BLANK.sub('"${template}"', part))
        items = doc.get("items") if isinstance(doc, dict) and doc.get("kind") == "List" else [doc]
        for item in items or []:
            if isinstance(item, dict) and item.get("kind") and item.get("apiVersion"):
                first = len(part) - len(part.lstrip("\n"))
                out.append(Resource("k8s." + str(item["kind"]),
                                    str((item.get("metadata") or {}).get("name", "?")),
                                    path, line + first, item))
        line += part.count("\n")
    return out


# ---- helpers


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def _policy(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Unknown) and value.text.startswith("<<"):
        value = value.text.split("\n", 1)[-1].rsplit("\n", 1)[0]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if not isinstance(value, dict):
        return []
    return [s for s in _list(value.get("Statement")) if isinstance(s, dict)]


def _allows(statements: list[dict[str, Any]], *actions: str) -> bool:
    """One policy grants each action on every resource, without a condition."""
    def one(action: str) -> bool:
        for s in statements:
            if s.get("Effect") != "Allow" or s.get("Condition") or "*" not in _list(
                    s.get("Resource")):
                continue
            for granted in _list(s.get("Action")):
                if isinstance(granted, str) and re.fullmatch(
                        re.escape(granted).replace(r"\*", ".*"), action, re.IGNORECASE):
                    return True
        return False
    return all(one(a) for a in actions)


def _open_ports(low: Any, high: Any, protocol: Any) -> list[int]:
    if str(protocol) in ("-1", "all", "*"):
        return sorted(ADMIN_PORTS)
    if not isinstance(low, int) or not isinstance(high, int):
        return []
    return [p for p in sorted(ADMIN_PORTS) if low <= p <= high]


# ---- rules


def _network(r: Resource) -> Iterator[tuple[str, str]]:
    b, rules = r.body, []
    if r.kind == "aws_security_group":
        rules = [x for x in _list(b.get("ingress")) if isinstance(x, dict)]
    elif r.kind == "aws_security_group_rule" and b.get("type") == "ingress":
        rules = [b]
    elif r.kind == "aws_vpc_security_group_ingress_rule":
        rules = [{**b, "cidr_blocks": [b.get("cidr_ipv4")], "protocol": b.get("ip_protocol")}]
    elif r.kind == "openstack_networking_secgroup_rule_v2" and b.get("direction") == "ingress":
        rules = [{"cidr_blocks": [b.get("remote_ip_prefix")], "from_port": b.get("port_range_min"),
                  "to_port": b.get("port_range_max"), "protocol": b.get("protocol")}]
    elif r.kind == "google_compute_firewall" and b.get("direction", "INGRESS") == "INGRESS":
        for allow in _list(b.get("allow")):
            for port in _list(allow.get("ports")) if isinstance(allow, dict) else []:
                ends = [int(x) for x in str(port).split("-") if x.isdigit()]
                if ends:
                    rules.append({"cidr_blocks": b.get("source_ranges"), "from_port": ends[0],
                                  "to_port": ends[-1], "protocol": allow.get("protocol")})
    for rule in rules:
        sources = _list(rule.get("cidr_blocks")) + _list(rule.get("ipv6_cidr_blocks"))
        if any(isinstance(s, str) and s in WORLD for s in sources):
            ports = _open_ports(rule.get("from_port"), rule.get("to_port"), rule.get("protocol"))
            if ports and BASTION.search(f"{r.path} {r.name} {b.get('name')} {b.get('description')}"):
                yield "BASTION_SSH_OPEN_TO_INTERNET", ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
            elif ports:
                yield "ADMIN_PORT_OPEN_TO_INTERNET", ", ".join(
                    f"{ADMIN_PORTS[p]} ({p})" for p in ports)
    if r.kind == "openstack_networking_port_v2":
        for pair in _list(b.get("allowed_address_pairs")):
            if isinstance(pair, dict) and pair.get("ip_address") in WORLD:
                yield "PORT_ANTI_SPOOFING_DISABLED", "allowed_address_pairs 0.0.0.0/0"


def _storage(r: Resource) -> Iterator[tuple[str, str]]:
    b = r.body
    if r.kind == "aws_snapshot_create_volume_permission" and b.get("account_id") == "all":
        yield "SNAPSHOT_SHARED_WITH_EVERYONE", "account_id = all"
    if r.kind in ("aws_s3_bucket", "aws_s3_bucket_acl") and str(b.get("acl")).startswith(
            "public-read"):
        yield ("BUCKET_PUBLIC_WEBSITE" if b.get("website") else "BUCKET_PUBLIC"), f"acl = {b['acl']}"
    if r.kind == "aws_s3_bucket_policy":
        for s in _policy(b.get("policy")):
            who = s.get("Principal")
            if (s.get("Effect") == "Allow" and not s.get("Condition")
                    and "*" in (_list(who.get("AWS")) if isinstance(who, dict) else _list(who))):
                meant = PUBLIC_ON_PURPOSE.search(f"{r.name} {s.get('Sid')} {b.get('bucket')}")
                yield ("BUCKET_PUBLIC_WEBSITE" if meant else "BUCKET_PUBLIC"), "Principal = *"
    off = {"aws_ebs_volume": "encrypted", "aws_db_instance": "storage_encrypted",
           "aws_efs_file_system": "encrypted", "aws_rds_cluster": "storage_encrypted",
           "aws_docdb_cluster": "storage_encrypted", "aws_neptune_cluster": "storage_encrypted",
           "aws_redshift_cluster": "encrypted"}.get(r.kind)
    if off and b.get(off) is False:
        yield "STORAGE_NOT_ENCRYPTED", f"{off} = false"
    if r.kind in ("aws_instance", "aws_launch_configuration", "aws_launch_template"):
        disks = [*_list(b.get("root_block_device")), *_list(b.get("ebs_block_device"))]
        disks += [m.get("ebs") for m in _list(b.get("block_device_mappings")) if isinstance(m, dict)]
        for disk in (d for e in disks for d in _list(e)):
            if isinstance(disk, dict) and disk.get("encrypted") is False:
                yield "STORAGE_NOT_ENCRYPTED", "ổ đĩa của máy: encrypted = false"
                break


# services that take a role only to run your own code: no other customer can make them use it
EXECUTION = {"lambda.amazonaws.com", "edgelambda.amazonaws.com", "ec2.amazonaws.com",
             "ecs-tasks.amazonaws.com", "eks.amazonaws.com", "eks-fargate-pods.amazonaws.com",
             "batch.amazonaws.com"}


# a jump host is open to SSH by design; a bucket named for public reading is public on purpose
BASTION = re.compile(r"(?i)bastion|jump_?host|jumpbox")
PUBLIC_ON_PURPOSE = re.compile(r"(?i)public|website|static|cdn|cloudfront|assets")


def _deputy(statement: dict[str, Any]) -> str:
    """A trust statement that lets a service or another account act without saying for whom."""
    who = statement.get("Principal")
    if statement.get("Effect") != "Allow" or not isinstance(who, dict):
        return ""
    condition = json.dumps(statement.get("Condition") or {})
    services = [x for x in _list(who.get("Service")) if isinstance(x, str) and x not in EXECUTION]
    if services and not re.search(r"aws:Source(?:Arn|Account|OrgID)", condition):
        return f"Service {services[0]} không kèm aws:SourceArn/SourceAccount"
    accounts = [x for x in _list(who.get("AWS")) if isinstance(x, str) and x != "*"]
    if accounts and "sts:ExternalId" not in condition and "aws:PrincipalOrgID" not in condition:
        return f"AWS {accounts[0][:60]} không kèm sts:ExternalId"
    return ""


def _iam(r: Resource) -> Iterator[tuple[str, str]]:
    if r.kind == "aws_iam_access_key":
        yield "LONG_LIVED_ACCESS_KEY", "aws_iam_access_key: khóa không tự hết hạn"
    if r.kind in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
                  "aws_iam_group_policy"):
        statements = _policy(r.body.get("policy"))
        if _allows(statements, "sts:AssumeRole", "iam:CreateUser", "kms:Decrypt"):
            denies = any(isinstance(x, dict) and x.get("Effect") == "Deny" for x in statements)
            if denies or "boundary" in f"{r.name} {r.body.get('name')} {r.body.get('description')}".lower():
                yield "POLICY_GRANTS_EVERYTHING_WITH_LIMITS", "Action * trên Resource *, kèm Deny hoặc là boundary"
            else:
                yield "POLICY_GRANTS_EVERYTHING", "Action * trên Resource *"
            return
        if _allows(statements, "iam:PassRole", "ec2:RunInstances"):
            yield "PASSROLE_PRIVILEGE_ESCALATION", "iam:PassRole và ec2:RunInstances trên *"
        if _allows(statements, "kms:Decrypt"):
            yield "KMS_DECRYPT_ON_EVERY_KEY", "kms:Decrypt trên *"
        if _allows(statements, "secretsmanager:GetSecretValue"):
            yield "EVERY_SECRET_READABLE", "secretsmanager:GetSecretValue trên *"
    if r.kind == "aws_iam_role":
        for s in _policy(r.body.get("assume_role_policy")):
            who = s.get("Principal")
            if s.get("Effect") == "Allow" and not s.get("Condition") and "*" in (
                    _list(who.get("AWS")) if isinstance(who, dict) else _list(who)):
                yield "ROLE_ASSUMABLE_BY_ANYONE", "Principal = *"
            elif detail := _deputy(s):
                yield "CONFUSED_DEPUTY_NO_SOURCE_CONDITION", detail


def _secrets(r: Resource) -> Iterator[tuple[str, str]]:
    data = r.body.get("user_data")
    text = data.text if isinstance(data, Unknown) else data if isinstance(data, str) else ""
    for match in SECRET_ASSIGN.finditer(text):
        if not PLACEHOLDER.match(match[2]):
            yield "SECRET_IN_USER_DATA", match[1]
    if r.kind == "k8s.ConfigMap":
        for name, value in (r.body.get("data") or {}).items():
            if (SECRET_NAME.search(str(name)) and isinstance(value, str) and "\n" not in value
                    and not PLACEHOLDER.match(value)):
                yield "SECRET_IN_CONFIGMAP", str(name)
    if r.kind == "k8s.Secret" and r.body.get("type") == "kubernetes.io/service-account-token":
        yield "SERVICE_ACCOUNT_TOKEN_NEVER_EXPIRES", "Secret kiểu service-account-token"
    for box in _containers(r):
        image = box.get("image")
        if isinstance(image, str) and "@sha256:" not in image and "$" not in image:
            yield "IMAGE_NOT_PINNED_BY_DIGEST", image[:100]
        for env in _list(box.get("env")):
            if (isinstance(env, dict) and SECRET_NAME.search(str(env.get("name")))
                    and isinstance(env.get("value"), str) and not PLACEHOLDER.match(env["value"])):
                yield "SECRET_IN_CONTAINER_ENV", str(env["name"])


def _containers(r: Resource) -> list[dict[str, Any]]:
    if not r.kind.startswith("k8s."):
        return []
    spec = r.body.get("spec")
    for step in ("jobTemplate", "spec", "template", "spec"):
        if isinstance(spec, dict) and isinstance(spec.get(step), dict):
            spec = spec[step]
    return [c for key in ("containers", "initContainers") for c in _list(
        spec.get(key) if isinstance(spec, dict) else None) if isinstance(c, dict)]


def _mesh(r: Resource) -> Iterator[tuple[str, str]]:
    spec = r.body.get("spec") or {}
    if not isinstance(spec, dict):
        return
    if r.kind == "k8s.PeerAuthentication":
        mode = (spec.get("mtls") or {}).get("mode") if isinstance(spec.get("mtls"), dict) else None
        if mode in ("PERMISSIVE", "DISABLE"):
            yield "MESH_ACCEPTS_PLAINTEXT", f"mtls.mode = {mode}"
    if r.kind == "k8s.DestinationRule":
        tls = (spec.get("trafficPolicy") or {}).get("tls") or {}
        if tls.get("mode") == "DISABLE" or tls.get("insecureSkipVerify") is True:
            yield "MESH_CLIENT_SKIPS_PEER_CHECK", str(tls.get("mode"))
    if r.kind == "k8s.AuthorizationPolicy" and spec.get("action", "ALLOW") == "ALLOW":
        for rule in _list(spec.get("rules")):
            froms = rule.get("from") if isinstance(rule, dict) else None
            sources = [f.get("source") for f in _list(froms) if isinstance(f, dict)]
            sources = [x for x in sources if isinstance(x, dict)]
            if sources and all(set(x) <= {"ipBlocks", "remoteIpBlocks"} for x in sources):
                yield "MESH_POLICY_BY_IP_ONLY", "from.source chỉ có ipBlocks"
    if (r.kind == "k8s.AuthorizationPolicy" and spec.get("action", "ALLOW") == "ALLOW"
            and any(rule == {} for rule in _list(spec.get("rules")))):
        yield "MESH_POLICY_ALLOWS_ANY_CALLER", "rules: [{}]"
    if r.kind == "k8s.ClusterRole" and not str(r.name).startswith("system:"):
        for rule in _list(r.body.get("rules")):
            verbs, things = _list(rule.get("verbs")), _list(rule.get("resources"))
            if "*" in verbs and "*" in things and "*" in _list(rule.get("apiGroups")):
                yield "CLUSTER_ROLE_GRANTS_EVERYTHING", "* trên *"
            elif "secrets" in things and not rule.get("resourceNames") and (
                    set(verbs) & {"get", "list", "watch", "*"}):
                yield "CLUSTER_ROLE_READS_EVERY_SECRET", "secrets"


def _metadata_path(resources: list[Resource]) -> Iterator[tuple[Resource, str, str]]:
    """A server that answers metadata v1 matters when it holds a role; a public one is reachable."""
    for r in resources:
        if r.kind not in ("aws_instance", "aws_launch_template"):
            continue
        options = next((o for o in _list(r.body.get("metadata_options"))
                        if isinstance(o, dict)), {})
        if options.get("http_endpoint") == "disabled" or not r.body.get("iam_instance_profile"):
            continue
        hops = options.get("http_put_response_hop_limit")
        if options.get("http_tokens") == "required":
            if isinstance(hops, int | float) and hops > 1:
                yield r, "METADATA_HOP_LIMIT_REACHES_CONTAINERS", f"http_put_response_hop_limit = {hops}"
            continue
        if options.get("http_tokens") == "optional":
            public = r.body.get("associate_public_ip_address") is True
            yield r, ("PUBLIC_SERVER_ROLE_KEYS_VIA_METADATA_V1" if public else
                      "ROLE_KEYS_VIA_METADATA_V1"), "http_tokens = optional, máy có IAM role"


def _mtls_without_authorization(resources: list[Resource]) -> Iterator[Risk]:
    """mTLS says who is calling, not what they may call: STRICT with no AuthorizationPolicy in the
    upload lets every workload holding a mesh certificate call every service."""
    if any(r.kind == "k8s.AuthorizationPolicy" for r in resources):
        return
    for r in resources:
        spec = r.body.get("spec") if isinstance(r.body.get("spec"), dict) else {}
        mtls = spec.get("mtls") if isinstance(spec.get("mtls"), dict) else {}
        if r.kind == "k8s.PeerAuthentication" and mtls.get("mode") == "STRICT":
            yield Risk("MESH_MTLS_WITHOUT_AUTHORIZATION", r.path, r.line, f"{r.kind}.{r.name}",
                       "mTLS STRICT, không có AuthorizationPolicy nào trong các tệp đã nộp")


DOCKER_SECRET = re.compile(r"(?im)^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*|\s+)"
                           r"[\"']?([^\s\"'$]{6,})")


def is_dockerfile(path: str) -> bool:
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile")


def read_dockerfile(path: str, text: str) -> list[Risk]:
    """ENV and ARG values stay in every layer and in `docker history` of the image."""
    out = []
    for match in DOCKER_SECRET.finditer(text):
        if SECRET_NAME.search(match[1]) and not PLACEHOLDER.match(match[2]):
            out.append(Risk("SECRET_IN_IMAGE", path, text.count("\n", 0, match.start()) + 1,
                            "Dockerfile", match[1]))
    return out


def audit(files: list[tuple[str, str]]) -> list[Risk]:
    resources: list[Resource] = []
    images: list[Risk] = []
    for path, text in files:
        name = path.lower()
        if is_dockerfile(path):
            images += read_dockerfile(path, text)
        elif name.endswith(".tf"):
            resources += read_terraform(path, text)
        elif name.endswith((".yaml", ".yml")):
            resources += read_kubernetes(path, text)
    found = {Risk(reason, r.path, r.line, f"{r.kind}.{r.name}", detail) for r in resources
             for rule in (_network, _storage, _iam, _secrets, _mesh) for reason, detail in rule(r)}
    found |= {Risk(reason, r.path, r.line, f"{r.kind}.{r.name}", detail)
              for r, reason, detail in _metadata_path(resources)}
    found |= set(images)
    found |= set(_mtls_without_authorization(resources))
    return sorted(found, key=lambda x: (x.path, x.line, x.reason, x.detail))
