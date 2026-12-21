"""Parse SBOMs and lockfiles into components with exact versions (data only, never executed).

Supported: CycloneDX JSON, SPDX JSON, requirements*.txt, poetry.lock, Pipfile.lock,
package-lock.json (v1-v3), go.mod, pom.xml. A component without an exact pinned version is kept
but can only ever yield CVE *candidates*, never an applicable CVE.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import quote, unquote

ECOSYSTEM_BY_PURL = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "maven": "Maven",
                     "cargo": "crates.io", "gem": "RubyGems", "nuget": "NuGet",
                     "composer": "Packagist"}
PURL_BY_ECOSYSTEM = {v: k for k, v in ECOSYSTEM_BY_PURL.items()}


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str
    version: str | None
    source: str
    line: int = 1

    @property
    def purl(self) -> str:
        kind = PURL_BY_ECOSYSTEM.get(self.ecosystem, "generic")
        if kind == "maven" and ":" in self.name:
            group, artifact = self.name.split(":", 1)
            base = f"pkg:maven/{quote(group)}/{quote(artifact)}"
        elif kind == "npm" and self.name.startswith("@"):
            scope, _, pkg = self.name.partition("/")
            base = f"pkg:npm/{quote(scope)}/{quote(pkg)}"
        else:
            base = f"pkg:{kind}/{quote(self.name, safe='/')}"
        return f"{base}@{quote(self.version, safe='')}" if self.version else base

    def key(self) -> tuple[str, str]:
        return (self.ecosystem, normalize_name(self.ecosystem, self.name))


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def parse_purl(purl: str) -> tuple[str, str, str | None] | None:
    match = re.fullmatch(r"pkg:([a-zA-Z0-9.+-]+)/([^@?#]+)(?:@([^?#]+))?(?:[?#].*)?", purl.strip())
    if not match:
        return None
    kind, path, version = match.groups()
    ecosystem = ECOSYSTEM_BY_PURL.get(kind.lower())
    if ecosystem is None:
        return None
    parts = [unquote(p) for p in path.split("/")]
    if ecosystem == "Maven" and len(parts) >= 2:
        name = f"{parts[0]}:{parts[1]}"
    elif ecosystem in ("npm", "Go"):
        name = "/".join(parts)
    else:
        name = parts[-1]
    return ecosystem, name, unquote(version) if version else None


def _from_purl(purl: str, source: str, line: int = 1) -> Component | None:
    parsed = parse_purl(purl)
    if parsed is None:
        return None
    return Component(parsed[0], parsed[1], parsed[2], source, line)


def _cyclonedx(doc: dict, source: str, skipped: list[str] | None = None) -> list[Component]:
    found: list[Component] = []

    def walk(items: list) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            component = _from_purl(str(item.get("purl", "")), source) if item.get("purl") else None
            if component:
                found.append(component)
            elif skipped is not None:
                skipped.append(str(item.get("name") or item.get("bom-ref") or "?")[:120])
            walk(item.get("components", []))

    walk(doc.get("components", []))
    return found


def _spdx(doc: dict, source: str, skipped: list[str] | None = None) -> list[Component]:
    found: list[Component] = []
    for package in doc.get("packages", []) or []:
        if not isinstance(package, dict):
            continue
        for ref in package.get("externalRefs", []) or []:
            if str(ref.get("referenceType", "")).lower() == "purl":
                component = _from_purl(str(ref.get("referenceLocator", "")), source)
                if component:
                    found.append(component)
                    break
        else:
            if skipped is not None:
                skipped.append(str(package.get("name") or package.get("SPDXID") or "?")[:120])
    return found


REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|===|>=|~=|<=|>|<|!=)?"
                      r"\s*([A-Za-z0-9._*+!-]+)?")


def _requirements(text: str, source: str) -> list[Component]:
    found: list[Component] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        match = REQ_LINE.match(line.split(";", 1)[0])
        if not match:
            continue
        name, op, version = match.groups()
        exact = version if op in ("==", "===") and version and "*" not in version else None
        found.append(Component("PyPI", name, exact, source, number))
    return found


def _poetry(text: str, source: str) -> list[Component]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{source}: TOML không hợp lệ") from exc
    return [Component("PyPI", str(p["name"]), str(p.get("version")) or None, source)
            for p in doc.get("package", []) if isinstance(p, dict) and p.get("name")]


def _pipfile_lock(doc: dict, source: str) -> list[Component]:
    found: list[Component] = []
    for section in ("default", "develop"):
        for name, spec in (doc.get(section) or {}).items():
            version = str(spec.get("version", "")) if isinstance(spec, dict) else ""
            found.append(Component("PyPI", name, version[2:] if version.startswith("==") else None,
                                   source))
    return found


def _package_lock(doc: dict, source: str) -> list[Component]:
    found: dict[tuple[str, str], Component] = {}
    for path, spec in (doc.get("packages") or {}).items():
        if not path or not isinstance(spec, dict) or "node_modules/" not in path:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        if spec.get("version"):
            found[(name, spec["version"])] = Component("npm", name, str(spec["version"]), source)

    def walk(deps: dict) -> None:
        for name, spec in (deps or {}).items():
            if isinstance(spec, dict) and spec.get("version"):
                found.setdefault((name, spec["version"]),
                                 Component("npm", name, str(spec["version"]), source))
                walk(spec.get("dependencies") or {})

    if not found:
        walk(doc.get("dependencies") or {})
    return list(found.values())


def _go_mod(text: str, source: str) -> list[Component]:
    found: list[Component] = []
    in_block = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            found.append(Component("Go", parts[0], parts[1], source, number))
    return found


def _pom(text: str, source: str) -> list[Component]:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise InventoryError(f"{source}: không chấp nhận DOCTYPE/ENTITY trong XML")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise InventoryError(f"{source}: XML không hợp lệ") from exc
    ns = {"m": root.tag[1:].split("}")[0]} if root.tag.startswith("{") else {}
    prefix = "m:" if ns else ""
    props = {}
    for prop in root.findall(f"{prefix}properties/*", ns):
        props[prop.tag.split("}")[-1]] = (prop.text or "").strip()
    found: list[Component] = []
    for dep in root.iter(f"{{{ns['m']}}}dependency" if ns else "dependency"):
        def text_of(tag: str, _dep=dep) -> str:
            node = _dep.find(f"{prefix}{tag}", ns)
            return (node.text or "").strip() if node is not None else ""

        group, artifact, version = text_of("groupId"), text_of("artifactId"), text_of("version")
        resolved = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), version)
        found.append(Component("Maven", f"{group}:{artifact}",
                               resolved if resolved and "${" not in resolved else None, source))
    return found


def parse_inventory(name: str, data: bytes,
                    skipped: list[str] | None = None) -> tuple[list[Component], str]:
    """Return components and the detected format for one file.

    SBOM entries without a supported PURL are appended to ``skipped`` (when given) so the
    caller can report them as not checked instead of silently dropping them.
    """
    if b"\x00" in data:
        raise InventoryError(f"{name}: file nhị phân")
    text = data.decode("utf-8-sig", "replace")
    base = name.lower().rsplit("/", 1)[-1]
    if base.endswith(".json"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InventoryError(f"{name}: JSON không hợp lệ") from exc
        if not isinstance(doc, dict):
            raise InventoryError(f"{name}: JSON phải là object")
        if doc.get("bomFormat") == "CycloneDX":
            return _cyclonedx(doc, name, skipped), "cyclonedx"
        if "spdxVersion" in doc:
            return _spdx(doc, name, skipped), "spdx"
        if "lockfileVersion" in doc:
            return _package_lock(doc, name), "package-lock"
        if base == "pipfile.lock" or "_meta" in doc and "default" in doc:
            return _pipfile_lock(doc, name), "pipfile-lock"
        raise InventoryError(f"{name}: không nhận diện được loại JSON")
    if base == "pipfile.lock":
        return _pipfile_lock(json.loads(text), name), "pipfile-lock"
    if base == "poetry.lock":
        return _poetry(text, name), "poetry-lock"
    if base == "go.mod":
        return _go_mod(text, name), "go-mod"
    if base == "pom.xml" or base.endswith(".pom"):
        return _pom(text, name), "maven-pom"
    if base.endswith(".txt") and "req" in base:
        return _requirements(text, name), "requirements"
    raise InventoryError(f"{name}: không phải SBOM/lockfile được hỗ trợ")
