"""Vulnerability intelligence for dependencies: OSV (GHSA/PyPA/Go/...) + CISA KEV.

* OSV records are fetched by PURL (``/v1/querybatch``) and then by id (``/v1/vulns/{id}``); every
  record is cached on disk with its sha256 and retrieval time so a scan can be reproduced offline.
* CISA KEV comes from the official ``cisagov/kev-data`` mirror and is used only to prioritize.
* Applicability is decided **locally** from the record's affected ranges; the remote service's own
  matching is never trusted on its own. A CVE is "applicable" only for an exact version inside a
  range; a fixed version is "not_affected"; a missing version yields only "candidate".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .inventory import Component, normalize_name
from .versions import compare, in_osv_range, sort_key

OSV_API = "https://api.osv.dev/v1"
KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/main/"
           "known_exploited_vulnerabilities.json")
Fetcher = Callable[[str, bytes | None], bytes]

CRYPTO_CWES = {
    "CWE-203", "CWE-208", "CWE-261", "CWE-295", "CWE-296", "CWE-297", "CWE-310", "CWE-311",
    "CWE-312", "CWE-319", "CWE-320", "CWE-321", "CWE-322", "CWE-323", "CWE-324", "CWE-325",
    "CWE-326", "CWE-327", "CWE-328", "CWE-329", "CWE-330", "CWE-331", "CWE-332", "CWE-334",
    "CWE-335", "CWE-336", "CWE-337", "CWE-338", "CWE-340", "CWE-341", "CWE-342", "CWE-343",
    "CWE-347", "CWE-354", "CWE-385", "CWE-757", "CWE-759", "CWE-760", "CWE-780", "CWE-916",
    "CWE-1204", "CWE-1240", "CWE-1241",
}
CRYPTO_PACKAGES = {
    "PyPI": {"cryptography", "pycryptodome", "pycryptodomex", "pycrypto", "pyopenssl", "pyjwt",
             "python-jose", "jwcrypto", "authlib", "paramiko", "rsa", "ecdsa", "pynacl",
             "bcrypt", "passlib", "m2crypto", "tlslite-ng", "itsdangerous", "certifi",
             "argon2-cffi", "josepy", "oscrypto", "asn1crypto", "truststore"},
    "npm": {"node-forge", "jsonwebtoken", "jose", "elliptic", "crypto-js", "bcrypt", "bcryptjs",
            "jsrsasign", "node-rsa", "tweetnacl", "openpgp", "ssh2", "sshpk", "secp256k1",
            "browserify-sign", "jws", "jwa", "pbkdf2", "sjcl", "tough-cookie"},
    "Go": {"golang.org/x/crypto", "github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go",
           "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5",
           "github.com/lestrrat-go/jwx", "github.com/square/go-jose", "gopkg.in/square/go-jose.v2",
           "github.com/go-jose/go-jose/v3", "github.com/cloudflare/circl"},
    "Maven": {"org.bouncycastle:bcprov-jdk15on", "org.bouncycastle:bcprov-jdk18on",
              "org.bouncycastle:bcpkix-jdk15on", "org.bouncycastle:bcprov-jdk15to18",
              "com.nimbusds:nimbus-jose-jwt", "io.jsonwebtoken:jjwt", "io.jsonwebtoken:jjwt-impl",
              "com.auth0:java-jwt", "org.apache.santuario:xmlsec", "com.google.crypto.tink:tink",
              "org.mindrot:jbcrypt", "com.jcraft:jsch", "com.github.mwiede:jsch"},
}


def http_fetch(url: str, body: bytes | None = None) -> bytes:
    import ssl
    import urllib.request

    cafile = os.getenv("SSL_CERT_FILE") or os.getenv("REQUESTS_CA_BUNDLE")
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    request = urllib.request.Request(
        url, data=body, method="POST" if body is not None else "GET",
        headers={"User-Agent": "keynonce-guard-vulndb", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60, context=context) as response:
        data = response.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise OSError(f"{url}: response too large")
    return data


_PEM_PRIVATE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL)


def redact_record(record: dict) -> bool:
    """Strip PEM private-key blocks (advisory PoCs) from free text before caching."""
    changed = False
    for key in ("details", "summary"):
        text = record.get(key)
        if isinstance(text, str) and _PEM_PRIVATE.search(text):
            record[key] = _PEM_PRIVATE.sub("[REDACTED PRIVATE KEY BLOCK]", text)
            changed = True
    return changed


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


MAX_AGE = timedelta(days=1)


def _fresh(retrieved_at: object) -> bool:
    try:
        return datetime.now(UTC) - datetime.fromisoformat(str(retrieved_at)) < MAX_AGE
    except (ValueError, TypeError):
        return False


@dataclass
class VulnStore:
    """On-disk cache of OSV records and the KEV catalog with provenance.

    Online, the advisory list of a version and the KEV catalog are asked for again after a day, and
    a cached record is replaced once OSV reports a newer ``modified`` time for it.
    """

    root: Path
    fetch: Fetcher = http_fetch
    offline: bool = False
    seeds: tuple[Path, ...] = ()
    stats: dict[str, int] = field(default_factory=lambda: {"fetched": 0, "cached": 0})
    _modified: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        (self.root / "osv").mkdir(parents=True, exist_ok=True)

    # -- OSV --------------------------------------------------------------------------
    def _record_path(self, vuln_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9._:-]{3,80}", vuln_id):
            raise ValueError(f"invalid vulnerability id {vuln_id!r}")
        return self.root / "osv" / f"{vuln_id}.json"

    def _cached(self, relative: str) -> Path | None:
        for base in (self.root, *self.seeds):
            candidate = base / relative
            if candidate.is_file():
                return candidate
        return None

    def record(self, vuln_id: str) -> dict | None:
        path = self._record_path(vuln_id)
        cached = self._cached(f"osv/{path.name}")
        if cached is not None:
            wrapped = json.loads(cached.read_text(encoding="utf-8"))
            if self.offline or self._modified.get(vuln_id, "") <= str(
                    wrapped["record"].get("modified") or ""):
                self.stats["cached"] += 1
                return wrapped
        if self.offline:
            return None
        # A failed refresh raises: the caller reports it instead of judging by the old range.
        raw = self.fetch(f"{OSV_API}/vulns/{vuln_id}", None)
        data = json.loads(raw)
        provenance = {"url": f"{OSV_API}/vulns/{vuln_id}", "sha256": _sha(raw),
                      "retrieved_at": _now()}
        if redact_record(data):
            provenance["redacted"] = "private key blocks removed from free text; sha256 is raw"
        wrapped = {"record": data, "provenance": provenance}
        path.write_text(json.dumps(wrapped, sort_keys=True), encoding="utf-8")
        self.stats["fetched"] += 1
        return wrapped

    def query_ids(self, components: list[Component]) -> dict[str, list[str]]:
        """Map component purl -> OSV ids (remote retrieval only; applicability is local)."""
        index_path = self.root / "query-index.json"
        # purl -> {"ids": {advisory id: modified}, "retrieved_at": ...}
        stored: dict[str, Any] = (json.loads(index_path.read_text(encoding="utf-8"))
                                  if index_path.is_file() else {})
        stored = {k: v for k, v in stored.items() if isinstance(v, dict)}  # drop the old format
        missing = [c for c in components
                   if c.version and not _fresh(stored.get(c.purl, {}).get("retrieved_at"))]
        if missing and not self.offline:
            for start in range(0, len(missing), 500):
                chunk = missing[start:start + 500]
                body = json.dumps({"queries": [{"package": {"purl": c.purl}} for c in chunk]})
                raw = self.fetch(f"{OSV_API}/querybatch", body.encode())
                results = json.loads(raw).get("results", [])
                for component, result in zip(chunk, results, strict=False):
                    stored[component.purl] = {"retrieved_at": _now(), "ids": {
                        v["id"]: v.get("modified") or "" for v in result.get("vulns", []) or []}}
            index_path.write_text(json.dumps(stored, sort_keys=True, indent=0), encoding="utf-8")
        index = {purl: sorted(entry["ids"]) for purl, entry in stored.items()}
        for entry in stored.values():
            self._modified.update(entry["ids"])
        if self.offline:
            by_name = self._offline_index()
            for component in components:
                if component.purl not in index and component.key() in by_name:
                    index[component.purl] = sorted(by_name[component.key()])
        return {c.purl: index.get(c.purl, []) for c in components if c.purl in index}

    def _offline_index(self) -> dict[tuple[str, str], set[str]]:
        """Package -> advisory ids over every cached record (local range check decides)."""
        found: dict[tuple[str, str], set[str]] = {}
        for base in (self.root, *self.seeds):
            for path in sorted((base / "osv").glob("*.json")):
                record = json.loads(path.read_text(encoding="utf-8"))["record"]
                for entry in record.get("affected", []):
                    package = entry.get("package") or {}
                    eco = str(package.get("ecosystem", "")).split(":")[0]
                    if eco and package.get("name"):
                        found.setdefault((eco, normalize_name(eco, package["name"])),
                                         set()).add(record["id"])
        return found

    # -- KEV --------------------------------------------------------------------------
    def kev(self) -> dict[str, Any]:
        path = self.root / "kev.json"
        cached = self._cached("kev.json")
        if cached is not None:
            wrapped = json.loads(cached.read_text(encoding="utf-8"))
            if self.offline or _fresh((wrapped.get("provenance") or {}).get("retrieved_at")):
                return wrapped
        elif self.offline:
            return {"catalog": {}, "provenance": None}
        raw = self.fetch(KEV_URL, None)
        doc = json.loads(raw)
        catalog = {v["cveID"]: {"date_added": v.get("dateAdded"),
                                "ransomware": v.get("knownRansomwareCampaignUse"),
                                "due_date": v.get("dueDate")}
                   for v in doc.get("vulnerabilities", [])}
        path.write_text(json.dumps({"catalog": catalog, "provenance": {
            "url": KEV_URL, "sha256": _sha(raw), "retrieved_at": _now(),
            "catalog_version": doc.get("catalogVersion"), "count": len(catalog)}},
            sort_keys=True), encoding="utf-8")
        return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class Assessment:
    component: Component
    vuln_id: str
    aliases: list[str]
    cves: list[str]
    summary: str
    match: str  # applicable | not_affected | candidate
    cwes: list[str]
    severity: str | None
    cvss_vectors: list[str]
    fixed_versions: list[str]
    kev: dict[str, Any] | None
    source_url: str
    source_sha256: str
    published: str | None

    @property
    def crypto_relevant(self) -> bool:
        names = CRYPTO_PACKAGES.get(self.component.ecosystem, set())
        return (normalize_name(self.component.ecosystem, self.component.name) in names
                or self.component.name in names or bool(CRYPTO_CWES & set(self.cwes)))


def assess(component: Component, wrapped: dict, kev: dict[str, Any]) -> Assessment | None:
    record = wrapped["record"]
    if record.get("withdrawn"):
        return None
    wanted = component.key()
    affected_entries = [
        a for a in record.get("affected", [])
        if (a.get("package") or {}).get("ecosystem", "").split(":")[0] == component.ecosystem
        and normalize_name(component.ecosystem, (a.get("package") or {}).get("name", ""))
        == wanted[1]
    ]
    if not affected_entries:
        return None
    fixed: list[str] = []
    match = "candidate"
    if component.version:
        match = "not_affected"
        for entry in affected_entries:
            if component.version in (entry.get("versions") or []):
                match = "applicable"
            for rng in entry.get("ranges", []):
                if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                events = rng.get("events", [])
                fixed += [str(e["fixed"]) for e in events if "fixed" in e]
                if in_osv_range(component.ecosystem, component.version, events):
                    match = "applicable"
    else:
        for entry in affected_entries:
            for rng in entry.get("ranges", []):
                fixed += [str(e["fixed"]) for e in rng.get("events", []) if "fixed" in e]
    aliases = sorted(set(record.get("aliases", []) or []))
    cves = sorted({a for a in [record.get("id", ""), *aliases] if a.startswith("CVE-")})
    db = record.get("database_specific") or {}
    kev_hit = next((dict(kev[c], cve=c) for c in cves if c in kev), None)
    return Assessment(
        component=component,
        vuln_id=record.get("id", ""),
        aliases=aliases,
        cves=cves,
        summary=(record.get("summary") or record.get("details") or "")[:240],
        match=match,
        cwes=sorted(set(db.get("cwe_ids") or [])),
        severity=(db.get("severity") or None),
        cvss_vectors=[s.get("score", "") for s in record.get("severity", []) or []
                      if str(s.get("type", "")).startswith("CVSS")],
        fixed_versions=sorted(set(fixed), key=sort_key(component.ecosystem)),
        kev=kev_hit,
        source_url=wrapped["provenance"]["url"],
        source_sha256=wrapped["provenance"]["sha256"],
        published=record.get("published"),
    )


def recommended_version(component: Component, items: list[Assessment]) -> str | None:
    """Smallest fixed version that is above the current version for every applicable vuln."""
    targets: list[str] = []
    for item in items:
        above = [v for v in item.fixed_versions
                 if not component.version or compare(component.ecosystem, v, component.version) > 0]
        if above:
            targets.append(min(above, key=sort_key(component.ecosystem)))
    return max(targets, key=sort_key(component.ecosystem)) if targets else None
