"""Build the pinned dependency-applicability corpus from OSV (run online; output is committed).

For each package the script stores every OSV advisory of the package (retrieval set) and, for each
listed real release, the advisory ids that the OSV service itself reports for that exact version.
Those server-side answers are the independent oracle for KeyNonce Guard's *local* range engine;
other versions of the same package are the hard negatives.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from keynonce_guard.deps.vulndb import OSV_API, VulnStore, http_fetch

PACKAGES: list[tuple[str, str, list[str]]] = [
    ("PyPI", "cryptography", ["2.9.2", "3.2", "3.3.2", "38.0.4", "41.0.0", "42.0.5", "43.0.3",
                              "44.0.1"]),
    ("PyPI", "pyjwt", ["1.7.1", "2.3.0", "2.4.0", "2.8.0", "2.10.1"]),
    ("PyPI", "paramiko", ["2.4.1", "2.10.1", "3.4.0"]),
    ("PyPI", "pycryptodome", ["3.9.7", "3.19.1", "3.21.0"]),
    ("PyPI", "python-jose", ["3.2.0", "3.3.0"]),
    ("PyPI", "ecdsa", ["0.13", "0.14.1", "0.19.0"]),
    ("PyPI", "rsa", ["4.0", "4.7.2", "4.9"]),
    ("PyPI", "pyopenssl", ["17.5.0", "23.2.0", "24.2.1"]),
    ("npm", "node-forge", ["0.9.0", "0.10.0", "1.2.1", "1.3.1"]),
    ("npm", "jsonwebtoken", ["8.5.1", "9.0.0", "9.0.2"]),
    ("npm", "elliptic", ["6.5.2", "6.5.4", "6.6.1"]),
    ("npm", "crypto-js", ["3.3.0", "4.1.1", "4.2.0"]),
    ("npm", "jose", ["4.14.4", "4.15.5"]),
    ("Go", "golang.org/x/crypto", ["v0.1.0", "v0.17.0", "v0.31.0", "v0.35.0"]),
    ("Go", "github.com/golang-jwt/jwt/v4", ["v4.4.1", "v4.5.1"]),
    ("Maven", "org.bouncycastle:bcprov-jdk15on", ["1.60", "1.69", "1.70"]),
    ("Maven", "org.bouncycastle:bcprov-jdk18on", ["1.73", "1.78.1"]),
    ("Maven", "com.nimbusds:nimbus-jose-jwt", ["9.20", "9.37.2"]),
    # non-crypto control with a CISA KEV entry (CVE-2021-44228) to exercise KEV prioritization
    ("Maven", "org.apache.logging.log4j:log4j-core", ["2.14.1", "2.17.1"]),
]


def query(package: dict, version: str | None) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        body: dict = {"package": package}
        if version:
            body["version"] = version
        if token:
            body["page_token"] = token
        doc = json.loads(http_fetch(f"{OSV_API}/query", json.dumps(body).encode()))
        ids += [v["id"] for v in doc.get("vulns", [])]
        token = doc.get("next_page_token")
        if not token:
            return sorted(set(ids))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("corpus/deps"))
    args = parser.parse_args()
    store = VulnStore(args.out / "vulndb")
    packages = []
    for ecosystem, name, versions in PACKAGES:
        package = {"name": name, "ecosystem": ecosystem}
        all_ids = query(package, None)
        labels = {v: query(package, v) for v in versions}
        for vuln_id in all_ids:
            store.record(vuln_id)
        packages.append({"ecosystem": ecosystem, "name": name, "advisories": all_ids,
                         "osv_affected_by_version": labels})
        print(f"{ecosystem}:{name}: {len(all_ids)} advisories, "
              + ", ".join(f"{v}={len(ids)}" for v, ids in labels.items()))
    store.kev()
    manifest = {
        "schema_version": "1.0",
        "retrieved_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "source": OSV_API,
        "oracle": "OSV service answer for the exact (ecosystem, package, version) query",
        "note": "Labels come from OSV's own matcher, independent of KeyNonce Guard's local range "
                "engine; they inherit any error in the upstream advisories.",
        "packages": packages,
    }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n",
                                            encoding="utf-8")


if __name__ == "__main__":
    main()
