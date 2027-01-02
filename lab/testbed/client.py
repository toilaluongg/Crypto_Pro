"""TLS client of the testbed: a real OpenSSL stack talking to nginx over one kept-alive connection.

    python client.py SPEC.json KEYLOG

Makes one request, prints what was negotiated, waits for a line on stdin (the capture of the late
condition starts here), then makes the remaining requests.
"""

from __future__ import annotations

import http.client
import json
import ssl
import sys
from pathlib import Path

SERVER, NAME = "10.77.0.2", "api.testbed.internal"
VERSIONS = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
            "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}


def context(spec: dict, keylog: str) -> ssl.SSLContext:
    # the testbed has weak and expired certificates on purpose, so this client verifies nothing
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    versions = spec.get("versions") or ["TLSv1.2"]
    tls.set_ciphers(spec.get("ciphers") or "ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0")
    tls.minimum_version = VERSIONS[versions[0]]
    tls.maximum_version = VERSIONS[versions[-1]]
    tls.keylog_filename = keylog
    return tls


class Connection(http.client.HTTPSConnection):
    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=NAME)


def get(conn: Connection, path: str, token: str = "") -> bytes:
    headers = {"Host": NAME, "User-Agent": "testbed-client/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request("GET", path, headers=headers)
    return conn.getresponse().read()


def main() -> None:
    spec, keylog = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), sys.argv[2]
    conn = Connection(SERVER, 443, context=context(spec, keylog), timeout=10)
    get(conn, "/health")
    print(json.dumps({"version": conn.sock.version(), "cipher": conn.sock.cipher()[0]}), flush=True)
    sys.stdin.readline()
    if spec["kind"] == "app":
        token = json.loads(get(conn, "/login"))["token"]
        for _ in range(3):
            get(conn, "/profile", token)
            get(conn, "/records", token)
        get(conn, "/session-key", token)
    else:
        for _ in range(4):
            get(conn, "/account")
    conn.close()


if __name__ == "__main__":
    main()
