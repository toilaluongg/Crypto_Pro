"""A small server for this computer only. It keeps nothing and calls nobody."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING

from ..analyze import analyze
from ..catalog import CATALOG
from ..reading import MAX_INPUT, InputError, brief, read_table
from ..show import as_json

if TYPE_CHECKING:
    from ..model.infer import Finder

PAGE = Path(__file__).with_name("page.html")
EXAMPLES = Path("examples")
POLICY = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
          "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def examples() -> list[dict]:
    index = EXAMPLES / "index.json"
    names = json.loads(index.read_text("utf-8")) if index.exists() else {}
    return [{"name": name, "text": (EXAMPLES / file).read_text("utf-8")}
            for file, name in names.items()]


def make_server(finder: Finder | None, port: int) -> ThreadingHTTPServer:
    one_at_a_time = threading.Lock()  # one analysis already uses every core

    class Handler(BaseHTTPRequestHandler):
        def answer(self, code: int, body: bytes, kind: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", POLICY)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def say(self, code: int, value: object) -> None:
            self.answer(code, json.dumps(value, ensure_ascii=False).encode())

        def local(self) -> bool:
            """Refuse other websites that try to reach this port through the browser."""
            host = self.headers.get("Host", "")
            origin = self.headers.get("Origin")
            port = self.server.server_address[1]
            here = {f"127.0.0.1:{port}", f"localhost:{port}"}
            return host in here and (origin is None or origin.removeprefix("http://") in here)

        def do_GET(self) -> None:
            if not self.local():
                self.say(403, {"error": "Chỉ dùng trên máy này."})
            elif self.path == "/":
                self.answer(200, PAGE.read_bytes(), "text/html")
            elif self.path == "/start":
                self.say(200, {"examples": examples(), "model": finder is not None})
            else:
                self.say(404, {"error": "Không có trang này."})

        def do_POST(self) -> None:
            size = self.headers.get("Content-Length", "")
            if not self.local():
                return self.say(403, {"error": "Chỉ dùng trên máy này."})
            if not size.isdigit() or int(size) > 2 * MAX_INPUT:
                return self.say(413, {"error": "Đầu vào lớn hơn 64 KB."})
            try:
                asked = json.loads(self.rfile.read(int(size)))
                text, failure = asked["text"], asked.get("failure")
                table = read_table(text)
            except InputError as error:
                return self.say(400, {"error": str(error)})
            except (ValueError, KeyError, TypeError, AttributeError):
                return self.say(400, {"error": "Yêu cầu không hợp lệ."})
            with one_at_a_time:
                if self.path == "/analyze":
                    self.say(200, {**as_json(analyze(table, finder)), "view": brief(table)})
                elif self.path == "/explain" and finder and failure in CATALOG:
                    self.say(200, {"text": finder.explain(text, failure)})
                else:
                    self.say(404, {"error": "Không có chức năng này."})

        def log_message(self, *_: object) -> None:
            pass  # what people paste does not belong in a log

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(finder: Finder | None, port: int) -> None:
    server = make_server(finder, port)
    print(f"Mở http://127.0.0.1:{server.server_address[1]} (Ctrl+C để dừng)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
