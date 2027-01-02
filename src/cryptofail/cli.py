"""Command line: cryptofail analyze FILE | cryptofail serve | cryptofail list"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyze import analyze
from .catalog import CATALOG
from .reading import MAX_INPUT, InputError, read_table
from .show import as_json, as_text

ADAPTER = Path("models/cryptofail-lora")


def load_finder(base: str | None, adapter: Path):
    """The fine-tuned model, or None with a reason on stderr when it is not installed."""
    if not (adapter / "adapter_config.json").exists():
        print(f"Không thấy mô hình ở {adapter}. Chỉ dùng vét cạn.", file=sys.stderr)
        return None
    try:
        from .model.infer import Finder
        from .model.prompt import BASE_MODEL
    except ImportError:
        print('Chưa cài phần mô hình: pip install -e ".[model]". Chỉ dùng vét cạn.',
              file=sys.stderr)
        return None
    try:
        return Finder(base or BASE_MODEL, adapter)
    except OSError as error:
        print(f"Không tải được mô hình gốc ({type(error).__name__}). Chỉ dùng vét cạn.",
              file=sys.stderr)
        return None


def main() -> None:
    parser = argparse.ArgumentParser(prog="cryptofail", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("analyze", help="tìm lỗi trong một tệp dữ liệu")
    one.add_argument("file", type=Path, help="tệp JSON, CSV, YAML, XML hoặc log; - là stdin")
    one.add_argument("--json", action="store_true")
    web = commands.add_parser("serve", help="mở trang web trên máy này")
    web.add_argument("--port", type=int, default=8765)
    for command in (one, web):
        command.add_argument("--no-model", action="store_true", help="chỉ dùng vét cạn")
        command.add_argument("--base", help="thư mục mô hình gốc, nếu không tải từ Hugging Face")
        command.add_argument("--adapter", type=Path, default=ADAPTER)
    commands.add_parser("list", help="liệt kê các lỗi tìm được")
    options = parser.parse_args()

    if options.command == "list":
        for failure in CATALOG.values():
            print(f"{failure.week:>2}  {failure.id:<22} {failure.name}")
        return
    if options.command == "serve":
        from .web.server import serve

        finder = None if options.no_model else load_finder(options.base, options.adapter)
        serve(finder, options.port)
        return
    try:
        stream = sys.stdin.buffer if str(options.file) == "-" else options.file.open("rb")
        with stream:
            table = read_table(stream.read(MAX_INPUT + 1).decode("utf-8", "replace"))
    except (InputError, OSError) as error:
        raise SystemExit(f"Không đọc được đầu vào: {error}") from None
    result = analyze(table, None if options.no_model else load_finder(options.base,
                                                                      options.adapter))
    print(json.dumps(as_json(result), ensure_ascii=False, indent=1) if options.json
          else as_text(result))


if __name__ == "__main__":
    main()
