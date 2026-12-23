from __future__ import annotations

import re
from dataclasses import dataclass

from .archives import UploadRejected, expand
from .archives import safe_path as _safe_path
from .config import Settings

SOURCE_SUFFIXES = (".py", ".java")
CODING = re.compile(rb"(?s)(?:[^\n]*\n)?[ \t\f]*#[^\n]*?coding[:=][ \t]*([-\w.]+)")
__all__ = ["SourceFile", "UploadRejected", "load_upload"]


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str


def load_upload(filename: str, content: bytes, settings: Settings,
                notes: list[tuple[str, str]] | None = None) -> list[SourceFile]:
    """The source files of an upload: one file, or a repository as .zip, .tar.gz or .whl. A member
    that cannot be read is put in `notes` and does not stop the others."""
    if len(content) > settings.max_upload_bytes:
        raise UploadRejected(f"Tệp vượt quá giới hạn {settings.max_upload_bytes // 2**20} MB")
    if filename.lower().endswith(SOURCE_SUFFIXES):
        return [SourceFile(_safe_path(filename), _decode(content, filename))]
    nested: list[str] = []
    members = expand([(filename, content)], max_bytes=settings.max_unpacked_bytes,
                     max_files=settings.max_python_files, nested=nested,
                     what="Số tệp nguồn",
                     keep=lambda path: path.lower().endswith(SOURCE_SUFFIXES))
    result: list[SourceFile] = []
    notes = [] if notes is None else notes
    for path, data in members:
        if not path.lower().endswith(SOURCE_SUFFIXES):
            raise UploadRejected("Chỉ chấp nhận tệp .py, .java hoặc .zip, .tar.gz, .whl")
        try:
            result.append(SourceFile(path, _decode(data, path)))
        except UploadRejected as exc:
            notes.append((path, str(exc)))
    notes += [(path, "Archive lồng nhau, không mở") for path in nested]
    if not result:
        raise UploadRejected("Archive không chứa tệp .py hoặc .java đọc được" + (
            f"; {notes[0][0]}: {notes[0][1]}" if notes else ""))
    return result


def _decode(content: bytes, name: str = "") -> str:
    if b"\x00" in content:
        raise UploadRejected("Tệp nguồn chứa byte NUL")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        cookie = CODING.match(b"\n".join(content.split(b"\n", 2)[:2]))  # PEP 263
        encoding = "latin-1" if name.lower().endswith(".java") else (
            cookie[1].decode("ascii") if cookie else "")
        try:
            return content.decode(encoding or "utf-8")
        except (UnicodeDecodeError, LookupError):
            raise UploadRejected("Tệp nguồn phải dùng UTF-8 hoặc khai báo coding") from exc
