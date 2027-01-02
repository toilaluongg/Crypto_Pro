"""One way in for uploads: a plain file, a compressed file (.gz, .bz2, .xz) or an archive (.zip,
.whl, .tar, .tar.gz ...), recognised by its first bytes as well as by its name.

Everything is untrusted and stays in memory. Sizes are counted while decompressing, never taken
from the header. Links are refused, paths are checked, and an archive inside an archive is not
opened.
"""

from __future__ import annotations

import bz2
import io
import lzma
import re
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath

ARCHIVE_SUFFIXES = (".zip", ".whl", ".egg", ".tar", ".tgz", ".tbz2", ".txz")
COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz")
# ZIP containers that are documents or programs, not a folder of evidence
OTHER_ZIPS = (".jar", ".war", ".apk", ".docx", ".xlsx", ".pptx", ".odt", ".npz")
CHUNK = 1024 * 1024
MAX_RATIO = 200


class UploadRejected(ValueError):
    pass


def safe_path(raw: str) -> str:
    normalized = raw.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise UploadRejected("Đường dẫn không an toàn")
    # "C:x" names a Windows drive; a time such as "2016-11-07-09:53.pcap" is an ordinary name
    if re.match("[A-Za-z]:", path.parts[0]) or normalized.startswith("//"):
        raise UploadRejected("Đường dẫn tuyệt đối không được phép")
    return path.as_posix()


def _decompressor(data: bytes):
    if data[:3] == b"\x1f\x8b\x08":
        return lambda: zlib.decompressobj(zlib.MAX_WBITS | 16)
    if data[:3] == b"BZh" and data[4:10] == b"1AY&SY":
        return bz2.BZ2Decompressor
    if data[:6] == b"\xfd7zXZ\0":
        return lzma.LZMADecompressor
    return None


def decompress(name: str, data: bytes, limit: int) -> tuple[str, bytes]:
    """(name without the suffix, content) of a compressed file; anything else comes back as it is.
    A file cut short (a capture still being written, a broken download) gives what it holds."""
    make = _decompressor(data)
    if make is None:
        return name, data
    out = bytearray()
    try:
        while data:  # several members one after another are one file (RFC 1952)
            engine = make()
            piece = engine.decompress(data, CHUNK)
            while True:
                out += piece
                if len(out) > limit:
                    raise UploadRejected("Dung lượng sau giải nén vượt giới hạn")
                if engine.eof:
                    break
                rest = getattr(engine, "unconsumed_tail", b"")
                if not piece and not rest:
                    break
                piece = engine.decompress(rest, CHUNK)
            data = engine.unused_data.lstrip(b"\0") if engine.eof else b""
            if data and _decompressor(data) is None:
                break  # padding or a signature after the last member
    except (zlib.error, OSError, lzma.LZMAError) as exc:
        if not out:
            raise UploadRejected(f"{name}: tệp nén bị hỏng") from exc
    lowered = name.lower()
    for suffix, plain in ((".tgz", ".tar"), (".tbz2", ".tar"), (".txz", ".tar"),
                          *((s, "") for s in COMPRESSED_SUFFIXES)):
        if lowered.endswith(suffix) and len(name) > len(suffix):
            name = name[: -len(suffix)] + plain
            break
    return name, bytes(out)


def _is_zip(name: str, data: bytes) -> bool:
    return name.lower().endswith((".zip", ".whl", ".egg")) or (
        data[:4] == b"PK\3\4" and not name.lower().endswith(OTHER_ZIPS))


def _is_tar(name: str, data: bytes) -> bool:
    return name.lower().endswith(".tar") or data[257:262] == b"ustar"


def _zip_members(data: bytes) -> Iterator[tuple[str, int, Callable[[], bytes]]]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, NotImplementedError) as exc:
        raise UploadRejected("ZIP không hợp lệ") from exc
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            path = safe_path(info.filename)
            mode = info.external_attr >> 16
            if mode and stat.S_ISLNK(mode):
                raise UploadRejected("ZIP chứa symlink")
            if info.flag_bits & 1:
                raise UploadRejected("ZIP có mật khẩu: hãy giải nén rồi tải tệp bên trong lên")

            def read(info: zipfile.ZipInfo = info) -> bytes:
                if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                    raise UploadRejected("Tỷ lệ nén bất thường")
                try:
                    return archive.read(info)
                except (zipfile.BadZipFile, zlib.error, OSError, EOFError, lzma.LZMAError,
                        NotImplementedError, RuntimeError) as exc:
                    raise UploadRejected(f"{info.filename[:100]}: không giải nén được") from exc
            yield path, info.file_size, read


def _tar_members(data: bytes) -> Iterator[tuple[str, int, Callable[[], bytes]]]:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for info in archive:
                if not info.isreg():
                    continue  # links and devices name something else and hold no content

                def read(info: tarfile.TarInfo = info) -> bytes:
                    stream = archive.extractfile(info)
                    return stream.read() if stream else b""
                yield safe_path(info.name.removeprefix("./")), info.size, read
    except (tarfile.TarError, EOFError) as exc:
        raise UploadRejected("TAR không hợp lệ") from exc


def expand(items: list[tuple[str, bytes]], *, max_bytes: int, max_files: int,
           keep: Callable[[str], bool] = lambda path: True,
           nested: list[str] | None = None, what: str = "Số tệp") -> list[tuple[str, bytes]]:
    """Every file of an upload. `keep` drops members by name before they are read; an archive
    inside an archive is refused, or only noted when the caller passes `nested`."""
    files: list[tuple[str, bytes]] = []
    total = 0

    def add(path: str, data: bytes) -> None:
        nonlocal total
        path, data = decompress(path, data, max_bytes - total)
        total += len(data)
        if total > max_bytes:
            raise UploadRejected("Dung lượng sau giải nén vượt giới hạn")
        files.append((path, data))
        if len(files) > max_files:
            raise UploadRejected(f"{what} vượt giới hạn {max_files}")

    for name, raw in items:
        name = safe_path(name)
        inner, content = decompress(name, raw, max_bytes)
        if _is_zip(inner, content):
            members = _zip_members(content)
        elif _is_tar(inner, content):
            members = _tar_members(content)
        else:
            add(inner, content)
            continue
        for path, size, read in members:
            plain = path
            for suffix in COMPRESSED_SUFFIXES:
                plain = plain.removesuffix(suffix)
            if path.lower().endswith((*ARCHIVE_SUFFIXES, *(f".tar{s}" for s in
                                                           COMPRESSED_SUFFIXES))):
                if nested is None:
                    raise UploadRejected(f"Không cho phép archive lồng nhau: {path}")
                nested.append(path)
                continue
            if not keep(plain):
                continue
            if total + size > max_bytes:
                raise UploadRejected("Dung lượng sau giải nén vượt giới hạn")
            add(path, read())
    return files
