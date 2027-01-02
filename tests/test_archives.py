"""Uploads as they come from the internet: compressed captures, odd names, source packages."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
from pathlib import Path

import pytest

from keynonce_guard.archives import UploadRejected, decompress, expand
from keynonce_guard.bundle import BundleService
from keynonce_guard.capture.ingest import CaptureRejected, load_capture_uploads
from keynonce_guard.config import Settings
from keynonce_guard.ingest import load_upload
from keynonce_guard.service import ScanService
from keynonce_guard.storage import EvidenceStore

LAB = Path(__file__).parents[1] / "corpus" / "pcap" / "lab" / "development" / "tls12-static-rsa"
CAPTURE = (LAB / "01-key-exchange.pcapng").read_bytes()
SOURCE = b"from cryptography.fernet import Fernet\nf = Fernet(b'\\0' * 32)\n"


def settings(tmp_path: Path, **changes) -> Settings:
    return Settings(tmp_path / "db.sqlite", False, "", "", "", 1, **changes)


def tar(entries: dict[str, bytes], link: str = "") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(info)
    return buffer.getvalue()


def zipped(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.parametrize(("name", "data"), [
    ("a.pcapng.gz", gzip.compress(CAPTURE)),
    ("a.pcap.bz2", bz2.compress(CAPTURE)),
    ("a.pcap.xz", lzma.compress(CAPTURE)),
    ("a.pcap", gzip.compress(CAPTURE)),  # Wireshark writes compressed files under a plain name
    ("a.gz", gzip.compress(CAPTURE[:500]) + gzip.compress(CAPTURE[500:])),
    ("trace.dmp", CAPTURE), ("capture", CAPTURE), ("ring.pcap3", CAPTURE),
    ("a.zip", zipped({"x/readme.txt": b"hi", "x/a.trace": CAPTURE})),
    ("a.zip", zipped({"x/a.pcap.gz": gzip.compress(CAPTURE)})),
    ("a.tar.gz", gzip.compress(tar({"./x/a.pcap": CAPTURE}, link="x/b.pcap"))),
    ("a.tgz", gzip.compress(tar({"x/a.pcap": CAPTURE}))),
])
def test_captures_are_recognised_by_content(tmp_path, name, data) -> None:
    bundle = load_capture_uploads([(name, data)], settings(tmp_path))
    assert [f.data for f in bundle.files] == [CAPTURE]


def test_a_capture_cut_short_gives_what_it_holds() -> None:
    data = gzip.compress(CAPTURE)
    name, out = decompress("a.pcap.gz", data[: len(data) // 2], 10**8)
    assert name == "a.pcap"
    assert len(out) > 100
    assert CAPTURE.startswith(out)


@pytest.mark.parametrize(("name", "data", "message"), [
    ("a.gz", gzip.compress(bytes(3_000_000), mtime=0), "sau giải nén"),
    ("a.xz", lzma.compress(bytes(3_000_000)), "sau giải nén"),
    ("a.tar", tar({"../../a.pcap": CAPTURE}), "không an toàn"),
    ("a.tar.gz", gzip.compress(tar({"b.tar.gz": b"x"}), mtime=0), "lồng"),
    ("a.tar", b"nope" * 200, "TAR không hợp lệ"),
    ("a.cap", b"GMBU" + bytes(200), "editcap"),
    ("a.snoop", b"snoop\0\0\0" + bytes(200), "editcap"),
])
def test_what_is_refused_and_why(tmp_path, name, data, message) -> None:
    with pytest.raises(CaptureRejected, match=message):
        load_capture_uploads([(name, data)], settings(tmp_path, max_capture_bytes=2_000_000))


def test_encrypted_zip_says_so(tmp_path) -> None:
    data = bytearray(zipped({"a.pcap": CAPTURE}))
    data[6] |= 1
    data[data.index(b"PK\1\2") + 8] |= 1
    with pytest.raises(CaptureRejected, match="mật khẩu"):
        load_capture_uploads([("a.zip", bytes(data))], settings(tmp_path))


def test_compressed_bytes_never_raise_anything_else() -> None:
    for whole in (gzip.compress(CAPTURE), bz2.compress(CAPTURE), lzma.compress(CAPTURE),
                  zipped({"a.pcap": CAPTURE}), tar({"a.pcap": CAPTURE})):
        for at in range(0, min(len(whole), 4000), 37):
            broken = bytearray(whole)
            broken[at] ^= 0xFF
            try:
                expand([("a", bytes(broken))], max_bytes=10**7, max_files=10)
            except UploadRejected:
                pass


@pytest.mark.parametrize(("name", "pack"), [
    ("p-1.0.tar.gz", lambda e: gzip.compress(tar(e))), ("p-1.0-py3-none-any.whl", zipped),
    ("p.zip", zipped)])
def test_source_packages(tmp_path, name, pack) -> None:
    data = pack({"p/a.py": SOURCE, "p/data/b.zip": b"PK", "p/old.py": b"x = '\xe9'\n",
                 "p/l1.py": b"# -*- coding: latin-1 -*-\nx = '\xe9'\n", "p/README": b"\0"})
    notes: list[tuple[str, str]] = []
    files = load_upload(name, data, settings(tmp_path), notes)
    assert [f.path for f in files] == ["p/a.py", "p/l1.py"]
    assert {n[0] for n in notes} == {"p/old.py", "p/data/b.zip"}
    config = settings(tmp_path)
    result = ScanService(config, EvidenceStore(config.db_path)).scan_upload(name, data)
    assert "KN001" in {f.rule_id for f in result.findings}
    assert {e["path"] for e in result.parse_errors} == {"p/old.py", "p/data/b.zip"}


def test_a_large_repository_gives_a_partial_answer(tmp_path) -> None:
    config = settings(tmp_path, max_ast_nodes=60)
    data = zipped({"p/tests/test_a.py": b"x = 1\n" * 30, "p/app.py": SOURCE})
    result = ScanService(config, EvidenceStore(config.db_path)).scan_upload("p.zip", data)
    assert "KN001" in {f.rule_id for f in result.findings}
    assert [e["path"] for e in result.parse_errors] == ["p/tests/test_a.py"]


def test_mixed_bundle_routes_by_content(tmp_path) -> None:
    config = settings(tmp_path)
    result = BundleService(config, EvidenceStore(config.db_path)).scan_uploads(
        [("evidence.tar.gz", gzip.compress(tar({"net/dump": CAPTURE, "src/a.py": SOURCE})))])
    assert result.routing == {"net/dump": "capture", "src/a.py": "source"}
    assert all("error" not in part for part in result.parts.values())
