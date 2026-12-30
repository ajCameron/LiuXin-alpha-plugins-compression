"""Exact multipart replay and malformed-header regressions."""

import io
import json
import os
import struct
import zlib
from pathlib import Path

import py7zr
import pytest

from liuxin_alpha_plugins_compression import (
    CorruptArchiveError,
    RarArchive,
    SevenZipArchive,
)
from security.corpus import Case
from security.fuzz import case_record, load_case, seed_corpus


def test_full_volume_replay_retains_names_password_and_later_parts(tmp_path):
    parts = (("book.7z.001", b"one"), ("book.7z.002", b"two"))
    case = Case("multipart", "7z", b"one", "bounded", 100, parts, "fixture-only")
    record = case_record(case, tmp_path, 0)
    loaded = load_case(json.loads(json.dumps(record)), tmp_path, 0, "7z")
    assert loaded == case
    (tmp_path / "0-part-1.bin").write_bytes(b"tampered")
    with pytest.raises(ValueError, match="checksum"):
        load_case(record, tmp_path, 0, "7z")


def test_v1_seed_manifest_is_still_readable(tmp_path):
    import hashlib

    source = tmp_path / "old"
    (source / "gzip").mkdir(parents=True)
    data = b"old seed"
    (source / "gzip/0.bin").write_bytes(data)
    (source / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "adapters": {
                    "gzip": [
                        {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    ]
                },
            }
        )
    )
    result = seed_corpus(("gzip",), tmp_path / "new", source)
    assert result["gzip"][0].data == data


def test_unknown_7z_header_field_is_corruption(tmp_path):
    # Structurally valid checksums force the decoder to inspect the field.
    next_header = b"^"
    start = struct.pack("<QQI", 0, len(next_header), zlib.crc32(next_header))
    source = tmp_path / "bad.7z"
    source.write_bytes(
        b"7z\xbc\xaf\x27\x1c\x00\x04"
        + struct.pack("<I", zlib.crc32(start))
        + start
        + next_header
    )
    with pytest.raises(CorruptArchiveError):
        SevenZipArchive(source)


def test_truncated_rar_encryption_iv(tmp_path):
    unrar = os.environ.get("LIUXIN_UNRAR")
    if not unrar:
        pytest.skip("Set LIUXIN_UNRAR for decoder regression")
    source = Path(__file__).parent / "fixtures/rar/truncated-encryption-iv.rar"
    with pytest.raises(CorruptArchiveError):
        RarArchive(source, password="password", unrar_path=unrar)


def test_7z_bad_crc_never_publishes(tmp_path):
    source = tmp_path / "bad.7z"
    output = io.BytesIO()
    with py7zr.SevenZipFile(
        output, "w", filters=[{"id": py7zr.FILTER_COPY}]
    ) as archive:
        archive.writestr(b"unique payload bytes", "book")
    data = output.getvalue().replace(b"unique payload bytes", b"damaged payload byte")
    assert data != output.getvalue()
    source.write_bytes(data)
    with SevenZipArchive(source) as archive:
        with pytest.raises(CorruptArchiveError):
            archive.extractall(tmp_path / "out")
    assert not (tmp_path / "out/book").exists()


def test_7z_directory_payload_is_rejected(tmp_path):
    from liuxin_alpha_plugins_compression import UnsafeArchiveError

    source = tmp_path / "directory-payload.7z"
    with py7zr.SevenZipFile(source, "w") as archive:
        archive.writestr(b"hidden payload", "directory")
        archive.header.files_info.files[-1]["attributes"] = 0x10
    with pytest.raises(UnsafeArchiveError, match="payload"):
        SevenZipArchive(source)


def test_rar_directory_payload_is_rejected(tmp_path):
    import rarfile

    from liuxin_alpha_plugins_compression import UnsafeArchiveError

    unrar = os.environ.get("LIUXIN_UNRAR")
    if not unrar:
        pytest.skip("Set LIUXIN_UNRAR for decoder regression")
    original = Path(__file__).parent / "fixtures/rar/rar3-solid.rar"
    with rarfile.RarFile(original) as archive:
        record = archive.infolist()[0]
    data = bytearray(original.read_bytes())
    start, end = record.header_offset, record.header_offset + record.header_size
    struct.pack_into("<H", data, start + 3, record.flags | rarfile.RAR_FILE_DIRECTORY)
    struct.pack_into("<H", data, start, zlib.crc32(data[start + 2 : end]) & 0xFFFF)
    source = tmp_path / "directory-payload.rar"
    source.write_bytes(data)
    with pytest.raises(UnsafeArchiveError, match="metadata"):
        RarArchive(source, unrar_path=unrar)


def test_rar5_invalid_utf8_is_corruption(tmp_path):
    import rarfile

    unrar = os.environ.get("LIUXIN_UNRAR")
    if not unrar:
        pytest.skip("Set LIUXIN_UNRAR for decoder regression")
    original = Path(__file__).parent / "fixtures/rar/rar5-crc.rar"
    with rarfile.RarFile(original) as archive:
        record = archive.infolist()[0]
    data = bytearray(original.read_bytes())
    start, end = record.header_offset, record.header_offset + record.header_size
    name = data.index(record.orig_filename, start, end)
    data[name] = 0xFF
    struct.pack_into("<I", data, start, zlib.crc32(data[start + 4 : end]))
    source = tmp_path / "bad-name.rar"
    source.write_bytes(data)
    with pytest.raises(CorruptArchiveError):
        RarArchive(source, unrar_path=unrar)
