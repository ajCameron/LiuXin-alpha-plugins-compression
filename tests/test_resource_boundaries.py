"""Metadata admission bounds, source identity and exact byte-budget controls."""

import gzip
import lzma
import os
import struct
import tarfile
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from liuxin_alpha_plugins_compression import (
    ArchiveLimitError,
    ArchiveLimits,
    GzipArchive,
    TarArchive,
    ZipArchive,
)
from security.corpus import tar_bytes, tar_header, zip_bytes


def test_tar_nested_extensions_bounded_in_probe_and_open(tmp_path):
    path = tmp_path / "recursive.tar"
    path.write_bytes(
        (tar_header(size=1, kind=tarfile.GNUTYPE_LONGNAME) + b"x" + b"\0" * 511) * 100
        + tar_bytes()
    )
    assert TarArchive.is_valid(path) is False
    with pytest.raises(ArchiveLimitError, match="nesting"):
        TarArchive(path)


def test_tar_metadata_rejected_before_payload_read(tmp_path):
    path = tmp_path / "huge.tar"
    path.write_bytes(tar_header(size=2**40, kind=tarfile.XHDTYPE))
    assert not TarArchive.is_valid(path)
    with pytest.raises(ArchiveLimitError, match="metadata"):
        TarArchive(path)


def test_zip_directory_budget_before_allocation(tmp_path):
    data = bytearray(zip_bytes())
    struct.pack_into("<I", data, len(data) - 10, 2**31 - 1)
    path = tmp_path / "metadata.zip"
    path.write_bytes(data)
    with pytest.raises(ArchiveLimitError, match="central directory"):
        ZipArchive(path)


@pytest.mark.parametrize(
    "cls,suffix,make",
    [
        (ZipArchive, "zip", lambda data: zip_bytes((("book", data),))),
        (TarArchive, "tar", lambda data: tar_bytes((("book", data),))),
        (GzipArchive, "gz", gzip.compress),
    ],
)
@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025])
def test_exact_byte_limits(tmp_path, cls, suffix, make, size):
    path = tmp_path / ("book." + suffix)
    path.write_bytes(make(b"x" * size))
    if size > 1024:
        with pytest.raises(ArchiveLimitError):
            cls(path, limits=ArchiveLimits(max_member_size=1024))
    else:
        with cls(path, limits=ArchiveLimits(max_member_size=1024)) as archive:
            assert archive.testarc() is None
            archive.extractall(tmp_path / "out")
        assert (tmp_path / "out/book").stat().st_size == size


@pytest.mark.skipif(os.name != "posix", reason="POSIX open-file replacement semantics")
@pytest.mark.parametrize(
    "cls,make",
    [
        (ZipArchive, lambda: zip_bytes()),
        (TarArchive, lambda: tar_bytes()),
        (GzipArchive, lambda: gzip.compress(b"book")),
    ],
)
def test_source_path_swap_keeps_open_object(tmp_path, cls, make, monkeypatch):
    path = tmp_path / "book"
    path.write_bytes(make())
    original = cls._open_input

    def swapped(self, mode="rb"):
        stream = original(self, mode)
        path.rename(tmp_path / "original")
        path.write_bytes(b"replacement")
        return stream

    monkeypatch.setattr(cls, "_open_input", swapped)
    with cls(path) as archive:
        assert archive.testarc() is None
        archive.get_file(tmp_path / "copy", archive.files[0])
    assert (tmp_path / "copy").read_bytes() == b"book"
    assert path.read_bytes() == b"replacement"


@given(
    st.binary(max_size=2048),
    st.text(
        alphabet=st.characters(categories=("L", "N", "M")), min_size=1, max_size=20
    ),
)
@settings(max_examples=200, deadline=None)
def test_unicode_payload_roundtrip_property(payload, name):
    # A valid multilingual control balances rejection-oriented fuzzing.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        source = root / "archive.zip"
        with ZipArchive(source, mode="w") as archive:
            archive.writestr("book-" + name + ".txt", payload)
        with ZipArchive(source) as archive:
            archive.extractall(root / "out")
        assert (root / "out" / ("book-" + name + ".txt")).read_bytes() == payload


@pytest.mark.parametrize(
    "adapter",
    [
        "ZipArchive",
        "TarArchive",
        "GzipArchive",
        "Bzip2Archive",
        "XzArchive",
        "ZstdArchive",
        "IsoArchive",
    ],
)
def test_failed_constructor_closes_exact_source_handle(tmp_path, monkeypatch, adapter):
    import zipfile

    import liuxin_alpha_plugins_compression as api

    cls = getattr(api, adapter)
    source = tmp_path / "broken.archive"
    source.write_bytes(b"not an archive")
    handles = []
    original = cls._open_input

    def recording(self, mode="rb"):
        handle = original(self, mode)
        handles.append(handle)
        return handle

    monkeypatch.setattr(cls, "_open_input", recording)
    with pytest.raises((api.ArchiveError, zipfile.BadZipFile, tarfile.TarError)):
        cls(source)
    assert handles and all(handle.closed for handle in handles)


def test_plain_tar_name_that_resembles_compression_magic(tmp_path):
    path = tmp_path / "plain.tar"
    path.write_bytes(tar_bytes((("BZh9-book", b"book"),)))
    assert TarArchive.is_valid(path)
    with TarArchive(path) as archive:
        assert archive.files == ("BZh9-book",)
        assert archive.testarc() is None


def test_zstd_tar_with_skippable_prefix(tmp_path):
    path = tmp_path / "skip.tar.zst"
    path.write_bytes(
        struct.pack("<II", 0x184D2A50, 4) + b"skip" + tar_bytes(mode="w:zst")
    )
    assert TarArchive.is_valid(path)
    with TarArchive(path) as archive:
        assert archive.files == ("book",)
        assert archive.testarc() is None


def test_tar_xz_concatenated_streams(tmp_path):
    data = tar_bytes()
    path = tmp_path / "concatenated.tar.xz"
    # Split inside the first TAR header to require both XZ streams for probing.
    path.write_bytes(lzma.compress(data[:200]) + lzma.compress(data[200:]))
    assert TarArchive.is_valid(path)
    with TarArchive(path) as archive:
        assert archive.files == ("book",)
        assert archive.testarc() is None
