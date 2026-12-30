"""Raw encodings and portable Unicode identities, including valid controls."""

import io
import struct
import tarfile
import zipfile

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from liuxin_alpha_plugins_compression import TarArchive, UnsafeArchiveError, ZipArchive
from liuxin_alpha_plugins_compression._paths import collision_key, member_parts


@pytest.mark.parametrize(
    "name",
    [
        "bad\x00name",
        "bad\x7fname",
        "bad\x85name",
        "a\ud800",
        "a\udfff",
        "book\u202etxt.exe",
        "a\u2066b",
        "a\u200fb",
        "a\u061cb",
        "a" * 256,
        "界" * 86,
        "//server/share",
        "\\\\?\\C:\\book",
        "COM¹.txt",
        "LPT².txt",
    ],
)
def test_portable_name_rejections(name):
    with pytest.raises(UnsafeArchiveError):
        member_parts(name)


@pytest.mark.parametrize(
    "names",
    [
        ("café", "cafe\u0301"),
        ("CAFÉ", "cafe\u0301"),
        ("Straße", "STRASSE"),
        ("Café/one", "Cafe\u0301/two"),
        ("Folder/one", "folder/two"),
        ("Σ", "ς"),
    ],
)
@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_normalization_and_parent_aliases(tmp_path, names, kind):
    path = tmp_path / ("names." + kind)
    if kind == "zip":
        with zipfile.ZipFile(path, "w") as archive:
            for name in names:
                archive.writestr(name, b"book")
        adapter = ZipArchive
    else:
        with tarfile.open(path, "w") as archive:
            for name in names:
                info = tarfile.TarInfo(name)
                info.size = 4
                archive.addfile(info, io.BytesIO(b"book"))
        adapter = TarArchive
    with pytest.raises(UnsafeArchiveError):
        adapter(path)


@pytest.mark.parametrize(
    "name",
    [
        "日本語.txt",
        "العربية.txt",
        "cafe\u0301.txt",
        "👩\u200d💻.txt",
        "می\u200cروم.txt",
        "a" * 255,
    ],
)
def test_valid_names_preserved(tmp_path, name):
    path = tmp_path / "names.zip"
    with ZipArchive(path, mode="w") as archive:
        archive.writestr(name, b"book")
    with ZipArchive(path) as archive:
        assert archive.namelist() == [name]
        archive.extractall(tmp_path / "out")
    assert (tmp_path / "out" / name).read_bytes() == b"book"


def test_invalid_utf8_zip(tmp_path):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("é", b"book")
    data = path.read_bytes().replace("é".encode(), b"\xc0\xaf")
    path.write_bytes(data)
    with pytest.raises((UnicodeDecodeError, UnsafeArchiveError, zipfile.BadZipFile)):
        ZipArchive(path)


def test_raw_zip_nul_name(tmp_path):
    path = tmp_path / "nul.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("aXb", b"book")
    path.write_bytes(path.read_bytes().replace(b"aXb", b"a\x00b"))
    with pytest.raises(UnsafeArchiveError):
        ZipArchive(path)


@given(st.text(max_size=200))
@settings(max_examples=200)
def test_unicode_path_properties(name):
    try:
        parts = member_parts(name)
    except UnsafeArchiveError:
        return
    assert parts and all(p not in {"", ".", ".."} for p in parts)
    assert not name.startswith("/")
    assert "\\" not in name and ":" not in name
    assert collision_key(parts) == collision_key(collision_key(parts))
    assert all(len(p.encode("utf-8")) <= 255 for p in parts)


@given(st.binary(min_size=1, max_size=32))
@settings(max_examples=200)
def test_zip_encoding_mutations(raw):
    # Mutate both raw filename copies without asking ZipInfo to sanitize them.
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("x" * len(raw), b"book")
    blob = bytearray(data.getvalue())
    central = blob.index(b"PK\x01\x02")
    for offset in (6, central + 8):
        struct.pack_into("<H", blob, offset, 0x800)
    blob[30 : 30 + len(raw)] = raw
    blob[central + 46 : central + 46 + len(raw)] = raw
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for entry in archive.infolist():
                member_parts(entry.orig_filename)
    except UnicodeError, UnsafeArchiveError, zipfile.BadZipFile:
        pass
