"""ISO fixtures exercise actual pycdlib reads, including optional dependency isolation."""

import io
import subprocess
import sys

import pytest

from liuxin_alpha_plugins_compression import (
    IsoArchive,
    UnsafeArchiveError,
    open_archive,
)


@pytest.fixture
def pycdlib():
    return pytest.importorskip("pycdlib")


@pytest.mark.parametrize("flavour", ["plain", "rr", "joliet"])
def test_iso_read_and_extract(tmp_path, pycdlib, flavour):
    path = tmp_path / "books.iso"
    iso = pycdlib.PyCdlib()
    options = (
        {"rock_ridge": "1.09"}
        if flavour == "rr"
        else {"joliet": 3}
        if flavour == "joliet"
        else {}
    )
    iso.new(**options)
    dir_options = (
        {"rr_name": "books"}
        if flavour == "rr"
        else {"joliet_path": "/books"}
        if flavour == "joliet"
        else {}
    )
    file_options = (
        {"rr_name": "book.txt"}
        if flavour == "rr"
        else {"joliet_path": "/books/book.txt"}
        if flavour == "joliet"
        else {}
    )
    empty_options = (
        {"rr_name": "empty.txt"}
        if flavour == "rr"
        else {"joliet_path": "/empty.txt"}
        if flavour == "joliet"
        else {}
    )
    iso.add_directory(iso_path="/BOOKS", **dir_options)
    iso.add_fp(io.BytesIO(b"book"), 4, iso_path="/BOOKS/BOOK.TXT;1", **file_options)
    iso.add_fp(io.BytesIO(b""), 0, iso_path="/EMPTY.TXT;1", **empty_options)
    iso.write(str(path))
    iso.close()
    assert IsoArchive.is_valid(path)
    book = "BOOKS/BOOK.TXT;1" if flavour == "plain" else "books/book.txt"
    empty = "EMPTY.TXT;1" if flavour == "plain" else "empty.txt"
    original = path.read_bytes()
    with open_archive(path) as archive:
        assert isinstance(archive, IsoArchive)
        assert set(archive.files) == {book, empty}
        assert archive.testarc() is None
        archive.extractall(tmp_path / "out")
        with pytest.raises(PermissionError):
            archive.writestr("new.txt", b"no")
    assert (tmp_path / "out" / book).read_bytes() == b"book"
    assert (tmp_path / "out" / empty).read_bytes() == b""
    for mode in ["w", "a"]:
        with pytest.raises(ValueError):
            IsoArchive(path, mode=mode)
    assert path.read_bytes() == original


def test_iso_symlink_rejected(tmp_path, pycdlib):
    path = tmp_path / "link.iso"
    iso = pycdlib.PyCdlib()
    iso.new(rock_ridge="1.09")
    iso.add_symlink(
        symlink_path="/LINK.;1", rr_symlink_name="link", rr_path="../../escape"
    )
    iso.write(str(path))
    iso.close()
    with pytest.raises(UnsafeArchiveError):
        IsoArchive(path)


def test_iso_without_suffix_takes_priority_over_empty_tar(tmp_path):
    from security.corpus import iso_bytes

    path = tmp_path / "image.bin"
    path.write_bytes(iso_bytes())
    with open_archive(path) as archive:
        assert isinstance(archive, IsoArchive)
        assert archive.files == ("books/book.txt",)


def test_import_and_other_formats_without_optional_dependency(tmp_path):
    code = """
import importlib.abc
import sys
class BlockOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {"pycdlib", "LiuXin_alpha"}:
            raise ModuleNotFoundError(fullname, name=fullname)
sys.meta_path.insert(0, BlockOptional())
from liuxin_alpha_plugins_compression import get_compressor_plugins, IsoArchive, ZipArchive, MissingDependencyError
assert "pycdlib" not in sys.modules
assert len(get_compressor_plugins()) == 9
with ZipArchive(sys.argv[1], mode="w") as archive:
    archive.writestr("book", b"book")
try:
    IsoArchive("missing.iso")
except MissingDependencyError as exc:
    assert "[iso]" in str(exc)
else:
    raise AssertionError("Missing dependency was not reported")
"""
    subprocess.run([sys.executable, "-c", code, str(tmp_path / "book.zip")], check=True)
