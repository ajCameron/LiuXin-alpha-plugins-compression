"""Round-trip and SDK-boundary tests using real archive files."""

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
from compression import zstd

import pytest
from LiuXin_alpha_plugins.native_families import ArchiveBase

from liuxin_alpha_plugins_compression import (
    ArchiveError,
    Bzip2Archive,
    GzipArchive,
    IsoArchive,
    TarArchive,
    XzArchive,
    ZipArchive,
    ZstdArchive,
    get_compressor_plugins,
    open_archive,
)

STREAMS = [
    (GzipArchive, "gz", gzip),
    (Bzip2Archive, "bz2", bz2),
    (XzArchive, "xz", lzma),
    (ZstdArchive, "zst", zstd),
]
TARS = [
    "tar",
    "tar.gz",
    "tgz",
    "tar.bz2",
    "tbz",
    "tbz2",
    "tar.xz",
    "txz",
    "tar.zst",
    "tar.zstd",
    "tzst",
]
PAYLOAD = "LiuXin books — 压缩\n".encode() * 1024


def test_sdk_inheritance_and_declarations():
    plugins = get_compressor_plugins()
    assert len(plugins) == 9
    for cls in plugins:
        assert issubclass(cls, ArchiveBase)
        assert cls.declaration().read_formats == cls.read_formats
        assert cls.declaration().write_formats == cls.write_formats
    assert IsoArchive.declaration().default_write_type is None
    assert not IsoArchive.write_formats


@pytest.mark.parametrize("suffix", ["zip", "cbz", "cbt", "7z", "cb7", *TARS])
def test_multi_member_round_trip(tmp_path, suffix, capsys):
    path = tmp_path / ("books." + suffix)
    source = tmp_path / "local.txt"
    source.write_bytes(PAYLOAD)
    directory = tmp_path / "empty-dir"
    directory.mkdir()
    with open_archive(path, mode="w") as archive:
        archive.writestr("books/", b"")
        archive.writestr("books/α.txt", PAYLOAD)
        archive.writestr("empty.txt", b"")
        archive.writestr("text.txt", "压缩")
        archive.write(source, arcname="copy.txt")
        archive.write(directory)
        assert "empty.txt" in archive.files
    assert source.read_bytes() == PAYLOAD
    expected = {
        "books/",
        "books/α.txt",
        "empty.txt",
        "text.txt",
        "copy.txt",
        "empty-dir/",
    }
    with open_archive(path) as archive:
        assert set(archive.namelist()) == expected
        assert archive.getinfo("empty.txt").file_size == 0
        assert not archive.getinfo("empty.txt").is_dir()
        assert set(archive.folders) == {"books/", "empty-dir/"}
        assert archive.testarc() is None
        archive.printdir()
        assert "books/α.txt" in capsys.readouterr().out
        archive.extractall(path=tmp_path / "out", members=None, pwd=None)
        archive.get_file(tmp_path / "renamed.bin", "copy.txt")
        with pytest.raises(KeyError):
            archive.getinfo("missing")
    assert (tmp_path / "out/books/α.txt").read_bytes() == PAYLOAD
    assert (tmp_path / "out/empty.txt").read_bytes() == b""
    assert (tmp_path / "out/text.txt").read_text(encoding="utf-8") == "压缩"
    assert (tmp_path / "out/empty-dir").is_dir()
    assert (tmp_path / "renamed.bin").read_bytes() == PAYLOAD
    archive.close()
    for operation in [
        archive.namelist,
        archive.infolist,
        archive.testarc,
        archive.__enter__,
        lambda: archive.writestr("bad", b""),
    ]:
        with pytest.raises(ValueError, match="closed"):
            operation()


@pytest.mark.parametrize("cls,suffix,codec", STREAMS)
@pytest.mark.parametrize("payload", [b"", PAYLOAD])
def test_stream_round_trip(tmp_path, cls, suffix, codec, payload):
    path = tmp_path / ("book.txt." + suffix)
    with cls(path, mode="w") as archive:
        assert archive.member_name == "book.txt"
        archive.writestr(archive.member_name, payload)
        with pytest.raises(ValueError, match="exactly one"):
            archive.writestr(archive.member_name, b"second")
    assert codec.decompress(path.read_bytes()) == payload
    assert cls.is_valid(path)
    with open_archive(path) as archive:
        assert isinstance(archive, cls)
        assert archive.files == ("book.txt",)
        assert not archive.folders
        assert archive.getinfo("book.txt").file_size == len(payload)
        assert archive.testarc() is None
        archive.extract(tmp_path / "out", None, "book.txt")
        archive.get_file(tmp_path / "copy", "book.txt")
    assert (tmp_path / "out/book.txt").read_bytes() == payload
    assert (tmp_path / "copy").read_bytes() == payload


@pytest.mark.parametrize("cls,suffix,codec", STREAMS)
def test_concatenated_streams_and_source_file(tmp_path, cls, suffix, codec):
    path = tmp_path / ("book." + suffix)
    path.write_bytes(codec.compress(b"one") + codec.compress(b"two"))
    with cls(path) as archive:
        assert archive.getinfo("book").file_size == 6
        archive.get_file(tmp_path / "combined", "book")
    assert (tmp_path / "combined").read_bytes() == b"onetwo"
    source = tmp_path / "book"
    source.write_bytes(PAYLOAD)
    with cls(path, mode="w", compression_flags=1) as archive:
        archive.write(source)
    assert codec.decompress(path.read_bytes()) == PAYLOAD


@pytest.mark.parametrize("cls,suffix,codec", STREAMS)
def test_stream_names_modes_and_corruption(tmp_path, cls, suffix, codec):
    path = tmp_path / ("book." + suffix)
    with cls(path, mode="w") as archive:
        with pytest.raises(ValueError, match="must be named"):
            archive.writestr("other", b"bad")
        archive.writestr("book", b"good")
    original = path.read_bytes()
    with pytest.raises(ValueError):
        cls(path, mode="a")
    assert path.read_bytes() == original
    path.write_bytes(original[:-2])
    with pytest.raises((OSError, EOFError, lzma.LZMAError, zstd.ZstdError)):
        cls(path)


@pytest.mark.parametrize("cls,suffix", [(ZipArchive, "zip"), (TarArchive, "tar")])
def test_append_and_read_only(tmp_path, cls, suffix):
    path = tmp_path / ("book." + suffix)
    with cls(path, mode="w") as archive:
        archive.writestr("one", b"1")
    with cls(path, mode="a") as archive:
        archive.writestr("two", b"2")
    with cls(path) as archive:
        assert archive.namelist() == ["one", "two"]
        assert archive.testarc() is None
        with pytest.raises(PermissionError):
            archive.writestr("three", b"3")
    with cls(tmp_path / ("new." + suffix), mode="a") as archive:
        archive.writestr("one", b"1")


@pytest.mark.parametrize("suffix", TARS[1:])
def test_compressed_tar_append_rejected_without_mutation(tmp_path, suffix):
    path = tmp_path / ("books." + suffix)
    with TarArchive(path, mode="w") as archive:
        archive.writestr("one", b"1")
    original = path.read_bytes()
    with pytest.raises(ValueError, match="append"):
        TarArchive(path, mode="a")
    assert path.read_bytes() == original


def test_selection_and_unknown_suffix(tmp_path):
    path = tmp_path / "unknown.data"
    with open_archive(path, mode="w", format=".TAR.GZ") as archive:
        archive.writestr("one", b"1")
    with open_archive(path) as archive:
        assert isinstance(archive, TarArchive)
    with pytest.raises(ValueError):
        open_archive(path, mode="w", format="rar")
    with pytest.raises(ValueError, match="disagree"):
        open_archive(path, mode="w", format="tar", write_type="zip")
    with pytest.raises(ValueError):
        open_archive(tmp_path / "unknown", mode="w")
    with open_archive(tmp_path / "test.zip", mode="w", write_type=None) as archive:
        archive.writestr("one", b"1")


@pytest.mark.parametrize("cls", get_compressor_plugins())
def test_invalid_files_probes_and_modes(tmp_path, cls):
    path = tmp_path / "invalid"
    path.write_bytes(b"This is not an archive")
    assert cls.is_valid(path) is False
    assert cls.is_valid(tmp_path / "missing") is False
    with pytest.raises(ValueError):
        cls(path, mode="invalid")
    with pytest.raises(ValueError):
        cls(path, mode="w", write_type="invalid")
    assert path.read_bytes() == b"This is not an archive"


@pytest.mark.parametrize("suffix", ["tar.gz", "tar.bz2", "tar.xz", "tar.zst"])
def test_tar_compression_levels(tmp_path, suffix):
    path = tmp_path / ("book." + suffix)
    with TarArchive(path, mode="w", compression_flags=1) as archive:
        archive.writestr("one", PAYLOAD)
    with tarfile.open(path) as archive:
        assert archive.extractfile("one").read() == PAYLOAD


def test_tar_external_dot_paths(tmp_path):
    path = tmp_path / "external.tar"
    with tarfile.open(path, "w") as archive:
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        archive.addfile(root)
        entry = tarfile.TarInfo("./book.txt")
        entry.size = 4
        archive.addfile(entry, io.BytesIO(b"book"))
    with TarArchive(path) as archive:
        archive.extractall(tmp_path / "out")
    assert (tmp_path / "out/book.txt").read_bytes() == b"book"


@pytest.mark.parametrize("cls,suffix,codec", STREAMS)
def test_empty_stream_writer_and_invalid_empty_input(tmp_path, cls, suffix, codec):
    path = tmp_path / ("book." + suffix)
    path.touch()
    with pytest.raises(ArchiveError):
        cls(path)
    with cls(path, mode="w"):
        pass
    assert cls.is_valid(path)
    assert codec.decompress(path.read_bytes()) == b""
    with cls(path) as archive:
        assert archive.getinfo("book").file_size == 0


@pytest.mark.parametrize(
    "method",
    [
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
        zipfile.ZIP_ZSTANDARD,
    ],
)
def test_zip_compression_methods(tmp_path, method):
    path = tmp_path / "book.zip"
    with ZipArchive(path, mode="w", compression_flags=method) as archive:
        archive.writestr("default", PAYLOAD)
        archive.writestr("override", PAYLOAD, compress_type=zipfile.ZIP_STORED)
    with zipfile.ZipFile(path) as backend:
        assert backend.getinfo("default").compress_type == method
        assert backend.getinfo("override").compress_type == zipfile.ZIP_STORED
        assert backend.read("default") == PAYLOAD
    with ZipArchive(path) as archive:
        assert archive.testarc() is None
        archive.get_file(tmp_path / "copy", "default")
    assert (tmp_path / "copy").read_bytes() == PAYLOAD
