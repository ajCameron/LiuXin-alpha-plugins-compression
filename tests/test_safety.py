"""Extraction containment, quotas, corruption and no-mutation regressions."""

import gzip
import io
import stat
import tarfile
import warnings
import zipfile

import pytest

from liuxin_alpha_plugins_compression import (
    ArchiveLimitError,
    ArchiveLimits,
    GzipArchive,
    TarArchive,
    UnsafeArchiveError,
    ZipArchive,
    get_compressor_plugins,
)


def make_archive(path, kind, names):
    if kind == "zip":
        with warnings.catch_warnings(), zipfile.ZipFile(path, "w") as archive:
            warnings.simplefilter("ignore", UserWarning)
            for name in names:
                entry = zipfile.ZipInfo(name)
                # Write the hostile spelling verbatim: ZipInfo normalizes native
                # separators in its constructor on Windows.
                entry.filename = name
                archive.writestr(entry, b"book")
    else:
        with tarfile.open(path, "w") as archive:
            for name in names:
                entry = tarfile.TarInfo(name)
                entry.size = 4
                archive.addfile(entry, io.BytesIO(b"book"))


@pytest.mark.parametrize("cls,kind", [(ZipArchive, "zip"), (TarArchive, "tar")])
@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "/absolute",
        "C:/drive",
        "dir/../../escape",
        "dir\\escape",
        "NUL.txt",
        "CON .txt",
        "folder/CON",
        "trailing.",
        "trailing ",
        "dir/file:stream",
    ],
)
def test_reject_unsafe_members_before_extraction(tmp_path, cls, kind, name):
    path = tmp_path / ("bad." + kind)
    make_archive(path, kind, [name])
    with pytest.raises(UnsafeArchiveError):
        cls(path)
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize("cls,kind", [(ZipArchive, "zip"), (TarArchive, "tar")])
@pytest.mark.parametrize(
    "names",
    [
        ["book", "book"],
        ["book", "BOOK"],
        ["./book", "book"],
        ["book", "book/chapter"],
        ["book/chapter", "book"],
    ],
)
def test_reject_duplicate_and_conflicting_destinations(tmp_path, cls, kind, names):
    path = tmp_path / ("duplicate." + kind)
    make_archive(path, kind, names)
    original = path.read_bytes()
    for mode in ("r", "a"):
        with pytest.raises(UnsafeArchiveError):
            cls(path, mode=mode)
        assert path.read_bytes() == original


@pytest.mark.parametrize(
    "member_type",
    [
        tarfile.SYMTYPE,
        tarfile.LNKTYPE,
        tarfile.CHRTYPE,
        tarfile.BLKTYPE,
        tarfile.FIFOTYPE,
    ],
)
def test_tar_links_and_devices(tmp_path, member_type):
    path = tmp_path / "bad.tar"
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo("link")
        entry.type = member_type
        entry.linkname = "outside"
        archive.addfile(entry)
    with pytest.raises(UnsafeArchiveError):
        TarArchive(path)


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR])
def test_zip_links_and_devices(tmp_path, kind):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as archive:
        entry = zipfile.ZipInfo("link")
        entry.create_system = 3
        entry.external_attr = (kind | 0o777) << 16
        archive.writestr(entry, b"outside")
    with pytest.raises(UnsafeArchiveError):
        ZipArchive(path)


@pytest.mark.parametrize("cls,kind", [(ZipArchive, "zip"), (TarArchive, "tar")])
def test_extraction_symlinks_and_overwrite(tmp_path, cls, kind):
    path = tmp_path / ("book." + kind)
    make_archive(path, kind, ["nested/book"])
    out = tmp_path / "out"
    outside = tmp_path / "outside"
    outside.mkdir()
    out.mkdir()
    try:
        (out / "nested").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Symlinks unavailable")
    with cls(path) as archive:
        with pytest.raises(UnsafeArchiveError):
            archive.extractall(out)
        (out / "nested").unlink()
        archive.extractall(out)
        (out / "nested/book").write_bytes(b"keep")
        with pytest.raises(FileExistsError):
            archive.extractall(out)
        assert (out / "nested/book").read_bytes() == b"keep"
        link = tmp_path / "dangling"
        link.symlink_to(outside / "missing")
        with pytest.raises(FileExistsError):
            archive.get_file(link, "nested/book")
        root = tmp_path / "root-link"
        root.symlink_to(outside, target_is_directory=True)
        with pytest.raises(UnsafeArchiveError):
            archive.extractall(root)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("cls,kind", [(ZipArchive, "zip"), (TarArchive, "tar")])
@pytest.mark.parametrize(
    "limits",
    [
        ArchiveLimits(max_members=1),
        ArchiveLimits(max_member_size=3),
        ArchiveLimits(max_total_size=7),
        ArchiveLimits(max_depth=1),
    ],
)
def test_declared_limits(tmp_path, cls, kind, limits):
    path = tmp_path / ("limited." + kind)
    make_archive(path, kind, ["nested/one", "two"])
    with pytest.raises(ArchiveLimitError):
        cls(path, limits=limits)


def test_stream_expansion_limit(tmp_path):
    path = tmp_path / "book.gz"
    path.write_bytes(gzip.compress(b"x" * 100_000))
    with pytest.raises(ArchiveLimitError):
        GzipArchive(path, limits=ArchiveLimits(max_member_size=1024))
    with pytest.raises(ArchiveLimitError):
        GzipArchive(path, limits=ArchiveLimits(max_total_size=1024))


def test_zip_crc_failure_removes_partial_output(tmp_path):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("book", b"unique book contents")
    data = path.read_bytes().replace(b"unique book contents", b"broken book contents")
    path.write_bytes(data)
    with ZipArchive(path) as archive:
        assert archive.testarc() == "book"
        with pytest.raises(zipfile.BadZipFile):
            archive.extractall(tmp_path / "out")
        assert not (tmp_path / "out/book").exists()


@pytest.mark.parametrize("cls", get_compressor_plugins())
def test_invalid_options_do_not_truncate(tmp_path, cls):
    path = tmp_path / "existing"
    path.write_bytes(b"keep")
    for options in [
        {
            "mode": "w",
            "password": b"secret",
            **(
                {"header_encryption": "invalid"}
                if cls.__name__ == "SevenZipArchive"
                else {}
            ),
        },
        {"mode": "w", "compression_flags": -9999999},
        {"mode": "w", "limits": ArchiveLimits(max_members=1), "write_type": "unknown"},
    ]:
        with pytest.raises((ValueError, TypeError, PermissionError)):
            cls(path, **options)
        assert path.read_bytes() == b"keep"


@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_invalid_limits(value):
    with pytest.raises(ValueError):
        ArchiveLimits(max_members=value)


def test_context_propagates_exception_and_closes(tmp_path):
    with pytest.raises(RuntimeError, match="body"):
        with ZipArchive(tmp_path / "book.zip", mode="w") as archive:
            archive.writestr("book", b"book")
            raise RuntimeError("body")
    with pytest.raises(ValueError, match="closed"):
        archive.namelist()


def test_write_safety_and_limits(tmp_path):
    with ZipArchive(
        tmp_path / "book.zip", mode="w", limits=ArchiveLimits(max_member_size=4)
    ) as archive:
        with pytest.raises(UnsafeArchiveError):
            archive.writestr("../escape", b"book")
        with pytest.raises(ArchiveLimitError):
            archive.writestr("large", b"12345")
        archive.writestr("book", b"book")
        with pytest.raises(UnsafeArchiveError):
            archive.writestr("book", b"book")
        with pytest.raises(UnsafeArchiveError):
            archive.write(tmp_path / "book.zip")


def test_member_record_cannot_forge_destination(tmp_path):
    from liuxin_alpha_plugins_compression import ArchiveMember

    path = tmp_path / "book.zip"
    make_archive(path, "zip", ["book"])
    with ZipArchive(path) as archive:
        with pytest.raises(KeyError):
            archive.extract(tmp_path / "out", member=ArchiveMember("../escape", 0))
        archive.extract(tmp_path / "out", member=ArchiveMember("book", 99999999999))
    assert (tmp_path / "out/book").read_bytes() == b"book"


def test_failed_constructor_releases_backend(tmp_path, monkeypatch):
    path = tmp_path / "bad.zip"
    make_archive(path, "zip", ["../escape"])
    handles = []
    real_zipfile = zipfile.ZipFile

    def tracked_open(*args, **kwargs):
        handle = real_zipfile(*args, **kwargs)
        handles.append(handle)
        return handle

    monkeypatch.setattr(zipfile, "ZipFile", tracked_open)
    with pytest.raises(UnsafeArchiveError):
        ZipArchive(path)
    assert len(handles) == 1
    assert handles[0].fp is None


def test_corrupt_deflate_reported_and_output_removed(tmp_path):
    path = tmp_path / "broken.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("book", b"book" * 1000)
    data = bytearray(path.read_bytes())
    # The fixed local header is 30 bytes; the member name is four bytes.
    # BTYPE=3 is reserved, so this produces a decoder error, not just bad CRC.
    data[34] = 0x07
    path.write_bytes(data)
    with ZipArchive(path) as archive:
        assert archive.testarc() == "book"
        import zlib

        with pytest.raises(zlib.error):
            archive.get_file(tmp_path / "copy", "book")
    assert not (tmp_path / "copy").exists()
