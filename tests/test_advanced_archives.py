"""RAR/7z features, explicit volumes and publication failure boundaries."""

import os
import shutil
from pathlib import Path

import py7zr
import pytest

from liuxin_alpha_plugins_compression import (
    ArchiveLimitError,
    ArchiveLimits,
    ArchivePasswordError,
    CorruptArchiveError,
    MissingDependencyError,
    MissingVolumeError,
    RarArchive,
    SevenZipArchive,
    TarArchive,
    UnsafeArchiveError,
    VolumeLimits,
    open_archive,
)

FIXTURES = Path(__file__).parent / "fixtures/rar"


@pytest.fixture
def unrar():
    path = os.environ.get("LIUXIN_UNRAR") or shutil.which("unrar")
    if not path:
        pytest.skip("Install UnRAR and set LIUXIN_UNRAR for native RAR tests")
    return path


@pytest.mark.parametrize(
    "name",
    [
        "rar3-comment-plain.rar",
        "rar3-solid.rar",
        "rar3-comment-hpsw.rar",
        "rar3-comment-psw.rar",
        "rar5-crc.rar",
        "rar5-solid.rar",
        "rar5-hpsw.rar",
        "rar5-psw.rar",
        "rar5-psw-blake.rar",
        "unicode.rar",
        "unicode2.rar",
    ],
)
def test_rar_read_extract_integrity(tmp_path, unrar, name):
    source = FIXTURES / name
    original = source.read_bytes()
    with RarArchive(
        source, unrar_path=unrar, password="password" if "psw" in name else None
    ) as archive:
        assert archive.testarc() is None
        assert archive.files
        archive.extractall(tmp_path / "out")
        for index, info in enumerate(archive.infolist()):
            if not info.is_dir():
                copy = tmp_path / str(index)
                archive.get_file(copy, info)
                assert (
                    copy.read_bytes() == (tmp_path / "out" / info.filename).read_bytes()
                )
        with pytest.raises(PermissionError):
            archive.writestr("bad", b"bad")
    archive.close()
    assert source.read_bytes() == original


@pytest.mark.parametrize("version", [3, 5, "old"])
def test_rar_volumes_are_explicit(tmp_path, unrar, version):
    names = (
        [f"rar{version}-vols.part{i}.rar" for i in (1, 2, 3)]
        if version != "old"
        else ["rar3-old.rar", "rar3-old.r00", "rar3-old.r01"]
    )
    paths = [FIXTURES / name for name in names]
    with RarArchive(paths[0], volumes=paths, unrar_path=unrar) as archive:
        assert archive.volume_paths == tuple(paths)
        assert archive.testarc() is None
        archive.get_file(tmp_path / "book", "vols/bigfile.txt")
        assert (tmp_path / "book").stat().st_size == 205000
    # Adjacent real parts must never be discovered implicitly.
    with pytest.raises((MissingVolumeError, CorruptArchiveError)):
        RarArchive(paths[0], unrar_path=unrar)
    for supplied in (paths[:2], paths[1:], [paths[0], paths[2], paths[1]]):
        with pytest.raises((MissingVolumeError, CorruptArchiveError)):
            RarArchive(paths[0], volumes=supplied, unrar_path=unrar)


@pytest.mark.parametrize("name", ["rar3-comment-hpsw.rar", "rar5-hpsw.rar"])
def test_rar_header_passwords(unrar, name):
    with pytest.raises(ArchivePasswordError):
        RarArchive(FIXTURES / name, unrar_path=unrar)
    with pytest.raises((ArchivePasswordError, CorruptArchiveError)):
        RarArchive(FIXTURES / name, password="wrong", unrar_path=unrar)


def test_rar_member_password_override(tmp_path, unrar):
    with RarArchive(FIXTURES / "rar5-psw.rar", unrar_path=unrar) as archive:
        with pytest.raises(ArchivePasswordError):
            archive.extractall(tmp_path / "none")
        with pytest.raises((ArchivePasswordError, CorruptArchiveError)):
            archive.extractall(tmp_path / "wrong", pwd="wrong")
        archive.extractall(tmp_path / "good", pwd=b"password")
        assert (tmp_path / "good/stest1.txt").stat().st_size == 2048


@pytest.mark.parametrize(
    "name",
    [
        "rar3-symlink-unix.rar",
        "rar5-symlink-unix.rar",
        "rar5-symlink-win.rar",
        "rar5-hlink.rar",
        "rar5-evil-symlink-traversal.rar",
    ],
)
def test_rar_links_rejected(unrar, name):
    with pytest.raises(UnsafeArchiveError):
        RarArchive(FIXTURES / name, unrar_path=unrar)


def test_rar_snapshot_survives_replacement(tmp_path, unrar):
    source = tmp_path / "book.cbr"
    source.write_bytes((FIXTURES / "rar5-solid.rar").read_bytes())
    with open_archive(source, unrar_path=unrar) as archive:
        # In-place changes are possible on Windows too; private snapshots isolate them.
        source.write_bytes(b"replacement")
        assert archive.testarc() is None
        archive.get_file(tmp_path / "copy", archive.files[0])
    assert source.read_bytes() == b"replacement"


def test_missing_unrar_is_explicit(tmp_path):
    with pytest.raises(MissingDependencyError, match="UnRAR"):
        RarArchive(FIXTURES / "rar5-solid.rar", unrar_path=tmp_path / "missing")


@pytest.mark.parametrize("password", [None, "压缩-secret", b"secret"])
@pytest.mark.parametrize("header", [False, True])
def test_7z_password_roundtrip(tmp_path, password, header):
    source = tmp_path / "book.cb7"
    if password is None and header:
        with pytest.raises(ValueError, match="password"):
            SevenZipArchive(source, mode="w", header_encryption=True)
        assert not source.exists()
        return
    with open_archive(
        source, mode="w", password=password, header_encryption=header
    ) as archive:
        archive.writestr("books/α.txt", b"book" * 100)
        archive.writestr("second", b"two" * 100)
        archive.writestr("empty", b"")
        archive.writestr("empty-dir/", b"")
    if password and header:
        with pytest.raises(ArchivePasswordError):
            SevenZipArchive(source)
    with SevenZipArchive(source, password=password if header else None) as archive:
        if password:
            with pytest.raises((ArchivePasswordError, CorruptArchiveError)):
                archive.extractall(tmp_path / "bad", pwd="wrong")
            assert not (tmp_path / "bad/books/α.txt").exists()
        archive.extractall(tmp_path / "out", pwd=password)
        archive.get_file(tmp_path / "copy", "second", pwd=password)
    assert (tmp_path / "out/books/α.txt").read_bytes() == b"book" * 100
    assert (tmp_path / "copy").read_bytes() == b"two" * 100


def test_7z_solid_cache_decodes_once(tmp_path, monkeypatch):
    source = tmp_path / "solid.7z"
    with SevenZipArchive(source, mode="w") as archive:
        for i in range(5):
            archive.writestr(str(i), b"book" * (i + 1))
    calls = []
    original = py7zr.SevenZipFile.extractall

    def track(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(py7zr.SevenZipFile, "extractall", track)
    with SevenZipArchive(source) as archive:
        assert archive.testarc() is None
        archive.extractall(tmp_path / "out")
        archive.get_file(tmp_path / "copy", "3")
    assert len(calls) == 1


@pytest.mark.parametrize("password", [None, "split-secret"])
def test_7z_split_roundtrip(tmp_path, password):
    directory = tmp_path / "volumes"
    with SevenZipArchive(
        "books.7z",
        mode="w",
        password=password,
        volume_size=64,
        output_directory=directory,
    ) as writer:
        writer.writestr("book", b"text" * 1000)
        assert writer.volume_paths == ()
    paths = writer.volume_paths
    assert len(paths) >= 2
    assert [p.name for p in paths] == [
        f"books.7z.{i:03d}" for i in range(1, len(paths) + 1)
    ]
    assert all(p.stat().st_size <= 64 for p in paths)
    with open_archive(paths[0], volumes=paths, password=password) as reader:
        assert reader.testarc() is None
        reader.extractall(tmp_path / "out")
    assert (tmp_path / "out/book").read_bytes() == b"text" * 1000
    with pytest.raises(MissingVolumeError):
        SevenZipArchive(paths[0], password=password)
    with pytest.raises(MissingVolumeError):
        SevenZipArchive(paths[0], volumes=paths[:-1], password=password)
    with pytest.raises((MissingVolumeError, CorruptArchiveError)):
        SevenZipArchive(
            paths[0], volumes=[paths[0], *reversed(paths[1:])], password=password
        )


@pytest.mark.parametrize(
    "limits", [VolumeLimits(max_parts=1), VolumeLimits(max_bytes=40)]
)
def test_7z_failed_split_never_publishes(tmp_path, limits):
    directory = tmp_path / "volumes"
    with pytest.raises(ArchiveLimitError):
        with SevenZipArchive(
            "books.7z",
            mode="w",
            volume_size=50,
            output_directory=directory,
            volume_limits=limits,
        ) as archive:
            archive.writestr("book", b"book" * 100)
    assert not directory.exists()


def test_split_directory_created_by_other_actor_is_preserved(tmp_path):
    directory = tmp_path / "volumes"
    archive = SevenZipArchive(
        "books.7z", mode="w", volume_size=100, output_directory=directory
    )
    archive.writestr("book", b"book")
    directory.mkdir()
    sentinel = directory / "books.7z.001"
    sentinel.write_bytes(b"someone else's file")
    with pytest.raises(FileExistsError):
        archive.close()
    assert sentinel.read_bytes() == b"someone else's file"
    assert list(directory.iterdir()) == [sentinel]


def test_7z_context_error_aborts_output(tmp_path):
    target = tmp_path / "keep.7z"
    target.write_bytes(b"keep")
    with pytest.raises(RuntimeError):
        with SevenZipArchive(target, mode="w") as archive:
            archive.writestr("book", b"text")
            raise RuntimeError("caller failed")
    assert target.read_bytes() == b"keep"


@pytest.mark.parametrize(
    "names",
    [
        ("../escape",),
        ("/absolute",),
        ("CON",),
        ("a", "A"),
        ("é", "e\u0301"),
        ("a", "a/b"),
        ("x/" * 33 + "book",),
    ],
)
def test_7z_hostile_names(tmp_path, names):
    source = tmp_path / "bad.7z"
    # Use the backend to avoid adapter writer admission masking read validation.
    with py7zr.SevenZipFile(source, "w") as archive:
        for name in names:
            archive._writestr(b"book", name)
    with pytest.raises((UnsafeArchiveError, ArchiveLimitError)):
        SevenZipArchive(source, limits=ArchiveLimits(max_depth=32))


def test_7z_size_limits_before_decode(tmp_path):
    source = tmp_path / "large.7z"
    with py7zr.SevenZipFile(source, "w") as archive:
        archive.writestr(b"0" * 100000, "book")
    with pytest.raises(ArchiveLimitError):
        SevenZipArchive(source, limits=ArchiveLimits(max_member_size=100))
    with pytest.raises(ArchiveLimitError):
        SevenZipArchive(source, volume_limits=VolumeLimits(max_bytes=1))


@pytest.mark.parametrize("adapter", [RarArchive, SevenZipArchive])
@pytest.mark.parametrize("password", [b"\xff", "a\0b"])
def test_invalid_passwords_do_not_open(tmp_path, adapter, password):
    with pytest.raises((UnicodeError, ValueError)):
        adapter(tmp_path / "absent", password=password)


@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_volume_limits_are_positive_integers(value):
    with pytest.raises(ValueError):
        VolumeLimits(max_parts=value)
    with pytest.raises(ValueError):
        VolumeLimits(max_bytes=value)


def test_duplicate_volume_identity(tmp_path):
    source = tmp_path / "book.7z"
    with SevenZipArchive(source, mode="w") as archive:
        archive.writestr("book", b"text")
    with pytest.raises(UnsafeArchiveError, match="Duplicate"):
        SevenZipArchive(source, volumes=[source, source])
    with pytest.raises(MissingVolumeError):
        SevenZipArchive(source, volumes=[])
    with pytest.raises(ArchiveLimitError):
        SevenZipArchive(
            source,
            volumes=(source for _ in range(1000)),
            volume_limits=VolumeLimits(max_parts=2),
        )


def test_cbt_append(tmp_path):
    source = tmp_path / "comic.cbt"
    for mode, name in (("w", "one"), ("a", "two")):
        with open_archive(source, mode=mode) as archive:
            assert isinstance(archive, TarArchive)
            archive.writestr(name, name)
    with open_archive(source) as archive:
        assert archive.files == ("one", "two")
        assert archive.testarc() is None


def test_empty_rar_password_never_reaches_decoder(tmp_path):
    with pytest.raises(ArchivePasswordError, match="empty"):
        RarArchive(tmp_path / "absent", password="")
