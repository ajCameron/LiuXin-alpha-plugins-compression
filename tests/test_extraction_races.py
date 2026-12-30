"""Barrier-controlled races against real destination filesystem objects."""

import errno
import os
from threading import Event, Thread

import pytest

from liuxin_alpha_plugins_compression import UnsupportedExtractionError, ZipArchive
from liuxin_alpha_plugins_compression._extraction import (
    ExtractionSession,
)


def fixture_archive(path):
    with ZipArchive(path, mode="w") as archive:
        archive.writestr("nested/book", b"book")


def test_leaf_created_during_decode_is_preserved(tmp_path, monkeypatch):
    path = tmp_path / "book.zip"
    fixture_archive(path)
    target = tmp_path / "out/nested/book"
    with ZipArchive(path) as archive:
        original = archive._copy_member

        def copy(info, output, password):
            original(info, output, password)
            target.write_bytes(b"attacker's file")

        monkeypatch.setattr(archive, "_copy_member", copy)
        with pytest.raises(FileExistsError):
            archive.extractall(tmp_path / "out")
    assert target.read_bytes() == b"attacker's file"


def test_decode_failure_never_unlinks_replacement(tmp_path, monkeypatch):
    path = tmp_path / "book.zip"
    fixture_archive(path)
    target = tmp_path / "out/nested/book"
    with ZipArchive(path) as archive:

        def failing_copy(info, output, password):
            output.write(b"partial")
            target.write_bytes(b"keep replacement")
            raise OSError("injected I/O failure")

        monkeypatch.setattr(archive, "_copy_member", failing_copy)
        with pytest.raises(OSError, match="injected"):
            archive.extractall(tmp_path / "out")
    assert target.read_bytes() == b"keep replacement"


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory relocation semantics")
def test_parent_swap_cannot_redirect_publication(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "nested").mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"keep")
    ready, swapped = Event(), Event()
    failures = []

    def attacker():
        try:
            assert ready.wait(5)
            (out / "nested").rename(out / "original")
            (out / "nested").symlink_to(outside, target_is_directory=True)
        except BaseException as exc:
            failures.append(exc)
        finally:
            swapped.set()

    thread = Thread(target=attacker)
    thread.start()
    try:
        with ExtractionSession(out) as session:

            def copy(output):
                ready.set()
                assert swapped.wait(5)
                output.write(b"book")

            session.file(("nested", "book"), copy)
    finally:
        ready.set()
        thread.join(5)
    assert not thread.is_alive() and not failures
    assert (out / "original/book").read_bytes() == b"book"
    assert list(outside.iterdir()) == [outside / "sentinel"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX no-follow open")
def test_swap_between_mkdir_and_open(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    original = os.mkdir

    def swapped(name, *args, **kwargs):
        if name == "nested" and kwargs.get("dir_fd") is not None:
            os.symlink(outside, "nested", dir_fd=kwargs["dir_fd"])
            raise FileExistsError()
        return original(name, *args, **kwargs)

    with ExtractionSession(out) as session:
        monkeypatch.setattr(os, "mkdir", swapped)
        from liuxin_alpha_plugins_compression import UnsafeArchiveError

        with pytest.raises(UnsafeArchiveError):
            session.file(("nested", "book"), lambda output: output.write(b"book"))
    assert not list(outside.iterdir())


def test_failed_publication_leaves_no_partial_file(tmp_path, monkeypatch):
    with ExtractionSession(tmp_path / "out") as session:

        def fail(*args):
            raise OSError("publish failed")

        monkeypatch.setattr(session._directories, "publish", fail)
        with pytest.raises(OSError, match="publish failed"):
            session.file(("book",), lambda output: output.write(b"complete"))
    assert not (tmp_path / "out/book").exists()


def test_flush_failure_never_publishes_and_cleans_staging(tmp_path, monkeypatch):
    private = tmp_path / "private"
    private.mkdir()
    with ExtractionSession(tmp_path / "out", staging_directory=private) as session:
        original = getattr(
            session._directories, "stage", lambda path: open(path, "x+b")
        )

        class FailingFlush:
            def __init__(self, path):
                self.stream = original(path)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.stream.close()

            def write(self, data):
                return self.stream.write(data)

            def flush(self):
                raise OSError(errno.ENOSPC, "injected full disk")

        monkeypatch.setattr(session._directories, "stage", FailingFlush, raising=False)
        with pytest.raises(OSError, match="injected full disk"):
            session.file(("book",), lambda output: output.write(b"complete"))
    assert not (tmp_path / "out/book").exists()
    assert not list(private.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="POSIX linkat backend")
def test_cross_filesystem_fails_closed(tmp_path, monkeypatch):
    with ExtractionSession(tmp_path / "out") as session:

        def cross_device(*args, **kwargs):
            raise OSError(errno.EXDEV, "cross-device")

        monkeypatch.setattr(os, "link", cross_device)
        with pytest.raises(UnsupportedExtractionError, match="staging_directory"):
            session.file(("book",), lambda output: output.write(b"book"))
    assert not (tmp_path / "out/book").exists()


def test_existing_hard_link_is_not_overwritten(tmp_path):
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"keep")
    out = tmp_path / "out"
    out.mkdir()
    os.link(sentinel, out / "book")
    with ExtractionSession(out) as session:
        with pytest.raises(FileExistsError):
            session.file(("book",), lambda output: output.write(b"bad"))
    assert sentinel.read_bytes() == b"keep"


@pytest.mark.skipif(os.name != "nt", reason="Native Windows handle sharing")
def test_windows_parent_rename_denied(tmp_path):
    out = tmp_path / "out"
    with ExtractionSession(out) as session:

        def copy(output):
            with pytest.raises(PermissionError):
                (out / "nested").rename(out / "moved")
            output.write(b"book")

        session.file(("nested", "book"), copy)
    assert (out / "nested/book").read_bytes() == b"book"


@pytest.mark.skipif(os.name != "nt", reason="Native NTFS junction")
def test_windows_junction_rejected(tmp_path):
    import subprocess

    from liuxin_alpha_plugins_compression import UnsafeArchiveError

    outside = tmp_path / "outside"
    outside.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(out / "nested"), str(outside)],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    with ExtractionSession(out) as session:
        with pytest.raises(UnsafeArchiveError):
            session.file(("nested", "book"), lambda output: output.write(b"bad"))
    assert not list(outside.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="Native Windows handle cleanup")
def test_windows_publication_copy_failure_deletes_only_owned_child(
    tmp_path, monkeypatch
):
    from liuxin_alpha_plugins_compression import _windows

    out = tmp_path / "out"
    with ExtractionSession(out) as session:

        def fail(source, target, length):
            target.write(b"partial")
            (out / "book").write_bytes(b"replacement")
            raise OSError("injected second-copy failure")

        monkeypatch.setattr(_windows.shutil, "copyfileobj", fail)
        with pytest.raises(OSError, match="injected second-copy"):
            session.file(("book",), lambda output: output.write(b"book"))
    assert (out / "book").read_bytes() == b"replacement"
    assert list(out.iterdir()) == [out / "book"]


@pytest.mark.skipif(os.name != "nt", reason="Native Windows reparse mutation access")
def test_windows_parent_cannot_be_opened_for_reparse_mutation(tmp_path):
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [
        w.LPCWSTR,
        w.DWORD,
        w.DWORD,
        c.c_void_p,
        w.DWORD,
        w.DWORD,
        w.HANDLE,
    ]
    kernel.CreateFileW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    out = tmp_path / "out"
    out.mkdir()

    def writer():
        return kernel.CreateFileW(str(out), 0x40000000, 7, None, 3, 0x02200000, None)

    invalid = c.c_void_p(-1).value
    control = writer()
    assert control != invalid, c.WinError(c.get_last_error())
    kernel.CloseHandle(control)
    with ExtractionSession(out):
        blocked = writer()
        if blocked != invalid:
            kernel.CloseHandle(blocked)
            pytest.fail("Directory could be opened for reparse mutation")
        assert c.get_last_error() == 32  # ERROR_SHARING_VIOLATION


@pytest.mark.skipif(os.name != "nt", reason="Native Windows handle conversion cleanup")
def test_windows_descriptor_conversion_failure_removes_owned_child(
    tmp_path, monkeypatch
):
    import io
    import msvcrt

    out = tmp_path / "out"
    with ExtractionSession(out) as session:
        with session._directories.directory(()) as parent:

            def fail(*args):
                raise OSError("injected descriptor failure")

            monkeypatch.setattr(msvcrt, "open_osfhandle", fail)
            with pytest.raises(OSError, match="injected descriptor"):
                session._directories.publish(io.BytesIO(b"book"), None, parent, "book")
    assert not list(out.iterdir())
