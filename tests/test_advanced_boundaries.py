"""Process ownership, held inputs and failed split publication invariants."""

import io
import os
import subprocess
import sys
import time

import psutil
import pytest

from liuxin_alpha_plugins_compression import (
    ArchiveTimeoutError,
    SevenZipArchive,
    UnsafeArchiveError,
)
from liuxin_alpha_plugins_compression._extraction import ExtractionSession
from liuxin_alpha_plugins_compression._process import run_rar
from liuxin_alpha_plugins_compression._volumes import JoinedVolumes


def test_joined_volume_seeks_and_empty_parts():
    handles = [io.BytesIO(b"ab"), io.BytesIO(), io.BytesIO(b"cde")]
    with io.BufferedReader(JoinedVolumes(handles, [2, 0, 3]), buffer_size=2) as source:
        assert source.read(3) == b"abc"
        assert source.seek(-2, 2) == 3
        assert source.read() == b"de"
        assert source.seek(1) == 1
        assert source.read(3) == b"bcd"
    assert not any(h.closed for h in handles)


def test_decoder_deadline_kills_descendants(tmp_path, monkeypatch):
    monkeypatch.delenv("LIUXIN_ARCHIVE_TEST_WORKER", raising=False)
    pidfile = tmp_path / "child.pid"
    code = (
        "import sys,subprocess,time,pathlib; sys.stdin.read(); "
        "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        f"pathlib.Path({str(pidfile)!r}).write_text(str(p.pid)); time.sleep(60)"
    )
    original = subprocess.Popen

    def helper(command, **kwargs):
        return original([sys.executable, "-c", code], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", helper)
    start = time.monotonic()
    with pytest.raises(ArchiveTimeoutError):
        run_rar({}, tmp_path / "result", 2)
    assert time.monotonic() - start < 6
    assert pidfile.exists(), "Test helper never spawned its descendant"
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            process = psutil.Process(pid)
            if process.status() == psutil.STATUS_ZOMBIE:
                break
        except psutil.NoSuchProcess:
            break
        time.sleep(0.02)
    else:
        pytest.fail("Timed-out decoder left a live descendant")


def test_split_failure_preserves_replaced_earlier_part(tmp_path, monkeypatch):
    directory = tmp_path / "parts"
    original = ExtractionSession.file
    calls = 0

    def interrupted(self, parts, copy):
        nonlocal calls
        calls += 1
        if calls == 2:
            first = directory / "books.7z.001"
            first.unlink()
            first.write_bytes(b"replacement")
            raise OSError("injected second-part failure")
        return original(self, parts, copy)

    monkeypatch.setattr(ExtractionSession, "file", interrupted)
    with pytest.raises(OSError, match="second-part"):
        with SevenZipArchive(
            "books.7z", mode="w", volume_size=64, output_directory=directory
        ) as writer:
            writer.writestr("book", b"book" * 100)
    assert (directory / "books.7z.001").read_bytes() == b"replacement"
    assert writer.volume_paths == ()
    assert not (directory / "books.7z.002").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX held-input replacement")
def test_7z_held_source_survives_path_replacement(tmp_path):
    path = tmp_path / "book.7z"
    with SevenZipArchive(path, mode="w") as writer:
        writer.writestr("book", b"original")
    with SevenZipArchive(path) as reader:
        path.rename(tmp_path / "old")
        path.write_bytes(b"replacement")
        reader.extractall(tmp_path / "out")
    assert (tmp_path / "out/book").read_bytes() == b"original"
    assert path.read_bytes() == b"replacement"


def test_volume_link_is_rejected(tmp_path):
    source = tmp_path / "book.7z"
    with SevenZipArchive(source, mode="w") as writer:
        writer.writestr("book", b"text")
    link = tmp_path / "link.7z"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("Account lacks permission to create symlinks")
    with pytest.raises((UnsafeArchiveError, OSError)):
        SevenZipArchive(link)


def test_import_and_declaration_need_no_optional_backend(tmp_path):
    code = """
import sys
sys.modules.update({name: None for name in ("py7zr", "rarfile", "pycdlib")})
import liuxin_alpha_plugins_compression as api
assert len(api.get_compressor_plugins()) == 9
for plugin in api.get_compressor_plugins():
    plugin.declaration()
try:
    api.SevenZipArchive("absent")
except api.MissingDependencyError:
    pass
else:
    raise AssertionError("Missing optional backend was not diagnosed")
"""
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
