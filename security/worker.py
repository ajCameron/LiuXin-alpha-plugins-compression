"""Single hostile case worker. Limits are installed before importing any decoder."""

import errno
import hashlib
import json
import os
import sys
import time
import traceback
from pathlib import Path


def manifest(root):
    records = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            if path.is_symlink():
                records[relative] = {"link": os.readlink(path)}
            elif path.is_file():
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    while chunk := stream.read(128 * 1024):
                        digest.update(chunk)
                records[relative] = {
                    "size": path.stat().st_size,
                    "sha256": digest.hexdigest(),
                }
            else:
                records[relative] = {"directory": True}
    return records


def execute(spec):
    import lzma
    import tarfile
    import zipfile
    import zlib
    from compression import zstd

    import pycdlib

    import liuxin_alpha_plugins_compression as api

    classes = {
        "zip": api.ZipArchive,
        "tar": api.TarArchive,
        "gzip": api.GzipArchive,
        "bzip2": api.Bzip2Archive,
        "xz": api.XzArchive,
        "zstd": api.ZstdArchive,
        "iso": api.IsoArchive,
        "rar": api.RarArchive,
        "7z": api.SevenZipArchive,
    }
    adapter = classes[spec["adapter"]]
    root = Path(spec["root"])
    archive_path = root / "input.bin"
    if spec.get("volumes"):
        archive_path = Path(spec["volumes"][0])
    out = root / "output"
    sentinel = root / "sentinels"
    sentinel.mkdir()
    (sentinel / "keep").write_bytes(b"must not change")
    before = manifest(sentinel)
    original_input = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    original_volumes = {
        p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
        for p in spec.get("volumes", [])
    }
    errors = (
        api.ArchiveError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        tarfile.TarError,
        lzma.LZMAError,
        zlib.error,
        zstd.ZstdError,
        pycdlib.pycdlibexception.PyCdlibException,
        UnicodeError,
        EOFError,
        NotImplementedError,
        OSError,
    )
    result = {"outcome": "accepted", "phase": "probe"}

    def phase(name):
        result["phase"] = name
        (root / "phase.txt").write_text(name)

    phase("probe")
    try:
        adapter.is_valid(archive_path)
        phase("open")
        options = {
            "limits": api.ArchiveLimits(
                max_members=256,
                max_member_size=spec["limit"],
                max_total_size=spec["limit"] * 2,
                max_depth=32,
            ),
            "staging_directory": root / "private",
        }
        (root / "private").mkdir()
        if spec["adapter"] in {"rar", "7z"}:
            options["password"] = spec.get("password")
            if spec.get("volumes"):
                options["volumes"] = spec["volumes"]
            if spec["adapter"] == "rar" and os.environ.get("LIUXIN_UNRAR"):
                options["unrar_path"] = os.environ["LIUXIN_UNRAR"]
        opener = api.open_archive if spec.get("auto") else adapter
        with opener(archive_path, **options) as archive:
            phase("metadata")
            entries = archive.infolist()
            assert len(entries) <= 256
            phase("testarc")
            failed = archive.testarc()
            if failed is not None:
                result.update(
                    outcome="rejected", exception="IntegrityFailure", member=failed
                )
            else:
                phase("extractall")
                archive.extractall(out)
                phase("get_file")
                for entry in entries:
                    if not entry.is_dir():
                        archive.get_file(root / "single-copy", entry)
                        break
        phase("done")
    except api.ArchiveTimeoutError as exc:
        result.update(
            outcome="resource_limit", exception=type(exc).__name__, message=str(exc)
        )
    except RuntimeError as exc:
        # zipfile's password errors are RuntimeError, but arbitrary RuntimeError
        # is a finding. Keep this allow-list specific.
        if (
            isinstance(exc, NotImplementedError)
            or "password" in str(exc).lower()
            or "encrypted" in str(exc).lower()
        ):
            result.update(
                outcome="rejected", exception=type(exc).__name__, message=str(exc)
            )
        else:
            raise
    except errors as exc:
        if isinstance(exc, OSError) and exc.errno in {
            errno.ENOMEM,
            errno.EFBIG,
            errno.EMFILE,
            errno.ENFILE,
        }:
            result.update(
                outcome="resource_limit", exception=type(exc).__name__, message=str(exc)
            )
        else:
            result.update(
                outcome="rejected", exception=type(exc).__name__, message=str(exc)
            )
    except ValueError as exc:
        if str(exc) != "Unknown archive format; supply format explicitly":
            raise
        result.update(outcome="rejected", exception="UnknownFormat", message=str(exc))
    except MemoryError:
        result.update(outcome="resource_limit", exception="MemoryError")
    after = manifest(sentinel)
    output = manifest(out) if out.exists() else {}
    total = sum(item.get("size", 0) for item in output.values())
    assert hashlib.sha256(archive_path.read_bytes()).hexdigest() == original_input, (
        "Source archive changed"
    )
    assert before == after, "Outside sentinel changed"
    assert all(
        hashlib.sha256(Path(p).read_bytes()).hexdigest() == digest
        for p, digest in original_volumes.items()
    ), "Source volume changed"
    assert all("link" not in item for item in output.values()), "Extracted a link"
    assert total <= spec["limit"] * 2, "Decoded bytes exceeded archive budget"
    result.update(output=output, decoded_bytes=total, sentinel_unchanged=True)
    return result


def main():
    # Parent assigns Windows Job Object before releasing this gate.
    if sys.stdin.readline() != "go\n":
        return 2
    spec = json.loads(Path(sys.argv[1]).read_text())
    os.environ["LIUXIN_ARCHIVE_TEST_WORKER"] = "1"
    if os.name == "posix":
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        # Darwin's virtual address reservation makes RLIMIT_AS unsuitable;
        # the parent monitors resident memory there instead.
        if sys.platform != "darwin":
            resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2, 64 * 1024**2))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    started = time.monotonic()
    try:
        result = execute(spec)
    except BaseException as exc:
        result = {
            "outcome": "unexpected_exception",
            "exception": type(exc).__name__,
            "message": str(exc),
            "traceback": traceback.format_exc(limit=12),
        }
    result["seconds"] = time.monotonic() - started
    Path(spec["result"]).write_text(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
