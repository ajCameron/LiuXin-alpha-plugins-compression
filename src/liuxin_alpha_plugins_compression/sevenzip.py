"""Optional 7z/CB7 adapter with held volumes and bounded private decode caching."""

import io
import lzma
import os
import shutil
import stat
import struct
import tempfile
from contextlib import contextmanager
from pathlib import Path

from liuxin_alpha_plugins_compression._extraction import ExtractionSession
from liuxin_alpha_plugins_compression._paths import member_parts
from liuxin_alpha_plugins_compression._volumes import (
    JoinedVolumes,
    LimitedFile,
    open_volumes,
    text_password,
)
from liuxin_alpha_plugins_compression.common import CHUNK_SIZE, CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    ArchiveMember,
    ArchivePasswordError,
    CorruptArchiveError,
    MissingDependencyError,
    MissingVolumeError,
    UnsafeArchiveError,
    UnsupportedArchiveFeatureError,
    VolumeLimits,
)

MAGIC = b"7z\xbc\xaf\x27\x1c"


def _py7zr():
    try:
        import py7zr
    except ModuleNotFoundError as exc:
        if exc.name != "py7zr":
            raise
        raise MissingDependencyError(
            "7z support requires liuxin-alpha-plugins-compression[7z]"
        ) from exc
    return py7zr


@contextmanager
def _errors():
    from py7zr.exceptions import (
        ArchiveError,
        DecompressionBombError,
        PasswordRequired,
        UnsupportedCompressionMethodError,
    )

    try:
        yield
    except PasswordRequired as exc:
        raise ArchivePasswordError("7z requires a password") from exc
    except DecompressionBombError as exc:
        raise ArchiveLimitError("7z decoded data exceeds limits") from exc
    except UnsupportedCompressionMethodError as exc:
        raise UnsupportedArchiveFeatureError(
            "Unsupported 7z compression method"
        ) from exc
    except TypeError as exc:
        # py7zr uses TypeError for a bad header discriminator, including an
        # encrypted header decoded with a wrong password. Other TypeErrors are bugs.
        if not str(exc).startswith("Unknown field: "):
            raise
        raise CorruptArchiveError("Invalid 7z header or incorrect password") from exc
    except (ArchiveError, EOFError, lzma.LZMAError, struct.error, UnicodeError) as exc:
        raise CorruptArchiveError("Corrupt 7z data or incorrect password") from exc


class SevenZipArchive(CompressionArchive):
    name = "7z archive"
    description = "7z and CB7, with encryption and explicit multipart inputs"
    read_formats = frozenset({"7z", "cb7"})
    write_formats = read_formats
    default_write_type = "7z"
    supported_modes = frozenset({"r", "w"})

    def __init__(
        self,
        file_path,
        *,
        volumes=None,
        volume_limits=None,
        volume_size=None,
        output_directory=None,
        header_encryption=None,
        **kwargs,
    ):
        self._volumes = volumes
        self.volume_limits = (
            volume_limits if volume_limits is not None else VolumeLimits()
        )
        self.volume_size = volume_size
        self.output_directory = (
            Path(output_directory) if output_directory is not None else None
        )
        self.header_encryption = header_encryption
        self.volume_paths = ()
        self._cache = None
        self._cache_password = None
        self._aborted = False
        super().__init__(file_path, **kwargs)

    def _password(self, pwd):
        return text_password(self.password if pwd is None else pwd)

    def _validate_options(self):
        self._password(None)
        if not isinstance(self.volume_limits, VolumeLimits):
            raise TypeError("volume_limits must be VolumeLimits")
        if self.mode == "r":
            if (
                self.volume_size is not None
                or self.output_directory is not None
                or self.header_encryption is not None
            ):
                raise ValueError("Output options apply only to writing")
        else:
            if self._volumes is not None:
                raise ValueError("volumes applies only to reading")
            if (self.volume_size is None) != (self.output_directory is None):
                raise ValueError(
                    "Split writing requires volume_size and output_directory"
                )
            if self.volume_size is not None:
                if (
                    isinstance(self.volume_size, bool)
                    or not isinstance(self.volume_size, int)
                    or self.volume_size <= 0
                ):
                    raise ValueError("volume_size must be a positive integer")
                member_parts(self.file_path.name)
                if self.output_directory.exists():
                    raise FileExistsError(self.output_directory)
            if self.header_encryption is None:
                self.header_encryption = self.password is not None
            elif not isinstance(self.header_encryption, bool):
                raise TypeError("header_encryption must be bool or None")
            if self.header_encryption and self.password is None:
                raise ValueError("Header encryption requires a password")
        if self.compression_flags is not None and not 0 <= self.compression_flags <= 9:
            raise ValueError("7z preset must be between 0 and 9")

    @classmethod
    def is_valid(cls, path):
        try:
            with open(path, "rb") as source:
                return source.read(6) == MAGIC
        except OSError:
            return False

    def _open(self):
        self._codec = _py7zr()
        self._private = Path(
            self._resources.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="liuxin-7z-", dir=self.staging_directory
                )
            )
        ).resolve()
        if self.mode == "w":
            self._encoded_path = self._private / "archive"
            self._encoded = self._resources.enter_context(
                LimitedFile(self._encoded_path, self.volume_limits.max_bytes)
            )
            filters = [
                {
                    "id": self._codec.FILTER_LZMA2,
                    "preset": self.compression_flags
                    if self.compression_flags is not None
                    else 6,
                }
            ]
            if self.password is not None:
                filters.append({"id": self._codec.FILTER_CRYPTO_AES256_SHA256})
            self._backend = self._codec.SevenZipFile(
                self._encoded,
                "w",
                filters=filters,
                password=self._password(None),
                header_encryption=self.header_encryption,
            )
            return
        paths, handles, sizes = open_volumes(self, self._volumes, self.volume_limits)
        self.volume_paths = paths
        self._source = self._resources.enter_context(
            io.BufferedReader(JoinedVolumes(handles, sizes))
        )
        self._admit(sum(sizes))
        with _errors():
            self._backend = self._codec.SevenZipFile(
                self._source,
                "r",
                password=self._password(None),
                max_extract_size=self.limits.max_total_size,
            )
            self._needs_password = self._backend.needs_password()
            for record in self._backend.files:
                if (
                    record.is_symlink
                    or record.is_junction
                    or record.st_fmt not in (None, 0, stat.S_IFREG, stat.S_IFDIR)
                    or not (record.is_file or record.is_directory)
                ):
                    raise UnsafeArchiveError("Unsupported 7z member type")
                directory = record.is_directory
                if directory and record.uncompressed:
                    raise UnsafeArchiveError(
                        "7z directories cannot contain payload data"
                    )
                name = (
                    record.filename.rstrip("/") + "/" if directory else record.filename
                )
                info = ArchiveMember(
                    name,
                    0 if directory else record.uncompressed,
                    record.compressed or 0,
                    record.crc32 or 0,
                    directory,
                    record.crc32 is not None,
                    record.compressed is not None,
                )
                self._add_entry(info)

    def _admit(self, length):
        header = self._source.read(32)
        self._source.seek(0)
        if len(header) != 32 or not header.startswith(MAGIC):
            raise CorruptArchiveError("Missing 7z start header")
        offset, size = struct.unpack_from("<QQ", header, 12)
        if size > 16 * 1024**2:
            raise ArchiveLimitError("7z encoded metadata exceeds 16 MiB")
        if offset + size + 32 > length:
            if self._volumes is not None or self.file_path.suffix == ".001":
                raise MissingVolumeError("7z volume set is incomplete")
            raise CorruptArchiveError("7z next header exceeds archive length")

    def _decode(self, password):
        if self._cache is not None and self._cache_password == password:
            return
        if self._cache is not None:
            self._cache.cleanup()
            self._cache = None
        cache = tempfile.TemporaryDirectory(prefix="decoded-", dir=self._private)
        root = Path(cache.name)
        names = root / "names"
        expected = {
            (names / info.filename).as_posix(): (i, info)
            for i, info in enumerate(self.infolist())
            if not info.is_dir()
        }
        paths = {}
        total = 0
        outputs = []

        class Sink:
            def __init__(sink, path, info):
                sink.output = open(path, "x+b")
                sink.info = info
                sink.count = 0
                outputs.append(sink)

            def write(sink, data):
                nonlocal total
                if sink.output.tell() != sink.count:
                    raise CorruptArchiveError(
                        "7z decoder attempted to overwrite decoded bytes"
                    )
                if (
                    sink.count + len(data) > sink.info.file_size
                    or total + len(data) > self.limits.max_total_size
                ):
                    raise ArchiveLimitError(
                        "7z decoded member exceeds declared size or quota"
                    )
                written = sink.output.write(data)
                sink.count += written
                total += written
                return written

            def read(sink, size=None):
                return sink.output.read(-1 if size is None else size)

            def seek(sink, offset, whence=0):
                if whence != 0 or not 0 <= offset <= sink.count:
                    raise CorruptArchiveError("Unexpected 7z decoder seek")
                return sink.output.seek(offset)

            def size(sink):
                return sink.count

            def flush(sink):
                sink.output.flush()

            def close(sink):
                sink.output.close()

        class Factory:
            def create(factory, filename):
                if filename not in expected:
                    raise UnsafeArchiveError("7z backend changed a validated filename")
                index, info = expected.pop(filename)
                path = root / str(index)
                paths[info.filename] = path
                return Sink(path, info)

        try:
            if self._needs_password and password is None:
                raise ArchivePasswordError("7z requires a password")
            if self._backend is not None:
                self._backend.close()
                self._backend = None
            self._source.seek(0)
            with _errors():
                self._backend = self._codec.SevenZipFile(
                    self._source,
                    "r",
                    password=password,
                    max_extract_size=self.limits.max_total_size,
                )
                self._backend.extractall(path=names, factory=Factory())
            for sink in outputs:
                sink.close()
                if sink.count != sink.info.file_size:
                    raise CorruptArchiveError("7z decoded member is truncated")
            if expected:
                raise CorruptArchiveError("7z decoder omitted members")
        except BaseException:
            for sink in outputs:
                sink.close()
            cache.cleanup()
            raise
        self._resources.callback(cache.cleanup)
        self._cache, self._cache_password, self._cache_paths = cache, password, paths

    def _open_member(self, info, password):
        if self.mode != "r":
            raise PermissionError("Reopen 7z in read mode before reading")
        self._decode(password)
        return open(self._cache_paths[info.filename], "rb")

    def _write_member(self, info, source, compress_type):
        if compress_type is not None:
            raise ValueError("7z compression is selected for the whole archive")
        self._check_entry(info)
        try:
            if info.is_dir():
                directory = self._private / "empty-directory"
                directory.mkdir(exist_ok=True)
                self._backend.write(directory, arcname=info.filename.rstrip("/"))
            else:
                # A bounded private input also prevents a growing source from
                # reaching a backend writef implementation that reads to EOF.
                with tempfile.TemporaryFile(dir=self._private) as bounded:
                    count = 0
                    while chunk := source.read(
                        min(CHUNK_SIZE, info.file_size - count + 1)
                    ):
                        count += len(chunk)
                        if count > info.file_size:
                            raise CorruptArchiveError(
                                "Input changed size while writing"
                            )
                        bounded.write(chunk)
                    if count != info.file_size:
                        raise CorruptArchiveError("Input changed size while writing")
                    bounded.seek(0)
                    self._backend.writef(
                        getattr(bounded, "file", bounded), arcname=info.filename
                    )
            self._add_entry(info)
        except BaseException:
            self._aborted = True
            raise

    def _publish(self):
        self._encoded.flush()
        size = self._encoded.seek(0, os.SEEK_END)
        self._encoded.seek(0)
        if self.volume_size is None:
            with open(self.file_path, "wb") as target:
                shutil.copyfileobj(self._encoded, target, CHUNK_SIZE)
            self.volume_paths = (self.file_path,)
            return
        count = max(1, (size + self.volume_size - 1) // self.volume_size)
        if count > self.volume_limits.max_parts:
            raise ArchiveLimitError("Split output exceeds volume count limit")
        paths = []
        with ExtractionSession(
            self.output_directory, staging_directory=self.staging_directory, fresh=True
        ) as session:
            for number in range(count):
                name = f"{self.file_path.name}.{number + 1:03d}"
                remaining = min(self.volume_size, size - number * self.volume_size)

                def copy(output):
                    nonlocal remaining
                    while remaining:
                        chunk = self._encoded.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            raise CorruptArchiveError("Staged 7z changed size")
                        output.write(chunk)
                        remaining -= len(chunk)

                session.file((name,), copy)
                paths.append(self.output_directory / name)
        self.volume_paths = tuple(paths)

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if self._backend is not None:
                self._backend.close()
                self._backend = None
            if self.mode == "w" and not self._aborted:
                self._publish()
        finally:
            self._resources.close()
            self._cache = None
            self._cache_password = None

    def __exit__(self, exc_type, exc, traceback):
        if exc is not None:
            self._aborted = True
        return super().__exit__(exc_type, exc, traceback)
