"""ZIP archives using Python's standard library."""

import lzma
import stat
import zipfile
import zlib
from compression import zstd

from liuxin_alpha_plugins_compression.common import CHUNK_SIZE, CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    ArchiveMember,
    CorruptArchiveError,
    UnsafeArchiveError,
)

_METHODS = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
        zipfile.ZIP_ZSTANDARD,
    }
)


class ZipArchive(CompressionArchive):
    """Read ZIP/CBZ and write unencrypted ZIP, preserving empty entries."""

    name = "ZIP archive"
    description = "ZIP and comic-book ZIP archives"
    read_formats = frozenset({"zip", "cbz"})
    write_formats = read_formats
    default_write_type = "zip"
    supported_modes = frozenset({"r", "w", "a"})
    _integrity_errors = CompressionArchive._integrity_errors + (
        zipfile.BadZipFile,
        zlib.error,
        lzma.LZMAError,
        zstd.ZstdError,
    )

    def _password(self, pwd):
        return self.password if pwd is None else self._password_bytes(pwd)

    def _validate_options(self):
        if self.mode != "r" and self.password is not None:
            raise ValueError("ZIP encryption is read-only")
        self._compression = self.compression_flags
        if self._compression is None:
            self._compression = zipfile.ZIP_DEFLATED
        self._check_method(self._compression)

    @staticmethod
    def _check_method(method):
        if (
            isinstance(method, bool)
            or not isinstance(method, int)
            or method not in _METHODS
        ):
            raise ValueError(f"Unsupported ZIP compression method: {method!r}")

    def _load_entries(self, backend):
        for entry in backend.infolist():
            if entry.orig_filename != entry.filename:
                raise UnsafeArchiveError(
                    "ZIP filename was normalized or truncated by the backend"
                )
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise UnsafeArchiveError(
                    f"Unsupported ZIP member type: {entry.filename!r}"
                )
            if kind == stat.S_IFDIR and not entry.is_dir():
                raise UnsafeArchiveError(
                    f"Inconsistent ZIP directory: {entry.filename!r}"
                )
            self._add_entry(self._info(entry), entry)

    @staticmethod
    def _info(entry):
        return ArchiveMember(
            entry.filename,
            entry.file_size,
            entry.compress_size,
            entry.CRC,
            entry.is_dir(),
            True,
            True,
        )

    def _open(self):
        source = None
        if self.mode == "a" and self.file_path.exists():
            # Reject invalid entries before opening a mutating append handle.
            source = self._open_input("r+b")
            self._check_directory(source)
            with zipfile.ZipFile(source, "r") as reader:
                self._load_entries(reader)
            source.seek(0)
        elif self.mode == "r":
            source = self._open_input()
            self._check_directory(source)
        self._backend = zipfile.ZipFile(
            source or self.file_path, self.mode, compression=self._compression
        )
        if self.mode == "r":
            self._load_entries(self._backend)

    def _check_directory(self, source):
        # CPython's end-record reader performs bounded tail reads, including ZIP64.
        # Limit the central directory before ZipFile allocates and decodes it.
        end = zipfile._EndRecData(source)
        if end is not None:
            if end[zipfile._ECD_SIZE] > 16 * 1024**2:
                raise ArchiveLimitError("ZIP central directory exceeds 16 MiB")
            if end[zipfile._ECD_ENTRIES_TOTAL] > self.limits.max_members:
                raise ArchiveLimitError("ZIP member count exceeds limit")
        source.seek(0)

    @classmethod
    def is_valid(cls, path) -> bool:
        return zipfile.is_zipfile(path)

    def _open_member(self, info, password):
        return self._backend.open(self._records[info.filename], pwd=password)

    def _write_member(self, info, source, compress_type):
        self._check_entry(info)
        method = self._compression if compress_type is None else compress_type
        self._check_method(method)
        entry = zipfile.ZipInfo(info.filename)
        entry.compress_type = method
        entry.file_size = info.file_size
        entry.external_attr = (
            (stat.S_IFDIR | 0o755) if info.is_dir() else (stat.S_IFREG | 0o644)
        ) << 16
        if info.is_dir():
            entry.external_attr |= 0x10
        with self._backend.open(
            entry, "w", force_zip64=info.file_size >= 2**31
        ) as target:
            size = 0
            while chunk := source.read(min(CHUNK_SIZE, info.file_size - size + 1)):
                size += len(chunk)
                if size > info.file_size:
                    raise CorruptArchiveError("Input changed size while writing")
                target.write(chunk)
            if size != info.file_size:
                raise CorruptArchiveError("Input changed size while writing")
        self._add_entry(self._info(entry), entry)
