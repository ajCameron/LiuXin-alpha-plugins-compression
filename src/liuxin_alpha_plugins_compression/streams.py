"""Single-member views of compressed byte streams."""

import bz2
import gzip
import lzma
import os
from contextlib import nullcontext

from liuxin_alpha_plugins_compression.common import CHUNK_SIZE, CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveError,
    ArchiveLimitError,
    ArchiveMember,
    CorruptArchiveError,
)


class StreamArchive(CompressionArchive):
    """
    Expose one decoded file named after the compressed file with its suffix removed.

    Names are not stored by these formats. Writers must use ``member_name`` as
    arcname and may write once. Reads scan decoded data within limits to determine
    its size, then rewind the same handle. Concatenated streams form one member.
    """

    _magic = ()
    _integrity_errors = CompressionArchive._integrity_errors + (lzma.LZMAError,)

    @property
    def member_name(self) -> str:
        """Return the sole member name used on both write and subsequent read."""
        name = self.file_path.name
        for suffix in sorted(self.read_formats, key=len, reverse=True):
            if name.lower().endswith("." + suffix):
                return name[: -len(suffix) - 1] or "data"
        return name + ".out"

    def _validate_options(self):
        super()._validate_options()
        self._written = False
        self._codec_options = {}
        level = self.compression_flags
        if level is not None:
            self._set_level(level)
        # Validate the generated name before opening/truncating the destination.
        self._check_entry(ArchiveMember(self.member_name, 0))

    def _set_level(self, level):
        raise NotImplementedError

    def _codec_open(self):
        raise NotImplementedError

    def _open(self):
        self._stream_source = self.file_path
        if self.mode == "r":
            self._stream_source = self._open_input()
            prefix = self._stream_source.read(max(map(len, self._magic)))
            if not prefix.startswith(self._magic):
                raise ArchiveError(
                    "File does not have the expected compressed-stream header"
                )
            self._stream_source.seek(0)
        self._backend = self._codec_open()
        if self.mode == "w":
            # Zstandard needs a write call to emit a frame even for empty data.
            self._backend.write(b"")
        if self.mode == "r":
            size = 0
            limit = min(self.limits.max_member_size, self.limits.max_total_size)
            while chunk := self._backend.read(min(CHUNK_SIZE, limit - size + 1)):
                size += len(chunk)
                if size > limit:
                    raise ArchiveLimitError(
                        "Decoded stream exceeds configured size limit"
                    )
            self._backend.seek(0)
            self._add_entry(
                ArchiveMember(
                    self.member_name,
                    size,
                    os.fstat(self._stream_source.fileno()).st_size,
                    compressed_size_available=True,
                )
            )

    @classmethod
    def is_valid(cls, path) -> bool:
        try:
            with open(path, "rb") as source:
                return source.read(max(map(len, cls._magic))).startswith(cls._magic)
        except OSError:
            return False

    def _open_member(self, info, password):
        if self.mode != "r":
            raise PermissionError(
                "Close and reopen the compressed stream before reading"
            )
        self._backend.seek(0)
        return nullcontext(self._backend)

    def _write_member(self, info, source, compress_type):
        if compress_type is not None:
            raise ValueError("Select compression_flags on construction for a stream")
        if self._written:
            raise ValueError("A compressed stream holds exactly one member")
        if info.is_dir() or info.filename != self.member_name:
            raise ValueError(f"This stream's member must be named {self.member_name!r}")
        self._check_entry(info)
        self._written = True
        size = 0
        while chunk := source.read(min(CHUNK_SIZE, info.file_size - size + 1)):
            size += len(chunk)
            if size > info.file_size:
                raise CorruptArchiveError("Input changed size while writing")
            self._backend.write(chunk)
        if size != info.file_size:
            raise CorruptArchiveError("Input changed size while writing")
        self._add_entry(info)


class GzipArchive(StreamArchive):
    """Read and write gzip byte streams."""

    name = "gzip stream"
    description = "Single-file gzip compression"
    read_formats = frozenset({"gz", "gzip"})
    write_formats = read_formats
    default_write_type = "gz"
    _magic = (b"\x1f\x8b",)

    def _set_level(self, level):
        if not 0 <= level <= 9:
            raise ValueError("gzip level must be between 0 and 9")
        self._codec_options["compresslevel"] = level

    def _codec_open(self):
        return gzip.open(self._stream_source, self.mode + "b", **self._codec_options)


class Bzip2Archive(StreamArchive):
    """Read and write bzip2 byte streams."""

    name = "bzip2 stream"
    description = "Single-file bzip2 compression"
    read_formats = frozenset({"bz2", "bzip2"})
    write_formats = read_formats
    default_write_type = "bz2"
    _magic = tuple(b"BZh" + bytes([n]) for n in range(ord("1"), ord("9") + 1))

    def _set_level(self, level):
        if not 1 <= level <= 9:
            raise ValueError("bzip2 level must be between 1 and 9")
        self._codec_options["compresslevel"] = level

    def _codec_open(self):
        return bz2.open(self._stream_source, self.mode + "b", **self._codec_options)


class XzArchive(StreamArchive):
    """Read and write xz byte streams using LZMA compression."""

    name = "xz stream"
    description = "Single-file xz compression"
    read_formats = frozenset({"xz"})
    write_formats = read_formats
    default_write_type = "xz"
    _magic = (b"\xfd7zXZ\x00",)

    def _set_level(self, level):
        if not 0 <= level <= 9:
            raise ValueError("xz preset must be between 0 and 9")
        self._codec_options["preset"] = level

    def _codec_open(self):
        return lzma.open(
            self._stream_source,
            self.mode + "b",
            format=lzma.FORMAT_XZ,
            **self._codec_options,
        )


class ZstdArchive(StreamArchive):
    """Read and write Zstandard using Python 3.14's standard library."""

    name = "Zstandard stream"
    description = "Single-file Zstandard compression"
    read_formats = frozenset({"zst", "zstd"})
    write_formats = read_formats
    default_write_type = "zst"
    _magic = (b"\x28\xb5\x2f\xfd",) + tuple(
        bytes([n]) + b"\x2a\x4d\x18" for n in range(0x50, 0x60)
    )

    def _set_level(self, level):
        from compression.zstd import CompressionParameter

        low, high = CompressionParameter.compression_level.bounds()
        if not low <= level <= high:
            raise ValueError("Invalid Zstandard compression level")
        self._codec_options["level"] = level

    def _codec_open(self):
        from compression import zstd

        self._integrity_errors += (zstd.ZstdError,)
        return zstd.open(self._stream_source, self.mode + "b", **self._codec_options)
