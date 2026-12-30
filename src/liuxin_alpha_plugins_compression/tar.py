"""Plain and compressed TAR archives."""

import lzma
import tarfile
from contextlib import contextmanager

from liuxin_alpha_plugins_compression.common import CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveError,
    ArchiveLimitError,
    ArchiveLimits,
    ArchiveMember,
    CorruptArchiveError,
    UnsafeArchiveError,
)

TAR_FORMATS = {
    "tar": "",
    "cbt": "",
    "tar.gz": "gz",
    "tgz": "gz",
    "tar.bz2": "bz2",
    "tbz": "bz2",
    "tbz2": "bz2",
    "tar.xz": "xz",
    "txz": "xz",
    "tar.zst": "zst",
    "tar.zstd": "zst",
    "tzst": "zst",
}


def _read_mode(source):
    """Admit known compression headers before instantiating a decoder.

    tarfile's r:* also tries legacy LZMA on arbitrary bytes. An unrelated file
    can then advertise an enormous LZMA dictionary before TAR validation runs.
    Prefer a valid plain header so names such as BZh9-book remain readable.
    """
    position = source.tell()
    header = source.read(tarfile.BLOCKSIZE)
    source.seek(position)
    try:
        tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        pass
    else:
        return "r:"
    for magic, mode in (
        (b"\x1f\x8b", "r:gz"),
        (b"BZh", "r:bz2"),
        (b"\xfd7zXZ\x00", "r:xz"),
        (b"\x28\xb5\x2f\xfd", "r:zst"),
    ):
        if header.startswith(magic):
            return mode
    if (
        len(header) >= 4
        and 0x184D2A50 <= int.from_bytes(header[:4], "little") <= 0x184D2A5F
    ):
        return "r:zst"  # Legal Zstandard skippable frame prefix.
    return "r:"


@contextmanager
def _read_source(source):
    mode = _read_mode(source)
    if mode == "r:xz":
        # tarfile.xzopen uses FORMAT_AUTO, including for subsequent streams.
        # An empty XZ stream followed by unrelated bytes can otherwise trigger
        # a legacy LZMA dictionary allocation before a TAR header is available.
        with lzma.LZMAFile(source, "rb", format=lzma.FORMAT_XZ) as decoded:
            yield decoded, "r:"
    else:
        yield source, mode


def _bounded_tarinfo(limits=None):
    """Bound extension headers before tarfile expands or recursively processes them."""
    limits = limits or ArchiveLimits()
    depth = headers = metadata_bytes = 0

    class BoundedTarInfo(tarfile.TarInfo):
        def _proc_member(self, archive):
            nonlocal depth, headers, metadata_bytes
            depth += 1
            headers += 1
            try:
                if depth > 32 or headers > limits.max_members * 3 + 64:
                    raise ArchiveLimitError(
                        "TAR extension nesting/header count exceeds limit"
                    )
                if self.size < 0:
                    raise CorruptArchiveError("Negative TAR member size")
                if self.type in (
                    tarfile.XHDTYPE,
                    tarfile.XGLTYPE,
                    tarfile.SOLARIS_XHDTYPE,
                    tarfile.GNUTYPE_LONGNAME,
                    tarfile.GNUTYPE_LONGLINK,
                ):
                    metadata_bytes += self.size
                    if self.size > 1024**2 or metadata_bytes > 16 * 1024**2:
                        raise ArchiveLimitError("TAR extension metadata exceeds limit")
                return super()._proc_member(archive)
            finally:
                depth -= 1

        def _reject_sparse(self, *args):
            raise UnsafeArchiveError("Sparse TAR members are unsupported")

        # Reject before tarfile allocates sparse maps or follows extension blocks.
        _proc_sparse = _reject_sparse
        _proc_gnusparse_00 = _reject_sparse
        _proc_gnusparse_01 = _reject_sparse
        _proc_gnusparse_10 = _reject_sparse

    return BoundedTarInfo


class TarArchive(CompressionArchive):
    """Read TAR variants; append only to plain TAR; reject links and special files."""

    name = "TAR archive"
    description = "TAR with gzip, bzip2, xz or Zstandard compression"
    read_formats = frozenset(TAR_FORMATS)
    write_formats = read_formats
    default_write_type = "tar"
    supported_modes = frozenset({"r", "w", "a"})
    _integrity_errors = CompressionArchive._integrity_errors + (
        tarfile.TarError,
        lzma.LZMAError,
    )

    def __init__(self, file_path, **kwargs):
        if kwargs.get("write_type") is None and kwargs.get("mode", "r") != "r":
            name = str(file_path).lower()
            kwargs["write_type"] = next(
                (
                    fmt
                    for fmt in sorted(TAR_FORMATS, key=len, reverse=True)
                    if name.endswith("." + fmt)
                ),
                "tar",
            )
        super().__init__(file_path, **kwargs)

    def _validate_options(self):
        super()._validate_options()
        compression = TAR_FORMATS[self.write_type]
        if self.mode == "a" and compression:
            raise ValueError("Compressed TAR does not support append")
        self._write_options = {}
        level = self.compression_flags
        if level is not None:
            if compression in ("gz", "bz2"):
                if not (int(compression == "bz2") <= level <= 9):
                    raise ValueError("Invalid compression level")
                self._write_options["compresslevel"] = level
            elif compression == "xz":
                if not 0 <= level <= 9:
                    raise ValueError("xz preset must be between 0 and 9")
                self._write_options["preset"] = level
            elif compression == "zst":
                from compression.zstd import CompressionParameter

                low, high = CompressionParameter.compression_level.bounds()
                if not low <= level <= high:
                    raise ValueError("Invalid Zstandard compression level")
                self._write_options["level"] = level
            else:
                raise ValueError("Uncompressed TAR has no compression level")

    def _load_entries(self, backend):
        for entry in backend:
            if not (entry.isfile() or entry.isdir()) or entry.issparse():
                raise UnsafeArchiveError(f"Unsupported TAR member type: {entry.name!r}")
            name = entry.name.rstrip("/") + "/" if entry.isdir() else entry.name
            self._add_entry(
                ArchiveMember(name, entry.size, directory=entry.isdir()), entry
            )

    def _open(self):
        source = None
        if self.mode == "a" and self.file_path.exists():
            source = self._open_input("r+b")
            with tarfile.open(
                fileobj=source, mode="r:", tarinfo=_bounded_tarinfo(self.limits)
            ) as reader:
                self._load_entries(reader)
            source.seek(0)
        elif self.mode == "r":
            source = self._open_input()
        if self.mode == "r":
            source, mode = self._resources.enter_context(_read_source(source))
        else:
            mode = self.mode + ":" + TAR_FORMATS[self.write_type]
        self._backend = tarfile.open(
            None if source else self.file_path,
            mode,
            fileobj=source,
            tarinfo=_bounded_tarinfo(self.limits),
            **self._write_options,
        )
        if self.mode == "r":
            self._load_entries(self._backend)

    @classmethod
    def is_valid(cls, path) -> bool:
        try:
            with (
                open(path, "rb") as source,
                _read_source(source) as (decoded, mode),
                tarfile.open(fileobj=decoded, mode=mode, tarinfo=_bounded_tarinfo()),
            ):
                return True
        except OSError, EOFError, tarfile.TarError, lzma.LZMAError, ArchiveError:
            return False

    def _open_member(self, info, password):
        if self.mode != "r":
            raise PermissionError(
                "Close and reopen TAR in read mode before reading contents"
            )
        return self._backend.extractfile(self._records[info.filename])

    def _write_member(self, info, source, compress_type):
        if compress_type is not None:
            raise ValueError("TAR compression is selected for the whole archive")
        self._check_entry(info)
        entry = tarfile.TarInfo(info.filename)
        entry.size = info.file_size
        entry.type = tarfile.DIRTYPE if info.is_dir() else tarfile.REGTYPE
        entry.mode = 0o755 if info.is_dir() else 0o644
        self._backend.addfile(entry, source)
        self._add_entry(info, entry)
