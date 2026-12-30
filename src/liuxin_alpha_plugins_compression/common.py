"""SDK inheritance and shared, bounded archive operations."""

from __future__ import annotations

import io
import os
from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO

from LiuXin_alpha_plugins.api.archives import ArchiveDeclaration
from LiuXin_alpha_plugins.native_families import ArchiveBase, LiuXinPluginBase

from liuxin_alpha_plugins_compression._extraction import ExtractionSession
from liuxin_alpha_plugins_compression._paths import collision_key, member_parts
from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    ArchiveLimits,
    ArchiveMember,
    CorruptArchiveError,
    UnsafeArchiveError,
)

CHUNK_SIZE = 128 * 1024


class CompressionArchive(ArchiveBase):
    """
    Shared implementation of the SDK archive interface.

    Extraction anchors directory identities and publishes fully decoded files
    exclusively. The caller protects private staging from interference. Bulk
    extraction is not atomic; previously published files survive later failures.
    """

    supported_platforms = ("linux", "windows", "osx")
    version = (0, 1, 0)
    plugin_type = "Archive"
    default_write_type = None
    supported_modes = frozenset({"r", "w"})
    _integrity_errors = (OSError, EOFError, CorruptArchiveError)

    def __init__(
        self,
        file_path: str | Path,
        *,
        mode: str = "r",
        compression_flags: int | None = None,
        write_type: str | None = None,
        password: bytes | str | None = None,
        limits: ArchiveLimits | None = None,
        staging_directory: str | Path | None = None,
    ):
        self._closed = True
        self._resources = ExitStack()
        self._backend = None
        self._entries: dict[str, ArchiveMember] = {}
        self._records: dict[str, object] = {}
        self._paths: dict[tuple[str, ...], bool] = {}
        self._parents: set[tuple[str, ...]] = set()
        self._spellings: dict[tuple[str, ...], tuple[str, ...]] = {}
        self.staging_directory = staging_directory
        self._total_size = 0
        self.limits = limits if limits is not None else ArchiveLimits()
        if not isinstance(self.limits, ArchiveLimits):
            raise TypeError("limits must be an ArchiveLimits instance")
        if mode not in self.supported_modes:
            raise ValueError(f"{type(self).__name__} does not support mode {mode!r}")
        if write_type is not None:
            write_type = write_type.lower().lstrip(".")
            allowed = self.read_formats if mode == "r" else self.write_formats
            if write_type not in allowed:
                raise ValueError(f"Unsupported format {write_type!r}")
        if compression_flags is not None and (
            isinstance(compression_flags, bool)
            or not isinstance(compression_flags, int)
        ):
            raise TypeError("compression_flags must be an integer or None")
        if mode == "r" and compression_flags is not None:
            raise ValueError("compression_flags applies only to writing")
        self.file_path = Path(file_path)
        self.file_ext = self.file_path.suffix.lstrip(".")
        self.file_name = self.file_path.stem
        self.mode = mode
        self.compression_flags = compression_flags
        self.write_type = write_type or self.default_write_type
        self.password = self._password_bytes(password)
        self.compression_type = self.write_type
        self.block_count = self.physical_size = self.final_size = None
        self.multivolume = False
        # SDK 0.2 ArchiveBase.__init__ rejects write_type=None even for readers.
        # Initialize its plugin parent directly, keeping read-only declarations honest.
        LiuXinPluginBase.__init__(self, plugin_path=None)
        self._validate_options()
        try:
            self._open()
            self._closed = False
        except BaseException as exc:
            if self._backend is not None:
                try:
                    self._backend.close()
                except Exception:
                    pass  # Preserve the original construction/validation failure.
            try:
                self._resources.close()
            except Exception as cleanup:
                exc.add_note(f"Source cleanup also failed: {cleanup!r}")
            raise

    def _open_input(self, mode="rb"):
        """Hold the exact source object across validation and decoder construction."""
        return self._resources.enter_context(self.file_path.open(mode))

    @classmethod
    def declaration(cls) -> ArchiveDeclaration:
        """Describe formats without probing files or optional dependencies."""
        return ArchiveDeclaration(
            cls.read_formats, cls.write_formats, cls.default_write_type
        )

    @staticmethod
    def _password_bytes(password):
        if isinstance(password, str):
            return password.encode("utf-8")
        if password is not None and not isinstance(password, bytes):
            raise TypeError("password must be bytes, str or None")
        return password

    def _password(self, pwd):
        password = self.password if pwd is None else self._password_bytes(pwd)
        if password is not None:
            raise ValueError(f"{type(self).__name__} does not support passwords")
        return password

    def _validate_options(self):
        self._password(None)

    def _open(self):
        raise NotImplementedError

    def _ready(self, *, writing=False):
        if self._closed:
            raise ValueError("Archive is closed")
        if writing and self.mode == "r":
            raise PermissionError("Archive is read-only")

    def _check_entry(self, info: ArchiveMember):
        parts = member_parts(info.filename, directory=info.is_dir())
        if info.is_dir() and info.file_size:
            raise UnsafeArchiveError("Directories cannot contain payload data")
        key = collision_key(parts)
        for i in range(1, len(parts) + 1):
            spelling = self._spellings.get(key[:i])
            if spelling is not None and spelling != parts[:i]:
                raise UnsafeArchiveError(
                    f"Ambiguous Unicode/case destination: {info.filename!r}"
                )
        if len(parts) > self.limits.max_depth:
            raise ArchiveLimitError("Member path exceeds max_depth")
        if key in self._paths or info.filename in self._entries:
            raise UnsafeArchiveError(f"Duplicate destination: {info.filename!r}")
        if any(self._paths.get(key[:i]) is False for i in range(1, len(key))):
            raise UnsafeArchiveError(f"File used as a directory: {info.filename!r}")
        if not info.is_dir() and key in self._parents:
            raise UnsafeArchiveError(f"Directory used as a file: {info.filename!r}")
        if len(self._entries) >= self.limits.max_members:
            raise ArchiveLimitError("Archive exceeds max_members")
        if info.file_size < 0 or info.file_size > self.limits.max_member_size:
            raise ArchiveLimitError(
                f"Member exceeds max_member_size: {info.filename!r}"
            )
        if self._total_size + info.file_size > self.limits.max_total_size:
            raise ArchiveLimitError("Archive exceeds max_total_size")
        return key

    def _add_entry(self, info: ArchiveMember, record=None):
        key = self._check_entry(info)
        self._entries[info.filename] = info
        self._records[info.filename] = record
        self._paths[key] = info.is_dir()
        parts = member_parts(info.filename, directory=info.is_dir())
        self._spellings.update((key[:i], parts[:i]) for i in range(1, len(key) + 1))
        self._parents.update(key[:i] for i in range(1, len(key)))
        self._total_size += info.file_size

    def getinfo(self, name: str) -> ArchiveMember:
        """Return immutable metadata; unknown members raise ``KeyError``."""
        self._ready()
        return self._entries[name]

    def infolist(self) -> list[ArchiveMember]:
        """Return members in backend order."""
        self._ready()
        return list(self._entries.values())

    def namelist(self) -> list[str]:
        """Return stored names without extracting contents."""
        self._ready()
        return list(self._entries)

    @property
    def files(self) -> tuple[str, ...]:
        """Return regular file names, including zero-byte files."""
        return tuple(i.filename for i in self.infolist() if not i.is_dir())

    @property
    def folders(self) -> tuple[str, ...]:
        """Return explicitly stored directory names."""
        return tuple(i.filename for i in self.infolist() if i.is_dir())

    def printdir(self) -> None:
        """Print member sizes and names for human inspection."""
        for info in self.infolist():
            print(f"{info.file_size:12d}  {info.filename}")

    def _member(self, member):
        return self.getinfo(member if isinstance(member, str) else member.filename)

    def _open_member(self, info, password):
        raise NotImplementedError

    def _copy_member(self, info, target: BinaryIO | None, password):
        if info.is_dir():
            raise IsADirectoryError(info.filename)
        size = 0
        with self._open_member(info, password) as source:
            while chunk := source.read(min(CHUNK_SIZE, info.file_size - size + 1)):
                size += len(chunk)
                if size > info.file_size:
                    raise CorruptArchiveError(
                        f"Member exceeds declared size: {info.filename}"
                    )
                if target is not None:
                    target.write(chunk)
        if size != info.file_size:
            raise CorruptArchiveError(f"Truncated member: {info.filename}")

    def get_file(self, path, member, pwd=None) -> None:
        """Decode into private staging, then publish to an explicit new destination."""
        info = self._member(member)
        password = self._password(pwd)
        if info.is_dir():
            raise IsADirectoryError(info.filename)
        target = Path(path)
        parts = member_parts(target.name)
        with ExtractionSession(
            target.parent, staging_directory=self.staging_directory
        ) as session:
            session.file(
                parts, lambda output: self._copy_member(info, output, password)
            )

    def _extract_member(self, session, info, password):
        parts = member_parts(info.filename, directory=info.is_dir())
        if info.is_dir():
            session.directory(parts)
        else:
            session.file(
                parts, lambda output: self._copy_member(info, output, password)
            )

    def extract(self, path, pwd=None, member=None) -> Path:
        """Extract one member relative to a held root directory identity."""
        info = self._member(member)
        password = self._password(pwd)
        with ExtractionSession(
            path, staging_directory=self.staging_directory
        ) as session:
            self._extract_member(session, info, password)
        return Path(path).joinpath(
            *member_parts(info.filename, directory=info.is_dir())
        )

    def extractall(self, path, pwd=None, members=None) -> None:
        """Keep the root anchored across all members; use keywords for compatibility."""
        self._ready()
        password = self._password(pwd)
        selected = (
            self.infolist() if members is None else [self._member(m) for m in members]
        )
        with ExtractionSession(
            path, staging_directory=self.staging_directory
        ) as session:
            for info in selected:
                self._extract_member(session, info, password)

    def write(self, filename, arcname=None, compress_type=None) -> None:
        """Add one regular file or directory; directory writes are non-recursive."""
        self._ready(writing=True)
        source = Path(filename)
        if source.is_symlink():
            raise UnsafeArchiveError("Writing links is unsupported")
        if source.resolve() == self.file_path.resolve():
            raise UnsafeArchiveError("Cannot add an archive to itself")
        name = arcname if arcname is not None else source.name
        if source.is_dir():
            name = name.rstrip("/") + "/"
            self._write_member(
                ArchiveMember(name, 0, directory=True), io.BytesIO(), compress_type
            )
        elif source.is_file():
            with source.open("rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                self._write_member(ArchiveMember(name, size), handle, compress_type)
        else:
            raise ValueError("Source must be a regular file or directory")

    def writestr(self, arcname, bytes_str, compress_type=None) -> None:
        """Add bytes or UTF-8 text; names ending in ``/`` create empty directories."""
        self._ready(writing=True)
        name = arcname if isinstance(arcname, str) else arcname.filename
        data = bytes_str.encode("utf-8") if isinstance(bytes_str, str) else bytes_str
        if not isinstance(data, bytes):
            raise TypeError("bytes_str must be bytes or str")
        directory = name.endswith("/")
        if directory and data:
            raise ValueError("Directories cannot contain payload data")
        self._write_member(
            ArchiveMember(name, len(data), directory=directory),
            io.BytesIO(data),
            compress_type,
        )

    def _write_member(self, info, source, compress_type):
        raise PermissionError("Archive is read-only")

    def testarc(self) -> str | None:
        """Read each file within limits; return its name on data corruption."""
        self._ready()
        if self.mode != "r":
            raise PermissionError(
                "Close and reopen in read mode before checking integrity"
            )
        for info in self.infolist():
            if not info.is_dir():
                try:
                    self._copy_member(info, None, self._password(None))
                except self._integrity_errors:
                    return info.filename
        return None

    def close(self) -> None:
        """Finalize and close owned handles; repeated calls are harmless."""
        if not self._closed:
            self._closed = True
            try:
                self._backend.close()
            finally:
                self._resources.close()

    def shutdown(self) -> None:
        """Release handles when the host retires this plugin instance."""
        self.close()

    def __enter__(self):
        self._ready()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
