"""Common member metadata, resource limits and adapter errors."""

from dataclasses import dataclass


class ArchiveError(ValueError):
    """The archive cannot be handled under the adapter's contract."""


class UnsafeArchiveError(ArchiveError):
    """An entry or destination violates the extraction policy."""


class ArchiveLimitError(ArchiveError):
    """An archive exceeds the configured member or expansion limits."""


class CorruptArchiveError(ArchiveError):
    """Decoded member length does not match its metadata."""


class UnsupportedExtractionError(ArchiveError):
    """The filesystem cannot provide exclusive, handle-anchored publication."""


class MissingDependencyError(ImportError):
    """An explicitly requested optional backend is not installed."""


class ArchivePasswordError(ArchiveError):
    """An archive needs a password, or the backend rejected the supplied password."""


class MissingVolumeError(ArchiveError):
    """The explicitly supplied volume set is incomplete or incorrectly ordered."""


class UnsupportedArchiveFeatureError(ArchiveError):
    """The selected backend cannot handle an archive feature."""


class ArchiveTimeoutError(ArchiveError):
    """An external decoder exceeded its operation deadline."""


@dataclass(frozen=True, slots=True)
class VolumeLimits:
    """Physical input/staged output limits for RAR and 7z, including single files."""

    max_parts: int = 128
    max_bytes: int = 8 * 1024**3

    def __post_init__(self):
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    """
    Bound admitted metadata and decoded output, including integrity checks.

    These are byte/count limits, not CPU or decoder-memory limits. A host handling
    untrusted uploads should also impose process-level resource limits.
    """

    max_members: int = 10_000
    max_member_size: int = 1024**3
    max_total_size: int = 4 * 1024**3
    max_depth: int = 64

    def __post_init__(self):
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class ArchiveMember:
    """
    ZIP-shaped metadata shared across formats.

    Zero CRC/compress_size means unavailable unless the corresponding available
    flag is true. TAR has no per-member compressed size or content checksum.
    ISO files are uncompressed but do not have a stored content checksum.
    """

    filename: str
    file_size: int
    compress_size: int = 0
    CRC: int = 0
    directory: bool = False
    checksum_available: bool = False
    compressed_size_available: bool = False

    def is_dir(self) -> bool:
        """Return whether the entry is a directory, including empty directories."""
        return self.directory
