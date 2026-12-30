"""External SDK-derived archive adapters; importing performs no discovery or I/O."""

from pathlib import Path

from liuxin_alpha_plugins_compression.iso import IsoArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveError,
    ArchiveLimitError,
    ArchiveLimits,
    ArchiveMember,
    ArchivePasswordError,
    ArchiveTimeoutError,
    CorruptArchiveError,
    MissingDependencyError,
    MissingVolumeError,
    UnsafeArchiveError,
    UnsupportedArchiveFeatureError,
    UnsupportedExtractionError,
    VolumeLimits,
)
from liuxin_alpha_plugins_compression.rar import RarArchive
from liuxin_alpha_plugins_compression.sevenzip import SevenZipArchive
from liuxin_alpha_plugins_compression.streams import (
    Bzip2Archive,
    GzipArchive,
    XzArchive,
    ZstdArchive,
)
from liuxin_alpha_plugins_compression.tar import TarArchive
from liuxin_alpha_plugins_compression.zip import ZipArchive

__version__ = "0.1.0"
__all__ = [
    "ArchiveError",
    "ArchiveLimitError",
    "ArchiveLimits",
    "ArchiveMember",
    "ArchivePasswordError",
    "ArchiveTimeoutError",
    "Bzip2Archive",
    "CorruptArchiveError",
    "GzipArchive",
    "IsoArchive",
    "MissingDependencyError",
    "MissingVolumeError",
    "RarArchive",
    "SevenZipArchive",
    "TarArchive",
    "UnsafeArchiveError",
    "UnsupportedExtractionError",
    "UnsupportedArchiveFeatureError",
    "VolumeLimits",
    "XzArchive",
    "ZipArchive",
    "ZstdArchive",
    "get_compressor_plugins",
    "open_archive",
]


def get_compressor_plugins():
    """Return classes explicitly without importing optional backends."""
    return [
        ZipArchive,
        TarArchive,
        GzipArchive,
        Bzip2Archive,
        XzArchive,
        ZstdArchive,
        IsoArchive,
        RarArchive,
        SevenZipArchive,
    ]


def open_archive(file_path, *, mode="r", format=None, **kwargs):
    """
    Open a caller-owned archive by explicit format, suffix, or content probe.

    Compound TAR suffixes take precedence over single-stream suffixes. Explicit
    format bypasses detection. For reads with unknown suffixes, ISO signatures
    take priority over TAR's ambiguous zero blocks; containers are probed before
    individual compression streams. Recognized suffixes fail closed
    on invalid content. Writing never probes or modifies an existing file merely
    to determine a format. ``format`` and ``write_type`` must agree if both supplied.
    """
    if mode not in {"r", "w", "a"}:
        raise ValueError(f"Unsupported mode: {mode!r}")
    requested = kwargs.pop("write_type", None)
    if format is not None and requested is not None:
        if format.lower().lstrip(".") != requested.lower().lstrip("."):
            raise ValueError("format and write_type disagree")
    selected = format if format is not None else requested
    plugins = get_compressor_plugins()
    if selected is not None:
        selected = selected.lower().lstrip(".")
        for plugin in plugins:
            formats = plugin.read_formats if mode == "r" else plugin.write_formats
            if selected in formats:
                return plugin(file_path, mode=mode, write_type=selected, **kwargs)
        raise ValueError(f"Unsupported archive format: {selected!r}")
    name = Path(file_path).name.lower()
    if mode == "r" and name.endswith((".7z.001", ".cb7.001")):
        return SevenZipArchive(file_path, mode=mode, **kwargs)
    matches = [
        (fmt, plugin)
        for plugin in plugins
        for fmt in (plugin.read_formats if mode == "r" else plugin.write_formats)
        if name.endswith("." + fmt)
    ]
    if matches:
        fmt, plugin = max(matches, key=lambda item: len(item[0]))
        return plugin(file_path, mode=mode, write_type=fmt, **kwargs)
    if mode == "r":
        # ISO's zero-filled system area can look like an empty plain TAR.
        for plugin in sorted(
            plugins, key=lambda candidate: candidate is not IsoArchive
        ):
            if plugin.is_valid(file_path):
                return plugin(file_path, mode=mode, **kwargs)
    raise ValueError("Unknown archive format; supply format explicitly")
