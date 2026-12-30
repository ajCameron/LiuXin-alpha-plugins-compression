"""Explicit held input sets and a seekable concatenated view; no sibling discovery."""

import bisect
import io
import os
import stat
from pathlib import Path

from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    CorruptArchiveError,
    MissingVolumeError,
    UnsafeArchiveError,
    VolumeLimits,
)


def text_password(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "strict")
    if not isinstance(value, str):
        raise TypeError("password must be text, UTF-8 bytes, or None")
    if "\0" in value:
        raise ValueError("Passwords cannot contain NUL")
    return value


def open_volumes(owner, volumes, limits):
    if not isinstance(limits, VolumeLimits):
        raise TypeError("volume_limits must be VolumeLimits")
    if volumes is None:
        paths = (owner.file_path,)
    else:
        if isinstance(volumes, (str, bytes, os.PathLike)):
            raise TypeError("volumes must be an ordered sequence of paths")
        # Consume at most max_parts + 1, including generators supplied by callers.
        import itertools

        paths = tuple(Path(p) for p in itertools.islice(volumes, limits.max_parts + 1))
        if not paths or os.path.abspath(paths[0]) != os.path.abspath(owner.file_path):
            raise MissingVolumeError("volumes must start with file_path")
    if len(paths) > limits.max_parts:
        raise ArchiveLimitError("Too many archive volumes")
    handles, sizes, identities = [], [], set()
    for path in paths:
        try:
            # O_NONBLOCK prevents a supplied FIFO from hanging before fstat.
            flags = (
                os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
            )
            flags |= getattr(os, "O_NOFOLLOW", 0)
            if os.name == "nt":
                from liuxin_alpha_plugins_compression._windows import open_volume

                fd = open_volume(path)
            else:
                fd = os.open(path, flags)
        except FileNotFoundError as exc:
            raise MissingVolumeError(f"Missing archive volume: {path.name}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise UnsafeArchiveError("Archive volumes must be regular files")
            identity = (info.st_dev, info.st_ino)
            if identity in identities:
                raise UnsafeArchiveError("Duplicate archive volume identity")
            identities.add(identity)
            sizes.append(info.st_size)
            if sum(sizes) > limits.max_bytes:
                raise ArchiveLimitError("Archive volumes exceed physical byte limit")
            handle = os.fdopen(fd, "rb")
            fd = None
            handles.append(owner._resources.enter_context(handle))
        finally:
            if fd is not None:
                os.close(fd)
    return paths, handles, sizes


class JoinedVolumes(io.RawIOBase):
    """Seek over caller-owned, immutable-sized volume handles without reopening paths."""

    def __init__(self, handles, sizes):
        super().__init__()
        self.handles = handles
        self.offsets = [0]
        for size in sizes:
            self.offsets.append(self.offsets[-1] + size)
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        self._checkClosed()
        return self.position

    def seek(self, offset, whence=0):
        self._checkClosed()
        if whence not in (0, 1, 2):
            raise ValueError("Invalid seek origin")
        position = offset + (
            0 if whence == 0 else self.position if whence == 1 else self.offsets[-1]
        )
        if position < 0:
            raise ValueError("Negative seek position")
        self.position = position
        return position

    def readinto(self, target):
        self._checkClosed()
        view = memoryview(target).cast("B")
        count = 0
        while count < len(view) and self.position < self.offsets[-1]:
            number = bisect.bisect_right(self.offsets, self.position) - 1
            available = min(len(view) - count, self.offsets[number + 1] - self.position)
            handle = self.handles[number]
            handle.seek(self.position - self.offsets[number])
            read = handle.readinto(view[count : count + available])
            if not read:
                raise CorruptArchiveError("Archive volume changed size while reading")
            count += read
            self.position += read
        return count


class LimitedFile(io.BufferedRandom):
    """Seekable private archive output whose physical size cannot exceed a budget."""

    def __init__(self, path, limit):
        super().__init__(io.FileIO(path, "x+"))
        self.limit = limit

    def write(self, data):
        if self.tell() + len(data) > self.limit:
            raise ArchiveLimitError("Encoded archive exceeds physical byte limit")
        return super().write(data)

    def truncate(self, size=None):
        if (self.tell() if size is None else size) > self.limit:
            raise ArchiveLimitError("Encoded archive exceeds physical byte limit")
        return super().truncate(size)
