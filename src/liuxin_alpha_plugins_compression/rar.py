"""Read-only RAR/CBR using explicit private volumes and an isolated UnRAR helper."""

import importlib.util
import math
import os
import re
import shutil
import tempfile
from pathlib import Path

from liuxin_alpha_plugins_compression._process import run_rar
from liuxin_alpha_plugins_compression._volumes import open_volumes, text_password
from liuxin_alpha_plugins_compression.common import CHUNK_SIZE, CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    ArchiveMember,
    ArchivePasswordError,
    CorruptArchiveError,
    MissingDependencyError,
    MissingVolumeError,
    UnsafeArchiveError,
    VolumeLimits,
)


class RarArchive(CompressionArchive):
    name = "RAR archive"
    description = "Read-only RAR3/RAR5 and CBR with explicit volumes and passwords"
    read_formats = frozenset({"rar", "cbr"})
    write_formats = frozenset()
    default_write_type = None
    supported_modes = frozenset({"r"})

    def __init__(
        self,
        file_path,
        *,
        volumes=None,
        volume_limits=None,
        unrar_path=None,
        decoder_timeout=60.0,
        **kwargs,
    ):
        self._volumes = volumes
        self.volume_limits = (
            volume_limits if volume_limits is not None else VolumeLimits()
        )
        self.unrar_path = unrar_path
        self.decoder_timeout = decoder_timeout
        self.volume_paths = ()
        self._cache = None
        self._cache_password = None
        self._cache_paths = {}
        super().__init__(file_path, **kwargs)

    def _password(self, pwd):
        value = text_password(self.password if pwd is None else pwd)
        if value == "":
            # UnRAR interprets bare -p as an interactive prompt, and rarfile
            # treats an empty header password as absent. Keep that ambiguity out.
            raise ArchivePasswordError(
                "RAR passwords cannot be empty; use None for no password"
            )
        return value

    def _validate_options(self):
        self._password(None)
        if not isinstance(self.volume_limits, VolumeLimits):
            raise TypeError("volume_limits must be VolumeLimits")
        if (
            isinstance(self.decoder_timeout, bool)
            or not isinstance(self.decoder_timeout, (int, float))
            or not math.isfinite(self.decoder_timeout)
            or self.decoder_timeout <= 0
        ):
            raise ValueError("decoder_timeout must be a positive finite number")

    @classmethod
    def is_valid(cls, path):
        try:
            with open(path, "rb") as source:
                header = source.read(8)
                return (
                    header.startswith(b"Rar!\x1a\x07\x00")
                    or header == b"Rar!\x1a\x07\x01\x00"
                )
        except OSError:
            return False

    @staticmethod
    def _names(paths):
        names = [path.name for path in paths]
        if len({n.casefold() for n in names}) != len(names):
            raise UnsafeArchiveError("RAR volume names must be distinct")
        if len(names) == 1:
            return names
        match = re.fullmatch(r"(.+\.part)(0*1)(\.rar)", names[0], re.IGNORECASE)
        if match:
            prefix, first, suffix = match.groups()
            expected = [
                f"{prefix}{i:0{len(first)}d}{suffix}" for i in range(1, len(names) + 1)
            ]
        elif names[0].lower().endswith(".rar"):
            stem = names[0][:-4]
            expected = [names[0]] + [
                f"{stem}.{chr(ord('r') + i // 100)}{i % 100:02d}"
                for i in range(len(names) - 1)
            ]
        else:
            raise MissingVolumeError("Unrecognized RAR volume naming")
        if names != expected:
            raise MissingVolumeError(
                "RAR volumes must be supplied in contiguous filename order"
            )
        return names

    def _open(self):
        if importlib.util.find_spec("rarfile") is None:
            raise MissingDependencyError(
                "RAR support requires liuxin-alpha-plugins-compression[rar]"
            )
        executable = (
            shutil.which(os.fspath(self.unrar_path))
            if self.unrar_path is not None
            else shutil.which("unrar")
        )
        if executable is None:
            raise MissingDependencyError(
                "RAR support requires a separately installed UnRAR executable; pass unrar_path"
            )
        self.unrar_path = os.path.abspath(executable)
        paths, handles, sizes = open_volumes(self, self._volumes, self.volume_limits)
        self.volume_paths = paths
        names = self._names(paths)
        self._private = Path(
            self._resources.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="liuxin-rar-", dir=self.staging_directory
                )
            )
        ).resolve()
        inputs = self._private / "inputs"
        inputs.mkdir()
        copies = []
        for name, handle, size in zip(names, handles, sizes):
            target = inputs / name
            with target.open("xb") as output:
                remaining = size
                while remaining:
                    data = handle.read(min(CHUNK_SIZE, remaining))
                    if not data:
                        raise CorruptArchiveError(
                            "RAR volume changed size during snapshot"
                        )
                    output.write(data)
                    remaining -= len(data)
                if handle.read(1):
                    raise CorruptArchiveError("RAR volume grew during snapshot")
            copies.append(str(target))
        if not self.is_valid(copies[0]):
            raise CorruptArchiveError(
                "Missing RAR signature; self-extracting archives are unsupported"
            )
        self._spec = {
            "unrar": self.unrar_path,
            "source": copies[0],
            "volumes": copies,
            "parts": len(copies),
            "max_members": self.limits.max_members,
            "max_member_size": self.limits.max_member_size,
            "max_total_size": self.limits.max_total_size,
        }
        result = self._request("metadata", self._password(None))
        for record in result["members"]:
            self._add_entry(ArchiveMember(**record))

    def _request(self, operation, password, **kwargs):
        result = run_rar(
            {**self._spec, "operation": operation, "password": password, **kwargs},
            self._private / "result.json",
            self.decoder_timeout,
        )
        error = result.get("error")
        if error == "memory":
            raise MemoryError("RAR decoder exhausted its memory budget")
        errors = {
            "password": ArchivePasswordError,
            "volume": MissingVolumeError,
            "dependency": MissingDependencyError,
            "limit": ArchiveLimitError,
            "unsafe": UnsafeArchiveError,
            "corrupt": CorruptArchiveError,
        }
        if error:
            raise errors.get(error, RuntimeError)(
                result.get("message", "RAR helper failed")
            )
        return result

    def close(self):
        if not self._closed:
            self._closed = True
            try:
                self._resources.close()
            finally:
                self._cache = None
                self._cache_password = None
                self._cache_paths = {}

    def _open_member(self, info, password):
        # Parse encrypted headers once per cache fill, rather than once per
        # member and operation. Every decoded file still has its own size/CRC check.
        if self._cache is None or self._cache_password != password:
            if self._cache is not None:
                self._cache.cleanup()
                self._cache = None
            cache = tempfile.TemporaryDirectory(prefix="decoded-", dir=self._private)
            try:
                result = self._request("decode_all", password, destination=cache.name)
                if result["members"] != self.namelist():
                    raise CorruptArchiveError("RAR helper changed validated members")
            except BaseException:
                cache.cleanup()
                raise
            self._resources.callback(cache.cleanup)
            self._cache = cache
            self._cache_password = password
            self._cache_paths = {
                entry.filename: Path(cache.name) / str(index)
                for index, entry in enumerate(self.infolist())
                if not entry.is_dir()
            }
        return self._cache_paths[info.filename].open("rb")
