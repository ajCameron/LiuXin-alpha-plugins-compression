"""Read-only ISO9660 images through the optional pycdlib backend."""

import stat

from liuxin_alpha_plugins_compression._iso_guard import MetadataReader, validate_iso
from liuxin_alpha_plugins_compression.common import CompressionArchive
from liuxin_alpha_plugins_compression.models import (
    ArchiveMember,
    MissingDependencyError,
    UnsafeArchiveError,
)


def _pycdlib():
    try:
        import pycdlib
    except ModuleNotFoundError as exc:
        if exc.name != "pycdlib":
            raise
        raise MissingDependencyError(
            "ISO support requires liuxin-alpha-plugins-compression[iso]"
        ) from exc
    return pycdlib


class IsoArchive(CompressionArchive):
    """
    Read ISO9660, preferring Rock Ridge names, then Joliet, then plain ISO names.

    Plain ISO version suffixes (such as ``;1``) are preserved. Rock Ridge links and
    device entries are rejected. UDF-only images and ISO mastering are unsupported.
    """

    name = "ISO image"
    description = "Read-only ISO9660, Rock Ridge and Joliet images"
    read_formats = frozenset({"iso"})
    write_formats = frozenset()
    default_write_type = None
    supported_modes = frozenset({"r"})

    def _open(self):
        pycdlib = _pycdlib()
        self._integrity_errors += (pycdlib.pycdlibexception.PyCdlibException,)
        self._backend = pycdlib.PyCdlib()
        source = self._open_input()
        validate_iso(source, self.limits)
        reader = MetadataReader(source)
        self._backend.open_fp(reader)
        reader.remaining = None
        self._path_kind = (
            "rr_path"
            if self._backend.has_rock_ridge()
            else "joliet_path"
            if self._backend.has_joliet()
            else "iso_path"
        )
        for parent, directories, files in self._backend.walk(**{self._path_kind: "/"}):
            for name in (*directories, *files):
                path = parent.rstrip("/") + "/" + name
                record = self._backend.get_record(**{self._path_kind: path})
                if record.is_symlink() or not (record.is_dir() or record.is_file()):
                    raise UnsafeArchiveError(f"Unsupported ISO member: {path!r}")
                # Rock Ridge's POSIX mode can describe a device/FIFO as a file.
                rr = record.rock_ridge
                if rr is not None:
                    kind = stat.S_IFMT(rr.get_file_mode())
                    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise UnsafeArchiveError(
                            f"Unsupported ISO member type: {path!r}"
                        )
                directory = record.is_dir()
                filename = path.lstrip("/") + ("/" if directory else "")
                size = 0 if directory else record.get_data_length()
                self._add_entry(
                    ArchiveMember(
                        filename,
                        size,
                        size,
                        directory=directory,
                        compressed_size_available=True,
                    ),
                    path,
                )

    @classmethod
    def is_valid(cls, path) -> bool:
        # Volume-descriptor recognition only; mounting requires the optional backend.
        try:
            with open(path, "rb") as source:
                source.seek(16 * 2048)
                for _ in range(64):
                    block = source.read(2048)
                    if len(block) != 2048 or block[1:6] != b"CD001":
                        return False
                    if block[0] == 1 and block[6] == 1:
                        return True
                    if block[0] == 255:
                        return False
        except OSError:
            pass
        return False

    def _open_member(self, info, password):
        return self._backend.open_file_from_iso(
            **{self._path_kind: self._records[info.filename]}
        )
