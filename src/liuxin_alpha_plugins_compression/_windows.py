"""Windows NT handle-relative extraction; imported only on Windows.

Single-component NtCreateFile opens reject reparse points. Directory handles deny
write/delete sharing until publication has finished. NtSetInformationFile renames
an exclusive temporary child within its existing parent, without replacement.
"""

import ctypes as c
import os
import secrets
import shutil
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as w
from pathlib import PureWindowsPath

from liuxin_alpha_plugins_compression.models import (
    UnsafeArchiveError,
    UnsupportedExtractionError,
)


class UNICODE_STRING(c.Structure):
    _fields_ = [("Length", w.USHORT), ("MaximumLength", w.USHORT), ("Buffer", w.LPWSTR)]


class OBJECT_ATTRIBUTES(c.Structure):
    _fields_ = [
        ("Length", w.ULONG),
        ("RootDirectory", w.HANDLE),
        ("ObjectName", c.POINTER(UNICODE_STRING)),
        ("Attributes", w.ULONG),
        ("SecurityDescriptor", c.c_void_p),
        ("SecurityQualityOfService", c.c_void_p),
    ]


class IO_STATUS_BLOCK(c.Structure):
    _fields_ = [("Status", c.c_void_p), ("Information", c.c_size_t)]


class ATTRIBUTE_TAG(c.Structure):
    _fields_ = [("Attributes", w.DWORD), ("ReparseTag", w.DWORD)]


class RENAME_INFORMATION(c.Structure):
    _fields_ = [
        ("ReplaceIfExists", c.c_ubyte),
        ("RootDirectory", w.HANDLE),
        ("FileNameLength", w.ULONG),
        ("FileName", w.WCHAR * 1),
    ]


_nt = c.WinDLL("ntdll")
_kernel = c.WinDLL("kernel32", use_last_error=True)
_nt.NtCreateFile.argtypes = [
    c.POINTER(w.HANDLE),
    w.ULONG,
    c.POINTER(OBJECT_ATTRIBUTES),
    c.POINTER(IO_STATUS_BLOCK),
    c.c_void_p,
    w.ULONG,
    w.ULONG,
    w.ULONG,
    w.ULONG,
    c.c_void_p,
    w.ULONG,
]
_nt.NtCreateFile.restype = c.c_int32
_nt.NtSetInformationFile.argtypes = [
    w.HANDLE,
    c.POINTER(IO_STATUS_BLOCK),
    c.c_void_p,
    w.ULONG,
    c.c_int,
]
_nt.NtSetInformationFile.restype = c.c_int32
_nt.RtlNtStatusToDosError.argtypes = [c.c_int32]
_nt.RtlNtStatusToDosError.restype = w.ULONG
_kernel.CloseHandle.argtypes = [w.HANDLE]
_kernel.CloseHandle.restype = w.BOOL
_kernel.GetFileInformationByHandleEx.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
_kernel.GetFileInformationByHandleEx.restype = w.BOOL
_kernel.CreateFileW.argtypes = [
    w.LPCWSTR,
    w.DWORD,
    w.DWORD,
    c.c_void_p,
    w.DWORD,
    w.DWORD,
    w.HANDLE,
]
_kernel.CreateFileW.restype = w.HANDLE


def open_volume(path):
    """Return a CRT fd for a held regular input, refusing final reparse points."""
    import msvcrt

    handle = _kernel.CreateFileW(
        os.path.abspath(path), 0x80000000, 7, None, 3, 0x00200000 | 0x02000000, None
    )
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        tag = ATTRIBUTE_TAG()
        if not _kernel.GetFileInformationByHandleEx(
            handle, 9, c.byref(tag), c.sizeof(tag)
        ):
            raise c.WinError(c.get_last_error())
        if tag.Attributes & (0x400 | 0x10):
            raise UnsafeArchiveError(
                "Archive volumes must be regular, non-reparse files"
            )
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        _kernel.CloseHandle(handle)
        raise


def _check(status):
    if status < 0:
        code = _nt.RtlNtStatusToDosError(status)
        if code == 17:  # ERROR_NOT_SAME_DEVICE
            raise UnsupportedExtractionError(
                "Set staging_directory to a private location on the destination volume"
            )
        raise c.WinError(code)


def _open(name, parent=None, *, directory=True, create=True, exclusive=False):
    if len(name.encode("utf-16-le")) > 65532:
        raise UnsupportedExtractionError(
            "Windows native path exceeds UNICODE_STRING capacity"
        )
    buffer = c.create_unicode_buffer(name)
    text = UNICODE_STRING(
        len(name.encode("utf-16-le")), c.sizeof(buffer), c.cast(buffer, w.LPWSTR)
    )
    attributes = OBJECT_ATTRIBUTES(
        c.sizeof(OBJECT_ATTRIBUTES), parent, c.pointer(text), 0x40, None, None
    )
    handle = w.HANDLE()
    status = IO_STATUS_BLOCK()
    access = (
        0x1000A1 if directory else 0xC0110000
    )  # SYNCHRONIZE, attributes/traverse or R/W/DELETE
    options = 0x200020 | (0x1 if directory else 0x40)  # no reparse, synchronous, kind
    disposition = (3 if create else 1) if directory else 2  # OPEN_IF / OPEN / CREATE
    if exclusive:
        disposition = 2
    _check(
        _nt.NtCreateFile(
            c.byref(handle),
            access,
            c.byref(attributes),
            c.byref(status),
            None,
            0x80,
            1 if directory else 0,
            disposition,
            options,
            None,
            0,
        )
    )
    try:
        tag = ATTRIBUTE_TAG()
        if not _kernel.GetFileInformationByHandleEx(
            handle, 9, c.byref(tag), c.sizeof(tag)
        ):
            raise c.WinError(c.get_last_error())
        if tag.Attributes & 0x400:
            raise UnsafeArchiveError(f"Reparse-point destination: {name!r}")
        return handle.value
    except BaseException:
        _kernel.CloseHandle(handle)
        raise


class WindowsDirectories:
    """Local Windows volume backend; unsupported namespaces fail closed."""

    def __init__(self, root, *, fresh=False):
        self._stack = ExitStack()
        path = PureWindowsPath(os.path.abspath(root))
        if len(path.drive) != 2 or path.drive[1] != ":":
            raise UnsupportedExtractionError(
                "Windows extraction currently requires a local drive path"
            )
        try:
            handle = self._own(_open("\\??\\" + path.anchor, create=False))
            for number, part in enumerate(path.parts[1:], 1):
                handle = self._own(
                    _open(
                        part, handle, exclusive=fresh and number == len(path.parts) - 1
                    )
                )
            self.root = handle
        except BaseException:
            self._stack.close()
            raise

    def _own(self, handle):
        self._stack.callback(_kernel.CloseHandle, handle)
        return handle

    @contextmanager
    def directory(self, parts):
        with ExitStack() as stack:
            handle = self.root
            for part in parts:
                handle = _open(part, handle)
                stack.callback(_kernel.CloseHandle, handle)
            yield handle

    @staticmethod
    def stage(path):
        import msvcrt

        handle = _open("\\??\\" + os.path.abspath(path), directory=False)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException:
            _kernel.CloseHandle(handle)
            raise
        return os.fdopen(fd, "w+b")

    @staticmethod
    def publish(output, source_name, parent, name):
        # A rename across directories opens the destination directory for write,
        # which conflicts with the protective no-write-sharing handle. Copy the
        # already validated bytes into an exclusive temporary child, then rename
        # within its existing parent (RootDirectory=NULL). The child is unreadable
        # and cannot be replaced while its handle is held. Failed copies are
        # deleted by handle, never by a mutable destination pathname.
        import msvcrt

        temporary = ".liuxin-" + secrets.token_hex(16) + ".tmp"
        handle = _open(temporary, parent, directory=False)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException as exc:
            try:
                WindowsDirectories._discard(handle)
            except Exception as cleanup:
                exc.add_note(f"Temporary child cleanup also failed: {cleanup!r}")
            finally:
                _kernel.CloseHandle(handle)
            raise
        with os.fdopen(fd, "w+b") as target:
            try:
                output.seek(0)
                shutil.copyfileobj(output, target, 128 * 1024)
                target.flush()
                WindowsDirectories._rename(handle, name)
            except BaseException as exc:
                try:
                    WindowsDirectories._discard(handle)
                except Exception as cleanup:
                    exc.add_note(
                        f"Private destination child cleanup also failed: {cleanup!r}"
                    )
                raise

    @staticmethod
    def _discard(handle):
        delete = c.c_ubyte(1)
        status = IO_STATUS_BLOCK()
        _check(
            _nt.NtSetInformationFile(handle, c.byref(status), c.byref(delete), 1, 13)
        )

    @staticmethod
    def _rename(handle, name):
        encoded = name.encode("utf-16-le")
        size = c.sizeof(RENAME_INFORMATION) + len(encoded)
        buffer = c.create_string_buffer(size)
        info = RENAME_INFORMATION.from_buffer(buffer)
        info.ReplaceIfExists = 0
        info.RootDirectory = None
        info.FileNameLength = len(encoded)
        c.memmove(
            c.addressof(buffer) + RENAME_INFORMATION.FileName.offset,
            encoded,
            len(encoded),
        )
        status = IO_STATUS_BLOCK()
        _check(_nt.NtSetInformationFile(handle, c.byref(status), buffer, size, 10))

    def close(self):
        self._stack.close()
