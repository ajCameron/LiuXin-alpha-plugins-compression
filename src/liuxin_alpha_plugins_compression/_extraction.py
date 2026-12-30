"""Anchored extraction with verified private staging and exclusive publication.

The caller protects the staging directory and process identity from interference.
Destination names may be concurrently replaced. Open directory objects, rather
than their subsequently mutable pathnames, define containment.
"""

import errno
import os
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from liuxin_alpha_plugins_compression.models import (
    UnsafeArchiveError,
    UnsupportedExtractionError,
)


class PosixDirectories:
    """Walk single path components through no-follow directory descriptors."""

    def __init__(self, root, *, fresh=False):
        required = (os.open, os.mkdir, os.link)
        if not all(f in os.supports_dir_fd for f in required) or not hasattr(
            os, "O_NOFOLLOW"
        ):
            raise UnsupportedExtractionError(
                "This platform lacks secure directory-relative operations"
            )
        self._stack = ExitStack()
        try:
            path = Path(os.path.abspath(root))
            handle = self._own(os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY))
            for number, part in enumerate(path.parts[1:], 1):
                handle = self._own(
                    self._child(
                        handle, part, exclusive=fresh and number == len(path.parts) - 1
                    )
                )
            self.root = handle
        except BaseException:
            self._stack.close()
            raise

    def _own(self, handle):
        self._stack.callback(os.close, handle)
        return handle

    @staticmethod
    def _child(parent, name, *, exclusive=False):
        # There is deliberately no pre-open stat/lstat check.
        try:
            os.mkdir(name, dir_fd=parent)
        except FileExistsError:
            if exclusive:
                raise
        try:
            return os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent
            )
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise UnsafeArchiveError(
                    f"Linked or non-directory destination: {name!r}"
                ) from exc
            raise

    @contextmanager
    def directory(self, parts):
        with ExitStack() as stack:
            handle = self.root
            for part in parts:
                handle = self._child(handle, part)
                stack.callback(os.close, handle)
            yield handle

    @staticmethod
    def publish(output, source_name, parent, name):
        try:
            # source_name lives inside our private staging directory. linkat
            # publishes the complete file atomically and cannot replace a target.
            os.link(source_name, name, dst_dir_fd=parent, follow_symlinks=False)
        except OSError as exc:
            if exc.errno in (errno.EXDEV, errno.EOPNOTSUPP, errno.ENOSYS):
                raise UnsupportedExtractionError(
                    "Exclusive publication requires hard links and private staging on the destination filesystem; set staging_directory"
                ) from exc
            raise

    def close(self):
        self._stack.close()


class ExtractionSession:
    """Retain root identity for one extract/get_file/extractall operation."""

    def __init__(self, root, *, staging_directory=None, fresh=False):
        self._stack = ExitStack()
        try:
            if os.name == "nt":
                from liuxin_alpha_plugins_compression._windows import WindowsDirectories

                backend = WindowsDirectories
            elif os.name == "posix":
                backend = PosixDirectories
            else:
                raise UnsupportedExtractionError(
                    "No secure extraction backend for this platform"
                )
            self._directories = backend(root, fresh=True) if fresh else backend(root)
            self._stack.callback(self._directories.close)
            # This private location must be outside the attacker's write authority.
            self._staging = self._stack.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="liuxin-stage-",
                    dir=staging_directory,
                )
            )
        except BaseException:
            self._stack.close()
            raise

    def directory(self, parts):
        with self._directories.directory(parts):
            pass

    def file(self, parts, copy):
        with self._directories.directory(parts[:-1]) as parent:
            path = os.path.join(self._staging, "payload")
            # Windows publication needs DELETE access on the staged file handle.
            opener = getattr(self._directories, "stage", None)
            output = opener(path) if opener else open(path, "x+b")
            try:
                with output:
                    copy(output)
                    output.flush()
                    self._directories.publish(output, path, parent, parts[-1])
            except BaseException as exc:
                # Only the private staging path is removed, never a destination.
                try:
                    if os.path.exists(path):
                        os.unlink(path)
                except Exception as cleanup:
                    exc.add_note(f"Private file cleanup also failed: {cleanup!r}")
                raise
            else:
                if os.path.exists(path):
                    os.unlink(path)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if exc is not None:
            try:
                self._stack.close()
            except Exception as cleanup:
                exc.add_note(f"Private staging cleanup also failed: {cleanup!r}")
        else:
            self._stack.close()
