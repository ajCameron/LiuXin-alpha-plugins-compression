"""Owned decoder process trees, operation deadlines and bounded result records."""

import ctypes
import json
import os
import signal
import subprocess
import sys

from liuxin_alpha_plugins_compression.models import ArchiveTimeoutError


class WindowsJob:
    """A lifetime-only nested job; host resource jobs keep their own limits."""

    def __init__(self, process):
        from ctypes import wintypes as w

        c = ctypes

        class Basic(c.Structure):
            _fields_ = [
                ("process_time", c.c_int64),
                ("job_time", c.c_int64),
                ("flags", w.DWORD),
                ("min_ws", c.c_size_t),
                ("max_ws", c.c_size_t),
                ("active", w.DWORD),
                ("affinity", c.c_size_t),
                ("priority", w.DWORD),
                ("scheduling", w.DWORD),
            ]

        class Extended(c.Structure):
            _fields_ = [
                ("basic", Basic),
                ("io", c.c_uint64 * 6),
                ("memory", c.c_size_t * 4),
            ]

        self.api = c.WinDLL("kernel32", use_last_error=True)
        for name, args, result in (
            ("CreateJobObjectW", [c.c_void_p, w.LPCWSTR], w.HANDLE),
            (
                "SetInformationJobObject",
                [w.HANDLE, c.c_int, c.c_void_p, w.DWORD],
                w.BOOL,
            ),
            ("AssignProcessToJobObject", [w.HANDLE, w.HANDLE], w.BOOL),
            ("CloseHandle", [w.HANDLE], w.BOOL),
        ):
            fn = getattr(self.api, name)
            fn.argtypes, fn.restype = args, result
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise c.WinError(c.get_last_error())
        try:
            limits = Extended()
            limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE
            if not self.api.SetInformationJobObject(
                self.handle, 9, c.byref(limits), c.sizeof(limits)
            ):
                raise c.WinError(c.get_last_error())
            if not self.api.AssignProcessToJobObject(self.handle, int(process._handle)):
                raise c.WinError(c.get_last_error())
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None

    @staticmethod
    def resume(process):
        # Popen closes the initial thread handle. Resume the suspended process
        # only after job assignment, before a venv redirector can spawn children.
        from ctypes import wintypes

        resume = ctypes.WinDLL("ntdll").NtResumeProcess
        resume.argtypes = [wintypes.HANDLE]
        resume.restype = ctypes.c_int32
        status = resume(int(process._handle))
        if status < 0:
            raise OSError(
                f"Cannot resume decoder process: NTSTATUS {status & 0xFFFFFFFF:08x}"
            )


def run_rar(spec, result_path, timeout):
    # Hostile test workers already own a process group which must include every
    # descendant. Production operations otherwise own their own helper group.
    own_group = (
        os.name == "posix" and os.environ.get("LIUXIN_ARCHIVE_TEST_WORKER") != "1"
    )
    job = None
    with open(result_path, "wb") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "liuxin_alpha_plugins_compression._rar_worker"],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.DEVNULL,
            start_new_session=own_group,
            creationflags=0x4 if os.name == "nt" else 0,  # CREATE_SUSPENDED
        )
        try:
            if os.name == "nt":
                job = WindowsJob(process)
                job.resume(process)
            # The worker cannot import rarfile or launch UnRAR until this gate.
            try:
                process.communicate(json.dumps(spec).encode("utf-8"), timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise ArchiveTimeoutError("RAR decoder operation timed out") from exc
        finally:
            if own_group:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif job is not None:
                job.close()
            elif process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            if process.stdin is not None:
                process.stdin.close()
    if process.returncode:
        raise RuntimeError("RAR helper terminated unexpectedly")
    if os.path.getsize(result_path) > 16 * 1024**2:
        raise RuntimeError("RAR helper result exceeds protocol budget")
    with open(result_path, encoding="utf-8") as source:
        return json.load(source)
