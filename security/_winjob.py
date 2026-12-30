"""Windows worker resource limits and process-tree lifetime using Job Objects."""

import ctypes as c
from ctypes import wintypes as w


class BASIC_LIMIT(c.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", c.c_int64),
        ("PerJobUserTimeLimit", c.c_int64),
        ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", c.c_size_t),
        ("MaximumWorkingSetSize", c.c_size_t),
        ("ActiveProcessLimit", w.DWORD),
        ("Affinity", c.c_size_t),
        ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    ]


class IO_COUNTERS(c.Structure):
    _fields_ = [
        (name, c.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    ]


class EXTENDED_LIMIT(c.Structure):
    _fields_ = [
        ("BasicLimitInformation", BASIC_LIMIT),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", c.c_size_t),
        ("JobMemoryLimit", c.c_size_t),
        ("PeakProcessMemoryUsed", c.c_size_t),
        ("PeakJobMemoryUsed", c.c_size_t),
    ]


class Job:
    @staticmethod
    def resume(process):
        resume = c.WinDLL("ntdll").NtResumeProcess
        resume.argtypes = [w.HANDLE]
        resume.restype = c.c_int32
        status = resume(int(process._handle))
        if status < 0:
            raise OSError(
                f"Cannot resume test worker: NTSTATUS {status & 0xFFFFFFFF:08x}"
            )

    def __init__(self, process):
        self.api = c.WinDLL("kernel32", use_last_error=True)
        signatures = {
            "CreateJobObjectW": ([c.c_void_p, w.LPCWSTR], w.HANDLE),
            "SetInformationJobObject": (
                [w.HANDLE, c.c_int, c.c_void_p, w.DWORD],
                w.BOOL,
            ),
            "AssignProcessToJobObject": ([w.HANDLE, w.HANDLE], w.BOOL),
            "CloseHandle": ([w.HANDLE], w.BOOL),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(self.api, name)
            fn.argtypes, fn.restype = args, result
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise c.WinError(c.get_last_error())
        try:
            limits = EXTENDED_LIMIT()
            limits.BasicLimitInformation.PerProcessUserTimeLimit = 5 * 10_000_000
            # Windows venv redirectors spawn the actual Python interpreter.
            # Worker + RAR helper redirectors + UnRAR, with bounded headroom.
            limits.BasicLimitInformation.ActiveProcessLimit = 8
            limits.BasicLimitInformation.PerJobUserTimeLimit = 5 * 10_000_000
            # PROCESS_TIME | ACTIVE_PROCESS | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE
            limits.BasicLimitInformation.LimitFlags = (
                0x2 | 0x4 | 0x8 | 0x100 | 0x200 | 0x2000
            )
            limits.ProcessMemoryLimit = limits.JobMemoryLimit = 512 * 1024**2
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
