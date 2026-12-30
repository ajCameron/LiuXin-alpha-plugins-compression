"""Bounded one-case subprocess runner. Resource terminations are findings."""

import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def process_group_rss(group):
    """Darwin has no usable RLIMIT_AS: include helpers in the RSS watchdog."""
    usage = subprocess.run(
        ["/bin/ps", "-axo", "pgid=,rss="],
        capture_output=True,
        check=True,
        timeout=1,
    )
    return sum(
        int(rss)
        for line in usage.stdout.splitlines()
        for pgid, rss in [line.split()]
        if int(pgid) == group
    )


def run_case(
    case, *, auto=False, timeout=10, workspace=None, worker_module="security.worker"
):
    with tempfile.TemporaryDirectory(
        prefix="liuxin-hostile-", dir=workspace
    ) as directory:
        root = Path(directory).resolve()
        (root / "input.bin").write_bytes(case.data)
        parts = []
        for name, data in case.parts:
            if Path(name).name != name or name in {".", ".."}:
                raise ValueError("Fixture volume must be a basename")
            path = root / "inputs" / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            parts.append(str(path))
        input_bytes = len(case.data) + sum(len(data) for _, data in case.parts)
        spec = {
            "adapter": case.adapter,
            "limit": case.limit,
            "root": str(root),
            "auto": auto,
            "result": str(root / "result.json"),
            "volumes": parts,
            "password": case.password,
        }
        (root / "spec.json").write_text(json.dumps(spec))
        started = time.monotonic()
        job = None
        result = None
        with (
            (root / "stdout.log").open("wb") as stdout,
            (root / "stderr.log").open("wb") as stderr,
        ):
            process = subprocess.Popen(
                [sys.executable, "-m", worker_module, str(root / "spec.json")],
                stdin=subprocess.PIPE,
                stdout=stdout,
                stderr=stderr,
                start_new_session=os.name == "posix",
                creationflags=0x4 if os.name == "nt" else 0,
            )
            try:
                if os.name == "nt":
                    from security._winjob import Job

                    job = Job(process)
                    job.resume(process)
                process.stdin.write(b"go\n")
                process.stdin.close()
                deadline = started + timeout
                next_memory_check = started
                while process.poll() is None:
                    if time.monotonic() > deadline:
                        result = {"outcome": "timeout"}
                        break
                    if (
                        sys.platform == "darwin"
                        and time.monotonic() >= next_memory_check
                    ):
                        if process_group_rss(process.pid) > 512 * 1024:
                            result = {
                                "outcome": "resource_limit",
                                "message": "512 MiB resident memory budget exceeded",
                            }
                            break
                        next_memory_check = time.monotonic() + 0.1
                    # Bound all generated files, not just each individual file.
                    size = 0
                    for path in root.rglob("*"):
                        try:
                            entry = path.lstat()
                        except FileNotFoundError, PermissionError:
                            continue  # Worker may rename/unlink a private staged file.
                        if stat.S_ISREG(entry.st_mode):
                            size += entry.st_size
                    if size - input_bytes > 64 * 1024**2:
                        result = {
                            "outcome": "resource_limit",
                            "message": "64 MiB worker output budget exceeded",
                        }
                        break
                    time.sleep(0.02)
            finally:
                if os.name == "posix":
                    # Reap descendants even if the immediate worker already exited.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                elif job is not None:
                    job.close()
                elif process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                if process.stdin and not process.stdin.closed:
                    process.stdin.close()
        if result is None:
            output = root / "result.json"
            if output.exists() and output.stat().st_size < 1_000_000:
                result = json.loads(output.read_text())
            else:
                result = {
                    "outcome": "worker_failure",
                    "stderr": (root / "stderr.log")
                    .read_bytes()[:8192]
                    .decode(errors="replace"),
                }
        if "phase" not in result and (root / "phase.txt").exists():
            result["phase"] = (root / "phase.txt").read_text()
        result.update(
            case=case.name,
            adapter=case.adapter,
            auto=auto,
            sha256=hashlib.sha256(
                case.data
                + json.dumps(
                    [(n, hashlib.sha256(d).hexdigest()) for n, d in case.parts]
                ).encode()
            ).hexdigest()
            if case.parts
            else hashlib.sha256(case.data).hexdigest(),
            input_bytes=len(case.data),
            volumes=[
                {
                    "name": name,
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                for name, data in case.parts
            ],
            exit_code=process.returncode,
            wall_seconds=time.monotonic() - started,
        )
        expected = {
            "accept": {"accepted"},
            "reject": {"rejected"},
            "bounded": {"accepted", "rejected"},
        }[case.expected]
        result["passed"] = result["outcome"] in expected and process.returncode == 0
        return result
