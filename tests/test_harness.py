"""The safety harness must distinguish resource exhaustion from clean rejection."""

from security.corpus import Case
from security.runner import run_case


def test_timeout_is_a_finding():
    result = run_case(
        Case("hang", "hang", b""), timeout=1, worker_module="tests._hostile_probe"
    )
    assert result["outcome"] == "timeout"
    assert not result["passed"]
    assert result["wall_seconds"] < 5


def test_memory_limit_is_a_finding():
    result = run_case(
        Case("memory", "memory", b""), worker_module="tests._hostile_probe"
    )
    assert not result["passed"]
    assert result["outcome"] in {
        "worker_failure",
        "unexpected_exception",
        "resource_limit",
    }
    if result["outcome"] == "unexpected_exception":
        assert result["exception"] == "MemoryError"


def test_cpu_limit_is_a_finding():
    # Give the independent 5 CPU-second limit time to fire on a busy host.
    # Actual fuzz workers retain their normal 10-second wall deadline.
    result = run_case(
        Case("cpu", "cpu", b""), timeout=20, worker_module="tests._hostile_probe"
    )
    assert not result["passed"]
    assert result["outcome"] in {"worker_failure", "resource_limit"}
    assert result["wall_seconds"] < 20


def test_rss_watchdog_counts_decoder_descendants(monkeypatch):
    import subprocess

    from security import runner

    def usage(*args, **kwargs):
        return subprocess.CompletedProcess(
            args, 0, b"101 1024\n101 524288\n202 999999\n", b""
        )

    monkeypatch.setattr(subprocess, "run", usage)
    assert runner.process_group_rss(101) > 512 * 1024
    assert runner.process_group_rss(303) == 0
