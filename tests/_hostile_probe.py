"""Deliberate resource failures used only to verify the parent harness."""

import time

from security import worker


def probe(spec):
    if spec["adapter"] == "hang":
        time.sleep(60)
    elif spec["adapter"] == "memory":
        # Grow gradually so the macOS RSS watchdog can intervene without a
        # multi-gigabyte transient allocation. Linux/Windows enforce hard limits.
        chunks = []
        for _ in range(128):
            chunks.append(bytearray(16 * 1024**2))
            time.sleep(0.01)
    elif spec["adapter"] == "cpu":
        while True:
            pass
    raise AssertionError("Probe unexpectedly escaped its bound")


worker.execute = probe
if __name__ == "__main__":
    raise SystemExit(worker.main())
