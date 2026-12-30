"""Verify and install the immutable CI-only SDK snapshot, without dependency lookup."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

root = Path(__file__).parent / "sdk"
manifest = json.loads((root / "provenance.json").read_text())
wheel = root / manifest["file"]
if hashlib.sha256(wheel.read_bytes()).hexdigest() != manifest["sha256"]:
    raise SystemExit("SDK snapshot checksum mismatch")
subprocess.run(
    [sys.executable, "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
    check=True,
)
