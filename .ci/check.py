"""Source and installed-wheel checks shared by all native CI operating systems."""

import os
import sys
import tempfile
from pathlib import Path

from liuxin_testing import run_process


def run(*args, env=None):
    run_process([sys.executable, *args], check=True, env=env)


root = Path(__file__).resolve().parents[1]
env = dict(os.environ)
# macOS exposes /var through a symlink; use its canonical native temporary root.
env["TMPDIR"] = str(Path(tempfile.gettempdir()).resolve())
env["PYTHONPATH"] = str(root / "src")
run("-m", "pytest", "-q", "-m", "not hostile", env=env)
run("-m", "build")
run(str(root / ".ci" / "check_artifacts.py"))
wheel = next((root / "dist").glob("liuxin_alpha_plugins_compression-*.whl"))
run("-m", "pip", "install", "--no-deps", "--force-reinstall", str(wheel))
env.pop("PYTHONPATH", None)
run("-m", "pytest", "-q", env=env)
run("-m", "pip", "check", env=env)
