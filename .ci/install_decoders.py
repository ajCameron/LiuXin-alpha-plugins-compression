"""CI-only pinned UnRAR setup; the installed plugin never downloads a decoder."""

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "security-results/tools/ci-unrar"
TARGET.mkdir(parents=True, exist_ok=True)
if os.name == "nt":
    url = "https://www.rarlab.com/rar/unrarw64.exe"
    digest = "45559dcbf0bd37416fede4ee657ee2129599da4d0cf0c1d31d033aeb8a637cd2"
    archive = TARGET / "unrarw64.exe"
else:
    url = "https://www.rarlab.com/rar/unrarsrc-7.3.3.tar.gz"
    digest = "d4221a218c58be33154e0aba4249b6f5eb022e9f72fa7ba3d61906f63be8c970"
    archive = TARGET / "source.tar.gz"
with urllib.request.urlopen(url, timeout=60) as response:
    data = response.read(4 * 1024**2 + 1)
if hashlib.sha256(data).hexdigest() != digest:
    raise SystemExit("UnRAR download checksum mismatch; review the upstream update")
archive.write_bytes(data)
if os.name == "nt":
    sevenzip = shutil.which("7z") or r"C:\Program Files\7-Zip\7z.exe"
    subprocess.run(
        [sevenzip, "x", "-y", f"-o{TARGET / 'bin'}", str(archive)], check=True
    )
    executable = TARGET / "bin/UnRAR.exe"
else:
    with tarfile.open(archive) as source:
        source.extractall(TARGET, filter="data")
    subprocess.run(["make", "-j2"], cwd=TARGET / "unrar", check=True)
    executable = TARGET / "unrar/unrar"
record = {
    "url": url,
    "download_sha256": digest,
    "executable": str(executable),
    "executable_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
}
(TARGET / "provenance.json").write_text(json.dumps(record, indent=2))
if os.environ.get("GITHUB_ENV"):
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
        env.write(f"LIUXIN_UNRAR={executable}\n")
print(f"Set LIUXIN_UNRAR={executable}")
