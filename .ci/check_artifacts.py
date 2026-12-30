"""Keep the unreleased SDK snapshot and repository harness out of plugin wheels."""

import tarfile
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
wheel = next((root / "dist").glob("liuxin_alpha_plugins_compression-*.whl"))
with zipfile.ZipFile(wheel) as archive:
    names = archive.namelist()
    assert any(name.endswith("/_windows.py") for name in names)
    assert any(name.endswith("/_iso_guard.py") for name in names)
    assert any(name.endswith("/_rar_worker.py") for name in names)
    assert any(name.endswith("/sevenzip.py") for name in names)
    assert all(
        name.startswith(
            ("liuxin_alpha_plugins_compression/", "liuxin_alpha_plugins_compression-")
        )
        for name in names
    )
    assert not any(name.endswith(".whl") for name in names)
    metadata = archive.read(
        next(name for name in names if name.endswith("/METADATA"))
    ).decode()
    assert "Requires-Dist: liuxin-alpha-plugins<0.3,>=0.2.0" in metadata
source = next((root / "dist").glob("liuxin_alpha_plugins_compression-*.tar.gz"))
with tarfile.open(source) as archive:
    names = [name.split("/", 1)[-1] for name in archive.getnames()]
    assert "security/worker.py" in names
    assert "tests/fixtures/rar/LICENSE" in names
    assert "tests/fixtures/rar/rar5-solid.rar" in names
    assert "tests/test_hostile_corpus.py" in names
    assert "docs/security-testing.md" in names
    assert not any(
        name.startswith((".ci/", ".github/", ".venv")) or name.endswith(".whl")
        for name in names
    )
print("Wheel and sdist boundaries verified; SDK snapshot excluded")
