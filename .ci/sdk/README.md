# Test dependency snapshot

This unreleased SDK wheel is used only by the test/CI environment. Its exact
identity and known provenance are in `provenance.json`; `../install_sdk.py`
verifies SHA-256 before installing it without consulting an index.

The adjacent SDK checkout contains uncommitted extraction work including
`native_families.ArchiveBase`. Its base Git commit alone cannot reproduce this
artifact. This snapshot avoids silently testing a different SDK revision.

The wheel contains the SDK's Python source and license notices. The GPL-3.0-only
license is also reproduced in `LICENSE`. Do not modify the wheel in place:
replace it and update provenance and the checksum together after an SDK change.

This entire directory is excluded from the compression plugin's sdist and wheel.
