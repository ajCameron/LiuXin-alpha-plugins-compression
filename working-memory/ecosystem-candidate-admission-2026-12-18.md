# Ecosystem candidate admission — 2026-12-18

The user approved including the current working changes in a first TestPyPI
candidate. Existing work was preserved in an isolated committed snapshot.
The implementation is coordinated by LiuXin-alpha-ecosystem-tests.

This repository now has a manual `.github/workflows/candidate.yml` workflow.
It requires a full immutable ecosystem-tools commit, builds wheels from retained
sdists, admits every owned distribution, and preserves artifacts and evidence.
Publishing defaults off, uses only the TestPyPI trusted publisher, checks version
conflicts before upload, and verifies downloaded served bytes afterward.
The SDK retains its existing version-tag/main-ancestry release checks.

Fixture staging is performed by `scripts/prepare_release_source.py` where needed.
The ecosystem manifest describes the exact owned test and fixture archive paths.
See the ecosystem repository's `docs/candidate-admission.md` for commands and
`working-memory/candidate-admission-2026-12-18.md` for cross-repository status.

The user confirmed that torrent must remain private and work must stop before a
complete public baseline. Only the six non-torrent repositories are eligible for
candidate preparation. TestPyPI trusted publishers still need registration.
Local archive validation is retained in the ecosystem-tests working memory;
none of these results is a complete published ecosystem pass. Nothing has been
pushed or published. Preserve all existing sibling work in the local source freeze.
