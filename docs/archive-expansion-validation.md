# RAR, 7z and CBT validation

This change adds RAR3/RAR5/CBR reading, 7z/CB7 reading and writing, encrypted
headers/data, explicit multipart inputs, split 7z output, and the plain-TAR CBT
alias. The main repository and SDK are unchanged.

## Test environment

The local environments use Linux under WSL2 and native Windows Python 3.14.
Optional backends are rarfile 4.5, py7zr 1.1.4, pycdlib 1.23.0 and cryptography
51.0.1. The Linux UnRAR executable was built from the official 7.3.3 source;
the official Windows distribution identifies itself as UnRAR 7.30 x64.
Downloads and executable hashes are retained in the local test artifacts.

The RAR fixtures are licensed upstream fixtures, with hashes and provenance in
`tests/fixtures/rar/provenance.json`. 7z controls are generated locally. An external
7-Zip 26.06 integrity check also accepted the adapter's encrypted split output.

## Findings addressed during implementation

- Wrong 7z header passwords exposed an unexpected backend `TypeError` and a
  second-close cleanup error. The narrow malformed-header error is translated;
  failed password attempts leave the reader able to retry correctly.
- Invalid UTF-8 in a CRC-correct RAR5 filename now reaches the corruption
  handler before the broader `ValueError` branch; a raw-header regression covers it.
- A truncated RAR5 encryption IV escaped through cryptography's `ValueError`.
  That specific failure now reports archive corruption; a retained fixture covers it.
- Windows `TemporaryFile` uses a wrapper rejected by py7zr's input type check.
  The adapter now passes its buffered file object.
- Legacy RAR3 filenames without Unicode metadata are matched differently by
  Windows UnRAR. Selector conversion now follows UnRAR's OEM-to-ANSI conversion,
  checks ambiguous selectors, and preserves the public decoded names.
- Repeated encrypted RAR header parsing made integrity checking followed by
  extraction unnecessarily expensive. A bounded cache is filled in one helper
  operation and reused until the password changes or the archive closes.
- A Windows venv-launcher race could put the actual worker outside its resource
  job. Workers and RAR helpers now start suspended, join their job before any
  instructions execute, and then resume. The CPU probe now reaches the job limit
  before its wall deadline; process-tree cleanup tests cover the helper too.
- Empty RAR passwords are rejected before invoking UnRAR, avoiding its bare `-p`
  interactive-prompt behavior.
- Both readers reject directories that declare payload data. Split-output tests
  cover competing directory creation and replacement of an already-published part.

Exploratory runs used changing code and concurrent regression jobs. Their logs are
retained, including timing terminations and a transient empty helper protocol record
while its source was rewritten. Those runs are not final validation evidence.
The empty-record input subsequently rejected normally with a stable build. Older
Windows runs predate the suspended-launch correction and do not establish that
every descendant inherited the configured resource limits.

## Validation record

The complete regression runs on 2026-12-16 produced:

| Environment | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: |
| Linux, source | 487 | 5 | 0 |
| Linux, installed wheel | 487 | 5 | 0 |
| Windows, source | 481 | 10 | 0 |
| Windows, installed wheel | 481 | 10 | 0 |

The Windows full runs preceded the final invalid-UTF-8 RAR5 regression. All eight
replay/header tests then passed against both Windows source and the rebuilt installed
wheel. The final package's Python modules were compared byte-for-byte with both
installed copies. The subsequent macOS process-group RSS accounting change passed
all four Linux harness tests; its macOS behavior still requires native execution.
These targeted checks supplement the full runs rather than increasing their counts.

The bounded native Windows RAR/7z positive corpus passed all 14 cases after the
suspended-launch correction. The feature/resource subset passed 63 tests with two
platform skips. Lint, formatting, dependency checks, wheel/sdist construction and
artifact-boundary checks also passed. The distributions exclude the SDK snapshot,
and the source distribution retains the RAR fixtures with their upstream license.

Mutation and soak results will be added after the active campaigns complete. Raw
local artifacts are under `security-results/new-adapters/`; generated artifacts are
ignored by Git. The platform CI matrix includes macOS, but no macOS execution was
available in this workspace, so macOS validation remains pending.
