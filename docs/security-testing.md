# Adversarial archive testing

## Scope and containment

Treat archive bytes, member metadata and destination namespace changes as hostile.
The implementation rejects links, special files, traversal, ambiguous portable names,
oversized members and unsupported filesystem primitives. It retains source handles
across validation/decoding and directory handles across extraction operations.
The source inode itself must not be modified concurrently. Private staging and the
process identity must remain outside the attacker's control. Privileged mount
changes, malicious filesystems and an attacker with control of the process are outside
this boundary. Ordinary destination namespace interference can cause a safe failure.

POSIX publication creates an exclusive hard link from a private completed file to a
held directory. If a directory is concurrently renamed, output stays in that directory
object, even if its pathname changes. Windows opens each component with
`NtCreateFile(FILE_OPEN_REPARSE_POINT)`, rejects reparse attributes and denies write
and delete sharing. Cross-directory rename conflicts with that protection, so Windows
copies validated staged bytes to an exclusive temporary child and renames it within
its existing parent. Failure deletes that temporary child by handle. Partial temporary
children cannot be read or replaced while held. The final name appears only after the
copy completes. An abrupt process termination can leave temporary children on Windows;
ordinary exceptions clean them up. No failure handler unlinks a final pathname.

Neither backend claims crash durability or all-or-nothing bulk extraction. A process
crash can leave private staging, complete outputs and empty directories. Windows
currently supports local drives only. POSIX needs hard links on the destination
filesystem and staging on the same filesystem. Network/FUSE filesystems are not
validated by the native CI matrix. Windows copies staged data once more during
publication; account for that I/O and temporary space when sizing worker quotas.

## Four layers

| Layer | Command / trigger | What runs |
| --- | --- | --- |
| Fast regression + properties | `python -m pytest -q -m 'not hostile'` | API controls, Unicode, limits, cleanup faults, synchronized races; 200 examples per Hypothesis property |
| Isolated hostile corpus + smoke | `python -m pytest -q` and normal CI | Hand-built byte mutations, compression bombs and parser attacks, then 100 reproducible random mutations in CI |
| Soak | Manual workflow dispatch: `soak` | 30 minutes per adapter on each of Linux, macOS and Windows |
| Long campaign | Manual workflow dispatch: `long` | 2 hours per adapter per OS, 27 jobs / 54 worker-hours, with bounded minimization |

The campaign is byte mutation seeded by valid controls, not coverage-guided native
fuzzing. It alternates explicit adapter construction and content auto-detection.
It does not recursively unpack nested archives; a nested ZIP is an inert file.
Hypothesis cases check portable paths, raw ZIP filenames and Unicode/payload round
trips. Minimized Hypothesis examples persist in `.hypothesis/` locally.

The regression corpus includes ZIP methods stored/deflate/bzip2/LZMA/Zstandard,
all supported compressed TAR variants, empty and concatenated streams, truncations,
8 MiB expansion payloads against 64 KiB quotas, bad ZIP sizes/offsets/flags/methods,
local/central mismatches, overlapping entries, embedded NULs, excess member count,
deep paths, huge and recursive TAR extensions, sparse formats, checksum damage,
legacy LZMA headers requesting excessive decoder memory during TAR detection,
PAX traversal, ISO extent/path-table corruption, directory and Rock Ridge continuation
cycles, and malformed Joliet UTF-16. Portable-name tests cover normalization and
case aliases, controls, bidi characters, reserved Windows devices and valid scripts.

## Worker resource limits

Each hostile case gets a new subprocess and temporary directory. Decoder imports,
probing, construction, metadata, integrity checks, extraction and `get_file` occur
inside that subprocess. The worker waits for a parent-controlled gate before
importing decoders. On Windows the parent creates the process suspended, assigns a
Job Object, and resumes it before releasing the gate. This also contains children
started by venv redirectors. Workers compare an outside sentinel and the source hash,
inventory outputs, reject extracted links and enforce decoded size.

| Resource | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Wall clock | 10-second parent deadline | Same | Same |
| CPU | 5-second `RLIMIT_CPU` | Same | 5-second process and job CPU limits |
| Memory | 512 MiB address-space hard limit per process | 512 MiB process-group RSS watchdog, sampled every 100 ms | 512 MiB process and job commit limits |
| Output | 64 MiB per-file hard limit plus total-size watchdog | Same | 64 MiB total-size watchdog |
| Process cleanup | Kill worker process group | Same | Kill-on-close Job Object; up to 8 processes to allow worker/helper venv launchers and UnRAR |

Linux rlimits are inherited by decoder helpers and apply per process; Windows
job limits aggregate descendants. The macOS RSS watchdog sums the worker process
group, including RAR helpers and UnRAR.

Total disk and macOS RSS watchdogs are sampled bounds and may overshoot briefly.
The Linux/macOS harness does not prevent a compromised native decoder from escaping
its process group or issuing arbitrary system calls. This is a bounded regression
harness, not a container or a security boundary for remote code execution.
A timeout, memory/CPU/output termination, unexpected exception, escaped output or
sentinel mutation is a **finding**, never a successful malformed-input rejection.
Deliberately failing probe workers test that distinction. The synthetic CPU-only
probe allows 20 wall seconds to observe its unchanged 5 CPU-second limit under
host contention; mutation workers retain the 10-second wall deadline. Results record the last
phase so constructor hangs can be separated from extraction failures.

## Local reproduction and artifacts

Install Python 3.14 and test dependencies. The unreleased SDK snapshot is checked
against `.ci/sdk/provenance.json` before installation:

```sh
python .ci/install_sdk.py
python -m pip install '.[test]'
# Install UnRAR separately and set LIUXIN_UNRAR to its absolute executable path.
python -m pytest -q
python -m security.fuzz --corpus --output security-results/corpus
python -m security.fuzz --iterations 200 --seed 20261216 --output security-results/smoke
python -m security.fuzz --adapter zip --seconds 1800 --minimize --output security-results/zip-soak
python -m security.fuzz --adapter iso --seconds 7200 --minimize --output security-results/iso-long
```

`results.jsonl` records each case's adapter, SHA-256, outcome, phase, exit status,
elapsed time, extracted byte count and manifest. `run.json` records the requested
campaign and starting code hashes before workers run. `summary.json` records the RNG
seed, Python/platform/dependency versions, limits and starting/ending hashes of the
imported implementation and harness. Check `code_unchanged` before treating the run
as evidence for one build. Every finding retains its input, result and reproduction command in
`findings/<sha256>/`. With `--minimize`, up to 24 delta-reduction attempts per failure
signature retain a smaller reproducer preserving outcome, exception and phase.
Use `--adapter FORMAT --replay PATH --output DIR` and add `--auto` if the recorded
failure used auto-detection. CI uploads result directories even when jobs fail.
Use a new output directory for each run; existing campaign results are rejected.

Mutation runs save their exact starting files under `seeds/`, with a size and SHA-256
manifest. ZIP, gzip-compressed TAR and ISO fixtures contain timestamps, so an RNG seed
alone does not reproduce their bytes. Replay a mutation sequence using the saved seed
directory, the same RNG seed, adapter selection and harness version:

```sh
python -m security.fuzz --iterations 200 --seed 20261216 \
  --seed-corpus security-results/smoke/seeds --output security-results/smoke-repeat
```

For a timed run, use its recorded case count with `--iterations` to replay the same
number of inputs; elapsed time and throughput differ between machines. The seed
manifest is verified before any worker starts. A finding's saved `input.bin` remains
the simplest way to reproduce that individual failure.

The SDK wheel is CI-only, with its license and exact digest documented alongside it.
Its source includes uncommitted SDK extraction work, so the recorded base commit alone
does not reproduce it. Neither SDK nor tests/harness are included in the plugin wheel;
the source distribution includes tests and harness but excludes the CI snapshot.

## Parser compatibility and native references

TAR selects a decoder only after recognizing a supported compression header; valid
plain TAR headers take precedence. It does not try legacy LZMA decoding on arbitrary
bytes. TAR's XZ reader also requires XZ for subsequent concatenated streams, preventing
trailing bytes from selecting legacy LZMA. ISO signatures take priority over TAR's
ambiguous empty zero blocks during content detection. Explicit formats and recognized
filename suffixes still take precedence over content detection.

The TAR guard overrides Python 3.14 `TarInfo` processing hooks to bound extensions
before parsing and reject sparse maps before allocation. ZIP admission uses
`zipfile._EndRecData` to cap directory allocation. These are private CPython interfaces;
keep the malformed corpus and source/installed-wheel checks mandatory when upgrading
Python. The ISO guard admits bounded structures before pycdlib, then bounds ancillary
backend metadata reads during construction. It does not implement a second extractor.

The Windows backend follows Microsoft's
[NtCreateFile contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatefile),
[rename structure and sharing rules](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information),
and [NtSetInformationFile contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationfile).
Its tests must run on actual Windows, rather than inferring behavior from POSIX mocks.

See [the validation report](validation.md) for what has actually been run. Configured
campaigns are not evidence that those campaigns have completed.

## RAR/7z additions

The corpus also covers RAR3/RAR5 solid archives, encrypted headers/data, legacy and
modern multipart sets, and plain/encrypted single and split 7z archives. Read-side
regressions check Unicode and case collisions, rejected links/redirections, missing
and duplicate parts, passwords, source replacement, output quotas, private cache
cleanup, decoder deadlines and partial split-output publication. RAR fixtures come
from rarfile 4.5; their license and per-file hashes are in `tests/fixtures/rar/`.

Version 2 seed manifests retain every volume, its basename/hash, per-case limits and
fixture passwords. Version 1 single-file seed manifests remain readable. Random
mutations choose a part, mutate its bytes, and preserve the remainder of that set.
Findings retain `case.json` plus all parts; replay the finding directory to reproduce
the full set. Minimized findings also retain a complete `minimized/` bundle and
a corresponding replay command. `input.bin` remains for old single-file workflows. Only public test
passwords belong in this harness: saved case records contain them as plain text.

Reports include rarfile/py7zr/cryptography versions and discovered decoder executable
SHA-256 values. `LIUXIN_UNRAR` selects the test executable; production callers use
`unrar_path`. CI downloads checksum-pinned UnRAR through `.ci/install_decoders.py`
and builds it on Linux/macOS or extracts the Windows distribution using 7-Zip.
This does not add downloading to the package. The native macOS job is configured;
local Linux/Windows results do not establish that it has run.
