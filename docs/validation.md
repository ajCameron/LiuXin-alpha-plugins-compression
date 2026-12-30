New RAR/7z/CBT validation is recorded in [archive-expansion-validation.md](archive-expansion-validation.md).

# Validation record

Validated locally on 16 December 2026 with Python 3.14, SDK snapshot 0.2.0 and
pycdlib 1.23.0. Native Windows uses Windows 11 (10.0.26300); Linux uses WSL2.
macOS and the manual per-adapter soak/long CI matrix have not been executed in this
workspace. Local mixed-format campaigns have completed on Linux and Windows.

## Longer fuzz follow-up

Each timed campaign shared its budget across all seven adapters, alternating explicit
construction and content detection. These are separate from the per-adapter CI matrix.

| Build / duration per OS | Linux | Native Windows |
| --- | --- | --- |
| Original wheel, 30 minutes | 4,169 cases; 5 memory findings | 2,948 cases; 3 memory findings |
| First fix, 15 minutes | 1,015 cases; 1 timeout | 1,432 cases; zero findings |
| Final fix, saved failures and repeated timeout input | 34 checks; zero findings | 34 checks; zero findings |
| Final installed wheel, saved-seed mutations | 500 cases; zero findings | 500 cases; zero findings |
| Final installed wheel, full pytest suite | **396 passed, 5 skipped** | **393 passed, 8 skipped** |

The final suite includes 175 isolated corpus cases; Linux source tests also passed
396 with 5 skips. Lint, formatting, dependency checks, SDK digest, package boundaries
and wheel/source module identity passed. Exact results and the final wheel digest are
in the [follow-up test record](validation/followup-tests.json).
The final 500-case runs used identical inputs, kept unchanged code throughout, and
matched the final source module hashes on both platforms. Across all build stages,
the campaigns executed 10,564 mutations; this total includes earlier findings and
repeated inputs, not 10,564 unique clean cases against the final wheel.

The eight original findings exposed two routes into unintended legacy LZMA decoding
while probing for TAR: arbitrary non-TAR bytes, and trailing bytes after an XZ stream.
TAR now admits recognized compression headers before choosing a decoder and requires
XZ for every concatenated XZ stream. Small generated regressions exercise both routes
under the unchanged subprocess limits. Compatibility tests cover split concatenated
XZ streams, Zstandard skippable prefixes and plain TAR filenames resembling magic bytes.

Content detection also checks ISO signatures before TAR's ambiguous empty zero blocks,
so a normal ISO without a recognized suffix no longer appears to be an empty TAR.

The first-fix Linux timeout coincided with stalls in valid ZIP controls and resource
probe tests. The identical input was rejected on Windows and passed all 20 repeated
checks on each OS. Environment interference is suspected, not proven; the timeout
remains a recorded finding. The initial full-suite attempts also retain their timeout
failures in local logs. A later Linux full-suite rerun passed without changing limits.

Mutation runs now save exact seed files and verify their manifest for replay. Container
timestamps meant that an RNG seed alone did not reproduce all original campaign bytes.
The original failing inputs and frozen implementation/harness are retained. Both
first-fix campaigns used identical saved seeds; their first 1,015 input hashes and
adapter/detection choices match. Starting and ending code hashes matched in both runs.

The [long-fuzz record](validation/long-fuzz.json) preserves counts, versions, hashes,
failures and final replay results. It distinguishes the original wheel, the first fix
and the completed fix; the 30-minute result is not claimed for the final build.

## Initial validation, before the longer campaigns

| Completed check | Linux | Native Windows |
| --- | --- | --- |
| Initial installed wheel, full pytest suite | **387 passed, 5 skipped** | **384 passed, 8 skipped** |
| Initial hostile corpus | 173 cases, zero findings | All 173 included in the passing full suite |
| Seeded mutation campaign | 500 cases, zero findings | 500 cases, zero findings |
| Final-wheel mutation smoke | — | 100 cases, zero findings |
| Lint, formatting, SDK digest, wheel/source module identity | Passed | Same pure-Python wheel |

Skips cover platform-specific tests and Windows symlink tests that require additional
privileges. Native junction and handle-sharing tests passed. The independent timeout,
CPU and memory probes passed, including a separate check of gradual memory growth for
the macOS watchdog. Each Hypothesis property uses 200 examples.

The initial [test record](validation/tests.json), [Linux corpus report](validation/corpus-linux.json),
[Linux mutation report](validation/mutations-linux.json), and
[Windows mutation report](validation/mutations-windows.json) contain exact results,
versions and code hashes. The 500-case Windows campaign used the preceding wheel;
the initial full suite additionally verifies the handle-conversion failure cleanup.
A fresh [100-case Windows smoke run](validation/final-smoke-windows.json) passed
against the initial wheel, with every module hash matching its source.
Complete local logs live in the ignored `security-results/` directory. CI uploads
equivalent reports for each operating system.

## Findings addressed

- Portable Unicode identity now includes NFC/casefold aliases of parent directories;
  original spellings remain intact. Raw ZIP NUL truncation and Windows separator
  normalization are detected before the backend's cleaned name can hide them.
- Extraction uses anchored directory objects, private decode staging and exclusive
  publication. A failed decode never removes a destination replacement. Tests cover
  real parent swaps, existing hard links, flush/disk-full failures and publication
  failures. Native Windows tests cover junctions, rename/mutation denial and cleanup
  through file handles.
- Recursive GNU TAR extensions previously reached `RecursionError`. Admission now
  bounds nesting, extension sizes and header count, including Solaris extensions;
  old and PAX sparse formats are rejected before their maps are parsed.
- ZIP central-directory allocation and ISO directory/path-table/continuation parsing
  have admission budgets. ISO tests include cycles, oversized extents and malformed
  Joliet UTF-16; backend ancillary metadata reads are also bounded during construction.
- Reader validation and decoding share the same source handle. Constructor failure
  tests retain references to those handles and verify immediate closure.
- Native testing exposed a Windows cross-directory rename sharing conflict. The
  backend retains the protective directory handle, copies validated bytes to an
  exclusive temporary child, then renames within the same parent. Fault injection
  verifies cleanup even when native-handle conversion fails.
- The Windows resource harness accommodates Python's venv redirector while retaining
  process-tree CPU/memory/lifetime limits. Hang, memory and CPU probes must be reported
  as findings rather than clean malformed-input rejections.

## Limits of these results

The finite corpus and seeded mutations establish regression coverage, not a proof
that arbitrary archives are safe. Native codecs remain dependent on their upstream
implementations and hosts still need process isolation. macOS behavior awaits the
configured CI run. The manual 30-minute and 2-hour-per-adapter-per-OS matrices
are configured, not completed; the local mixed-format runs above have completed.
See [security-testing.md](security-testing.md) for
commands, resource semantics, threat boundaries and artifact reproduction.
