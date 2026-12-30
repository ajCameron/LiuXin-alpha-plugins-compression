# LiuXin-alpha compression plugins

External archive adapters descended from
`LiuXin_alpha_plugins.native_families.ArchiveBase`, the SDK-owned base also used
by `LiuXin_alpha.plugins.contracts.Archive` in the main application. This package
depends on the standalone SDK, not the LiuXin application.

This is an initial, experimental implementation targeting Python 3.14 and SDK
0.2.x. The SDK's archive interface and host integration are still evolving.

## Formats

| Adapter | Formats | Read | Write | Append |
| --- | --- | --- | --- | --- |
| `ZipArchive` | ZIP, CBZ | Yes | Yes | Yes |
| `TarArchive` | TAR, CBT | Yes | Yes | Yes |
| `TarArchive` | tar.gz/tgz, tar.bz2/tbz/tbz2, tar.xz/txz, tar.zst/tar.zstd/tzst | Yes | Yes | No |
| `GzipArchive` | gz, gzip | Yes | Yes | No |
| `Bzip2Archive` | bz2, bzip2 | Yes | Yes | No |
| `XzArchive` | xz | Yes | Yes | No |
| `ZstdArchive` | zst, zstd | Yes | Yes | No |
| `IsoArchive` | ISO9660, Rock Ridge, Joliet | Yes, with `[iso]` | No | No |
| `RarArchive` | RAR3/RAR5, CBR | Yes, with `[rar]` and UnRAR | No | No |
| `SevenZipArchive` | 7z, CB7 | Yes, with `[7z]` | Yes | No |

TAR is an archive container, gzip/bzip2/xz/Zstandard compress single byte streams,
and ISO is a disc filesystem image. All expose the same member-oriented API.
CAB, UDF-only images, RAR/7z self-extracting executables and standalone LZMA streams
are unsupported. RAR and 7z accept explicit split-volume inputs; 7z also writes
split output. CBT is an alias for plain TAR, including append mode.

## Install

SDK 0.2.0 is currently unreleased in the adjacent SDK checkout. Install that
checkout or its wheel first, using a Python 3.14 environment:

```sh
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install ../LiuXin-alpha-plugins
python -m pip install '.[all]'
```

The `[iso]`, `[rar]` and `[7z]` extras install individual optional backends;
`[all]` installs all three. Without extras, ZIP/TAR and the single-stream formats
use the standard library. Importing the package or listing its nine plugin classes
never imports optional decoders. Opening an unavailable format raises
`MissingDependencyError`.

RAR additionally requires a separately installed **UnRAR** executable on `PATH`,
or an explicit `unrar_path=`. No runtime download or fallback to a different decoder
occurs. The `[rar]` extra includes the cryptographic backend needed for encrypted
RAR headers. CI's pinned tool installer is separate from the installed package.

## Use

```python
from liuxin_alpha_plugins_compression import open_archive

with open_archive("books.tar.gz", mode="w") as archive:
    archive.writestr("notes/readme.txt", "A compressed book collection")
    archive.write("example.epub", arcname="books/example.epub")

with open_archive("books.tar.gz") as archive:
    print(archive.namelist())
    print(archive.getinfo("notes/readme.txt").file_size)
    archive.extractall(path="unpacked", pwd=None, members=None)
    assert archive.testarc() is None
```

`open_archive` uses an explicit `format=` first, then the longest matching suffix.
For a read with an unknown suffix it probes content, recognizing ISO before its
zero-filled system area can be mistaken for an empty TAR, and trying TAR before
the single compression streams. A `.gz` file is treated as one compressed stream; use
`format="tar.gz"` to read its contents as TAR when the filename does not say so.
Known suffixes do not fall through to another adapter on errors. For writing to
an unknown suffix, pass a format such as `format="zip"` or `format="tar.xz"`.
Opening with `mode="w"` deliberately replaces an existing archive.

Each concrete class can be constructed directly with `file_path`, keyword-only
`mode="r"`, `compression_flags=None`, `write_type=None`, `password=None`, and
`limits=None`, and `staging_directory=None`. All adapters support `with`; `close()` is idempotent and subsequent
operations fail. `shutdown()` also closes the archive for host lifecycle use.

For a single compressed stream, the member name is derived from its filename,
not embedded in the stream. Writers enforce this name and accept exactly one
`write` or `writestr` call:

```python
from liuxin_alpha_plugins_compression import GzipArchive

with GzipArchive("notes.txt.gz", mode="w") as archive:
    archive.writestr(archive.member_name, "Notes in UTF-8")

with GzipArchive("notes.txt.gz") as archive:
    assert archive.files == ("notes.txt",)
    archive.get_file("restored-notes.txt", "notes.txt")
```

Read-side stream construction scans decoded bytes within limits to determine
their size, then rewinds; it does not retain the decoded payload in memory.
Concatenated streams are one logical member. A stream filename without a recognized
suffix yields a member named `<filename>.out`. Empty stream writers produce a
valid empty compressed file.

## Member operations and options

- `files` and `folders` are properties. Empty files remain files.
- `getinfo`, `infolist` and `namelist` report metadata without extracting data.
  `ArchiveMember` implements the SDK's small member protocol. `compress_size` and
  `CRC` are zero when unavailable; inspect `compressed_size_available` and
  `checksum_available` to distinguish unknown values from actual zeroes.
- `extract(path, pwd, member)` accepts a stored name or member record.
  `extractall` should be called with keywords: the older main-repo base and ZIP
  adapter disagree about positional argument order.
- `get_file(path, member, pwd=None)` copies to an explicit new destination and
  returns `None`. It does not return a stream.
- `write` accepts one regular file or directory; directory writes are not
  recursive. `writestr` encodes text as UTF-8. Names ending in `/` create empty
  directories. Original timestamps, ownership and permissions are not preserved.
- `compression_flags` selects a ZIP method (`zipfile.ZIP_*`), a gzip/bzip2 level,
  an xz preset, a Zstandard level, or a 7z LZMA2 preset (0–9, default 6). It is rejected for read mode, plain TAR
  and ISO. ZIP defaults to deflate; other formats use their library defaults.
  Only ZIP accepts a per-member `compress_type`.
- ZIP supports reading the encryption supported by Python's `zipfile`; writing
  encryption is unsupported. RAR reads encrypted headers and data; 7z reads and
  writes both. Passwords may be strings or UTF-8 bytes; RAR/7z reject NUL and
  invalid UTF-8. RAR also rejects empty passwords, which UnRAR treats as an
  interactive request; use `None` for no password. Other formats reject passwords. No adapter prompts for a password.
- `testarc()` is available in read mode. It reads bounded member contents and
  returns the first corrupt member name or `None`; password and unsupported-codec
  errors propagate. TAR and ISO lack stored content checksums, so readable bytes
  do not establish that the contents have not changed. Bad headers and corrupt
  single streams may fail during construction, before `testarc` can run.
- ISO uses Rock Ridge names when present, then Joliet, then plain ISO9660 names.
  Plain ISO version suffixes such as `;1` remain in member names. The backend's
  [streaming file API](https://clalancette.github.io/pycdlib/api/pycdlib.html#pycdlib.pycdlib.PyCdlib.open_file_from_iso)
  lets extraction copy bounded chunks without mounting the image.

## Passwords and volumes

Supply `password=` when opening encrypted headers. For data encryption with readable
headers, `extract`, `extractall` and `get_file` also accept a `pwd=` override.
`ArchivePasswordError` identifies a required or explicitly rejected password;
a backend that cannot distinguish bad ciphertext from a bad password raises
`CorruptArchiveError`. `testarc()` uses the constructor password. In 7z writing,
`header_encryption=None` enables header encryption when a password is supplied;
use `False` to leave names visible. `True` requires a password.

Volume inputs are an **ordered complete list including the first part**:

```python
from liuxin_alpha_plugins_compression import open_archive, VolumeLimits

parts = ["books.7z.001", "books.7z.002", "books.7z.003"]
with open_archive(parts[0], volumes=parts, password="example-only",
                  volume_limits=VolumeLimits(max_parts=16, max_bytes=256 * 1024**2)) as archive:
    archive.extractall("restored")
```

The package never discovers sibling volumes. `volumes[0]` must equal `file_path`;
missing files, duplicate file identities and excessive sets fail before decoding.
RAR supports contiguous `name.part1.rar`/`part01.rar` and legacy `.rar`, `.r00`,
`.r01` naming. The supplied basenames must match the archive's naming convention.
7z concatenates exactly the supplied order through held file handles; a missing or
reordered part fails length/header/integrity validation. `.7z.001` and `.cb7.001`
select the 7z reader automatically. Supply `format="7z"` for other split suffixes.

`VolumeLimits` defaults to 128 parts and 8 GiB of physical bytes. Its byte limit
also applies to single inputs and staged encoded 7z output; decoded data remains
subject to `ArchiveLimits`. These limits do not cap decoder CPU or working memory.

Split writing stages and finalizes one complete archive, then publishes numbered
parts into a **new dedicated directory**:

```python
from liuxin_alpha_plugins_compression import SevenZipArchive

with SevenZipArchive("books.7z", mode="w", password="example-only",
                     volume_size=4 * 1024**2, output_directory="new-volume-set") as writer:
    writer.write("example.epub", arcname="books/example.epub")
parts = writer.volume_paths
```

`file_path` supplies the logical basename; no unsplit file is published in this mode.
`volume_size` and `output_directory` must be supplied together. `volume_paths` is
populated after successful close. Existing directories are refused, even if created
while encoding. Publication uses the same held-directory and exclusive-file
mechanism as extraction. It is not a transaction: failure can leave earlier complete
parts or an empty directory. Cleanup never deletes a final pathname that another
actor might have replaced. Ordinary unsplit `mode="w"` retains replacement semantics.

RAR snapshots only the supplied input set into private staging before its helper
opens filenames. `decoder_timeout=60.0` bounds each helper operation; `unrar_path=`
selects the executable. The helper and decoder descendants are terminated on timeout.
Credentials reach the helper through stdin, but UnRAR receives its password through
a command-line argument, which may be visible to local process inspection. Protect
the process identity and use host isolation for untrusted inputs.

RAR fills a bounded private cache in one helper operation; 7z likewise decodes a solid
archive once into a private cache, so repeated `testarc`, extraction and
`get_file` calls reuse verified bytes. A different password invalidates the cache;
close removes it. Temporary disk use includes encoded inputs/output, decoded caches
and extraction staging. Instances are not designed for concurrent operations.

## Extraction policy

Adapters reject traversal, absolute and Windows drive paths, reserved device
names, links, devices, sparse TAR members, duplicate destinations, and file/directory
collisions. Names retain their original spelling. NFC/casefold comparison rejects
Unicode normalization and case aliases, including aliases of parent directories.
Malformed Unicode, control characters and bidi controls are rejected; legitimate
multilingual text, ZWJ and ZWNJ remain supported. Relative TAR `./` prefixes work.

Extraction holds directory identities while traversing each component without
following symlinks or Windows reparse points. It decodes into private staging and
publishes each completed file exclusively. Concurrent destination replacement cannot
redirect the copy or make failure cleanup unlink somebody else's file. POSIX uses
directory-relative hard links; Windows uses NT directory handles that deny mutation,
an exclusive temporary child, and a same-directory rename. No archived permissions
or ownership are restored. Bulk extraction can leave earlier complete files and
empty directories after a later failure.

Protect the source file, private staging directory and process identity from the
attacker. On POSIX, containment follows held directory objects: somebody with authority
to relocate those objects can change their pathnames. This does not promise that an
externally moved tree stays under its original textual pathname. Use canonical root
paths with no symlink ancestors (on macOS, resolve the trusted temporary root first).
Windows currently requires a local drive path; unsupported namespaces fail closed.

`staging_directory` defaults to the platform temporary directory. POSIX publication
requires hard-link support and staging on the destination filesystem; otherwise it
raises `UnsupportedExtractionError` without falling back to a racy copy. For another
filesystem, supply a **private, trusted** staging directory on that filesystem:

```python
from liuxin_alpha_plugins_compression import ArchiveLimits, open_archive

with open_archive(
    "books.zip",
    limits=ArchiveLimits(max_total_size=128 * 1024**2),
    staging_directory="/trusted-volume/private-temp",
) as archive:
    archive.extractall(path="/trusted-volume/unpacked")
```

`ArchiveLimits` defaults to 10,000 entries, 1 GiB per file, 4 GiB total decoded bytes
and 64 path components. Limits cover declared sizes and actual decoded copies,
including integrity checks. Additional admission limits bound ZIP central directories
(16 MiB), TAR extension metadata (1 MiB per header, 16 MiB total, nesting 32), and
ISO directory/path-table/continuation metadata (1 MiB per read, 16 MiB per admission
pass). ISO backend construction has a separate 16 MiB read budget. These deliberately
conservative limits may reject unusually metadata-heavy, otherwise valid archives.

These checks do not provide a complete CPU or decoder-memory sandbox, nor a cumulative
quota across repeated calls. Hosts accepting untrusted uploads should decode in
resource-limited processes. The repository's hostile-test runner supplies those
limits for testing; it is not part of the installed library. Archive writes remain
nontransactional. See [the security testing guide](docs/security-testing.md) for the
threat model, test layers, reproduction commands and current validation results.

## Host integration

`get_compressor_plugins()` returns all nine concrete classes without opening
files. Each class has `read_formats`, `write_formats`, `default_write_type` and a
passive `declaration()` returning the SDK's `ArchiveDeclaration`.

There is currently **no archive entry-point loader in the main application**:
`LiuXin_alpha.plugins.archives.get_compressor_plugins()` still returns only its
built-in ZIP class. Installing this package alone therefore does not activate
these formats in the application. A host can explicitly use this package's
`get_compressor_plugins` or `open_archive`, and add the returned classes to its
archive selection path. No speculative entry-point group or import-time patching
is used. Provider/CLI entry points are separate systems, not archive registration.

The shared adapter initializes `LiuXinPluginBase` directly because SDK 0.2's
`ArchiveBase.__init__` currently rejects `write_type=None`, even for read-only
archives. It still inherits `ArchiveBase`, preserves plugin lifecycle initialization
and validates real capabilities locally; ISO never advertises write support to
work around that constructor. The main repo and SDK are not changed here.

## Development

```sh
python -m pip install -e '.[test]'
python -m pytest -q
python -m pip install build
python -m build
```

Tests use real ZIP, TAR, compressed streams, licensed RAR fixtures, and generated
ISO and 7z fixtures. They cover
round trips, append, empty files, corruption, optional-dependency isolation,
quotas, path attacks, symlinks, destination collisions and resource ownership.
The adversarial suite also includes generated malformed byte structures, bounded
expansion bombs, Unicode properties, synchronized filesystem races and native Windows
junctions. Run `python -m pytest -q -m 'not hostile'` for the fast layer.

CI installs a SHA-256-verified [SDK snapshot](.ci/sdk/README.md), tests source and
installed wheels on Linux, macOS and Windows, then runs mutation smoke tests.
Manual workflow dispatch selects 30-minute or 2-hour campaigns **per adapter and OS**.
The snapshot is a CI dependency and is excluded from plugin wheels and source archives.
See the [RAR/7z/CBT validation record](docs/archive-expansion-validation.md) for local results.

Licensed under GPL-3.0-only, consistent with the LiuXin SDK.
