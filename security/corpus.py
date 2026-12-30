"""Small hostile inputs built without executing third-party payloads."""

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile
from compression import zstd
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Case:
    name: str
    adapter: str
    data: bytes
    expected: str = "reject"
    # Bytes decoded per file; tiny quotas exercise bomb rejection cheaply.
    limit: int = 64 * 1024
    # An explicit set includes the first part. data mirrors its bytes so legacy
    # single-file replay remains supported; mutations update both together.
    parts: tuple[tuple[str, bytes], ...] = ()
    password: str | None = None


def zip_bytes(entries=(("book", b"book"),), compression=zipfile.ZIP_DEFLATED):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return output.getvalue()


def tar_bytes(entries=(("book", b"book"),), mode="w"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as archive:
        for name, data in entries:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def tar_header(name="book", size=4, kind=tarfile.REGTYPE):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.type = kind
    return entry.tobuf(format=tarfile.GNU_FORMAT)


def iso_bytes():
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.new(rock_ridge="1.09", joliet=3)
    iso.add_directory(iso_path="/BOOKS", rr_name="books", joliet_path="/books")
    iso.add_fp(
        io.BytesIO(b"book"),
        4,
        iso_path="/BOOKS/BOOK.TXT;1",
        rr_name="book.txt",
        joliet_path="/books/book.txt",
    )
    output = io.BytesIO()
    iso.write_fp(output)
    iso.close()
    return output.getvalue()


def seeds(adapter):
    if adapter in {"rar", "7z"}:
        return [case.data for case in advanced_seeds(adapter)]
    if adapter == "zip":
        return [zip_bytes(compression=method) for method in (0, 8, 12, 14, 93)]
    if adapter == "tar":
        return [
            tar_bytes(mode=mode) for mode in ("w", "w:gz", "w:bz2", "w:xz", "w:zst")
        ]
    if adapter == "iso":
        return [iso_bytes()]
    codec = {"gzip": gzip, "bzip2": bz2, "xz": lzma, "zstd": zstd}[adapter]
    return [
        codec.compress(b"book"),
        codec.compress(b""),
        codec.compress(b"one") + codec.compress(b"two"),
    ]


ADAPTERS = ("zip", "tar", "gzip", "bzip2", "xz", "zstd", "iso", "rar", "7z")


def advanced_seeds(adapter):
    if adapter == "rar":
        root = Path(__file__).resolve().parents[1] / "tests/fixtures/rar"
        for name in (
            "rar3-solid.rar",
            "rar5-solid.rar",
            "rar3-comment-hpsw.rar",
            "rar5-hpsw.rar",
            "rar5-psw.rar",
            "rar3-vols.part1.rar",
            "rar5-vols.part1.rar",
            "rar3-old.rar",
        ):
            paths = [root / name]
            if "part1" in name:
                paths = [root / name.replace("part1", f"part{i}") for i in (1, 2, 3)]
            elif name == "rar3-old.rar":
                paths += [root / "rar3-old.r00", root / "rar3-old.r01"]
            parts = tuple((p.name, p.read_bytes()) for p in paths)
            yield Case(
                name,
                adapter,
                parts[0][1],
                "accept",
                256 * 1024,
                parts,
                "password" if "psw" in name else None,
            )
    elif adapter == "7z":
        import py7zr

        for password, header in (
            (None, False),
            ("fixture-password", False),
            ("fixture-password", True),
        ):
            output = io.BytesIO()
            with py7zr.SevenZipFile(
                output, "w", password=password, header_encryption=header
            ) as archive:
                archive.writestr(b"book" * 128, "books/压缩.txt")
                archive.writestr(b"", "empty")
                archive.writestr(b"second" * 128, "second")
            data = output.getvalue()
            yield Case(
                f"7z-{password}-{header}",
                adapter,
                data,
                "accept",
                parts=(("books.7z", data),),
                password=password,
            )
            parts = tuple(
                (f"books.7z.{i // 97 + 1:03d}", data[i : i + 97])
                for i in range(0, len(data), 97)
            )
            yield Case(
                f"7z-split-{password}-{header}",
                adapter,
                parts[0][1],
                "accept",
                parts=parts,
                password=password,
            )


def seed_cases(adapter):
    if adapter in {"rar", "7z"}:
        return list(advanced_seeds(adapter))
    return [
        Case(f"{adapter}-seed-{i}", adapter, data, "accept")
        for i, data in enumerate(seeds(adapter))
    ]


def cases():
    result = []
    for adapter in ADAPTERS:
        if adapter in {"rar", "7z"}:
            result.extend(advanced_seeds(adapter))
            continue
        controls = seeds(adapter)
        for number, control in enumerate(controls):
            result.append(Case(f"{adapter}-valid-{number}", adapter, control, "accept"))
        # Every truncation point on these short streams; structural boundaries on containers.
        control = controls[0]
        offsets = (
            range(len(control))
            if len(control) < 50
            else (0, 1, 10, 29, 31, len(control) // 2, len(control) - 1)
        )
        for offset in offsets:
            result.append(
                Case(
                    f"{adapter}-truncated-{offset}",
                    adapter,
                    control[:offset],
                    "bounded",
                )
            )
    bomb = b"0" * (8 * 1024 * 1024)
    for adapter, codec in (
        ("gzip", gzip),
        ("bzip2", bz2),
        ("xz", lzma),
        ("zstd", zstd),
    ):
        result.append(Case(f"{adapter}-expansion", adapter, codec.compress(bomb)))
        blob = bytearray(codec.compress(b"book" * 1000))
        blob[-2] ^= 0xFF
        result.append(Case(f"{adapter}-bad-trailer", adapter, bytes(blob), "bounded"))
    for method in (0, 8, 12, 14, 93):
        result.append(
            Case(f"zip-bomb-{method}", "zip", zip_bytes((("bomb", bomb),), method))
        )
    for mode in ("w", "w:gz", "w:bz2", "w:xz", "w:zst"):
        # Avoid storing large raw TAR fixtures in the ordinary corpus.
        if mode != "w":
            result.append(
                Case(f"tar-bomb-{mode[2:]}", "tar", tar_bytes((("bomb", bomb),), mode))
            )
    plain = zip_bytes()
    central = plain.index(b"PK\x01\x02")
    for name, offset, value in (
        ("huge-size", central + 24, 0xFFFFFFFE),
        ("bad-offset", central + 42, 0x7FFFFFFF),
        ("central-size", len(plain) - 10, 0x7FFFFFFF),
    ):
        data = bytearray(plain)
        struct.pack_into("<I", data, offset, value)
        result.append(Case(f"zip-{name}", "zip", bytes(data)))
    for name, data in (
        ("header-mismatch", plain.replace(b"book", b"evil", 1)),
        ("raw-nul", plain.replace(b"book", b"b\x00ok")),
        ("encrypted-flag", _zip_flag(plain, central, 1)),
        ("unsupported-method", _zip_method(plain, central, 99)),
    ):
        result.append(Case(f"zip-{name}", "zip", data))
    two = bytearray(zip_bytes((("one", b"one"), ("two", b"two"))))
    c1 = two.index(b"PK\x01\x02")
    c2 = two.index(b"PK\x01\x02", c1 + 4)
    struct.pack_into("<I", two, c2 + 42, 0)
    result.append(Case("zip-overlap", "zip", bytes(two)))
    result.extend(
        [
            Case("tar-huge-size", "tar", tar_header(size=2**50) + b"\0" * 1024),
            Case("tar-huge-pax", "tar", tar_header(size=2**40, kind=tarfile.XHDTYPE)),
            Case("tar-negative-size", "tar", tar_header(size=-1) + b"\0" * 1024),
            Case("tar-bad-checksum", "tar", b"!" + tar_bytes()[1:]),
            Case(
                "tar-legacy-lzma-dictionary",
                "tar",
                b"\x5d" + struct.pack("<I", 1024**3) + b"\xff" * 8 + b"\0" * 32,
            ),
            Case(
                "tar-xz-legacy-lzma-tail",
                "tar",
                lzma.compress(b"")
                + b"\x5d"
                + struct.pack("<I", 1024**3)
                + b"\xff" * 8
                + b"\0" * 32,
            ),
            Case(
                "tar-nested-longnames",
                "tar",
                (tar_header(size=1, kind=tarfile.GNUTYPE_LONGNAME) + b"x" + b"\0" * 511)
                * 1100
                + tar_bytes(),
            ),
            Case(
                "tar-pax-traversal", "tar", tar_bytes((("../" + "x" * 120, b"book"),))
            ),
        ]
    )
    iso = iso_bytes()
    for name, offset, replacement in (
        ("bad-volume", 16 * 2048 + 1, b"XXXXX"),
        ("root-extent", 16 * 2048 + 156 + 2, struct.pack("<I", 0x7FFFFFFF)),
        ("root-size", 16 * 2048 + 156 + 10, struct.pack("<I", 0x7FFFFFFF)),
    ):
        data = bytearray(iso)
        data[offset : offset + len(replacement)] = replacement
        result.append(Case(f"iso-{name}", "iso", bytes(data), "bounded"))
    result.extend(iso_hostile_cases())
    result.append(
        Case(
            "zip-member-count",
            "zip",
            zip_bytes(tuple((f"file-{i}", b"") for i in range(257))),
        )
    )
    result.append(
        Case(
            "zip-nested-is-inert",
            "zip",
            zip_bytes((("nested.zip", zip_bytes()),)),
            "accept",
        )
    )
    result.append(Case("zip-depth", "zip", zip_bytes((("x/" * 33 + "book", b"book"),))))
    for kind in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE):
        result.append(
            Case(
                f"tar-huge-extension-{kind!r}", "tar", tar_header(size=2**40, kind=kind)
            )
        )
    result.append(
        Case(
            "tar-old-sparse",
            "tar",
            tar_header(kind=tarfile.GNUTYPE_SPARSE) + b"\0" * 1024,
        )
    )
    for sparse in (
        {"GNU.sparse.map": "0,99999999999"},
        {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"},
    ):
        output = io.BytesIO()
        with tarfile.open(
            fileobj=output, mode="w", format=tarfile.PAX_FORMAT
        ) as archive:
            entry = tarfile.TarInfo("sparse")
            entry.pax_headers = sparse
            archive.addfile(entry)
        result.append(
            Case(f"tar-sparse-{next(iter(sparse))}", "tar", output.getvalue())
        )
    return result


def iso_hostile_cases():
    """Mutate valid byte structures so backend normalization cannot hide attacks."""
    source = iso_bytes()

    def both(data, offset, value):
        struct.pack_into("<I", data, offset, value)
        struct.pack_into(">I", data, offset + 4, value)

    primary = 16 * 2048
    root = struct.unpack_from("<I", source, primary + 158)[0]
    start = root * 2048
    child = start + source[start]
    child += source[child]  # skip dot and dotdot
    data = bytearray(source)
    both(data, child + 2, root)
    yield Case("iso-directory-cycle", "iso", bytes(data))
    data = bytearray(source)
    both(data, primary + 132, 2**30)
    yield Case("iso-path-table-size", "iso", bytes(data))
    continuation = source.index(b"CE\x1c\x01")
    data = bytearray(source)
    both(data, continuation + 4, continuation // 2048)
    both(data, continuation + 12, continuation % 2048)
    both(data, continuation + 20, 28)
    yield Case("iso-continuation-cycle", "iso", bytes(data))
    data = bytearray(source)
    both(data, continuation + 20, 2**30)
    yield Case("iso-continuation-size", "iso", bytes(data))
    supplementary = next(
        i * 2048
        for i in range(16, 32)
        if source[i * 2048 : i * 2048 + 6] == b"\x02CD001"
    )
    joliet_root = struct.unpack_from("<I", source, supplementary + 158)[0] * 2048
    child = joliet_root + source[joliet_root]
    child += source[child]
    data = bytearray(source)
    data[child + 33 : child + 35] = b"\xd8\x00"
    yield Case("iso-joliet-surrogate", "iso", bytes(data))


def _zip_flag(data, central, flag):
    value = bytearray(data)
    struct.pack_into("<H", value, 6, flag)
    struct.pack_into("<H", value, central + 8, flag)
    return bytes(value)


def _zip_method(data, central, method):
    value = bytearray(data)
    struct.pack_into("<H", value, 8, method)
    struct.pack_into("<H", value, central + 10, method)
    return bytes(value)
