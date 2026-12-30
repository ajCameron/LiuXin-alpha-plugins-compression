"""Private RAR helper. Credentials arrive over stdin, never a saved request file."""

import copy
import json
import os
import stat
import sys

from liuxin_alpha_plugins_compression._paths import member_parts
from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    UnsafeArchiveError,
)


def decoder_name(record):
    import rarfile

    if (
        os.name == "nt"
        and isinstance(record, rarfile.Rar3Info)
        and not record.flags & rarfile.RAR_FILE_UNICODE
    ):
        # UnRAR's ArcCharToWide(ACTW_OEM) goes through the ANSI code page,
        # including Windows best-fit mappings; direct OEM decoding differs.
        import ctypes
        from ctypes import wintypes

        raw = record.orig_filename
        output = ctypes.create_string_buffer(len(raw) + 1)
        convert = ctypes.WinDLL("user32", use_last_error=True).OemToCharBuffA
        convert.argtypes = [ctypes.c_char_p, ctypes.c_void_p, wintypes.DWORD]
        convert.restype = wintypes.BOOL
        if not convert(raw, output, len(raw)):
            raise ctypes.WinError(ctypes.get_last_error())
        return output.value.decode("mbcs").replace("\\", "/")
    return record.filename


def execute(spec):
    import rarfile

    rarfile.UNRAR_TOOL = spec["unrar"]
    rarfile.UNRAR_CONFIG = {
        **rarfile.UNRAR_CONFIG,
        "open_cmd": ("UNRAR_TOOL", "p", "-inul", "-cfg-", "-@-", "-idq"),
    }
    rarfile.USE_EXTRACT_HACK = False  # Decode only our private complete input set.
    rarfile.tool_setup(
        unrar=True,
        unar=False,
        bsdtar=False,
        sevenzip=False,
        sevenzip2=False,
        force=True,
    )
    count = name_bytes = 0

    def admit(record):
        nonlocal count, name_bytes
        if record.type != rarfile.RAR_BLOCK_FILE:
            return
        count += 1
        name_bytes += len(record.filename.encode("utf-8"))
        if count > spec["max_members"] * spec["parts"] + 64 or name_bytes > 1024**2:
            raise ArchiveLimitError("RAR metadata exceeds admission limit")
        member_parts(record.filename, directory=record.is_dir())
        if record.file_size < 0 or record.file_size > spec["max_member_size"]:
            raise ArchiveLimitError("RAR member exceeds configured size")
        if record.is_dir() and record.file_size:
            raise UnsafeArchiveError("RAR directories cannot contain payload data")
        if (
            record.is_symlink()
            or record.file_redir is not None
            or not (record.is_file() or record.is_dir())
        ):
            raise UnsafeArchiveError("RAR links and redirections are unsupported")
        if record.host_os == rarfile.RAR_OS_UNIX and stat.S_IFMT(record.mode) not in (
            0,
            stat.S_IFDIR,
            stat.S_IFREG,
        ):
            raise UnsafeArchiveError("RAR special files are unsupported")
        raw = record.orig_filename
        if raw is not None and (
            b"\0" in raw
            or (
                isinstance(record, rarfile.Rar5Info)
                and raw.decode("utf-8", "strict").rstrip("/")
                != record.filename.rstrip("/")
            )
        ):
            raise UnsafeArchiveError("RAR filename was normalized or truncated")

    with rarfile.RarFile(
        spec["source"], errors="strict", crc_check=True, info_callback=admit
    ) as archive:
        if spec["password"] is not None:
            archive.setpassword(spec["password"])
        if archive._file_parser.has_header_encryption() and spec["password"] is None:
            return {"error": "password", "message": "RAR headers require a password"}
        used = [os.path.abspath(p) for p in archive.volumelist()]
        if used != spec["volumes"]:
            return {
                "error": "volume",
                "message": "RAR volume set is incomplete or contains unused parts",
            }
        entries = archive.infolist()
        selectors = {}
        for record in entries:
            selector = decoder_name(record)
            member_parts(selector, directory=record.is_dir())
            key = selector.casefold().rstrip("/")
            if key in selectors:
                raise UnsafeArchiveError("Ambiguous RAR decoder filename")
            selectors[key] = record.filename
        if (
            len(entries) > spec["max_members"]
            or sum(r.file_size for r in entries) > spec["max_total_size"]
        ):
            raise ArchiveLimitError("RAR archive exceeds member or total size limit")
        if spec["operation"] == "metadata":
            return {
                "members": [
                    {
                        "filename": r.filename,
                        "file_size": 0 if r.is_dir() else r.file_size,
                        "compress_size": r.compress_size,
                        "CRC": r.CRC or 0,
                        "directory": r.is_dir(),
                        "checksum_available": r.CRC is not None,
                        "compressed_size_available": True,
                    }
                    for r in entries
                ]
            }

        def decode(entry, destination):
            entry = copy.copy(entry)
            entry.filename = decoder_name(entry)
            if entry.needs_password() and spec["password"] is None:
                raise rarfile.PasswordRequired("RAR member requires a password")
            count = 0
            with (
                archive._file_parser.open(entry, spec["password"]) as source,
                open(destination, "xb") as target,
            ):
                while chunk := source.read(
                    min(128 * 1024, entry.file_size - count + 1)
                ):
                    count += len(chunk)
                    if count > entry.file_size:
                        raise ArchiveLimitError(
                            "RAR decoded member exceeds declared size"
                        )
                    target.write(chunk)
            if count != entry.file_size:
                raise rarfile.BadRarFile("Truncated RAR member")
            return count

        if spec["operation"] == "decode_all":
            for index, entry in enumerate(entries):
                if not entry.is_dir():
                    decode(entry, os.path.join(spec["destination"], str(index)))
            return {"members": [entry.filename for entry in entries]}
        return {"bytes": decode(archive.getinfo(spec["member"]), spec["destination"])}


def main():
    spec = json.load(sys.stdin)
    try:
        import rarfile

        try:
            result = execute(spec)
        except rarfile.PasswordRequired, rarfile.RarWrongPassword:
            result = {
                "error": "password",
                "message": "RAR password required or rejected",
            }
        except rarfile.NeedFirstVolume, FileNotFoundError:
            result = {
                "error": "volume",
                "message": "Missing RAR volume or incorrect first volume",
            }
        except rarfile.RarCannotExec:
            result = {
                "error": "dependency",
                "message": "Cannot execute the selected UnRAR decoder",
            }
        except rarfile.RarMemoryError, MemoryError:
            result = {"error": "memory"}
        except ArchiveLimitError:
            result = {
                "error": "limit",
                "message": "RAR archive exceeds configured limits",
            }
        except UnsafeArchiveError:
            result = {"error": "unsafe", "message": "Unsafe RAR member metadata"}
        except (
            rarfile.BadRarFile,
            rarfile.NotRarFile,
            rarfile.RarCRCError,
            rarfile.RarFatalError,
            EOFError,
            UnicodeError,
        ):
            result = {
                "error": "corrupt",
                "message": "Corrupt RAR data or incorrect password",
            }
        except ValueError as exc:
            # cryptography validates a truncated RAR5 header IV using ValueError.
            if not str(exc).startswith("Invalid IV size ("):
                raise
            result = {"error": "corrupt", "message": "Truncated RAR encryption header"}
    except ModuleNotFoundError:
        result = {
            "error": "dependency",
            "message": "RAR support requires liuxin-alpha-plugins-compression[rar]",
        }
    # Unexpected exceptions intentionally fail the process; do not turn parser
    # bugs or resource terminations into successful malformed-input rejection.
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
