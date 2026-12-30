"""Portable member names and collision identities; never silently rename entries."""

import unicodedata

from liuxin_alpha_plugins_compression.models import UnsafeArchiveError

_RESERVED = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in "123456789¹²³"
}
_BIDI = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def collision_key(parts):
    return tuple(
        unicodedata.normalize("NFC", unicodedata.normalize("NFC", p).casefold())
        for p in parts
    )


def member_parts(name: str, *, directory: bool = False) -> tuple[str, ...]:
    """Validate relative Unicode paths, allowing the traditional TAR ``./`` prefix."""
    if not isinstance(name, str) or not name or name.startswith("/"):
        raise UnsafeArchiveError(f"Not a relative member path: {name!r}")
    if any(
        unicodedata.category(c) in {"Cc", "Cs"} or c in _BIDI or c in '\\:*?"<>|'
        for c in name
    ):
        raise UnsafeArchiveError(f"Unsafe member path: {name!r}")
    if len(name.encode("utf-8")) > 4096:
        raise UnsafeArchiveError("Member path exceeds the portable byte limit")
    parts = tuple(p for p in name.split("/") if p and p != ".")
    if (not parts and not directory) or (name.endswith("/") and not directory):
        raise UnsafeArchiveError(f"Invalid file name: {name!r}")
    for part in parts:
        if (
            part == ".."
            or part.endswith((".", " "))
            or part.split(".", 1)[0].rstrip(" ").casefold() in _RESERVED
            or len(part.encode("utf-8")) > 255
            or len(part.encode("utf-16-le")) > 510
        ):
            raise UnsafeArchiveError(f"Unsafe or overlong path component: {part!r}")
    return parts
