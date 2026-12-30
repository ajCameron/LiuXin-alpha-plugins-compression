"""Bound ISO directory graphs and Rock Ridge continuations before backend parsing.

This is an admission guard for ISO9660/Joliet, not a filesystem decoder. pycdlib
remains responsible for interpreting records and extracting files after admission.
"""

import os
import struct

from liuxin_alpha_plugins_compression.models import (
    ArchiveLimitError,
    CorruptArchiveError,
)


class MetadataReader:
    """Cap backend reads during construction, including ancillary ISO metadata."""

    def __init__(self, source):
        self.source = source
        self.remaining = 16 * 1024**2

    def __getattr__(self, name):
        return getattr(self.source, name)

    def read(self, size=-1):
        if self.remaining is None:
            return self.source.read(size)
        if size < 0 or size > 1024**2 or size > self.remaining:
            raise ArchiveLimitError("ISO backend metadata exceeds admission budget")
        data = self.source.read(size)
        self.remaining -= len(data)
        return data


def _both(data, offset):
    little = struct.unpack_from("<I", data, offset)[0]
    big = struct.unpack_from(">I", data, offset + 4)[0]
    if little != big:
        raise CorruptArchiveError("ISO endian copies disagree")
    return little


def validate_iso(source, limits):
    physical = os.fstat(source.fileno()).st_size
    total_metadata = 0

    def read(offset, length):
        nonlocal total_metadata
        if offset < 0 or length < 0 or offset + length > physical:
            raise CorruptArchiveError("ISO extent is outside the source image")
        total_metadata += length
        if length > 1024**2 or total_metadata > 16 * 1024**2:
            raise ArchiveLimitError("ISO metadata exceeds admission budget")
        source.seek(offset)
        data = source.read(length)
        if len(data) != length:
            raise CorruptArchiveError("Truncated ISO metadata")
        return data

    def system_use(data):
        pending = [data]
        seen = set()
        while pending:
            value = pending.pop()
            offset = 0
            while offset + 4 <= len(value):
                signature = value[offset : offset + 2]
                length = value[offset + 2]
                if signature == b"\0\0":
                    break
                if length < 4 or offset + length > len(value):
                    # Non-SUSP system-use fields are legal; known SUSP framing is not.
                    if signature in {
                        b"CE",
                        b"SP",
                        b"NM",
                        b"PX",
                        b"TF",
                        b"SL",
                        b"ER",
                        b"RR",
                    }:
                        raise CorruptArchiveError("Malformed Rock Ridge field")
                    break
                record = value[offset : offset + length]
                if signature == b"CE":
                    if length != 28:
                        raise CorruptArchiveError("Malformed Rock Ridge continuation")
                    block, displacement, size = (_both(record, i) for i in (4, 12, 20))
                    key = (block, displacement, size)
                    if key in seen:
                        raise CorruptArchiveError("Cyclic Rock Ridge continuation")
                    seen.add(key)
                    if len(seen) > 32:
                        raise ArchiveLimitError("Too many Rock Ridge continuations")
                    pending.append(read(block * 2048 + displacement, size))
                offset += length

    roots = []
    terminated = False
    for sector in range(16, 16 + 64):
        descriptor = read(sector * 2048, 2048)
        if descriptor[1:6] != b"CD001" or descriptor[6] != 1:
            raise CorruptArchiveError("Invalid ISO volume descriptor")
        if descriptor[0] == 255:
            terminated = True
            break
        if descriptor[0] in (1, 2):
            if descriptor[128:132] != b"\x00\x08\x08\x00":
                raise CorruptArchiveError(
                    "Only 2048-byte ISO logical blocks are supported"
                )
            volume_size = _both(descriptor, 80) * 2048
            if volume_size > physical:
                raise CorruptArchiveError("ISO volume is larger than its source")
            table_size = _both(descriptor, 132)
            for table_offset, endian in ((140, "<I"), (148, ">I")):
                extent = struct.unpack_from(endian, descriptor, table_offset)[0]
                table = read(extent * 2048, table_size)
                offset, entries = 0, 0
                while offset < len(table):
                    length = table[offset]
                    record_size = 8 + length + (length % 2)
                    if not length or offset + record_size > len(table):
                        raise CorruptArchiveError("Malformed ISO path table")
                    entries += 1
                    if entries > limits.max_members + 1:
                        raise ArchiveLimitError("Too many ISO path table entries")
                    offset += record_size
            record = descriptor[156:190]
            joliet = descriptor[0] == 2 and descriptor[88:90] == b"%/"
            roots.append(
                (_both(record, 2) + record[1], _both(record, 10), volume_size, joliet)
            )
    if not roots or not terminated:
        raise CorruptArchiveError("Missing ISO primary/terminal descriptor")
    for block, size, volume_size, joliet in roots:
        pending = [(block, size, 0)]
        visited = set()
        members = 0
        while pending:
            block, size, depth = pending.pop()
            if depth > limits.max_depth:
                raise ArchiveLimitError("ISO directory exceeds max_depth")
            if block in visited:
                raise CorruptArchiveError("Cyclic or aliased ISO directory extent")
            visited.add(block)
            if len(visited) > limits.max_members + 1:
                raise ArchiveLimitError("Too many ISO directories")
            if block * 2048 + size > volume_size:
                raise CorruptArchiveError("ISO directory outside the volume")
            directory = read(block * 2048, size)
            offset = 0
            while offset < len(directory):
                length = directory[offset]
                if length == 0:
                    offset = ((offset // 2048) + 1) * 2048
                    continue
                if (
                    length < 34
                    or offset + length > len(directory)
                    or offset % 2048 + length > 2048
                ):
                    raise CorruptArchiveError("Malformed ISO directory record")
                record = directory[offset : offset + length]
                identifier_size = record[32]
                if identifier_size == 0 or 33 + identifier_size > length:
                    raise CorruptArchiveError("Malformed ISO identifier length")
                identifier = record[33 : 33 + identifier_size]
                extent, count = _both(record, 2) + record[1], _both(record, 10)
                if count and extent * 2048 + count > volume_size:
                    raise CorruptArchiveError("ISO member outside the volume")
                system_use(record[33 + identifier_size + (identifier_size % 2 == 0) :])
                if identifier not in (b"\x00", b"\x01"):
                    if joliet:
                        identifier.decode("utf-16-be", errors="strict")
                    members += 1
                    if members > limits.max_members:
                        raise ArchiveLimitError("Too many ISO members")
                    if record[25] & 2:
                        pending.append((extent, count, depth + 1))
                    elif count > limits.max_member_size:
                        raise ArchiveLimitError(
                            "ISO member exceeds decoded-size budget"
                        )
                offset += length
    source.seek(0)
