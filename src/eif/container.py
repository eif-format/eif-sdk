"""The EIF container: a chunked binary envelope.

    +-----------------------------------------------------------+
    | Header (16 bytes)                                          |
    |   magic (8) | major (1) | minor (1) | reserved (2) | n (4)  |
    +-----------------------------------------------------------+
    | Chunk: type (4) | length (4) | payload (length) | crc32 (4) |
    | ...                                                        |
    | IEND                                                       |
    +-----------------------------------------------------------+

The design is deliberately unoriginal. Length-prefixed, CRC-checked, typed
chunks with a signature that detects transfer corruption is the shape PNG
settled on in 1996 and it has aged well. Novelty in a container format buys
nothing and costs interoperability.

The CRC is for accidental corruption only. It is not a security control and
a verifier must never treat a valid CRC as evidence of anything; integrity
comes from the seal.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from .constants import (
    CHUNK_IEND,
    FORMAT_VERSION_MAJOR,
    FORMAT_VERSION_MINOR,
    HEADER_SIZE,
    MAGIC,
    MAX_CHUNK_PAYLOAD,
)
from .errors import EIFFormatError


@dataclass(frozen=True)
class Chunk:
    type: bytes
    payload: bytes

    def encode(self) -> bytes:
        crc = zlib.crc32(self.type + self.payload) & 0xFFFFFFFF
        return (
            self.type
            + struct.pack(">I", len(self.payload))
            + self.payload
            + struct.pack(">I", crc)
        )


@dataclass(frozen=True)
class Header:
    version_major: int
    version_minor: int
    chunk_count: int

    def encode(self) -> bytes:
        return MAGIC + struct.pack(
            ">BBHI", self.version_major, self.version_minor, 0, self.chunk_count
        )


def write(chunks: list[Chunk]) -> bytes:
    """Serialise chunks into a complete EIF byte stream."""
    if not chunks or chunks[-1].type != CHUNK_IEND:
        chunks = [*chunks, Chunk(CHUNK_IEND, b"")]
    header = Header(FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, len(chunks))
    out = bytearray(header.encode())
    for chunk in chunks:
        out += chunk.encode()
    return bytes(out)


def read_header(data: bytes) -> Header:
    if len(data) < HEADER_SIZE:
        raise EIFFormatError("file is shorter than the EIF header")
    if data[:8] != MAGIC:
        raise EIFFormatError("not an EIF file: signature does not match")
    major, minor, _reserved, count = struct.unpack(">BBHI", data[8:HEADER_SIZE])
    if major != FORMAT_VERSION_MAJOR:
        raise EIFFormatError(
            f"unsupported major version {major}; this build reads version "
            f"{FORMAT_VERSION_MAJOR}.x"
        )
    return Header(major, minor, count)


def iter_chunks(data: bytes) -> Iterator[tuple[Chunk, bool]]:
    """Yield (chunk, crc_ok) pairs from a byte stream.

    A failed CRC is reported rather than raised so that a verifier can produce
    a complete report on a damaged file instead of stopping at the first fault.
    """
    offset = HEADER_SIZE
    total = len(data)
    while offset < total:
        if offset + 8 > total:
            raise EIFFormatError(f"truncated chunk header at offset {offset}")
        chunk_type = data[offset : offset + 4]
        (length,) = struct.unpack(">I", data[offset + 4 : offset + 8])
        if length > MAX_CHUNK_PAYLOAD:
            raise EIFFormatError(
                f"chunk {chunk_type!r} declares {length} bytes, above the "
                f"{MAX_CHUNK_PAYLOAD} byte limit"
            )
        end = offset + 8 + length
        if end + 4 > total:
            raise EIFFormatError(f"truncated chunk {chunk_type!r} at offset {offset}")
        payload = data[offset + 8 : end]
        (stored_crc,) = struct.unpack(">I", data[end : end + 4])
        actual_crc = zlib.crc32(chunk_type + payload) & 0xFFFFFFFF
        yield Chunk(chunk_type, payload), stored_crc == actual_crc
        offset = end + 4
        if chunk_type == CHUNK_IEND:
            return
    raise EIFFormatError("file ended without an IEND chunk")
