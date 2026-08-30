"""Deterministic image decoding and tiling.

Tile hashes must recompute bit-identically on any conformant implementation,
on any platform, years after capture. That rules out anything whose decode is
implementation-defined. EIF v1.0 therefore stores image data as PNG and hashes
the decoded RGBA pixel buffer, which is exactly reproducible.

Lossy payloads (JPEG in particular) are deliberately out of scope for v1.0.
JPEG decoding is not bit-exact across libraries or across versions of the same
library, so a tile hash computed at capture on one device would not necessarily
recompute on a verifier's machine. Rather than ship a structural integrity
layer that produces false tamper reports, the specification restricts v1.0 to
losslessly decodable payloads and defers lossy profiles to a later version.
"""

from __future__ import annotations

import io
import math
from dataclasses import dataclass
from pathlib import Path

from PIL import Image

from .constants import PERMITTED_IMAGE_FORMATS, PERMITTED_TILE_SIZES
from .errors import EIFImageError

#: Number of channels in the canonical pixel buffer (RGBA).
CHANNELS = 4


@dataclass(frozen=True)
class DecodedImage:
    """A decoded image together with the metadata bound into the CAB."""

    width: int
    height: int
    pixels: bytes
    source_format: str

    @property
    def channels(self) -> int:
        return CHANNELS


def decode(data: bytes) -> DecodedImage:
    """Decode image bytes into the canonical RGBA pixel buffer."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            source_format = (img.format or "").upper()
            if source_format not in PERMITTED_IMAGE_FORMATS:
                raise EIFImageError(
                    f"image format {source_format or 'unknown'} is not permitted in "
                    f"EIF v1.0; permitted formats are {', '.join(PERMITTED_IMAGE_FORMATS)}"
                )
            rgba = img.convert("RGBA")
            return DecodedImage(
                width=rgba.width,
                height=rgba.height,
                pixels=rgba.tobytes(),
                source_format=source_format,
            )
    except EIFImageError:
        raise
    except Exception as exc:  # Pillow raises a wide range of types
        raise EIFImageError(f"could not decode image data: {exc}") from exc


def encode_png(path: str | Path) -> bytes:
    """Read any image Pillow understands and re-encode it losslessly as PNG.

    This is a convenience for building test material and for ingesting
    existing images into EIF. It is not part of a trusted capture path: an
    image converted here carries no more authenticity than the file it came
    from, and the resulting attestation says only that this pixel buffer was
    sealed at this time by this key.
    """
    try:
        with Image.open(path) as img:
            buffer = io.BytesIO()
            img.convert("RGBA").save(buffer, format="PNG", optimize=False)
            return buffer.getvalue()
    except Exception as exc:
        raise EIFImageError(f"could not read image at {path}: {exc}") from exc


def grid_dimensions(width: int, height: int, tile_size: int) -> tuple[int, int]:
    """Return (columns, rows) for the tile grid covering an image."""
    return math.ceil(width / tile_size), math.ceil(height / tile_size)


def tiles(image: DecodedImage, tile_size: int) -> list[bytes]:
    """Split the pixel buffer into tiles in raster order.

    Tiles at the right and bottom edges are truncated rather than padded, so
    every byte of the image contributes to exactly one tile and no synthetic
    bytes enter the hash.
    """
    if tile_size not in PERMITTED_TILE_SIZES:
        raise EIFImageError(
            f"tile size {tile_size} is not permitted; choose one of "
            f"{', '.join(str(s) for s in PERMITTED_TILE_SIZES)}"
        )
    expected = image.width * image.height * CHANNELS
    if len(image.pixels) != expected:
        raise EIFImageError(
            f"pixel buffer is {len(image.pixels)} bytes, expected {expected}"
        )

    row_stride = image.width * CHANNELS
    columns, rows = grid_dimensions(image.width, image.height, tile_size)
    out: list[bytes] = []
    for tile_row in range(rows):
        y0 = tile_row * tile_size
        y1 = min(y0 + tile_size, image.height)
        for tile_col in range(columns):
            x0 = tile_col * tile_size
            x1 = min(x0 + tile_size, image.width)
            chunk = bytearray()
            for y in range(y0, y1):
                start = y * row_stride + x0 * CHANNELS
                chunk += image.pixels[start : start + (x1 - x0) * CHANNELS]
            out.append(bytes(chunk))
    return out


def tile_bounds(
    index: int, width: int, height: int, tile_size: int
) -> tuple[int, int, int, int]:
    """Return the pixel rectangle (x0, y0, x1, y1) covered by a tile index."""
    columns, rows = grid_dimensions(width, height, tile_size)
    if not 0 <= index < columns * rows:
        raise IndexError(f"tile index {index} out of range")
    tile_row, tile_col = divmod(index, columns)
    x0 = tile_col * tile_size
    y0 = tile_row * tile_size
    return x0, y0, min(x0 + tile_size, width), min(y0 + tile_size, height)
