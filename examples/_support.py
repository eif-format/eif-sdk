"""Shared helpers for the examples. Not part of the public API."""

from __future__ import annotations

import io
from pathlib import Path

from PIL import Image, ImageDraw


def synthetic_png(width: int = 640, height: int = 480, seed: int = 11) -> bytes:
    """Generate a deterministic synthetic image.

    The examples never ship real photographs. Real claim photographs are
    personal data and do not belong in a public repository.
    """
    img = Image.new("RGB", (width, height))
    pixels = img.load()
    value = seed
    for y in range(height):
        for x in range(width):
            value = (value * 1103515245 + 12345) & 0x7FFFFFFF
            pixels[x, y] = (
                (value >> 16) & 0xFF,
                ((value >> 8) & 0xFF) // 2 + 60,
                (value & 0xFF) // 3 + 40,
            )
    draw = ImageDraw.Draw(img)
    draw.rectangle([width // 4, height // 4, 3 * width // 4, 3 * height // 4],
                   outline=(255, 255, 255), width=3)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG", optimize=False)
    return buffer.getvalue()


def overwrite_region(png_bytes: bytes, box: tuple[int, int, int, int],
                     colour=(220, 20, 20)) -> bytes:
    """Paint over a rectangle — a stand-in for an edit made in any image tool."""
    with Image.open(io.BytesIO(png_bytes)) as img:
        edited = img.convert("RGBA")
        ImageDraw.Draw(edited).rectangle(list(box), fill=colour + (255,))
        buffer = io.BytesIO()
        edited.save(buffer, format="PNG", optimize=False)
    return buffer.getvalue()


def workdir(name: str) -> Path:
    path = Path("build") / name
    path.mkdir(parents=True, exist_ok=True)
    return path
