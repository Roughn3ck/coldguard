"""Generate Coldguard UI icons as tiny flat PNGs.

Run with the project venv:
    .venv/bin/python tools/generate_assets.py

This script uses only the standard library (zlib/struct) so it works in the
frozen CI environment where Pillow is not installed.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path


ASSETS_DIR = Path(__file__).resolve().parent.parent / "src" / "coldguard" / "assets"


# Catppuccin Mocha-ish palette used in the UI.
BASE = (30, 30, 46, 255)
SURFACE = (49, 50, 68, 255)
TEXT = (205, 214, 244, 255)
ACCENT = (137, 180, 250, 255)
LAVENDER = (180, 190, 254, 255)
GREEN = (166, 227, 161, 255)
AMBER = (249, 226, 175, 255)
ORANGE = (250, 179, 135, 255)
RED = (243, 139, 168, 255)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    chunk = chunk_type + data
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def write_png(path: Path, width: int, height: int, pixels: list[tuple[int, int, int, int]]) -> None:
    """Write a list of RGBA tuples (row-major) to a valid PNG file."""
    if len(pixels) != width * height:
        raise ValueError(f"pixel count {len(pixels)} does not match {width}x{height}")

    raw = b"".join(
        b"\x04" + b"".join(struct.pack("BBBB", *p) for p in pixels[y * width : (y + 1) * width])
        for y in range(height)
    )
    compressed = zlib.compress(raw, level=9)

    out = b"\x89PNG\r\n\x1a\n"
    out += _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
    out += _png_chunk(b"IDAT", compressed)
    out += _png_chunk(b"IEND", b"")

    path.write_bytes(out)


class Canvas:
    """Tiny RGBA canvas with basic drawing helpers."""

    def __init__(self, size: int, bg: tuple[int, int, int, int] = BASE) -> None:
        self.size = size
        self.pixels: list[tuple[int, int, int, int]] = [bg] * (size * size)

    def _idx(self, x: int, y: int) -> int:
        return y * self.size + x

    def set(self, x: int, y: int, color: tuple[int, int, int, int]) -> None:
        if 0 <= x < self.size and 0 <= y < self.size:
            self.pixels[self._idx(x, y)] = color

    def rect(self, x: int, y: int, w: int, h: int, color: tuple[int, int, int, int]) -> None:
        for yy in range(y, min(y + h, self.size)):
            for xx in range(x, min(x + w, self.size)):
                self.set(xx, yy, color)

    def hline(self, y: int, x1: int, x2: int, color: tuple[int, int, int, int]) -> None:
        for x in range(x1, x2 + 1):
            self.set(x, y, color)

    def vline(self, x: int, y1: int, y2: int, color: tuple[int, int, int, int]) -> None:
        for y in range(y1, y2 + 1):
            self.set(x, y, color)

    def circle(self, cx: int, cy: int, r: int, color: tuple[int, int, int, int]) -> None:
        for y in range(cy - r, cy + r + 1):
            for x in range(cx - r, cx + r + 1):
                if (x - cx) ** 2 + (y - cy) ** 2 <= r * r + r:
                    self.set(x, y, color)

    def ring(self, cx: int, cy: int, r: int, thickness: int, color: tuple[int, int, int, int]) -> None:
        for y in range(cy - r - thickness, cy + r + thickness + 1):
            for x in range(cx - r - thickness, cx + r + thickness + 1):
                d2 = (x - cx) ** 2 + (y - cy) ** 2
                if r * r - r <= d2 <= (r + thickness) ** 2 + r:
                    self.set(x, y, color)

    def line(self, x0: int, y0: int, x1: int, y1: int, color: tuple[int, int, int, int], thickness: int = 1) -> None:
        """Bresenham-ish thick line."""
        dx = abs(x1 - x0)
        dy = abs(y1 - y0)
        sx = 1 if x0 < x1 else -1
        sy = 1 if y0 < y1 else -1
        err = dx - dy
        while True:
            for oy in range(-(thickness // 2), thickness // 2 + 1):
                for ox in range(-(thickness // 2), thickness // 2 + 1):
                    self.set(x0 + ox, y0 + oy, color)
            if x0 == x1 and y0 == y1:
                break
            e2 = 2 * err
            if e2 > -dy:
                err -= dy
                x0 += sx
            if e2 < dx:
                err += dx
                y0 += sy

    def fill(self, color: tuple[int, int, int, int]) -> None:
        self.pixels = [color] * (self.size * self.size)

    def save(self, name: str) -> Path:
        path = ASSETS_DIR / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write_png(path, self.size, self.size, self.pixels)
        return path


def draw_lock(size: int, locked: bool = True) -> Canvas:
    c = Canvas(size)
    margin = size // 5
    body_h = size // 2
    body_w = size - 2 * margin
    cx = size // 2
    cy = size // 2
    # Shackle.
    arc_r = body_w // 2 - 1
    if locked:
        for angle in range(180, 360):
            import math
            rad = math.radians(angle)
            ax = cx + int(arc_r * math.cos(rad))
            ay = cy - body_h // 2 + int(arc_r * math.sin(rad))
            c.set(ax, ay, TEXT)
        c.ring(cx, cy - body_h // 2, arc_r, max(1, size // 8), TEXT)
    else:
        # Open shackle offset to the right.
        for angle in range(200, 360):
            import math
            rad = math.radians(angle)
            ax = cx + int(arc_r * math.cos(rad)) + size // 6
            ay = cy - body_h // 2 + int(arc_r * math.sin(rad))
            c.set(ax, ay, TEXT)
        c.ring(cx + size // 6, cy - body_h // 2, arc_r, max(1, size // 8), TEXT)
    # Body.
    c.rect(cx - body_w // 2, cy - body_h // 4, body_w, body_h, ACCENT)
    # Keyhole.
    kh = size // 5
    c.vline(cx, cy - kh // 4, cy + kh // 4, BASE)
    c.circle(cx, cy - kh // 3, max(1, size // 12), BASE)
    return c


def draw_plus(size: int, color: tuple[int, int, int, int] = GREEN) -> Canvas:
    c = Canvas(size)
    t = max(1, size // 6)
    cx = cy = size // 2
    c.rect(cx - t, size // 5, 2 * t + 1, size - 2 * (size // 5), color)
    c.rect(size // 5, cy - t, size - 2 * (size // 5), 2 * t + 1, color)
    return c


def draw_pencil(size: int) -> Canvas:
    c = Canvas(size)
    # Diagonal pencil body.
    t = max(1, size // 6)
    c.line(size // 8, size * 5 // 8, size * 5 // 8, size // 8, AMBER, t)
    # Eraser.
    c.rect(size * 5 // 8, size // 8, size // 4, size // 4, RED)
    # Tip.
    c.line(size // 8, size * 5 // 8, size // 4, size * 3 // 4, AMBER, t)
    return c


def draw_trash(size: int) -> Canvas:
    c = Canvas(size)
    margin = size // 5
    body_w = size - 2 * margin
    body_h = size * 3 // 5
    cx = size // 2
    cy = size // 2 + size // 12
    # Lid.
    c.rect(cx - body_w // 2 - 1, cy - body_h // 2 - size // 10, body_w + 3, size // 10, RED)
    c.rect(cx - size // 8, cy - body_h // 2 - size // 6, size // 4, size // 12, RED)
    # Body.
    c.rect(cx - body_w // 2, cy - body_h // 2, body_w, body_h, SURFACE)
    # Stripes.
    for dx in (-size // 8, 0, size // 8):
        c.vline(cx + dx, cy - body_h // 2 + 2, cy + body_h // 2 - 2, RED)
    return c


def draw_search(size: int) -> Canvas:
    c = Canvas(size)
    cx = size * 2 // 5
    cy = size * 2 // 5
    r = size // 4
    t = max(1, size // 10)
    c.ring(cx, cy, r, t, TEXT)
    c.line(cx + r - t, cy + r - t, size * 4 // 5, size * 4 // 5, TEXT, t)
    return c


def draw_warning(size: int) -> Canvas:
    c = Canvas(size)
    margin = size // 5
    # Triangle body.
    import math
    for y in range(margin, size - margin):
        half = int((y - margin) / (size - 2 * margin) * (size // 2 - margin))
        for x in range(size // 2 - half, size // 2 + half + 1):
            c.set(x, size - margin - (y - margin), AMBER)
    # Exclamation mark.
    c.vline(size // 2, size // 3, size * 3 // 5, BASE)
    c.circle(size // 2, size * 7 // 10, max(1, size // 12), BASE)
    return c


def draw_copy(size: int) -> Canvas:
    c = Canvas(size)
    margin = size // 6
    w = size - 2 * margin
    h = size * 3 // 5
    # Back card.
    c.rect(margin + size // 10, margin - size // 10, w, h, SURFACE)
    # Front card.
    c.rect(margin, margin, w, h, TEXT)
    return c


def draw_app_icon(size: int) -> Canvas:
    """A shield / vault motif in blues."""
    c = Canvas(size, bg=BASE)
    cx = size // 2
    # Outer shield shape (blue outline filled with surface).
    for y in range(size // 6, size - size // 6):
        width = int((1 - abs(y - size // 2) / (size * 2 / 5)) * (size // 2 - size // 8))
        for x in range(cx - width, cx + width + 1):
            c.set(x, y, ACCENT)
    # Inner vault door.
    door_w = size // 3
    door_h = size * 2 // 5
    c.rect(cx - door_w // 2, size // 3, door_w, door_h, SURFACE)
    # Lock body on door.
    lock_w = door_w * 2 // 3
    lock_h = door_h // 3
    c.rect(cx - lock_w // 2, size // 2, lock_w, lock_h, LAVENDER)
    # Shackle.
    c.ring(cx, size // 2 - lock_h // 4, lock_w // 3, max(1, size // 16), BASE)
    return c


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    # Toolbar icons are 16px; status/action icons may be 24px.
    draw_lock(16, locked=True).save("lock.png")
    draw_lock(16, locked=False).save("unlock.png")
    draw_plus(16).save("add.png")
    draw_pencil(16).save("edit.png")
    draw_trash(16).save("delete.png")
    draw_search(16).save("search.png")
    draw_warning(16).save("warning.png")
    draw_copy(16).save("copy.png")

    draw_app_icon(64).save("coldguard.png")

    print(f"Generated assets in {ASSETS_DIR}")
    for path in sorted(ASSETS_DIR.iterdir()):
        print(f"  {path.name} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
