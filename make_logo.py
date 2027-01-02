#!/usr/bin/env python3
"""make_logo.py — generates jarx.png (dark bg, green wordmark, magenta X)."""
import os
import struct
import zlib

W, H = 400, 96
BG      = (10, 14, 10, 255)
GREEN   = (57, 255, 20, 255)
MAGENTA = (255, 45, 149, 255)
DIM     = (27, 36, 28, 255)

GLYPHS = {
    "J": ["..###", "....#", "....#", "....#", "#...#", "#...#", ".###."],
    "A": [".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    "R": ["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"],
    "X": ["#...#", "#...#", ".#.#.", "..#..", "..#..", ".#.#.", "#...#"],
}


def render():
    px = [[BG for _ in range(W)] for _ in range(H)]

    # 1px dim border
    for x in range(W):
        px[0][x] = DIM
        px[H - 1][x] = DIM
    for y in range(H):
        px[y][0] = DIM
        px[y][W - 1] = DIM

    # green corner accents
    for x in range(0, 14):
        px[0][x] = GREEN
        px[H - 1][W - 1 - x] = GREEN
    for y in range(0, 7):
        px[y][0] = GREEN
        px[H - 1 - y][W - 1] = GREEN

    scale = 8
    gw, gh = 5 * scale, 7 * scale
    gap = 12
    word = "JARX"
    total = len(word) * gw + (len(word) - 1) * gap
    x0 = (W - total) // 2
    y0 = (H - gh) // 2

    for gi, ch in enumerate(word):
        g = GLYPHS[ch]
        col = MAGENTA if ch == "X" else GREEN
        gx = x0 + gi * (gw + gap)
        for r, row in enumerate(g):
            for c, v in enumerate(row):
                if v == "#":
                    for dy in range(scale):
                        for dx in range(scale):
                            px[y0 + r * scale + dy][gx + c * scale + dx] = col

    return px


def write_png(path, pixels):
    raw = bytearray()
    for row in pixels:
        raw.append(0)
        for r, g, b, a in row:
            raw.extend((r, g, b, a))

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0)
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", ihdr)
           + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as fh:
        fh.write(png)


def generate(path):
    write_png(path, render())
    return path


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    p = generate(os.path.join(here, "jarx.png"))
    print("[+] wrote", p)