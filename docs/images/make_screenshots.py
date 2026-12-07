#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render captured TUI grids into PNG screenshots.

WHY THIS EXISTS
---------------
The screenshots must show the REAL QuantumShield AI TUI, not a hand-drawn mockup.
The process is therefore two-stage:

  1. `capture_docs.exe` connects to the live UAT-002 daemon, builds the exact `App`
     state the TUI uses, and runs ratatui's real renderer (`ui::draw`) at a real
     terminal size. It dumps the resulting character grid with each cell's
     foreground/background colour and bold flag.

  2. This script draws that grid into a PNG with a monospace font.

Every character and colour therefore comes from the application's own renderer.
Nothing in the image is invented; the only artistic choice is the font and the
window chrome frame that makes it look like a terminal window.

USAGE
-----
    python docs/images/make_screenshots.py <grid_dir> <out_dir>
"""

import os
import sys

from PIL import Image, ImageDraw, ImageFont

# Terminal colour palette (mapped from ratatui Color names).
PALETTE = {
    "reset": None,
    "black": (12, 12, 12),
    "red": (205, 49, 49),
    "green": (13, 188, 121),
    "yellow": (229, 229, 16),
    "blue": (36, 114, 200),
    "magenta": (188, 63, 188),
    "cyan": (17, 168, 205),
    "gray": (204, 204, 204),
    "darkgray": (118, 118, 118),
    "lightred": (241, 76, 76),
    "lightgreen": (35, 209, 139),
    "lightyellow": (245, 245, 67),
    "lightblue": (59, 142, 234),
    "lightmagenta": (214, 112, 214),
    "lightcyan": (41, 184, 219),
    "white": (255, 255, 255),
}

DEFAULT_FG = (204, 204, 204)
DEFAULT_BG = (12, 12, 12)

CELL_W = 8
CELL_H = 17
PAD = 10
TITLEBAR_H = 28


def load_font(size=13):
    candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\cour.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def colour(name, default):
    if name is None:
        return default
    if name.startswith("indexed:"):
        return default
    return PALETTE.get(name, default) or default


def read_grid(path):
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    width, height = (int(x) for x in lines[0].split("\t"))
    cells = []
    for line in lines[1 : 1 + width * height]:
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            parts = (parts + ["", "", "", "0"])[:4]
        ch = parts[0].replace("\\t", " ").replace("\\n", " ")
        cells.append((ch, parts[1], parts[2], parts[3] == "1"))
    return width, height, cells


def render(grid_path, out_path, title):
    width, height, cells = read_grid(grid_path)
    font = load_font()

    grid_w = width * CELL_W
    grid_h = height * CELL_H
    img_w = grid_w + PAD * 2
    img_h = grid_h + PAD * 2 + TITLEBAR_H

    img = Image.new("RGB", (img_w, img_h), (30, 30, 30))
    draw = ImageDraw.Draw(img)

    # Title bar, so the image reads as a real terminal window.
    draw.rectangle([0, 0, img_w, TITLEBAR_H], fill=(45, 45, 48))
    draw.text((PAD, 7), title, font=font, fill=(200, 200, 200))
    for i, c in enumerate([(237, 108, 96), (245, 191, 79), (98, 197, 84)]):
        cx = img_w - 22 - i * 20
        draw.ellipse([cx - 6, 9, cx + 6, 21], fill=c)

    # Terminal body.
    ox, oy = PAD, PAD + TITLEBAR_H
    draw.rectangle([ox, oy, ox + grid_w, oy + grid_h], fill=DEFAULT_BG)

    for idx, (ch, fg_name, bg_name, bold) in enumerate(cells):
        row, col = divmod(idx, width)
        x = ox + col * CELL_W
        y = oy + row * CELL_H
        bg = colour(bg_name, DEFAULT_BG)
        if bg != DEFAULT_BG:
            draw.rectangle([x, y, x + CELL_W, y + CELL_H], fill=bg)
        if ch.strip():
            fg = colour(fg_name, DEFAULT_FG)
            draw.text((x, y), ch, font=font, fill=fg)

    img.save(out_path, "PNG", optimize=True)
    return img_w, img_h


TITLES = {
    "overview": "QuantumShield AI - Overview",
    "pqc": "QuantumShield AI - PQC",
    "gateway": "QuantumShield AI - Gateway",
    "agent": "QuantumShield AI - Agent",
    "audit": "QuantumShield AI - Audit",
    "help": "QuantumShield AI - Help",
    "gateway-request": "QuantumShield AI - Gateway request form",
    "gateway-result": "QuantumShield AI - Gateway result (credential expired)",
}


def main():
    if len(sys.argv) < 3:
        print("usage: make_screenshots.py <grid_dir> <out_dir>", file=sys.stderr)
        return 1
    grid_dir, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)

    made = 0
    for name, title in TITLES.items():
        src = os.path.join(grid_dir, f"{name}.grid.tsv")
        if not os.path.exists(src):
            print(f"  SKIP {name}: no grid")
            continue
        dst = os.path.join(out_dir, f"{name}.png")
        w, h = render(src, dst, title)
        size = os.path.getsize(dst)
        print(f"  {name}.png  {w}x{h}  {size:,} bytes")
        made += 1
    print(f"created {made} screenshots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
