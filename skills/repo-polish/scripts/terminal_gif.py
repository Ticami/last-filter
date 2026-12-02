#!/usr/bin/env python3
"""Turn a recorded terminal session into a GIF (for CLI tools, games and scripts that have no screen to photograph).

    python terminal_gif.py TRANSCRIPT.txt -o docs/demo.gif [--title "my-tool"] [--width 1000]

TRANSCRIPT.txt is plain text. Lines starting with "$ " or "> " are what the user typed (drawn in blue);
every other line is program output. Record it from a REAL run (copy the output of your program):
the GIF only animates what you give it, it never invents output.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = [
    "C:/Windows/Fonts/consola.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
]
BG, BAR, FG, INPUT, OK = (12, 12, 12), (40, 40, 40), (230, 230, 230), (120, 190, 255), (97, 214, 97)


def load_font(size: int):
    for p in FONT_CANDIDATES:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def render(lines, title: str, width: int, rows: int, font) -> Image.Image:
    line_h = font.size + 7
    im = Image.new("RGB", (width, 42 + rows * line_h + 12), BG)
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, width, 30), fill=BAR)
    for i, c in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        d.ellipse((12 + i * 20, 9, 24 + i * 20, 21), fill=c)
    d.text((86, 6), title, font=font, fill=(200, 200, 200))
    y = 42
    for text, color in lines[-rows:]:
        d.text((14, y), text, font=font, fill=color)
        y += line_h
    return im


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("transcript", type=Path)
    ap.add_argument("-o", "--output", type=Path, default=Path("docs/demo.gif"))
    ap.add_argument("--title", default="terminal")
    ap.add_argument("--width", type=int, default=1000)
    ap.add_argument("--rows", type=int, default=14, help="visible lines")
    ap.add_argument("--font-size", type=int, default=17)
    args = ap.parse_args(argv)
    font = load_font(args.font_size)
    raw = args.transcript.read_text(encoding="utf-8").splitlines()
    shown, frames, durations = [], [], []
    for line in raw:
        typed = line.startswith(("$ ", "> "))
        shown.append((line, INPUT if typed else (OK if line.lower().startswith(("ok", "done", "success")) else FG)))
        frames.append(render(shown, args.title, args.width, args.rows, font))
        durations.append(450 if typed else 800)
    if not frames:
        print("empty transcript", file=sys.stderr)
        return 1
    durations[-1] = 3000
    q = [f.quantize(colors=32) for f in frames]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    q[0].save(args.output, save_all=True, append_images=q[1:], duration=durations, loop=0, optimize=True)
    print(f"  gif   {args.output} ({args.output.stat().st_size // 1024} KB, {len(frames)} frames)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
