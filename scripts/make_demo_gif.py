"""Renders docs/demo.gif and docs/demo-mobile.gif from the condensed output of real offline CLI runs (see README Quick start).

Same signal-box look as the other visuals. Requires Pillow, and the three fonts from site/assets/fonts
installed (the same fonts scripts/make_visuals.py needs).
"""
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 800, 600
BG, PANEL, FG, DIM, EDGE = (20, 32, 27), (11, 17, 14), (232, 235, 227), (154, 168, 160), (59, 74, 67)
AMB, RED, GRN, OFF = (240, 168, 0), (224, 54, 42), (34, 179, 94), (42, 51, 46)


def font(pattern, size):
    path = subprocess.run(["fc-match", "-f", "%{file}", pattern], capture_output=True, text=True, check=True).stdout
    return ImageFont.truetype(path, size)


mono = font("JetBrains Mono:style=Regular", 20)
monob = font("JetBrains Mono:style=Bold", 20)
small = font("JetBrains Mono:style=Regular", 17)
title = font("Barlow Condensed:style=Bold", 42)
verdict = font("Barlow Condensed:style=Bold", 44)
small_verdict = font("Barlow Condensed:style=Bold", 34)
body = font("Atkinson Hyperlegible:style=Regular", 21)
small_body = font("Atkinson Hyperlegible:style=Regular", 19)
SHA = "f59d215"
scenes = [
  ("1 of 3: A vulnerable change", "Nothing verified the findings, so it cannot pass.",
   f"trustforge.cli samples/ --sha {SHA}... --offline", "review",
   [[("scan       ", DIM), ("semgrep, 3 claims", FG)],
    [("claim      ", DIM), ("CWE-89  high    SQL string", FG)],
    [("claim      ", DIM), ("CWE-78  high    shell=True", FG)],
    [("claim      ", DIM), ("CWE-327 medium  MD5/SHA1", FG)],
    [("challenge  ", DIM), ("offline: all 3 UNVERIFIED", FG)],
    [("gate       ", DIM), ("REVIEW", AMB, True), ("  exit 1", DIM)]]),
  ("2 of 3: A clean change", "No claims and every agent ran, so the gate passes.",
   f"trustforge.cli clean/ --sha {SHA}... --offline", "pass",
   [[("scan       ", DIM), ("semgrep, 0 claims", FG)],
    [("challenge  ", DIM), ("nothing to challenge", FG)],
    [("gate       ", DIM), ("PASS", GRN, True), ("    exit 0", DIM)]]),
  ("3 of 3: The scanner is missing", "The gate fails closed instead of guessing.",
   f"trustforge.cli samples/ --sha {SHA}... --offline", "block",
   [[("scan       ", DIM), ("semgrep not found: failure", RED)],
    [("gate       ", DIM), ("BLOCK", RED, True), ("   exit 2", DIM)],
    [("reason     ", DIM), ("fail-closed: missing sha or", FG)],
    [("           ", DIM), ("agent failure", FG)]]),
]
LAMPS = [("block", "BLOCK", RED), ("review", "REVIEW", AMB), ("pass", "PASS", GRN)]


def base(width, head, note, lit=None):
    im = Image.new("RGB", (width, H), BG)
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([1, 1, width - 2, H - 2], radius=14, outline=EDGE, width=2)
    d.text((32, 22), head.upper(), font=title, fill=FG)
    d.text((32, 80), note, font=body if width == W else small_body, fill=DIM)
    d.rounded_rectangle([24, 124, width - 24, 446], radius=10, fill=PANEL)
    d.rounded_rectangle([24, 462, width - 24, 552], radius=10, fill=PANEL, outline=EDGE, width=2)
    for i, (key, word, color) in enumerate(LAMPS):
        x = 80 + i * 250 if width == W else 62 + i * 186
        on = key == lit
        if on:
            d.ellipse([x - 31, 476, x + 31, 538], fill=tuple((c + 2 * p) // 3 for c, p in zip(color, PANEL, strict=True)))
        d.ellipse([x - 23, 484, x + 23, 530], fill=color if on else OFF)
        d.text((x + 36, 480 if width == W else 487), word, font=verdict if width == W else small_verdict, fill=FG if on else (125, 137, 129))
    d.text((32, 564), "Real offline runs, output condensed from the CLI's JSON." if width == W else "Real offline runs, output condensed.", font=small, fill=DIM)
    return im, d


def draw_line(d, y, parts):
    x = 44
    for p in parts:
        txt, col = p[0], p[1]
        f = monob if len(p) > 2 else mono
        d.text((x, y), txt, font=f, fill=col)
        x += d.textlength(txt, font=f)


def render(width):
    frames, durs = [], []
    for head, note, cmd, lit, rows in scenes:
        full = "$ python -m " + cmd
        split = full.index(" --sha")

        def command(d, n, full=full, split=split):
            d.text((44, 144), full[:min(n, split)], font=small, fill=FG)
            d.text((44, 170), "    " + full[split:n].strip(), font=small, fill=FG)

        for n in list(range(2, len(full), 5)) + [len(full)]:
            im, d = base(width, head, note)
            command(d, n)
            frames.append(im)
            durs.append(35)
        durs[-1] = 450
        for k in range(1, len(rows) + 1):
            shown = lit if any(len(p) > 2 for row in rows[:k] for p in row) else None
            im, d = base(width, head, note, shown)
            command(d, len(full))
            for j, row in enumerate(rows[:k]):
                draw_line(d, 212 + j * 36, row)
            frames.append(im)
            durs.append(380)
        durs[-1] = 3200
    return frames, durs


DOCS = Path(__file__).resolve().parents[1] / "docs"
for name, width in (("demo.gif", W), ("demo-mobile.gif", 580)):
    frames, durs = render(width)
    frames[0].save(DOCS / name, save_all=True, append_images=frames[1:], duration=durs, loop=0, optimize=True)
    print(name, len(frames))
