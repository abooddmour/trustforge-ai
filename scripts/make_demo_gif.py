"""Renders docs/demo.gif from the condensed output of real offline CLI runs (see README Quick start).

Requires Pillow and the DejaVu Sans Mono and Inter fonts.
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1040, 360
BG, BAR, FG, DIM = (12, 19, 34), (20, 32, 54), (220, 228, 239), (125, 141, 168)
TEAL, AMB, RED, GRN = (45, 212, 191), (242, 181, 68), (229, 72, 77), (63, 182, 139)
mono = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 17)
monob = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 17)
sans = ImageFont.truetype("/usr/share/fonts/opentype/inter/Inter-SemiBold.otf", 16)
sansr = ImageFont.truetype("/usr/share/fonts/opentype/inter/Inter-Medium.otf", 14)
SHA = "f59d215"
scenes = [
  ("1 of 3   A vulnerable change: findings exist, nothing verified them, so it cannot pass",
   f"python -m trustforge.cli samples/ --sha {SHA}... --offline",
   [[("  scan       ", DIM), ("semgrep, local rules", FG), ("            3 claims", DIM)],
    [("  claim      ", DIM), ("vuln.py:4   CWE-89   high    ", FG), ("SQL built with string formatting", DIM)],
    [("  claim      ", DIM), ("vuln.py:7   CWE-78   high    ", FG), ("subprocess call with shell=True", DIM)],
    [("  claim      ", DIM), ("vuln.py:10  CWE-327  medium  ", FG), ("MD5/SHA1 used", DIM)],
    [("  challenge  ", DIM), ("offline model verifies nothing: all 3 UNVERIFIED", FG)],
    [("  gate       ", DIM), ("REVIEW", AMB, True), ("   exit 1   unknown is never PASS, a human looks", DIM)]]),
  ("2 of 3   A clean change: no claims, every agent ran, so the gate passes",
   f"python -m trustforge.cli clean/ --sha {SHA}... --offline",
   [[("  scan       ", DIM), ("semgrep, local rules", FG), ("            0 claims", DIM)],
    [("  challenge  ", DIM), ("nothing to challenge", FG)],
    [("  gate       ", DIM), ("PASS", GRN, True), ("     exit 0   a human still merges", DIM)]]),
  ("3 of 3   The scanner is missing: the pipeline fails closed instead of guessing",
   f"PATH=/usr/bin python -m trustforge.cli samples/ --sha {SHA}... --offline",
   [[("  scan       ", DIM), ("semgrep not found: scanner failure", RED)],
    [("  gate       ", DIM), ("BLOCK", RED, True), ("    exit 2   fail-closed: agent failure", DIM)]]),
]

def base(caption):
    im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 40], fill=BAR)
    for i, c in enumerate([(229, 72, 77), (242, 181, 68), (63, 182, 139)]):
        d.ellipse([16 + i * 22, 14, 28 + i * 22, 26], fill=c)
    d.text((92, 12), "TrustForge AI: real offline runs, output condensed from the CLI's JSON", font=sansr, fill=DIM)
    d.text((24, 58), caption, font=sans, fill=TEAL)
    return im, d

def draw_line(d, y, parts):
    x = 24
    for p in parts:
        txt, col = p[0], p[1]; f = monob if len(p) > 2 else mono
        d.text((x, y), txt, font=f, fill=col); x += d.textlength(txt, font=f)

frames, durs = [], []
for cap, cmd, lines in scenes:
    full = "$ " + cmd
    for n in list(range(2, len(full), 4)) + [len(full)]:
        im, d = base(cap); d.text((24, 100), full[:n], font=monob, fill=FG)
        d.rectangle([24 + d.textlength(full[:n], font=monob) + 2, 102, 24 + d.textlength(full[:n], font=monob) + 11, 120], fill=TEAL)
        frames.append(im); durs.append(35)
    durs[-1] = 450
    for k in range(1, len(lines) + 1):
        im, d = base(cap); d.text((24, 100), full, font=monob, fill=FG)
        for j, ln in enumerate(lines[:k]):
            draw_line(d, 140 + j * 32, ln)
        frames.append(im); durs.append(380)
    durs[-1] = 3200
OUT = Path(__file__).resolve().parents[1] / "docs" / "demo.gif"
frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=durs, loop=0, optimize=True)
print(OUT, len(frames))
