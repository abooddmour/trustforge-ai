"""Generate the TrustForge visuals in the signal-box look (paper, ink, signal lamps).
Fonts: Barlow Condensed, Atkinson Hyperlegible, JetBrains Mono (installed locally from the site's WOFF2 files).
Usage: python scripts/make_visuals.py . <slides_out_dir>   (install the three fonts from site/assets/fonts first)"""
import os
import sys

import cairosvg
from PIL import Image

REPO, LI = sys.argv[1], sys.argv[2]
PAPER, PLATE, PLATE2, RULE = "#E8EBE3", "#DADFD3", "#C9CFC0", "#A9B1A2"
INK, INK2, INK3 = "#14201B", "#3B4842", "#56625B"
RED, AMBER, GREEN, OFF = "#E0362A", "#F0A800", "#22B35E", "#2A332E"
DANGER = "#B3241B"
D, B, M = "Barlow Condensed", "Atkinson Hyperlegible", "JetBrains Mono"

def esc(s): return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
def T(x, y, s, size, fill=INK, fam=D, w=700, anchor="start", ls=0, up=False):
    s = s.upper() if up else s
    return f'<text x="{x}" y="{y}" font-family="{fam}" font-weight="{w}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" letter-spacing="{ls}">{esc(s)}</text>'
def lines(x, y, rows, size, lh=1.0, **k):
    return "".join(T(x, round(y + i * size * lh), r, size, **k) for i, r in enumerate(rows))
def mark(x, y, s, paper=PAPER):
    return (f'<g transform="translate({x},{y}) scale({s})"><path d="M60 6 L104 22 V58 C104 84 86 103 60 114 C34 103 16 84 16 58 V22 Z" fill="{INK}"/>'
            f'<rect x="45" y="25" width="30" height="74" rx="15" fill="{paper}"/><circle cx="60" cy="41" r="9.5" fill="{DANGER}"/>'
            f'<circle cx="60" cy="62" r="8.5" fill="#C9C1AD"/><circle cx="60" cy="83" r="8.5" fill="#C9C1AD"/></g>')
def signal(x, y, s, on="r"):
    cols = {"r": RED, "a": AMBER, "g": GREEN}
    out = f'<g transform="translate({x},{y}) scale({s})"><rect x="0" y="0" width="120" height="330" rx="60" fill="#0B110E" stroke="#34413B" stroke-width="4"/>'
    for i, k in enumerate("rag"):
        c = cols[k] if k == on else OFF
        if k == on:
            out += f'<circle cx="60" cy="{70 + i*95 + 10}" r="46" fill="{c}" opacity="0.28"/>'
        out += f'<circle cx="60" cy="{70 + i*95}" r="38" fill="{c}"/>'
    return out + "</g>"
def svg(w, h, body, bg=PAPER):
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><rect width="{w}" height="{h}" fill="{bg}"/>{body}</svg>'
def png(s, path, width):
    cairosvg.svg2png(bytestring=s.encode(), write_to=path, output_width=width)

# logo
logo = svg(120, 120, mark(0, 0, 1), bg="none").replace('<rect width="120" height="120" fill="none"/>', "")
open(f"{REPO}/docs/assets/logo.svg", "w").write(logo)
png(logo, f"{REPO}/docs/assets/logo.png", 512)

# banner 1280x400 (rendered at 2x)
banner = svg(1280, 400,
    f'<rect x="0" y="0" width="1280" height="400" fill="{PAPER}"/><rect x="0" y="388" width="1280" height="12" fill="{INK}"/>'
    + mark(70, 70, 1.05) + T(210, 150, "TrustForge AI", 84, up=True, ls=1)
    + lines(74, 250, ["The signal stays red until", "the evidence says otherwise."], 52, lh=1.0, up=True)
    + T(74, 352, "An evidence-bound, fail-closed gate for AI-written pull requests.", 26, fill=INK2, fam=B, w=400)
    + f'<rect x="1000" y="30" width="200" height="340" rx="10" fill="{INK}"/>' + signal(1040, 60, 0.85, "r")
    + T(1100, 350, "BLOCK until proven", 20, fill="#D8DED9", anchor="middle", up=True, ls=1))
png(banner, f"{REPO}/docs/assets/banner.png", 2560)

# social preview 1280x640
def stat(x, big, small1, small2, col=INK):
    return (f'<rect x="{x}" y="430" width="350" height="150" rx="6" fill="{PLATE}" stroke="{INK}" stroke-width="3"/>'
            + T(x + 26, 500, big, 56, fill=col) + T(x + 26, 534, small1, 21, fill=INK2, fam=B, w=400) + T(x + 26, 560, small2, 21, fill=INK2, fam=B, w=400))
social = svg(1280, 640,
    mark(70, 52, 0.75) + T(170, 112, "TrustForge AI", 54, up=True, ls=1)
    + lines(72, 228, ["The signal stays red", "until the evidence", "says otherwise."], 76, lh=0.98, up=True)
    + f'<rect x="72" y="388" width="1136" height="4" fill="{INK}"/>'
    + stat(72, "47 to 18", "false positives", "vs the static scan")
    + stat(465, "62% to 78%", "precision", "OWASP Benchmark, 3 runs")
    + stat(858, "61% to 51%", "recall: the trade-off,", "stated plainly", col=DANGER)
    + f'<rect x="950" y="40" width="250" height="330" rx="10" fill="{INK}"/>' + signal(1015, 62, 0.86, "r"))
png(social, f"{REPO}/docs/assets/social-preview.png", 1280)
png(social, f"{REPO}/site/assets/social-preview.png", 1280)
png(social, f"{LI}/cover-1280x640.png", 1280)

# results chart (3-run means; static is one deterministic run)
rows = [("Static only", 62.1, 60.6, 47), ("Single agent", 70.7, 99.2, 52), ("TrustForge v2", 78.2, 51.4, 18), ("Hybrid (eval)", 81.3, 86.6, 25)]
body = T(60, 80, "Measured on the OWASP Benchmark for Python", 44, up=True) + T(60, 118, "294 cases, gpt-4.1-mini on Microsoft Foundry. Model-backed variants: mean of 3 runs.", 22, fill=INK2, fam=B, w=400)
for i, (n, p, r, fp) in enumerate(rows):
    y = 170 + i * 165
    body += T(60, y + 30, n, 30, up=True)
    for j, (lab, v, mx, col, txt) in enumerate([("Precision", p, 100, INK, f"{p}%"), ("Recall", r, 100, INK, f"{r}%"), ("False positives", fp, 52, DANGER, str(fp))]):
        yy = y + 50 + j * 34
        body += T(60, yy + 19, lab, 20, fill=INK2, fam=B, w=400)
        body += f'<rect x="260" y="{yy}" width="1100" height="22" rx="3" fill="{PLATE2}"/><rect x="260" y="{yy}" width="{1100 * v / mx:.0f}" height="22" rx="3" fill="{col}"/>'
        body += T(1540, yy + 19, txt, 22, fam=M, w=400, anchor="end")
body += T(60, 860, "False-positive bars are scaled to the highest count (52). Recall fell from 60.6% to 51.4% in v2; the hybrid exists only in the evaluation harness.", 20, fill=INK3, fam=B, w=400)
png(svg(1600, 900, body), f"{REPO}/docs/assets/results.png", 1600)

# LinkedIn carousel 1080x1350
W, H, N = 1080, 1350, 8
def frame(n, inner, dark=False):
    bg, fg, sub = (INK, PAPER, "#B9C2BC") if dark else (PAPER, INK, INK3)
    return svg(W, H, mark(72, 60, 0.5, paper=PAPER) + T(138, 102, "TrustForge AI", 32, fill=fg, up=True, ls=1)
               + T(1008, 102, f"{n} / {N}", 26, fill=sub, fam=M, w=400, anchor="end") + f'<rect x="72" y="138" width="936" height="4" fill="{fg}"/>'
               + inner + f'<rect x="72" y="1232" width="936" height="2" fill="{sub}"/>'
               + T(72, 1284, "Abood Dmour", 28, fill=fg, up=True, ls=1) + T(1008, 1284, "github.com/abooddmour/trustforge-ai", 22, fill=sub, fam=M, w=400, anchor="end"), bg=bg)
def plate(x, y, w, h, head, rows, tag=None, tagcol=DANGER):
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{PLATE}" stroke="{INK}" stroke-width="3"/>'
    hx = x + 34
    if tag:
        s += T(hx, y + 66, tag, 40, fill=tagcol, up=True); hx += 18 + len(tag) * 19
    s += T(hx, y + 66, head, 40, up=True)
    return s + lines(x + 34, y + 116, rows, 30, lh=1.35, fill=INK2, fam=B, w=400)
S = []
S.append(frame(1, lines(72, 330, ["The signal", "stays red until", "the evidence", "says otherwise."], 118, lh=0.95, up=True)
    + f'<rect x="760" y="830" width="248" height="330" rx="10" fill="{INK}"/>' + signal(824, 852, 0.85, "r")
    + lines(72, 880, ["I built a gate for pull requests", "written by AI coding tools,", "then measured whether it works."], 38, lh=1.3, fill=INK2, fam=B, w=400)
    + T(72, 1140, "Swipe for the numbers", 34, fill=DANGER, up=True)))
S.append(frame(2, lines(72, 300, ["The problem"], 96, up=True)
    + plate(72, 370, 936, 230, "Scanners cry wolf", ["Many alarms are false, so people", "learn to ignore them."])
    + plate(72, 640, 936, 230, "Models can be wrong", ["A model can agree with anything,", "and it leaves no evidence trail."])
    + plate(72, 910, 936, 230, "The code talks back", ["A pull request can hide instructions", "aimed at the AI reviewer itself."])))
stops = [("Diff", "exactly the files the PR changed"), ("Scanner", "Semgrep; the PR cannot switch it off"), ("Tests", "optional, in a scrubbed sandbox"),
         ("Challenger", "re-checks evidence, traces data flow"), ("Gate", "plain code: PASS, REVIEW, BLOCK")]
body = lines(72, 300, ["Interlocked,", "in a fixed order"], 90, lh=0.95, up=True) + f'<rect x="125" y="450" width="8" height="700" fill="{INK}"/>'
for i, (t, d) in enumerate(stops):
    y = 470 + i * 150; last = i == len(stops) - 1
    body += f'<circle cx="129" cy="{y + 30}" r="40" fill="{DANGER if last else PAPER}" stroke="{DANGER if last else INK}" stroke-width="6"/>'
    body += T(129, y + 46, str(i + 1), 40, fill=PAPER if last else INK, anchor="middle")
    body += T(200, y + 28, t, 48, up=True) + T(200, y + 70, d, 30, fill=INK2, fam=B, w=400)
S.append(frame(3, body + T(72, 1205, "A human still merges.", 30, fill=INK2, fam=B, w=400)))
S.append(frame(4, lines(72, 300, ["The rule book"], 96, up=True)
    + plate(72, 370, 936, 230, "No evidence, no claim", ["A finding counts only if its file, line", "and excerpt exist at the exact commit."], tag="1.")
    + plate(72, 640, 936, 230, "Code is data", ["It reaches a model only as delimited", "data, never as an instruction."], tag="2.")
    + plate(72, 910, 936, 230, "Unknown is not safe", ["A tool fails: BLOCK. A model fails or", "answers nonsense: a human looks."], tag="3.")))
def bar(y, lab, v, mx, txt, col):
    return (T(72, y + 30, lab, 30, fill=INK2, fam=B, w=400) + f'<rect x="330" y="{y}" width="560" height="40" rx="4" fill="{PLATE2}"/>'
            + f'<rect x="330" y="{y}" width="{560 * v / mx:.0f}" height="40" rx="4" fill="{col}"/>' + T(1008, y + 32, txt, 32, fam=M, w=400, anchor="end"))
S.append(frame(5, lines(72, 290, ["The results"], 96, up=True)
    + lines(72, 350, ["OWASP Benchmark for Python, 294 cases, gpt-4.1-mini", "on Microsoft Foundry. Mean of 3 runs."], 28, lh=1.35, fill=INK2, fam=B, w=400)
    + T(72, 500, "Precision", 44, up=True) + bar(530, "Static scan", 62.1, 100, "62.1%", INK3) + bar(600, "Single agent", 70.7, 100, "70.7%", INK3) + bar(670, "TrustForge v2", 78.2, 100, "78.2%", INK)
    + T(72, 830, "False positives (lower is better)", 44, up=True) + bar(860, "Static scan", 47, 52, "47", INK3) + bar(930, "Single agent", 52, 52, "52", INK3) + bar(1000, "TrustForge v2", 18, 52, "18", DANGER)))
S.append(frame(6, lines(72, 300, ["The honest part"], 96, up=True)
    + plate(72, 370, 936, 230, "Recall fell: 61% to 51%", ["The Challenger also rejected some", "real vulnerabilities."])
    + plate(72, 640, 936, 230, "A plain model found more", ["99% recall, but lower precision", "and no evidence trail."])
    + plate(72, 910, 936, 230, "The hybrid: 87% recall", ["at 81% precision, in the evaluation", "harness only. Next: ship it, measure again."])))
S.append(frame(7, lines(72, 300, ["Then I attacked", "my own gate"], 96, lh=0.95, up=True)
    + lines(72, 470, ["Three independent reviews found six ways a", "pull request could sneak past it: ignore files,", "suppression comments, odd file names, and more."], 34, lh=1.35, fill=INK2, fam=B, w=400)
    + plate(72, 700, 936, 200, "All six closed", ["Each one has a regression test."])
    + plate(72, 940, 936, 200, "Attacked on every push", ["CI hides a bug in a commit; the gate must catch it."])))
S.append(frame(8, lines(72, 330, ["Prompts help.", "Engineering makes", "agents trustworthy."], 100, lh=0.95, fill=PAPER, up=True)
    + lines(72, 700, ["Private by default: runs offline or with a", "local model, so code never leaves the machine.", "Final project for the Founderz x Microsoft", "Agent Architect program."], 34, lh=1.4, fill="#D8DED9", fam=B, w=400)
    + f'<rect x="72" y="1010" width="936" height="120" rx="6" fill="{PAPER}"/>'
    + T(540, 1086, "github.com/abooddmour/trustforge-ai", 40, fill=INK, fam=M, w=400, anchor="middle"), dark=True))
os.makedirs(LI, exist_ok=True)
for f in os.listdir(LI):
    if f.startswith("slide-") and f.endswith(".png"):
        os.remove(os.path.join(LI, f))
paths = []
for i, s in enumerate(S, 1):
    p = f"{LI}/slide-{i:02d}.png"; png(s, p, W); paths.append(p)
ims = [Image.open(p).convert("RGB") for p in paths]
ims[0].save(f"{LI}/trustforge-carousel.pdf", save_all=True, append_images=ims[1:], resolution=150)
print("done", len(S), "slides")
