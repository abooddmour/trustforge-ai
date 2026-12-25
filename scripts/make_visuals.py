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

# banner and social preview: the signal's three aspects are the gate's three verdicts, standing on the track of stages
THEMES = {"light": dict(bg=PAPER, fg=INK, sub=INK2, edge=RULE, rail=INK), "dark": dict(bg=INK, fg=PAPER, sub="#B9C2BC", edge="#3B4A43", rail="#8D9992")}
def card(w, h, body, t):
    return svg(w, h, f'<rect x="2" y="2" width="{w - 4}" height="{h - 4}" rx="18" fill="{t["bg"]}" stroke="{t["edge"]}" stroke-width="3"/>' + body, bg="none")
def lamp(x, y, r, color, lit):
    glow = f'<circle cx="{x}" cy="{y}" r="{r * 1.38:.0f}" fill="{color}" opacity="0.30"/>' if lit else ""
    return glow + f'<circle cx="{x}" cy="{y}" r="{r}" fill="{color if lit else OFF}"/>'
ASPECTS = [("Block", RED, True), ("Review", AMBER, False), ("Pass", GREEN, False)]
def head(x, y, t):
    """Signal head 276x256 with the verdict written beside each lamp."""
    out = f'<rect x="{x}" y="{y}" width="276" height="256" rx="16" fill="#0B110E" stroke="{t["edge"]}" stroke-width="3"/>'
    for i, (word, color, lit) in enumerate(ASPECTS):
        cy = y + 52 + i * 76
        out += lamp(x + 54, cy, 27, color, lit) + T(x + 108, cy + 16, word, 46, fill="#F4F6F2" if lit else "#7D8981", up=True, ls=1)
    return out
def title(t):
    return (mark(60, 46, 0.88, paper=t["bg"]) if t["fg"] == INK else mark(60, 46, 0.88).replace(f'fill="{INK}"', f'fill="{PAPER}"', 1).replace(f'fill="{PAPER}"/><circle', f'fill="{INK}"/><circle')) \
        + T(184, 126, "TrustForge AI", 92, fill=t["fg"], up=True, ls=1)
def track(t):
    y, out = 372, ""
    for x in range(64, 1216, 22):
        out += f'<rect x="{x}" y="{y - 5}" width="5" height="26" fill="{t["edge"]}"/>'
    for dy in (0, 13):
        out += f'<rect x="60" y="{y + dy}" width="930" height="4" fill="{t["rail"]}"/>'
        out += f'<path d="M990 {y + dy + 2} H1220" stroke="{t["rail"]}" stroke-width="4" stroke-dasharray="12 10"/>'
    out += f'<rect x="989" y="300" width="10" height="80" fill="{t["rail"]}"/>'
    for x, name in [(100, "Diff"), (320, "Scanner"), (540, "Tests"), (760, "Challenger"), (994, "Gate"), (1150, "Human merges")]:
        if name != "Human merges":
            gate = name == "Gate"
            out += f'<circle cx="{x}" cy="{y + 8}" r="14" fill="{DANGER if gate else t["bg"]}" stroke="{DANGER if gate else t["rail"]}" stroke-width="5"/>'
        out += T(x, 422, name, 25, fill=t["fg"], w=500, anchor="middle", up=True, ls=1)
    return out
HEADLINE = ["The signal stays red until", "the evidence says otherwise."]
os.makedirs(LI, exist_ok=True)
for name, t in THEMES.items():
    wide = (title(t) + lines(62, 214, HEADLINE, 52, lh=1.02, fill=t["fg"], up=True)
            + T(62, 316, "A fail-closed gate for pull requests written by AI coding tools.", 27, fill=t["sub"], fam=B, w=400)
            + head(940, 44, t) + track(t))
    png(card(1280, 448, wide, t), f"{REPO}/docs/assets/banner-{name}.png", 2560)
    phone = (f'<g transform="translate(6,5) scale(0.9)">{title(t)}</g>' + lines(62, 232, ["The signal stays red", "until the evidence", "says otherwise."], 70, lh=1.0, fill=t["fg"], up=True)
             + f'<rect x="56" y="430" width="608" height="208" rx="18" fill="#0B110E" stroke="{t["edge"]}" stroke-width="3"/>')
    for i, (word, color, lit) in enumerate(ASPECTS):
        x = 160 + i * 200
        phone += lamp(x, 505, 40, color, lit) + T(x, 610, word, 44, fill="#F4F6F2" if lit else "#7D8981", anchor="middle", up=True, ls=1)
    phone += lines(62, 700, ["A fail-closed gate for pull requests", "written by AI coding tools."], 34, lh=1.3, fill=t["sub"], fam=B, w=400)
    png(card(720, 780, phone, t), f"{REPO}/docs/assets/banner-{name}-mobile.png", 1440)

# social preview 1280x640
def stat(x, big, small1, small2, col=INK):
    return (f'<rect x="{x}" y="430" width="350" height="150" rx="6" fill="{PLATE}" stroke="{INK}" stroke-width="3"/>'
            + T(x + 26, 500, big, 56, fill=col) + T(x + 26, 534, small1, 21, fill=INK2, fam=B, w=400) + T(x + 26, 560, small2, 21, fill=INK2, fam=B, w=400))
t = THEMES["light"]
social = svg(1280, 640,
    title(t) + lines(62, 232, HEADLINE, 58, lh=1.02, up=True)
    + T(62, 356, "A fail-closed gate for pull requests written by AI coding tools.", 28, fill=INK2, fam=B, w=400)
    + head(940, 52, t)
    + stat(62, "47 to 18", "false positives", "vs the static scan")
    + stat(465, "62% to 78%", "precision", "OWASP Benchmark, 3 runs")
    + stat(868, "61% to 51%", "recall: the trade-off,", "stated plainly", col=DANGER))
png(social, f"{REPO}/docs/assets/social-preview.png", 1280)
png(social, f"{REPO}/site/assets/social-preview.png", 1280)
png(social, f"{LI}/cover-1280x640.png", 1280)

# the README diagrams share the banner's card, track, lamps and type
def rail(pts, t, dashed=False):
    d = "M" + " L".join(f"{x} {y}" for x, y in pts)
    dash = ' stroke-dasharray="12 10"' if dashed else ""
    return f'<path d="{d}" fill="none" stroke="{t["rail"]}" stroke-width="5" stroke-linejoin="round"{dash}/>'
def arrow(x, y, t, down=False):
    pts = f"{x - 10},{y - 14} {x + 10},{y - 14} {x},{y}" if down else f"{x - 14},{y - 10} {x - 14},{y + 10} {x},{y}"
    return f'<polygon points="{pts}" fill="{t["rail"]}"/>'
def station(x, y, w, h, title_, notes, t, dashed=False, strong=False):
    dash = ' stroke-dasharray="10 8"' if dashed else ""
    out = (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{t["plate"]}" stroke="{t["fg"] if strong else t["rail"]}" '
           f'stroke-width="{5 if strong else 3}"{dash}/>')
    top = y + (h - (34 + len(notes) * 27)) / 2 + 28
    out += T(x + w / 2, round(top), title_, 32, fill=t["fg"], anchor="middle", up=True, ls=1)
    for i, n in enumerate(notes):
        out += T(x + w / 2, round(top + 32 + i * 27), n, 21, fill=t["sub"], fam=B, w=400, anchor="middle")
    return out
for name, t in THEMES.items():
    t["plate"] = PLATE if name == "light" else "#1F2D27"
VERDICTS = [("Pass", GREEN, ["no live claims"]), ("Review", AMBER, ["any other claim:", "unverified, low or medium"]),
            ("Block", RED, ["verified high or critical,", "or scanner/agent failure"])]
SOURCES = [("Security review", ["Semgrep, evidence at the SHA"], False), ("Test run", ["optional, --run-tests"], True),
           ("Model finder", ["optional, medium at most"], True)]
def pipeline_wide(t):
    out = station(40, 190, 190, 130, "Diff", ["pull request,", "head commit"], t)
    for i, (title_, notes, optional) in enumerate(SOURCES):
        y = 55 + i * 150
        out = (rail([(230, 255), (262, 255), (262, y + 50), (300, y + 50)], t, optional)
               + rail([(610, y + 50), (648, y + 50), (648, 255), (686, 255)], t, optional) + out
               + station(300, y, 310, 100, title_, notes, t, dashed=optional) + arrow(298, y + 50, t))
    out += arrow(686, 255, t) + station(688, 190, 220, 130, "Challenger", ["confirms, rejects or", "leaves unverified"], t)
    out += rail([(908, 255), (946, 255)], t) + arrow(948, 255, t)
    out += station(950, 190, 290, 130, "Policy gate", ["plain code, Python", "and Rego, fail-closed"], t, strong=True)
    out += rail([(1095, 320), (1095, 496), (385, 496)], t)
    for i, (word, color, notes) in enumerate(VERDICTS):
        x = 250 + i * 290
        out += f'<rect x="{x}" y="534" width="270" height="140" rx="10" fill="#0B110E" stroke="{t["edge"]}" stroke-width="3"/>'
        out += lamp(x + 44, 574, 18, color, True) + T(x + 80, 587, word, 36, fill="#F4F6F2", up=True, ls=1)
        out += lines(x + 20, 626, notes, 20, lh=1.3, fill="#C3CBC5", fam=B, w=400)
        out += rail([(x + 135, 496), (x + 135, 532)], t) + arrow(x + 135, 532, t, down=True)
    out += lines(1124, 586, ["The verdict", "goes on the", "pull request.", "A person", "merges."], 21, lh=1.25, fill=t["sub"], fam=B, w=400)
    return card(1280, 710, out, t)
def pipeline_phone(t):
    def step(y, h, title_, notes, **k):
        return station(110, y, 500, h, title_, notes, t, **k)
    def down(a, b):
        return rail([(360, a), (360, b - 2)], t) + arrow(360, b, t, down=True)
    out = step(36, 100, "Diff", ["pull request, head commit"]) + down(136, 176)
    out += f'<rect x="70" y="178" width="580" height="370" rx="14" fill="none" stroke="{t["edge"]}" stroke-width="3"/>'
    for i, (title_, notes, optional) in enumerate(SOURCES):
        out += step(198 + i * 115, 100, title_, notes, dashed=optional)
    out += down(548, 590) + step(590, 100, "Challenger", ["confirms, rejects or leaves unverified"]) + down(690, 732)
    out += step(732, 100, "Policy gate", ["plain code, Python and Rego, fail-closed"], strong=True) + down(832, 874)
    out += f'<rect x="70" y="876" width="580" height="360" rx="14" fill="#0B110E" stroke="{t["edge"]}" stroke-width="3"/>'
    for i, (word, color, notes) in enumerate(VERDICTS):
        y = 930 + i * 112
        out += lamp(125, y, 24, color, True) + T(175, y + 14, word, 40, fill="#F4F6F2", up=True, ls=1)
        out += lines(330, y - 2 if len(notes) > 1 else y + 8, notes, 22, lh=1.3, fill="#C3CBC5", fam=B, w=400)
    out += T(360, 1288, "The verdict goes on the pull request.", 28, fill=t["fg"], fam=B, w=400, anchor="middle")
    out += T(360, 1324, "A person merges.", 28, fill=t["fg"], fam=B, w=400, anchor="middle")
    return card(720, 1354, out, t)

# results chart (3-run means; static is one deterministic run). TrustForge v2 is the emphasised row.
ROWS = [("Static only", 62.1, 60.6, 47), ("Single agent", 70.7, 99.2, 52), ("TrustForge v2", 78.2, 51.4, 18), ("Hybrid (eval only)", 81.3, 86.6, 25)]
PANELS = [("Precision", 1, 100, "{}%"), ("Recall", 2, 100, "{}%"), ("False positives", 3, 52, "{}")]
def panel(x, y, w, label, col, top, fmt, t, size):
    out = T(x, y, label, size + 8, fill=t["fg"], up=True, ls=1)
    if col == 3:
        out += T(x + w, y, "lower is better", size - 3, fill=t["sub"], fam=B, w=400, anchor="end")
    for i, row in enumerate(ROWS):
        ours = row[0] == "TrustForge v2"
        yy = y + 24 + i * (size + 44)
        out += T(x, yy + size, row[0], size, fill=t["fg"] if ours else t["sub"], fam=B, w=700 if ours else 400)
        out += T(x + w, yy + size, fmt.format(row[col]), size + 2, fill=t["fg"], fam=M, w=400, anchor="end")
        bw = w * row[col] / top
        out += f'<rect x="{x}" y="{yy + size + 9}" width="{w}" height="14" rx="4" fill="{t["plate"]}"/>'
        out += f'<rect x="{x}" y="{yy + size + 9}" width="{bw:.0f}" height="14" rx="4" fill="{t["fg"] if ours else t["muted"]}"/>'
    return out
for name, t in THEMES.items():
    t["muted"] = "#7C877F" if name == "light" else "#72807A"
NOTE = ["OWASP Benchmark for Python, 294 cases, gpt-4.1-mini on Microsoft Foundry.",
        "Model variants are the mean of 3 runs. Measured with the 0.1.0 rules."]
for name, t in THEMES.items():
    wide = "".join(panel(48 + i * 416, 64, 352, *p, t, 20) for i, p in enumerate(PANELS))
    wide += lines(48, 386, [" ".join(NOTE)], 17, fill=t["sub"], fam=B, w=400)
    png(card(1280, 420, wide, t), f"{REPO}/docs/assets/results-{name}.png", 2560)
    phone = "".join(panel(48, 72 + i * 390, 624, *p, t, 28) for i, p in enumerate(PANELS))
    phone += lines(48, 1236, ["OWASP Benchmark for Python, 294 cases,", "gpt-4.1-mini on Microsoft Foundry.",
                              "Model variants: mean of 3 runs.", "Measured with the 0.1.0 rules."], 26, lh=1.35, fill=t["sub"], fam=B, w=400)
    png(card(720, 1370, phone, t), f"{REPO}/docs/assets/results-{name}-mobile.png", 1440)
    png(pipeline_wide(t), f"{REPO}/docs/assets/pipeline-{name}.png", 2560)
    png(pipeline_phone(t), f"{REPO}/docs/assets/pipeline-{name}-mobile.png", 1440)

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
    + lines(72, 470, ["Three separate security reviews found six ways a", "pull request could sneak past it: ignore files,", "suppression comments, odd file names, and more."], 34, lh=1.35, fill=INK2, fam=B, w=400)
    + plate(72, 700, 936, 200, "All six closed", ["Each one has a regression test."])
    + plate(72, 940, 936, 200, "Attacked on every push", ["CI hides a bug in a commit; the gate must catch it."])))
S.append(frame(8, lines(72, 330, ["Prompts help.", "Engineering makes", "agents trustworthy."], 100, lh=0.95, fill=PAPER, up=True)
    + lines(72, 700, ["Private by default: runs offline or with a", "local model, so code never leaves the machine.", "Final project for the Founderz", "Agent Architect program."], 34, lh=1.4, fill="#D8DED9", fam=B, w=400)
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
