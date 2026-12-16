"""
Draw results.json as chart.svg (and chart.png when Playwright with Edge is available).
Usage: python research/wrong_clock_test/make_chart.py
"""
import json
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
data = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
rows = data["rows"]

METHODS = [("old", "Old way: trust the timestamps"),
           ("arixa_sync", "ARIXA, server logged a clock fix"),
           ("arixa_shared", "ARIXA, central log kept copies"),
           ("arixa_none", "ARIXA, no clock evidence")]
GOOD, BAD, INK, MUTED, LINE = "#1f7a3a", "#c62828", "#1b1f24", "#5b636e", "#d0d5dc"
LEFT, TOP, CELL, GAP, ROWH = 300, 96, 24, 3, 34
W = LEFT + len(rows) * (CELL + GAP) + 30
H = TOP + len(METHODS) * ROWH + 118


def label(e: int) -> str:
    if e == 0:
        return "0"
    a = abs(e)
    text = f"{a // 3600}h" if a % 3600 == 0 else f"{a // 60}m" if a % 60 == 0 else \
        f"{a // 60}m{a % 60:02d}" if a > 60 else f"{a}s"
    return ("−" if e < 0 else "+") + text


svg = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
       f'font-family="Segoe UI, Arial, sans-serif">',
       f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
       f'<text x="20" y="34" font-size="20" font-weight="600" fill="{INK}">Is the attack order right? '
       f'{len(rows)} clock errors on the database server</text>',
       f'<text x="20" y="60" font-size="13.5" fill="{MUTED}">Scenario 3: web shell on web01, then the attacker '
       f'logs in to db01 {data["pivot_gap_s"]} s later. Real ARIXA engine, {data["engine_runs"]} runs.</text>']

for i, (key, name) in enumerate(METHODS):
    y = TOP + i * ROWH
    right = sum(r[key]["ok"] for r in rows)
    svg.append(f'<text x="20" y="{y + CELL - 7}" font-size="13.5" fill="{INK}">{escape(name)}</text>')
    svg.append(f'<text x="{LEFT - 12}" y="{y + CELL - 7}" font-size="13" font-weight="600" fill="{MUTED}" '
               f'text-anchor="end">{right}/{len(rows)}</text>')
    for j, r in enumerate(rows):
        x = LEFT + j * (CELL + GAP)
        ok = r[key]["ok"]
        tip = (f'{name}, clock {label(r["clock_error_s"])}: {"right" if ok else "wrong"}; login '
               f'{int(r[key]["gap"])} s after the web shell; R6 named {", ".join(r[key]["r6"]) or "nobody"}')
        svg.append(f'<g><title>{escape(tip)}</title><rect x="{x}" y="{y}" width="{CELL}" height="{CELL}" rx="4" '
                   f'fill="{GOOD if ok else BAD}"/><text x="{x + CELL / 2}" y="{y + CELL / 2 + 5}" font-size="14" '
                   f'font-weight="700" fill="#fff" text-anchor="middle">{"✓" if ok else "✗"}</text></g>')

ylab = TOP + len(METHODS) * ROWH + 4
zero = next(j for j, r in enumerate(rows) if r["clock_error_s"] == 0)
for j, r in enumerate(rows):
    x = LEFT + j * (CELL + GAP) + CELL / 2
    svg.append(f'<text transform="translate({x + 4},{ylab}) rotate(-60)" font-size="11.5" fill="{MUTED}" '
               f'text-anchor="end">{label(r["clock_error_s"])}</text>')
xz = LEFT + zero * (CELL + GAP) + CELL / 2
svg.append(f'<line x1="{xz}" y1="{TOP - 10}" x2="{xz}" y2="{TOP - 2}" stroke="{MUTED}" stroke-width="1.5"/>')
svg.append(f'<text x="{xz - 8}" y="{TOP - 14}" font-size="12" fill="{MUTED}" text-anchor="end">← clock FAST</text>')
svg.append(f'<text x="{xz + 8}" y="{TOP - 14}" font-size="12" fill="{MUTED}">clock SLOW →</text>')
foot = H - 22
svg.append(f'<text x="20" y="{foot - 20}" font-size="12.5" fill="{MUTED}">✓ right = login after the web shell and '
           f'rule R6 names dbadmin only.  ✗ wrong = order flipped, R6 silent, or R6 blames an innocent account.</text>')
svg.append(f'<text x="20" y="{foot}" font-size="12.5" fill="{MUTED}">Synthetic test case with known answers; '
           f'clock errors under 2 s are treated as normal noise and left alone.</text>')
svg.append("</svg>")
(HERE / "chart.svg").write_text("\n".join(svg), encoding="utf-8")
print("wrote chart.svg", W, H)

try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge")
        pg = b.new_page(viewport={"width": W, "height": H}, device_scale_factor=2)
        pg.goto((HERE / "chart.svg").as_uri())
        pg.screenshot(path=str(HERE / "chart.png"))
        b.close()
    print("wrote chart.png")
except Exception as exc:                      # Playwright is optional: the SVG is the chart
    print("no PNG:", exc)
