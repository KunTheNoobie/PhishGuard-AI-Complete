"""
Figure 4.23 - Class and Module Structure of the Backend (UML class diagram).

One layout drives both outputs, so the editable source and the report figure
always match:
  * class_diagram.drawio  (open and edit in draw.io)
  * class_diagram.svg     (vector copy)
  * ../figures/class_diagram.png  (300 DPI, rendered with headless Microsoft Edge)

analysis_pipeline is a tall box in the middle; every module it calls sits in
the left or right column, on its own row, so each relationship is one straight
horizontal or vertical connector and no line crosses a box or another line.

Run from the repository root:  python report/diagrams_drawio/class_diagram.py
"""

from __future__ import annotations

import html
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DIR = Path(__file__).resolve().parent
PNG = DIR.parent / "figures" / "class_diagram.png"
SCALE = 3  # 3 x CSS pixels gives about 300 DPI at the report's figure width

GREY, BLUE, RED, GREEN, PURPLE, YELLOW = (("#F5F5F5", "#666666"), ("#DAE8FC", "#6C8EBF"), ("#F8CECC", "#B85450"),
                                          ("#D5E8D4", "#82B366"), ("#E1D5E7", "#9673A6"), ("#FFF2CC", "#D6B656"))
INK, LINE = "#1A1A1A", "#333333"

# ── geometry ────────────────────────────────────────────────────────────────
M = 10                      # outer margin
SIDE_W, MID_W, GUT = 250, 220, 130
XL, XP = M, M + SIDE_W + GUT
XR = XP + MID_W + GUT
BOX_H, GAP = 96, 36
ROWS = 7
WIDTH = XR + SIDE_W + M


def row_y(r: int) -> int:
    return M + r * (BOX_H + GAP)


PIPE_BOTTOM = row_y(ROWS - 1) + BOX_H
LEGEND_Y = PIPE_BOTTOM + 18
HEIGHT = LEGEND_Y + 62

# ── classes ─────────────────────────────────────────────────────────────────
# key: (x, y, w, h, stereotype, name, members, colours)
BOXES: dict[str, tuple] = {}


def side(key, col, row, stereo, name, members, colours=BLUE):
    BOXES[key] = (XL if col == "L" else XR, row_y(row), SIDE_W, BOX_H, stereo, name, members, colours)


side("request", "L", 0, "pydantic", "AnalyzeRequest",
     ["url: str (http/https)", "dom_content ≤ 3 MB · text_content", "screenshot (base64, optional)"], GREY)
side("canon", "L", 1, "dataclass", "CanonicalURL",
     ["hostname · skeleton_hostname · userinfo", "is_ip · is_idn · display_url", "+ canonicalize(url) → CanonicalURL"])
side("fetcher", "L", 2, "module", "page_fetcher",
     ["+ async fetch_page(url) → FetchResult", "SSRF guard on every redirect", "TLS errors → W1 signal"])
side("brand", "L", 3, "module", "brand_profiler + core.brands",
     ["BRANDS: 49 brands, 110 domains", "+ profile_brand_impersonation(url, text)"])
side("yolo", "L", 4, "Module 2 · Cheon Jie Han", "VisualLogoDetector",
     ["- _model: YOLOv8n ONNX (remote)", "+ detect(screenshot)", "+ evaluate_logo_domain(url, logos)"], PURPLE)
side("verdict", "L", 5, "module", "verdict_engine",
     ["+ decide(...) → Verdict", "+ collect_signals(...)", "+ detect_sensitive_fields(html)"], RED)
side("heur", "L", 6, "module", "heuristic_engine",
     ["+ analyze_url_heuristics(url)", "raw IP · '@' · IDN · TLD", "subdomains · port · free hosting"])

side("response", "R", 0, "pydantic", "AnalysisResponse",
     ["verdict · risk_level · risk_score · rule", "headline · explanation · reasons", "steps · signals · bert · mule"], GREY)
side("bert", "R", 1, "singleton", "SemanticEngine",
     ["- _model: BertForSequenceClassification", "+ warm_up()", "+ async predict(text) → P(phishing)"], GREEN)
side("cache", "R", 2, "class", "SemanticResultCache",
     ["- ttl_seconds = 600", "+ hash_key(text)", "+ get(key) / set(key, value)"], YELLOW)
side("qr", "R", 3, "module", "qr_payload",
     ["+ decode_qr_image(image)", "+ classify_payload(text)", "+ extract_duitnow_accounts(text)"])
side("mule", "R", 4, "singleton", "MuleScanner",
     ["+ async scan_and_verify(text, db)", "+ extract_accounts(text)", "+ normalise_account(raw)"], GREEN)
side("repo", "R", 5, "module", "repository",
     ["+ check_mule_accounts(list, db)", "+ log_scan(entry, db)", "+ review_mule_report(id, ok, db)"], YELLOW)
side("security", "R", 6, "module", "security",
     ["+ verify_api_key(credentials)", "+ verify_dashboard_access(request)", "_SESSIONS: dict[str, float]"], YELLOW)

BOXES["pipeline"] = (XP, M, MID_W, PIPE_BOTTOM - M, "module", "analysis_pipeline",
                     ["PageInput (dataclass)", "+ async analyze_page(input, state)", "+ async scan_qr_code(image, state)",
                      "+ is_trusted_host(host)", "- _run_bert(state, canon, trusted)", "- _run_visual(state, canon, ...)",
                      "asyncio.gather(BERT ║ mule ║ logo)", "", "creates one CanonicalURL", "per request; shares the",
                      "singletons held in app.state"], RED)

# ── relationships ───────────────────────────────────────────────────────────
# kind: dep = dependency (dashed, open arrow); agg = aggregation (hollow diamond
# at the whole); comp = composition (filled diamond at the whole).
EDGES = [
    ("request", "pipeline", "input", "dep"),
    ("pipeline", "response", "returns", "dep"),
    ("pipeline", "canon", "normalises URL", "comp"),
    ("pipeline", "fetcher", "fetches HTML", "dep"),
    ("pipeline", "brand", "profiles brands", "dep"),
    ("pipeline", "yolo", "HTTP POST|/api/v1/visual-predict", "dep"),
    ("pipeline", "verdict", "evaluates R1–R9", "dep"),
    ("verdict", "heur", "uses signals", "dep"),
    ("pipeline", "bert", "scores text", "agg"),
    ("bert", "cache", "caches TTL 600 s", "dep"),
    ("pipeline", "qr", "decodes QR", "dep"),
    ("qr", "mule", "checks account", "dep"),
    ("pipeline", "mule", "scans mule IDs", "agg"),
    ("mule", "repo", "queries registry", "dep"),
    ("pipeline", "repo", "logs scan_log", "dep"),
    ("security", "pipeline", "guards API & dashboard", "dep"),
]


def endpoints(src: str, dst: str):
    """Straight connector between two boxes: horizontal if they share a row, else vertical."""
    sx, sy, sw, sh = BOXES[src][:4]
    dx, dy, dw, dh = BOXES[dst][:4]
    if src == "pipeline" or dst == "pipeline":
        other = dst if src == "pipeline" else src
        ox, oy, ow, oh = BOXES[other][:4]
        y = oy + oh / 2
        if ox < XP:                       # left column: pipeline left edge <-> box right edge
            a, b = (XP, y), (ox + ow, y)
        else:                             # right column: pipeline right edge <-> box left edge
            a, b = (XP + MID_W, y), (ox, y)
        return (a, b) if src == "pipeline" else (b, a)
    x = sx + sw / 2                       # same column, stacked rows
    return (x, sy + sh), (x, dy)


# ── SVG ─────────────────────────────────────────────────────────────────────
def esc(s: str) -> str:
    return html.escape(s, quote=True)


def svg_box(key) -> str:
    x, y, w, h, stereo, name, members, (fill, stroke) = BOXES[key]
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="{stroke}" stroke-width="1.3"/>']
    tall = key == "pipeline"
    cx = x + w / 2
    lines_h = 14 + 16 + 7 + 13 * len(members)
    top = y + 14 if tall else y + (h - lines_h) / 2 + 2
    out.append(f'<text x="{cx}" y="{top + 9}" font-size="10" text-anchor="middle">«{esc(stereo)}»</text>')
    out.append(f'<text x="{cx}" y="{top + 27}" font-size="13" font-weight="bold" text-anchor="middle">{esc(name)}</text>')
    sep = top + 34
    out.append(f'<line x1="{x + 14}" y1="{sep}" x2="{x + w - 14}" y2="{sep}" stroke="{stroke}" stroke-width="1"/>')
    for i, m in enumerate(members):
        out.append(f'<text x="{cx}" y="{sep + 14 + 13 * i}" font-size="10" text-anchor="middle">{esc(m)}</text>')
    return "".join(out)


def svg_edge(src, dst, label, kind) -> str:
    (x1, y1), (x2, y2) = endpoints(src, dst)
    dash = ' stroke-dasharray="5 3"' if kind == "dep" else ""
    start = {"agg": ' marker-start="url(#agg)"', "comp": ' marker-start="url(#comp)"'}.get(kind, "")
    out = [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{LINE}" stroke-width="1.3"{dash}{start} '
           f'marker-end="url(#open)"/>']
    if y1 == y2:                                   # horizontal: label centred above the line
        if "|" in label:                           # "|" marks an explicit line break
            parts = label.split("|")
        else:
            parts = label.split(" & ") if len(label) > 18 else [label]
            if len(parts) == 2:
                parts = [parts[0] + " &", parts[1]]
        mx = (x1 + x2) / 2
        for i, p in enumerate(reversed(parts)):
            out.append(f'<text x="{mx}" y="{y1 - 5 - 12 * i}" font-size="10" text-anchor="middle" '
                       f'font-style="italic">{esc(p)}</text>')
    else:                                          # vertical: label to the right, centred in the gap
        out.append(f'<text x="{x1 + 7}" y="{(y1 + y2) / 2 + 3.5}" font-size="10" font-style="italic">{esc(label)}</text>')
    return "".join(out)


def svg_legend() -> str:
    y, out = LEGEND_Y, []
    items = [(None, "dep", "dependency «use» (calls / uses)"), ("agg", "agg", "aggregation (shared app.state singleton)"),
             ("comp", "comp", "composition (created per request)")]
    x = M
    for marker, kind, text in items:
        dash = ' stroke-dasharray="5 3"' if kind == "dep" else ""
        start = f' marker-start="url(#{marker})"' if marker else ""
        out.append(f'<line x1="{x}" y1="{y + 6}" x2="{x + 46}" y2="{y + 6}" stroke="{LINE}" stroke-width="1.3"{dash}'
                   f'{start} marker-end="url(#open)"/>')
        out.append(f'<text x="{x + 54}" y="{y + 9.5}" font-size="10">{esc(text)}</text>')
        x += 54 + 7.2 * len(text) * 0.75 + 34
    out.append(f'<text x="{M}" y="{y + 32}" font-size="10">Red = orchestration and decision · green = models loaded '
               f'once at start-up · yellow = storage, cache and security · grey = «pydantic» contracts validated at the '
               f'API edge</text>')
    out.append(f'<text x="{M}" y="{y + 47}" font-size="10">Purple «Module 2» = Cheon Jie Han\'s component, called over '
               f'HTTP; every other class is Module 1 (Liew Yi Ler).</text>')
    return "".join(out)


def build_svg() -> str:
    defs = (
        '<defs>'
        f'<marker id="open" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="11" markerHeight="11" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M1,1 L11,6 L1,11" fill="none" stroke="{LINE}" '
        f'stroke-width="1.4"/></marker>'
        f'<marker id="agg" viewBox="0 0 18 10" refX="0.5" refY="5" markerWidth="18" markerHeight="10" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0.5,5 L9,0.8 L17.5,5 L9,9.2 Z" fill="#FFFFFF" '
        f'stroke="{LINE}" stroke-width="1.2"/></marker>'
        f'<marker id="comp" viewBox="0 0 18 10" refX="0.5" refY="5" markerWidth="18" markerHeight="10" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0.5,5 L9,0.8 L17.5,5 L9,9.2 Z" fill="{LINE}" '
        f'stroke="{LINE}" stroke-width="1.2"/></marker>'
        '</defs>')
    body = "".join(svg_box(k) for k in BOXES) + "".join(svg_edge(*e) for e in EDGES) + svg_legend()
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" '
            f'font-family="Arial, Helvetica, sans-serif" fill="{INK}"><rect width="100%" height="100%" fill="#FFFFFF"/>'
            f'{defs}{body}</svg>')


# ── draw.io ─────────────────────────────────────────────────────────────────
def build_drawio() -> str:
    cells, ids = [], {}
    for n, (key, (x, y, w, h, stereo, name, members, (fill, stroke))) in enumerate(BOXES.items(), 2):
        cid = ids[key] = f"class_diagram-{n}"
        label = (f'<span style="font-size:10px">«{html.escape(stereo)}»</span><br><b style="font-size:13px">{name}</b>'
                 f'<hr style="margin:3px 0">' + "<br>".join(f'<span style="font-size:10px">{html.escape(m)}</span>'
                                                            for m in members))
        valign = "top" if key == "pipeline" else "middle"
        style = (f"rounded=0;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};fontFamily=Arial;"
                 f"fontColor={INK};fontSize=10;align=center;verticalAlign={valign};spacing=6;strokeWidth=1.3;")
        cells.append(f'<mxCell id="{cid}" value="{html.escape(label, quote=True)}" style="{style}" vertex="1" parent="1">'
                     f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    for n, (src, dst, label, kind) in enumerate(EDGES, 100):
        (x1, y1), (x2, y2) = endpoints(src, dst)
        sx, sy, sw, sh = BOXES[src][:4]
        dx, dy, dw, dh = BOXES[dst][:4]
        start = {"agg": "startArrow=diamondThin;startFill=0;startSize=16;",
                 "comp": "startArrow=diamondThin;startFill=1;startSize=16;"}.get(kind, "startArrow=none;")
        style = (f"edgeStyle=none;html=1;rounded=0;endArrow=open;endSize=9;{start}strokeColor={LINE};strokeWidth=1.3;"
                 f"fontFamily=Arial;fontStyle=2;fontSize=10;fontColor={INK};labelBackgroundColor=#FFFFFF;"
                 f"exitX={(x1 - sx) / sw:.4f};exitY={(y1 - sy) / sh:.4f};exitPerimeter=0;"
                 f"entryX={(x2 - dx) / dw:.4f};entryY={(y2 - dy) / dh:.4f};entryPerimeter=0;"
                 + ("dashed=1;" if kind == "dep" else ""))
        value = html.escape(label).replace("|", "<br>")
        cells.append(f'<mxCell id="class_diagram-{n}" value="{html.escape(value, quote=True)}" style="{style}" edge="1" '
                     f'parent="1" source="{ids[src]}" target="{ids[dst]}"><mxGeometry relative="1" as="geometry"/>'
                     f'</mxCell>')
    legend = ("Dashed open arrow = dependency «use» · hollow diamond = aggregation (shared app.state singleton) · "
              "filled diamond = composition (created per request). Red = orchestration and decision · green = models "
              "loaded once at start-up · yellow = storage, cache and security · grey = «pydantic» contracts · purple "
              "«Module 2» = Cheon Jie Han's component; every other class is Module 1 (Liew Yi Ler).")
    cells.append(f'<mxCell id="class_diagram-1" value="{html.escape(legend, quote=True)}" style="text;html=1;'
                 f'whiteSpace=wrap;align=left;verticalAlign=top;fontFamily=Arial;fontSize=10;fontColor={INK};" '
                 f'vertex="1" parent="1"><mxGeometry x="{M}" y="{LEGEND_Y}" width="{WIDTH - 2 * M}" height="50" '
                 f'as="geometry"/></mxCell>')
    return ('<mxfile host="drawio" type="device"><diagram name="class_diagram" id="class_diagram"><mxGraphModel '
            'dx="1200" dy="900" grid="0" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="0" '
            'pageScale="1" pageWidth="1169" pageHeight="827" background="#FFFFFF" math="0" shadow="0"><root>'
            '<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(cells) + '</root></mxGraphModel></diagram></mxfile>')


# ── render ──────────────────────────────────────────────────────────────────
def find_edge() -> str:
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(p):
            return p
    found = shutil.which("msedge") or shutil.which("chromium") or shutil.which("google-chrome")
    if not found:
        sys.exit("No Edge/Chromium found to render the PNG; the .drawio and .svg were still written.")
    return found


def render_png(svg_path: Path) -> None:
    page = svg_path.with_suffix(".render.html")
    page.write_text(f'<!doctype html><html><body style="margin:0;background:#fff">{svg_path.read_text(encoding="utf-8")}'
                    f'</body></html>', encoding="utf-8")
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run([find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={profile}",
                        f"--force-device-scale-factor={SCALE}", f"--window-size={WIDTH},{HEIGHT}",
                        f"--screenshot={PNG}", page.as_uri()], check=True, capture_output=True, timeout=120)
    page.unlink()
    try:
        from PIL import Image
        with Image.open(PNG) as im:
            im.load()
            im.convert("RGB").save(PNG, dpi=(300, 300))
    except ImportError:
        pass
    print("rendered", PNG.relative_to(DIR.parent.parent), f"({WIDTH * SCALE} x {HEIGHT * SCALE})")


if __name__ == "__main__":
    (DIR / "class_diagram.drawio").write_text(build_drawio(), encoding="utf-8")
    svg = DIR / "class_diagram.svg"
    svg.write_text(build_svg(), encoding="utf-8")
    print("generated class_diagram.drawio and class_diagram.svg")
    if "--no-png" not in sys.argv:
        render_png(svg)
