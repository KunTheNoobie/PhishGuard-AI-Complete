"""
Figure 4.23 - Class and Module Structure of the Backend (UML class diagram).

Classic black-and-white UML notation: every class or module is a three-compartment
box (name / attributes / operations) with UML visibility prefixes (+ public,
- private). Classes keep their Python class name; a module of plain functions is
drawn as a class named after the module, with its module-level constants as
attributes and its functions as operations. Member names and signatures are taken
from the code.

One layout drives both outputs, so the editable source and the report figure
always match:
  * class_diagram.drawio  (open and edit in draw.io)
  * class_diagram.svg     (vector copy)
  * ../figures/class_diagram.png  (300 DPI, rendered with headless Microsoft Edge)

analysis_pipeline is the tall box in the middle column. Every class it uses sits
in the left or right column on its own row, so each relationship is one straight
horizontal connector; the two MuleScanner dependencies are straight vertical
connectors inside the right column. No connector crosses a box, text or another
connector.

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

INK = "#000000"
FONT, LABEL_FONT = 11, 9.5
LINE_H, NAME_H, PAD, TEXT_X = 14, 28, 6, 7
BOX_STROKE, EDGE_STROKE = 1.5, 1.2

# ── classes: (name, attributes, operations) ─────────────────────────────────
CLASSES: dict[str, tuple[str, list[str], list[str]]] = {
    "pipeline": ("analysis_pipeline",
                 ["- _PREVIEW_CHARS: int = 200",
                  "+ CERT_CHECK_BERT_THRESHOLD: float = 0.80"],
                 ["+ analyze_page(inp: PageInput, state: Any): dict",
                  "+ scan_qr_code(image_base64: str, state: Any): dict",
                  "+ is_trusted_host(hostname: str): bool",
                  "- _run_bert(state, canon, trusted): dict",
                  "- _run_visual(state, canon, screenshot, trusted): dict",
                  "- _step(name, status, detail, started): dict"]),
    # left column, top to bottom
    "request": ("AnalyzeRequest",
                ["+ url: str",
                 "+ dom_content: Optional[str]",
                 "+ text_content: Optional[str]",
                 "+ screenshot: Optional[str]",
                 "+ tls_error: Optional[str]"],
                ["- _check_web_url(value: str): str"]),
    "canon": ("CanonicalURL",
              ["+ original: str",
               "+ hostname: str",
               "+ skeleton_hostname: str",
               "+ userinfo: str",
               "+ model_url: str",
               "+ is_ip: bool",
               "+ is_idn: bool"],
              ["+ has_userinfo(): bool",
               "+ is_https(): bool",
               "+ fetch_url(): str"]),
    "fetcher": ("page_fetcher",
                ["- _ALLOWED_PORTS: frozenset[int]",
                 "- _USER_AGENT: str"],
                ["+ fetch_page(url: str): FetchResult",
                 "- _assert_public(url: str): None"]),
    "brand": ("brand_profiler",
              ["- _HOMOGLYPHS: tuple[tuple[str, str], ...]",
               "- _LOOKALIKE_TARGETS: dict[str, str]",
               "- _KEYWORD_PATTERNS: list[tuple]"],
              ["+ profile_brand_impersonation(url, text_content): dict",
               "- _brand_in_host(host: str): tuple | None",
               "- _find_lookalike(host: str): tuple | None"]),
    "heur": ("heuristic_engine",
             ["+ HIGH_RISK_TLDS: frozenset[str]",
              "+ DECEPTIVE_SUBDOMAINS: frozenset[str]",
              "+ FREE_HOSTING_SUFFIXES: frozenset[str]"],
             ["+ analyze_url_heuristics(url: str | CanonicalURL): dict"]),
    "yolo": ("VisualLogoDetector",
             ["+ backend: str | None",
              "- _model: Any | None",
              "- _confidence_threshold: float",
              "- _remote_url: str"],
             ["+ detect(screenshot: str): tuple[list, str | None]",
              "- _load_onnx(): Any",
              "- _load_model(): Any"]),
    "verdict": ("verdict_engine",
                ["+ RISK_LEVEL: dict[str, str]",
                 "- _SCAM_PHRASES: tuple[str, ...]"],
                ["+ decide(canon, bert_result, mule_result, ...): Verdict",
                 "+ collect_signals(canon, ...): dict[str, bool]",
                 "+ detect_sensitive_fields(raw_html: str): list[str]",
                 "+ has_scam_language(text: str): bool"]),
    # right column, top to bottom
    "response": ("AnalysisResponse",
                 ["+ transaction_id: str",
                  "+ verdict: str",
                  "+ risk_level: str",
                  "+ risk_score: float",
                  "+ rule: Optional[str]",
                  "+ reasons: list[Reason]",
                  "+ steps: list[PipelineStep]"],
                 ["+ model_dump(): dict"]),
    "bert": ("SemanticEngine",
             ["- _device: torch.device",
              "- _model: AutoModelForSequenceClassification",
              "- _tokenizer: AutoTokenizer",
              "- _scripted: ScriptModule | None"],
             ["+ warm_up(): None",
              "+ predict(text: str): dict",
              "+ shutdown(): None",
              "- _run_inference(text: str): dict"]),
    "cache": ("SemanticResultCache",
              ["- _ttl: int = 600",
               "- _max_entries: int = 5000",
               "- _store: dict[str, tuple]"],
              ["+ hash_key(content: str): str",
               "+ get(key: str): dict | None",
               "+ set(key: str, value: dict): None",
               "+ clear(): None"]),
    "qr": ("qr_payload",
           ["- _EMV_RE: Pattern[str]",
            "- _MAX_IMAGE_BYTES: int = 8 * 1024 * 1024"],
           ["+ decode_qr_image(image_data: str | bytes): dict",
            "+ classify_payload(payload: str): dict",
            "+ extract_duitnow_accounts(text: str): list",
            "+ parse_emvco_tlv(payload: str): dict"]),
    "mule": ("MuleScanner",
             [],
             ["+ scan_and_verify(text: str, db: Connection): dict"]),
    "repo": ("repository",
             ["+ SCAN_COLUMNS: tuple[str, ...]",
              "- _REGISTRY_COLUMNS: tuple[str, ...]"],
             ["+ check_mule_accounts(accounts: list[str], db): list",
              "+ log_scan(entry: dict, db): int",
              "+ review_mule_report(report_id, approve, db): dict",
              "+ scan_statistics(db): dict[str, int]"]),
    "security": ("security",
                 ["+ SESSION_COOKIE_NAME: str",
                  "- _SESSIONS: dict[str, float]"],
                 ["+ verify_api_key(credentials): str",
                  "+ verify_dashboard_access(request, credentials): str",
                  "+ create_dashboard_session(): str",
                  "+ is_valid_admin_key(candidate: str): bool"]),
}
LEFT = ["request", "canon", "fetcher", "brand", "heur", "yolo", "verdict"]
RIGHT = ["response", "bert", "cache", "qr", "mule", "repo", "security"]

# ── relationships ───────────────────────────────────────────────────────────
# kind: dep = dependency (dashed line, open arrowhead at the class depended on);
# agg = aggregation (hollow diamond at analysis_pipeline: shared app.state
# singleton); comp = composition (filled diamond: one CanonicalURL per request).
# "|" in a label is a line break.
EDGES = [
    ("request", "pipeline", "input", "dep"),
    ("pipeline", "canon", "creates", "comp"),
    ("pipeline", "fetcher", "fetches HTML", "dep"),
    ("pipeline", "brand", "profiles brand", "dep"),
    ("pipeline", "heur", "checks address", "dep"),
    ("pipeline", "yolo", "HTTP POST|/api/v1/visual-predict", "dep"),
    ("pipeline", "verdict", "decides verdict", "dep"),
    ("pipeline", "response", "returns", "dep"),
    ("pipeline", "bert", "scores text", "agg"),
    ("pipeline", "cache", "caches scores", "dep"),
    ("pipeline", "qr", "decodes QR", "dep"),
    ("pipeline", "mule", "scans accounts", "agg"),
    ("pipeline", "repo", "logs scans", "dep"),
    ("pipeline", "security", "API key check", "dep"),
    ("mule", "qr", "DuitNow IDs", "dep"),
    ("mule", "repo", "checks registry", "dep"),
]


# ── geometry (text measured with the real Arial metrics) ────────────────────
def _measure():
    try:
        from PIL import ImageFont
        regular = ImageFont.truetype("arial.ttf", FONT)
        bold = ImageFont.truetype("arialbd.ttf", FONT + 1)
        italic = ImageFont.truetype("ariali.ttf", LABEL_FONT)
        return regular.getlength, bold.getlength, italic.getlength
    except Exception:  # fall back to an average Arial character width
        return (lambda s: 0.56 * FONT * len(s)), (lambda s: 0.62 * (FONT + 1) * len(s)), (lambda s: 0.52 * LABEL_FONT * len(s))


text_w, bold_w, label_w = _measure()


def compartment_h(lines: list[str]) -> int:
    return 2 * PAD + LINE_H * max(len(lines), 1)


def natural_h(key: str) -> int:
    _, attrs, ops = CLASSES[key]
    return NAME_H + compartment_h(attrs) + compartment_h(ops)


def box_w(keys: list[str]) -> int:
    widest = max(max([bold_w(CLASSES[k][0])] + [text_w(s) for s in CLASSES[k][1] + CLASSES[k][2]]) for k in keys)
    return int(widest + 2 * TEXT_X + 6)


M, ROW_GAP = 12, 36
SIDE_W = box_w(LEFT + RIGHT)
MID_W = box_w(["pipeline"])
GUT = int(max(label_w(p) for _, _, lab, _ in EDGES for p in lab.split("|")) + 26)
XL = M
XP = XL + SIDE_W + GUT
XR = XP + MID_W + GUT

BOXES: dict[str, tuple[float, float, float, float]] = {}   # key -> x, y, w, h
y = M
for lk, rk in zip(LEFT, RIGHT):
    h = max(natural_h(lk), natural_h(rk))                   # one height per row keeps the grid even
    BOXES[lk] = (XL, y, SIDE_W, h)
    BOXES[rk] = (XR, y, SIDE_W, h)
    y += h + ROW_GAP
BOTTOM = y - ROW_GAP
BOXES["pipeline"] = (XP, M, MID_W, BOTTOM - M)
WIDTH = XR + SIDE_W + M
HEIGHT = BOTTOM + M


def endpoints(src: str, dst: str):
    """Straight connector: horizontal to or from analysis_pipeline, else vertical inside a column."""
    if "pipeline" in (src, dst):
        other = dst if src == "pipeline" else src
        ox, oy, ow, oh = BOXES[other]
        yy = oy + oh / 2
        a, b = ((XP, yy), (ox + ow, yy)) if ox < XP else ((XP + MID_W, yy), (ox, yy))
        return (a, b) if src == "pipeline" else (b, a)
    sx, sy, sw, sh = BOXES[src]
    dx, dy, dw, dh = BOXES[dst]
    x = sx + sw / 2
    return ((x, sy), (x, dy + dh)) if dy < sy else ((x, sy + sh), (x, dy))


def compartments(key: str):
    """y of the two divider lines, and the first text baseline of each compartment."""
    x, y0, w, h = BOXES[key]
    _, attrs, _ = CLASSES[key]
    d1 = y0 + NAME_H
    d2 = d1 + compartment_h(attrs)
    return d1, d2


# ── SVG ─────────────────────────────────────────────────────────────────────
def esc(s: str) -> str:
    return html.escape(s, quote=True)


def svg_box(key: str) -> str:
    x, y0, w, h = BOXES[key]
    name, attrs, ops = CLASSES[key]
    d1, d2 = compartments(key)
    out = [f'<rect x="{x}" y="{y0}" width="{w}" height="{h}" fill="#FFFFFF" stroke="{INK}" stroke-width="{BOX_STROKE}"/>',
           f'<line x1="{x}" y1="{d1}" x2="{x + w}" y2="{d1}" stroke="{INK}" stroke-width="{BOX_STROKE}"/>',
           f'<line x1="{x}" y1="{d2}" x2="{x + w}" y2="{d2}" stroke="{INK}" stroke-width="{BOX_STROKE}"/>',
           f'<text x="{x + w / 2}" y="{y0 + NAME_H / 2 + 4.5}" font-size="{FONT + 1}" font-weight="bold" '
           f'text-anchor="middle">{esc(name)}</text>']
    for top, lines in ((d1, attrs), (d2, ops)):
        for i, s in enumerate(lines):
            out.append(f'<text x="{x + TEXT_X}" y="{top + PAD + 10.5 + LINE_H * i}" font-size="{FONT}">{esc(s)}</text>')
    return "".join(out)


def svg_edge(src: str, dst: str, label: str, kind: str) -> str:
    (x1, y1), (x2, y2) = endpoints(src, dst)
    if kind == "dep":
        style = f' stroke-dasharray="6 4" marker-end="url(#open)"'
    else:
        style = f' marker-start="url(#{kind})"'
    out = [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{INK}" stroke-width="{EDGE_STROKE}"{style}/>']
    parts = label.split("|")
    if y1 == y2:                                   # horizontal: label centred above the line
        mx = (x1 + x2) / 2
        for i, p in enumerate(reversed(parts)):
            out.append(f'<text x="{mx}" y="{y1 - 5 - 11.5 * i}" font-size="{LABEL_FONT}" text-anchor="middle" '
                       f'font-style="italic">{esc(p)}</text>')
    else:                                          # vertical: label to the right of the line
        out.append(f'<text x="{x1 + 7}" y="{(y1 + y2) / 2 + 3.5}" font-size="{LABEL_FONT}" '
                   f'font-style="italic">{esc(label)}</text>')
    return "".join(out)


def build_svg() -> str:
    defs = (
        '<defs>'
        f'<marker id="open" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="12" markerHeight="12" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M1,1 L11,6 L1,11" fill="none" stroke="{INK}" '
        f'stroke-width="1.3"/></marker>'
        f'<marker id="agg" viewBox="0 0 20 11" refX="0.6" refY="5.5" markerWidth="20" markerHeight="11" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0.6,5.5 L10,0.8 L19.4,5.5 L10,10.2 Z" fill="#FFFFFF" '
        f'stroke="{INK}" stroke-width="1.2"/></marker>'
        f'<marker id="comp" viewBox="0 0 20 11" refX="0.6" refY="5.5" markerWidth="20" markerHeight="11" '
        f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0.6,5.5 L10,0.8 L19.4,5.5 L10,10.2 Z" fill="{INK}" '
        f'stroke="{INK}" stroke-width="1.2"/></marker>'
        '</defs>')
    body = "".join(svg_box(k) for k in CLASSES) + "".join(svg_edge(*e) for e in EDGES)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" '
            f'font-family="Arial, Helvetica, sans-serif" fill="{INK}"><rect width="100%" height="100%" fill="#FFFFFF"/>'
            f'{defs}{body}</svg>')


# ── draw.io (native UML class shapes: swimlane + attribute / line / operation cells) ──
def build_drawio() -> str:
    cells, ids = [], {}
    text_style = (f"text;html=1;strokeColor=none;fillColor=none;align=left;verticalAlign=top;spacingLeft={TEXT_X - 2};"
                  f"spacingTop={PAD - 4};whiteSpace=nowrap;fontFamily=Arial;fontSize={FONT};fontColor={INK};")
    n = 2
    for key, (name, attrs, ops) in CLASSES.items():
        x, y0, w, h = BOXES[key]
        d1, d2 = compartments(key)
        cid = ids[key] = f"class_diagram-{n}"
        n += 1
        cells.append(f'<mxCell id="{cid}" value="{esc(name)}" style="swimlane;fontStyle=1;align=center;verticalAlign=middle;'
                     f'childLayout=stackLayout;horizontal=1;startSize={NAME_H};horizontalStack=0;resizeParent=1;'
                     f'resizeParentMax=0;collapsible=0;marginBottom=0;html=1;fillColor=#FFFFFF;swimlaneFillColor=#FFFFFF;'
                     f'strokeColor={INK};strokeWidth={BOX_STROKE};fontFamily=Arial;fontSize={FONT + 1};fontColor={INK};" '
                     f'vertex="1" parent="1"><mxGeometry x="{x}" y="{y0}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        parts = [("<br>".join(esc(s) for s in attrs), d1, d2 - d1),
                 ("line", d2, 0),
                 ("<br>".join(esc(s) for s in ops), d2, y0 + h - d2)]
        for value, top, ph in parts:
            if value == "line":
                cells.append(f'<mxCell id="class_diagram-{n}" value="" style="line;strokeWidth={BOX_STROKE};fillColor=none;'
                             f'align=left;verticalAlign=middle;spacingTop=-1;spacingLeft=3;spacingRight=3;rotatable=0;'
                             f'labelPosition=right;points=[];portConstraint=eastwest;strokeColor={INK};" vertex="1" '
                             f'parent="{cid}"><mxGeometry y="{top - y0 - 4}" width="{w}" height="8" as="geometry"/></mxCell>')
            else:
                cells.append(f'<mxCell id="class_diagram-{n}" value="{esc(value)}" style="{text_style}" vertex="1" '
                             f'parent="{cid}"><mxGeometry y="{top - y0}" width="{w}" height="{ph}" as="geometry"/></mxCell>')
            n += 1
    for k, (src, dst, label, kind) in enumerate(EDGES, 200):
        (x1, y1), (x2, y2) = endpoints(src, dst)
        sx, sy, sw, sh = BOXES[src]
        dx, dy, dw, dh = BOXES[dst]
        if kind == "dep":
            arrows = "endArrow=open;endSize=10;startArrow=none;dashed=1;dashPattern=6 4;"
        else:
            arrows = f"endArrow=none;startArrow=diamondThin;startFill={1 if kind == 'comp' else 0};startSize=18;"
        style = (f"edgeStyle=none;html=1;rounded=0;{arrows}strokeColor={INK};strokeWidth={EDGE_STROKE};"
                 f"fontFamily=Arial;fontStyle=2;fontSize={LABEL_FONT};fontColor={INK};labelBackgroundColor=#FFFFFF;"
                 f"exitX={(x1 - sx) / sw:.4f};exitY={(y1 - sy) / sh:.4f};exitPerimeter=0;"
                 f"entryX={(x2 - dx) / dw:.4f};entryY={(y2 - dy) / dh:.4f};entryPerimeter=0;")
        value = esc(label).replace("|", "<br>")
        cells.append(f'<mxCell id="class_diagram-{k}" value="{esc(value)}" style="{style}" edge="1" parent="1" '
                     f'source="{ids[src]}" target="{ids[dst]}"><mxGeometry relative="1" as="geometry"/></mxCell>')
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
    print(f"generated class_diagram.drawio and class_diagram.svg ({WIDTH} x {HEIGHT}, side {SIDE_W}, "
          f"middle {MID_W}, gutter {GUT})")
    if "--no-png" not in sys.argv:
        render_png(svg)
