#!/usr/bin/env python3
"""video-overlays engine: on-screen graphics for tutorial videos, built as HTML/CSS in a brand's own fonts, rendered to
transparent PNG frame sequences in headless Chrome, placed by SOURCE-time anchors, composited in ffmpeg.

Generalized from a real tutorial edit. Nothing here chooses a color or a font: every token
comes from a brand file whose "source" field says where the values were read.

  python3 overlays_engine.py check  PLAN.json [--timeline T.json]           validate jobs, zones, glyphs, confetti count
  python3 overlays_engine.py list   PLAN.json [--timeline T.json]           placement table, no rendering
  python3 overlays_engine.py render PLAN.json [--timeline T.json] [--only a,b] [--workers N]
  python3 overlays_engine.py ffmpeg PLAN.json [--timeline T.json] [--base-inputs N]   print -itsoffset inputs + overlay chain

Plan JSON (paths relative to the plan file):
  {"brand": "brand.json", "out_dir": "work/overlays", "fps": 30, "design": [1920, 1080], "canvas": [3840, 2160],
   "zones": "zones.json" (optional, defaults below),
   "elements": [{"name": "key-ctrl-r", "kind": "keycap", "args": {"keys": ["Ctrl R"], "label": "search your history"},
                 "anchor": {"clip": "b3b", "t": 422.6}, "xy": [1120, 330], "sfx": "pop",
                 "job": {"type": "learning", "ties_to": "first time Ctrl R is used on screen"}}]}
  anchor is {"clip": id, "t": source seconds} mapped through the timeline, or {"out": output seconds} with no timeline.

Timeline JSON: [{"id": clip_id, "pieces": [{"a": src_start, "b": src_end, "speed": 1.0, "n": frames, "out": out_start}]}]
(the shape youtube-recut's render.py writes to timeline.json). Elements anchored this way follow every recut.
"""
import argparse, concurrent.futures as cf, hashlib, html as htmllib, io, json, os, pathlib, random, re, shutil, subprocess, \
    sys, threading
from html.parser import HTMLParser

CHROME = os.environ.get('CHROME', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
SHOT_TIMEOUT_S = 45            # one headless screenshot that takes longer than this has hung; kill it
SHOT_ATTEMPTS = 3              # first try plus two retries
VIRTUAL_TIME_MS = 2000
EASE = 'cubic-bezier(.2,.8,.2,1)'
POP = 'cubic-bezier(.34,1.56,.64,1)'
JOB_TYPES = ('learning', 'fun', 'polish')
MAX_CONFETTI = 1
REQUIRED_TOKENS = ('ground', 'accent', 'ink', 'ink_dim', 'ink_soft', 'line', 'panel', 'key_top', 'key_bottom', 'key_border')

# Zones in design space (1920 x 1080) that overlays must stay out of, as [x, y, w, h]. Measured from the reference edit's render
# code: Screen Studio's key display, the karaoke captions (MarginL/R 390, MarginV 55, two lines), the camera cutout
# (660 x 880 at 4K, 40 px off the right edge). A round bubble layout uses [1600, 760, 320, 320]. See zone-map.md.
DEFAULT_ZONES = {
    'key_display': [80, 810, 320, 250],
    'captions': [390, 880, 1140, 200],
    'camera': [1570, 640, 330, 440],
}


class PlanError(Exception):
    pass


# ---- brand ---------------------------------------------------------------------------------------------------------
def load_brand(path):
    b = json.loads(pathlib.Path(path).read_text())
    if not b.get('source'):
        raise PlanError(f'{path}: brand file has no "source"; tokens must be read from the brand, never chosen by eye')
    missing = [t for t in REQUIRED_TOKENS if t not in b.get('tokens', {})]
    if missing:
        raise PlanError(f'{path}: brand tokens missing {missing}')
    css = pathlib.Path(path).parent / b['fonts_css']
    b['fonts_css_text'] = css.read_text()
    b['fonts_css_path'] = str(css)
    for k in ('accent', 'accent_hi', 'accent_deep'):
        v = b['tokens'].get(k)
        if v is not None and not re.fullmatch(r'#[0-9a-fA-F]{6}', v):
            raise PlanError(f'{path}: token {k} must be #rrggbb (alpha is appended to it), got {v!r}')
    for k in ('display_font', 'ui_font'):
        if not b.get(k):
            raise PlanError(f'{path}: "{k}" is required')
    return b


def base_css(brand):
    t, ui = brand['tokens'], brand['ui_font']
    return f"""{brand['fonts_css_text']}
* {{ margin:0; padding:0; box-sizing:border-box; }}
html,body {{ background:transparent; overflow:hidden; -webkit-font-smoothing:antialiased; font-family:'{ui}',sans-serif; color:{t['ink']}; }}
.d {{ font-family:'{brand['display_font']}',sans-serif; font-weight:800; }}
.n {{ font-family:'{ui}',sans-serif; font-weight:600; font-variant-numeric:tabular-nums; }}
.k {{ display:inline-flex; align-items:center; justify-content:center; min-width:1.9em; height:1.9em; padding:0 .45em;
      border-radius:.32em; background:linear-gradient(180deg,{t['key_top']},{t['key_bottom']}); border:2px solid {t['key_border']};
      box-shadow:0 .14em 0 #000, 0 0 0 1px rgba(0,0,0,.6); font-family:'{ui}',sans-serif; font-weight:600; color:{t['ink']}; }}
.k.hot {{ border-color:{t['accent']}; box-shadow:0 .14em 0 #000, 0 0 24px {t['accent']}73; }}
.panel {{ background:{t['panel']}; border:1.5px solid {t['line']}; border-radius:18px; box-shadow:0 18px 50px rgba(0,0,0,.45); }}
.eyebrow {{ font-weight:600; letter-spacing:.14em; text-transform:uppercase; color:{t['accent']}; }}
"""


KEYFRAMES = """@keyframes slidein { from { opacity:0; transform:translateX(40px); } to { opacity:1; transform:none; } }
@keyframes rise { from { opacity:0; transform:translateY(26px); } to { opacity:1; transform:none; } }
@keyframes popin { from { opacity:0; transform:scale(.55); } to { opacity:1; transform:scale(1); } }
@keyframes fadeout { to { opacity:0; } }
@keyframes press { 0%,100% { transform:translateY(0); } 40% { transform:translateY(.12em); box-shadow:0 .02em 0 #000; } }
@keyframes tick { from { opacity:0; transform:scale(.3); } to { opacity:1; transform:scale(1); } }
@keyframes dim { to { opacity:.35; } }
"""

# Every Web Animation is paused and set to the frame time once the fonts are ready, so a frame is a pure function of t.
FREEZE = """<script>document.fonts.ready.then(() => { const t = %f;
for (const a of document.getAnimations()) { a.pause(); a.currentTime = t * 1000; } document.title = 'ready'; });</script>"""


def page(brand, w, h, css, body):
    return (f"<!doctype html><html><head><meta charset='utf-8'><style>{base_css(brand)} html,body {{ width:{w}px; height:{h}px; }}"
            f"{KEYFRAMES}{css}</style></head><body>{body}</body></html>")


def inout(dur, enter='slidein', leave=.3):
    return f"animation: {enter} .45s {EASE} 0s both, fadeout {leave}s ease-in {dur - leave:.2f}s both;"


def edges(dur, enter=.6, leave=.35):
    """Animation windows (seconds) for an element that only moves on the way in and out."""
    return [(0, enter), (dur - leave, dur)]


# ---- element builders ------------------------------------------------------------------------------------------------
# Each returns dict(w, h, html, dur, windows) in design-space CSS px. Text args are HTML fragments, so entities work
# (&#8594; for an arrow); the glyph check unescapes them and checks the font that will draw them.
def chip(brand, step, total, keys, text, dur=3.2):
    w, h = 760, 110
    kh = ''.join(f"<span class='k' style='font-size:26px;margin-right:8px'>{k}</span>" for k in keys)
    css = f".c {{ position:absolute; right:0; top:0; height:{h}px; display:flex; align-items:center; gap:18px; padding:0 30px; {inout(dur)} }}"
    body = (f"<div class='c panel'><span class='eyebrow n' style='font-size:19px'>Step {step}/{total}</span>{kh}"
            f"<span style='font-size:28px;font-weight:600;white-space:nowrap'>{text}</span></div>")
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=edges(dur))


def keycap(brand, keys, label, dur=2.0):
    w, h = 720, 330
    kh = ''.join(f"<span class='k hot' style='font-size:72px;margin:0 10px;animation:press .35s ease-out .5s both'>{k}</span>" for k in keys)
    css = (f".c {{ position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:26px;"
           f" animation: popin .45s {POP} 0s both, fadeout .3s ease-in {dur - .3:.2f}s both; }}")
    body = (f"<div class='c'><div>{kh}</div><div style='font-size:34px;font-weight:600;color:{brand['tokens']['ink_soft']};"
            f"text-shadow:0 2px 12px #000'>{label}</div></div>")
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=[(0, .9), (dur - .35, dur)])


def your_turn(brand, question, dur, eyebrow='Your turn &#183; pause and answer'):
    w, h = 760, 300
    n = max(1, int(dur - 0.6))
    acc = brand['tokens']['accent']
    dots = ''.join(f"<span style='display:inline-block;width:22px;height:22px;border-radius:50%;background:{acc};margin:0 8px;"
                   f"animation: dim .25s linear {0.5 + i:.2f}s both'></span>" for i in range(n))
    css = f".c {{ position:absolute; inset:0; padding:34px 44px; display:flex; flex-direction:column; gap:16px; {inout(dur, 'rise')} }}"
    body = (f"<div class='c panel'><span class='eyebrow' style='font-size:22px'>{eyebrow}</span>"
            f"<div class='d' style='font-size:46px;line-height:1.05'>{question}</div><div>{dots}</div></div>")
    wins = edges(dur) + [(0.5 + i - .05, 0.5 + i + .3) for i in range(n)]
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=wins)


CHECK_SVG = ("<svg viewBox='0 0 24 24' width='26' height='26' style='animation:tick .3s {pop} {t:.2f}s both'>"
             "<path d='M4 12.5l5 5L20 6.5' fill='none' stroke='{c}' stroke-width='3.4' stroke-linecap='round' stroke-linejoin='round'/></svg>")


def checklist(brand, items, ticks, dur, title='Keys so far'):
    """items: [[keys, label]], ticks: seconds from element start when each item is named on camera."""
    t = brand['tokens']
    w, h = 640, 120 + 74 * len(items)
    rows = ''.join(
        f"<div style='display:flex;align-items:center;gap:16px;height:74px'>"
        f"<span style='width:38px;height:38px;border-radius:50%;border:2px solid {t['key_border']};display:inline-flex;align-items:center;justify-content:center'>"
        + CHECK_SVG.format(pop=POP, t=tk, c=t['accent']) + "</span>"
        + ''.join(f"<span class='k' style='font-size:22px'>{k}</span>" for k in keys) +
        f"<span style='font-size:26px;color:{t['ink_soft']}'>{label}</span></div>" for (keys, label), tk in zip(items, ticks))
    css = f".c {{ position:absolute; inset:0; padding:30px 34px; {inout(dur)} }}"
    body = f"<div class='c panel'><div class='eyebrow' style='font-size:20px;margin-bottom:10px'>{title}</div>{rows}</div>"
    wins = edges(dur) + [(tk - .05, tk + .45) for tk in ticks]
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=wins)


def chevron(brand, dur=2.4):
    w, h = 220, 90
    acc = brand['tokens']['accent']
    css = (f".c {{ position:absolute; inset:0; display:flex; align-items:center; font-size:64px; color:{acc}; text-shadow:0 0 18px {acc}99;"
           f" animation: slidein .35s {EASE} 0s both, nudge .6s ease-in-out .35s 3 alternate, fadeout .3s ease-in {dur - .3:.2f}s both; }}"
           "@keyframes nudge { to { transform:translateX(-14px); } }")
    return dict(w=w, h=h, html=page(brand, w, h, css, "<div class='c d'>&#8249;&#8249;&#8249;</div>"), dur=dur, windows=[(0, dur)])


def counter(brand, name, n, dur=2.6):
    w, h = 560, 150
    css = (f".c {{ position:absolute; right:0; top:0; height:100%; display:inline-flex; align-items:center; gap:24px; padding:0 40px;"
           f" animation: popin .45s {POP} 0s both, fadeout .3s ease-in {dur - .3:.2f}s both; }}")
    # the number uses the UI font on purpose: a display-font subset can lack digits (one edit's did)
    body = (f"<div class='c panel'><span class='eyebrow' style='font-size:22px'>{name}</span>"
            f"<span class='n' style='font-size:64px;animation:tick .35s {POP} .45s both'>+{n}</span></div>")
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=[(0, .9), (dur - .35, dur)])


def confetti(brand, dur=2.8, n=140, seed=7, palette=None):
    rnd = random.Random(seed)
    w, h = 1920, 1080
    t = brand['tokens']
    colors = palette or [t[k] for k in ('accent', 'accent_hi', 'accent_deep', 'ink', 'ink_dim') if k in t]
    bits, kfs = [], []
    for i in range(n):
        x0 = rnd.uniform(-100, w + 100); dx = rnd.uniform(-260, 260); fall = rnd.uniform(700, 1300)
        rot = rnd.uniform(360, 1080) * rnd.choice([-1, 1]); dl = rnd.uniform(0, .5); d = rnd.uniform(1.6, dur - dl)
        sw, sh = rnd.uniform(10, 18), rnd.uniform(18, 34)
        kfs.append(f"@keyframes f{i} {{ from {{ transform:translate(0,0) rotate(0deg); opacity:1; }} 85% {{ opacity:1; }} "
                   f"to {{ transform:translate({dx:.0f}px,{fall:.0f}px) rotate({rot:.0f}deg); opacity:0; }} }}")
        bits.append(f"<i style='position:absolute;left:{x0:.0f}px;top:{rnd.uniform(-160, -20):.0f}px;width:{sw:.0f}px;height:{sh:.0f}px;"
                    f"background:{rnd.choice(colors)};border-radius:3px;animation:f{i} {d:.2f}s cubic-bezier(.25,.6,.4,1) {dl:.2f}s both'></i>")
    return dict(w=w, h=h, html=page(brand, w, h, ''.join(kfs), ''.join(bits)), dur=dur, windows=[(0, dur)])


def objectives_card(brand, eyebrow, title, lede, rows, dur=5.0):
    """Full-frame OPAQUE card on the brand ground, cut in as its own clip. rows: [[key_a, key_b_or_empty, text]]."""
    w, h = 1920, 1080
    t = brand['tokens']
    items = ''.join(
        f"<div style='display:flex;align-items:center;gap:18px;margin:14px 0;animation:rise .5s {EASE} {0.7 + 0.22 * i:.2f}s both'>"
        f"<span class='k' style='font-size:30px'>{a}</span>" + (f"<span class='k' style='font-size:30px'>{b}</span>" if b else '') +
        f"<span style='font-size:36px;color:{t['ink_soft']};margin-left:12px'>{txt}</span></div>" for i, (a, b, txt) in enumerate(rows))
    css = (f"body {{ background:{t['ground']}; }} body::before {{ content:''; position:absolute; inset:0;"
           " background-image:linear-gradient(rgba(255,255,255,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.022) 1px,transparent 1px);"
           " background-size:80px 80px; } .s { position:absolute; left:170px; top:150px; }")
    body = (f"<div class='s'><div class='eyebrow' style='font-size:26px;animation:rise .5s {EASE} .1s both'>{eyebrow}</div>"
            f"<div class='d' style='font-size:96px;line-height:1;margin:18px 0 10px;animation:rise .55s {EASE} .25s both'>{title}</div>"
            f"<div style='font-size:34px;color:{t['ink_dim']};margin-bottom:34px;animation:rise .5s {EASE} .45s both'>{lede}</div>{items}</div>")
    last = 0.7 + 0.22 * max(0, len(rows) - 1) + 0.55
    return dict(w=w, h=h, html=page(brand, w, h, css, body), dur=dur, windows=[(0, last)], opaque=True)


MAKERS = dict(chip=chip, keycap=keycap, your_turn=your_turn, checklist=checklist, chevron=chevron, counter=counter,
              confetti=confetti, objectives_card=objectives_card)


# ---- plan loading and time mapping -------------------------------------------------------------------------------
def load_plan(path, timeline_path=None):
    path = pathlib.Path(path).resolve()
    p = json.loads(path.read_text())
    root = path.parent
    p['_root'] = root
    p['_brand'] = load_brand(root / p['brand'])
    p['out_dir'] = str((root / p.get('out_dir', 'work/overlays')).resolve())
    p.setdefault('fps', 30)
    p.setdefault('design', [1920, 1080])
    p.setdefault('canvas', [3840, 2160])
    scale = p['canvas'][0] / p['design'][0]
    if abs(scale - p['canvas'][1] / p['design'][1]) > 1e-6 or scale != int(scale):
        raise PlanError('canvas must be an integer multiple of design on both axes')
    p['_scale'] = int(scale)
    p['_zones'] = json.loads((root / p['zones']).read_text()) if p.get('zones') else DEFAULT_ZONES
    tl = timeline_path or p.get('timeline')
    p['_timeline'] = {x['id']: x['pieces'] for x in json.loads((root / tl).read_text())} if tl else None
    return p


def out_time(pieces, t, fps=30):
    """Source seconds -> output seconds through one clip's pieces (fast pieces compress linearly; cut spans snap forward)."""
    for pc in pieces:
        if t < pc['a']:
            return pc['out']
        if t <= pc['b']:
            return pc['out'] + (t - pc['a']) / pc['speed']
    last = pieces[-1]
    return last['out'] + (last['n'] / fps if 'n' in last else (last['b'] - last['a']) / last['speed'])


def anchor_time(plan, e):
    a = e['anchor']
    if 'out' in a:
        return float(a['out'])
    tl = plan['_timeline']
    if tl is None:
        raise PlanError(f"{e['name']}: anchored to clip {a['clip']!r} but no timeline was given")
    if a['clip'] not in tl:
        raise PlanError(f"{e['name']}: clip {a['clip']!r} is not in the timeline (cut from the edit?)")
    return out_time(tl[a['clip']], float(a['t']), plan['fps'])


def build(plan, e):
    kind = e['kind']
    if kind not in MAKERS:
        raise PlanError(f"{e['name']}: unknown kind {kind!r}; known: {sorted(MAKERS)}")
    spec = MAKERS[kind](plan['_brand'], **e.get('args', {}))
    key = hashlib.sha1(f"{spec['html']}|{spec['dur']}|{plan['fps']}|{plan['_scale']}".encode()).hexdigest()[:12]
    spec['dir'] = pathlib.Path(plan['out_dir']) / f'{kind}-{key}'
    return spec


# ---- checks ----------------------------------------------------------------------------------------------------------
class _TextByFont(HTMLParser):
    """Collect visible text, split by whether it sits inside a display-font element (class 'd')."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.display, self.ui, self.skip = [], [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ('style', 'script'):
            self.skip += 1
        cls = dict(attrs).get('class') or ''
        self.stack.append((tag, 'd' in cls.split()))

    def handle_endtag(self, tag):
        if tag in ('style', 'script'):
            self.skip -= 1
        while self.stack:
            t, _ = self.stack.pop()
            if t == tag:
                break

    def handle_data(self, data):
        if self.skip or not data.strip():
            return
        (self.display if any(d for _, d in self.stack) else self.ui).append(data)


_FACE_CACHE = {}


def font_cmaps(css_text):
    """{family: set(codepoints)} from base64 woff/woff2 faces in a fonts CSS. A mapped glyph with no outline counts as missing."""
    if css_text in _FACE_CACHE:
        return _FACE_CACHE[css_text]
    try:
        import base64
        from fontTools.ttLib import TTFont
        from fontTools.pens.boundsPen import BoundsPen
    except ImportError:
        print('WARNING: fontTools not installed, glyph check SKIPPED (pip install fonttools brotli)', file=sys.stderr)
        return None
    fams = {}
    for m in re.finditer(r"font-family:\s*'([^']+)'[^}]*?base64,([A-Za-z0-9+/=]+)", css_text):
        f = TTFont(io.BytesIO(base64.b64decode(m.group(2))))
        gs, ok = f.getGlyphSet(), set()
        for cp, g in f.getBestCmap().items():
            if chr(cp).isspace():
                ok.add(cp)
                continue
            pen = BoundsPen(gs)
            gs[g].draw(pen)
            if pen.bounds:
                ok.add(cp)
        fams[m.group(1)] = fams.get(m.group(1), set()) & ok if m.group(1) in fams else ok   # a char must exist in every weight
    _FACE_CACHE[css_text] = fams
    return fams


def glyph_gaps(plan, spec):
    fams = font_cmaps(plan['_brand']['fonts_css_text'])
    if fams is None:
        return []
    p = _TextByFont()
    p.feed(spec['html'])
    gaps = []
    for fam, texts in ((plan['_brand']['display_font'], p.display), (plan['_brand']['ui_font'], p.ui)):
        have = fams.get(fam)
        if have is None:
            gaps.append(f'font {fam!r} is not embedded in {plan["_brand"]["fonts_css_path"]}')
            continue
        miss = sorted({c for c in htmllib.unescape(''.join(texts)) if ord(c) not in have and not c.isspace()})
        if miss:
            gaps.append(f"{fam} lacks {''.join(miss)!r} (U+{', U+'.join(f'{ord(c):04X}' for c in miss)}): it will draw in a fallback font")
    return gaps


def _overlap(a, b):
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw and bx < ax + aw and ay < by + bh and by < ay + ah


def check(plan):
    """Return (errors, warnings). Errors block rendering."""
    errs, warns = [], []
    unsourced = plan['_brand'].get('_unsourced') or []
    if unsourced:
        warns.append(f'brand tokens not traced to the brand source: {unsourced} (carried from earlier code; confirm or replace)')
    names, placed = set(), []
    confetti_n = 0
    for e in plan['elements']:
        n = e.get('name', '?')
        if n in names:
            errs.append(f'{n}: duplicate name')
        names.add(n)
        job = e.get('job') or {}
        if job.get('type') not in JOB_TYPES or not str(job.get('ties_to', '')).strip():
            errs.append(f'{n}: needs job {{type: {"|".join(JOB_TYPES)}, ties_to: what in the footage it serves}}; no job, no element')
        if e.get('kind') == 'confetti':
            confetti_n += 1
        try:
            spec = build(plan, e)
            t = anchor_time(plan, e)
        except (PlanError, TypeError) as ex:
            errs.append(str(ex) if str(ex).startswith(f'{n}:') else f'{n}: {ex}')
            continue
        for g in glyph_gaps(plan, spec):
            (errs if 'not embedded' in g else warns).append(f'{n}: {g}')
        if spec.get('opaque') or e.get('kind') == 'confetti':
            continue                                   # full-frame pieces own the frame on purpose
        if not e.get('xy'):
            errs.append(f'{n}: no xy')
            continue
        rect = [e['xy'][0], e['xy'][1], spec['w'], spec['h']]
        dw, dh = plan['design']
        if rect[0] < 0 or rect[1] < 0 or rect[0] + rect[2] > dw or rect[1] + rect[3] > dh:
            errs.append(f'{n}: {rect} runs off the {dw}x{dh} frame')
        for z, zr in plan['_zones'].items():
            if _overlap(rect, zr) and z not in (e.get('zone_ok') or {}):
                errs.append(f'{n}: box {rect} overlaps zone {z} {zr}; move it, or set zone_ok: {{"{z}": "reason"}}')
        for other, orect, t0, t1 in placed:
            if t < t1 and t0 < t + spec['dur'] and _overlap(rect, orect):
                warns.append(f'{n}: on screen with {other} and they overlap')
        placed.append((n, rect, t, t + spec['dur']))
    if confetti_n > MAX_CONFETTI:
        errs.append(f'{confetti_n} confetti elements; one per video keeps it a payoff')
    return errs, warns


# ---- rendering -----------------------------------------------------------------------------------------------------
def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


class FrameJobLock:
    """One frame job per out_dir. The stills tool takes the same lock, so it can never run during a frame job."""

    def __init__(self, out_dir, what):
        self.path = pathlib.Path(out_dir) / '.frame-job.lock'
        self.what = what

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                pid, what = self.path.read_text().split(' ', 1)
                if int(pid) != os.getpid() and _pid_alive(int(pid)):
                    sys.exit(f'refusing to start {self.what}: {what.strip()} (pid {pid}) is running on {self.path.parent}')
            except ValueError:
                pass
        self.path.write_text(f'{os.getpid()} {self.what}')
        return self

    def __exit__(self, *a):
        try:
            if self.path.read_text().split(' ', 1)[0] == str(os.getpid()):
                self.path.unlink()
        except FileNotFoundError:
            pass


def shoot(args):
    html, w, h, scale, fps, i, d, opaque = args
    png = d / f'f_{i:04d}.png'
    if png.exists():
        return
    # unique per process AND thread: two jobs or two workers never write the same temp page
    pg = d / f'.p_{i:04d}-{os.getpid()}-{threading.get_ident()}.html'
    tmp = d / f'.f_{i:04d}-{os.getpid()}-{threading.get_ident()}.png'
    pg.write_text(html.replace('</body>', (FREEZE % (i / fps)) + '</body>'))
    cmd = [CHROME, '--headless=new', '--disable-gpu', '--hide-scrollbars', f'--force-device-scale-factor={scale}',
           f'--window-size={w},{h}', f'--virtual-time-budget={VIRTUAL_TIME_MS}', f'--screenshot={tmp}', pg.as_uri()]
    if not opaque:
        cmd.insert(4, '--default-background-color=00000000')
    try:
        for attempt in range(SHOT_ATTEMPTS):           # headless Chrome now and then hangs on one shot: time out, retry
            try:
                subprocess.run(cmd, check=True, capture_output=True, timeout=SHOT_TIMEOUT_S)
                break
            except subprocess.TimeoutExpired:
                if attempt == SHOT_ATTEMPTS - 1:
                    raise RuntimeError(f'Chrome hung {SHOT_ATTEMPTS} times on frame {i} of {d.name}')
        tmp.rename(png)                                # a frame appears only when complete
    finally:
        pg.unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)


def active_frames(spec, n, fps):
    wins = list(spec.get('windows') or [(0, spec['dur'])])
    act = sorted({i for i in range(n) if any(a <= i / fps <= b for a, b in wins)} | {0})
    return act


def render_element(plan, e_or_spec, workers=6):
    """Render (or reuse) one element's frames. Returns (dir, n_frames, (px_w, px_h))."""
    spec = e_or_spec if 'html' in e_or_spec else build(plan, e_or_spec)
    d, fps, scale = spec['dir'], plan['fps'], plan['_scale']
    d.mkdir(parents=True, exist_ok=True)
    n = round(spec['dur'] * fps)
    done = d / '.complete'
    if not (done.exists() and len(list(d.glob('f_*.png'))) == n):
        act = active_frames(spec, n, fps)               # idle frames are copied, not rendered
        jobs = [(spec['html'], spec['w'], spec['h'], scale, fps, i, d, bool(spec.get('opaque'))) for i in act]
        with cf.ThreadPoolExecutor(workers) as ex:
            list(ex.map(shoot, jobs))
        for i in range(n):
            f = d / f'f_{i:04d}.png'
            if not f.exists():
                shutil.copyfile(d / f'f_{i - 1:04d}.png', f)
        got = len(list(d.glob('f_*.png')))
        if got != n:
            raise RuntimeError(f'{d}: {got} frames, expected {n}')
        done.write_text(json.dumps({'rendered': len(act), 'copied': n - len(act), 'frames': n}))
    return d, n, (spec['w'] * scale, spec['h'] * scale)


# ---- placement -------------------------------------------------------------------------------------------------------
def placements(plan):
    out = []
    for e in plan['elements']:
        spec = build(plan, e)
        out.append(dict(e=e, spec=spec, t=anchor_time(plan, e)))
    return sorted(out, key=lambda x: x['t'])


def overlay_plan(plan, workers=6, only=None):
    """Render everything that composites over the video; returns [{name, dir, n, size, x, y, t}] in canvas pixels."""
    s, out = plan['_scale'], []
    for p in placements(plan):
        e = p['e']
        if p['spec'].get('opaque') or (only and e['name'] not in only):
            continue                                     # opaque cards are cut in as clips, not overlaid
        d, n, size = render_element(plan, p['spec'], workers)
        xy = e.get('xy') or [0, 0]
        out.append(dict(name=e['name'], dir=str(d), n=n, size=size, x=xy[0] * s, y=xy[1] * s, t=round(p['t'], 3)))
    return out


def sfx_plan(plan):
    """[(kind, output_seconds)] from the same anchors the graphics use."""
    out = []
    for p in placements(plan):
        e = p['e']
        if e.get('sfx'):
            out.append((e['sfx'], p['t']))
        for kind, dt in e.get('sfx_at', []):
            out.append((kind, p['t'] + dt))
    return sorted(out, key=lambda x: x[1])


def count_inputs(args):
    """ffmpeg input index = number of '-i' tokens so far. Never len(list): '-stream_loop -1 -i x' is three tokens, one input."""
    return sum(1 for a in args if a == '-i')


def overlay_args(ovs, base_inputs, fps, base_label='0:v'):
    """-itsoffset inputs plus the overlay chain. Composite BEFORE captions so captions stay on top.
    Returns (extra_inputs, filter_chain_string_or_empty, last_label)."""
    ins, chain, last = [], [], base_label
    for i, o in enumerate(ovs):
        idx = count_inputs(base_inputs) + count_inputs(ins)
        ins += ['-itsoffset', f"{o['t']:.3f}", '-framerate', str(fps), '-i', str(pathlib.Path(o['dir']) / 'f_%04d.png')]
        chain.append(f"[{last}][{idx}:v]overlay={o['x']}:{o['y']}:eof_action=pass:format=auto[ov{i}]")
        last = f'ov{i}'
    return ins, ';'.join(chain), last


# ---- CLI ---------------------------------------------------------------------------------------------------------------
def _fmt(t):
    return f'{int(t // 60)}:{t % 60:05.2f}'


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['check', 'list', 'render', 'ffmpeg'])
    ap.add_argument('plan')
    ap.add_argument('--timeline')
    ap.add_argument('--only', help='comma-separated element names')
    ap.add_argument('--workers', type=int, default=6)
    ap.add_argument('--base-inputs', type=int, default=1, help="how many '-i' inputs precede the overlays (ffmpeg cmd)")
    a = ap.parse_args(argv)
    plan = load_plan(a.plan, a.timeline)
    errs, warns = check(plan)
    for w in warns:
        print('WARN ', w)
    for x in errs:
        print('ERROR', x)
    if errs:
        sys.exit(f'{len(errs)} error(s); fix the plan first')
    if a.cmd == 'check':
        print(f"ok: {len(plan['elements'])} elements, {len(warns)} warning(s)")
        return
    if a.cmd == 'list':
        for p in placements(plan):
            e = p['e']
            print(f"{_fmt(p['t'])}  {e['name']:30} {e['kind']:15} {p['spec']['dur']:4.1f}s xy={e.get('xy')} sfx={e.get('sfx')} "
                  f"job={e['job']['type']}: {e['job']['ties_to']}")
        return
    only = set(a.only.split(',')) if a.only else None
    with FrameJobLock(plan['out_dir'], f'overlays_engine {a.cmd}'):
        if a.cmd == 'render':
            for p in placements(plan):
                if only and p['e']['name'] not in only:
                    continue
                d, n, _ = render_element(plan, p['spec'], a.workers)
                print(p['e']['name'], d, n, 'frames', (d / '.complete').read_text())
        else:
            ovs = overlay_plan(plan, a.workers, only)
            ins, chain, last = overlay_args(ovs, ['-i'] * a.base_inputs, plan['fps'])
            print(json.dumps({'inputs': ins, 'filter': chain, 'last': last}, indent=1))


if __name__ == '__main__':
    main()
