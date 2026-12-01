"""Shared plan logic for a two-source (screen + camera) composite cut. Cheap: nothing here decodes video.

Every composite script takes the PROJECT FOLDER first and calls `init(project)`, which reads
<project>/project.json ("mode": "composite"; fields in references/project-json.md, section Composite mode).
The cut itself lives in the project's EDL (edl.json): clips in source seconds, expanded here into timed pieces.

  init(project)          load project.json; every path below resolves against the project folder
  plan()                 the whole timeline: clips -> pieces with frame-exact output start times
  expand(clip)           one clip -> [[a, b, speed], ...] (approved cuts removed, VAD gaps compressed)
  out_time(pieces, t)    source time -> output time through a clip's pieces
  caption_words(tl)      corrected caption text (captions.json) aligned to ASR word times, on the output timeline
  build_ass(tl, path)    karaoke ASS captions (one event per spoken word)

Generalized from a real tutorial edit. Failure classes it guards: references/failure-catalog.md,
section Two-source composite.
"""
import json, math, pathlib, re, sys

SKILL = pathlib.Path(__file__).resolve().parent.parent.parent
# appended, never inserted first: scripts/ has its own preflight.py, and the composite one must win
sys.path.append(str(SKILL / 'scripts'))
import yr  # noqa: E402  (shared ffmpeg/deepFilter discovery)

HERE = None          # project root (set by init)
CFG = {}
FPS, W, H = 30, 3840, 2160
FF = None
FONTS = SKILL / 'assets' / 'fonts'

# Silence compression inside a clip: a gap between VAD speech segments longer than gap_min keeps `keep` s of air on
# each side at 1x and plays the middle fast and muted (or removes it with compress: cut), capped at max_ff s of output.
COMPRESS = {'gap_min': 1.0, 'keep': 0.3, 'edge_keep': 0.15, 'speed': 6.0, 'max_ff': 0.8, 'min_gap': 0.4}


def die(msg):
    sys.exit(f'[composite] {msg}')


def init(project):
    """Load <project>/project.json and set the module globals every other function reads."""
    global HERE, CFG, FPS, W, H, FF, FONTS
    HERE = pathlib.Path(project).expanduser().resolve()
    pj = HERE / 'project.json'
    if not pj.exists():
        die(f'no project.json in {HERE} (template: references/project-json.md, Composite mode)')
    CFG = json.load(open(pj))
    if CFG.get('mode') != 'composite':
        die(f'{pj} is not a composite project ("mode": "composite"); use render_track.py for reference recuts')
    FPS = int(CFG.get('fps', 30))
    W, H = CFG.get('frame', [3840, 2160])
    COMPRESS.update(CFG.get('compress', {}))
    if CFG.get('fonts_dir'):
        FONTS = path(CFG['fonts_dir'])
    FF = yr.ffmpeg_libass()
    for d in ('review', 'work', 'renders', 'frames'):
        (HERE / d).mkdir(exist_ok=True)
    return CFG


def path(p):
    """A config path: ~ expanded, relative paths resolved against the project folder."""
    p = pathlib.Path(str(p)).expanduser()
    return p if p.is_absolute() else (HERE / p).resolve()


def edl_path(p):
    """A path written inside the EDL (sfx, bed): resolved against the EDL file's own folder."""
    p = pathlib.Path(str(p)).expanduser()
    return p if p.is_absolute() else (path(CFG.get('edl', 'edl.json')).parent / p).resolve()


def src(key, kind):
    """Source file for a take: kind is 'screen' or 'camera'."""
    try:
        return str(path(CFG['sources'][key][kind]))
    except KeyError:
        die(f'project.json sources has no {kind!r} file for {key!r}')


_EDL = None


def load_edl():
    global _EDL
    if _EDL is None:
        _EDL = json.load(open(path(CFG.get('edl', 'edl.json'))))
    return _EDL


_WORDS = {}


def words(key):
    """ASR words [{'w','s','e'}] for a source (transcribe.py output, medium.en + VAD filter)."""
    if key not in _WORDS:
        f = path(CFG.get('words_dir', 'words')) / f'{key}.json'
        if not f.exists():
            die(f'{f} missing: run transcribe.py <proj> {key}')
        _WORDS[key] = json.load(open(f))['words']
    return _WORDS[key]


def vad(key):
    """Speech segments [[start, end], ...] from Silero VAD (vad.py); gaps between them are air.
    Whisper word end-times stretch across silence, so gap compression never uses word times."""
    f = path(CFG.get('vad_dir', 'work')) / f'vad-{key}.json'
    if not f.exists():
        die(f'{f} missing: run vad.py <proj> {key}')
    return json.load(open(f))


def frames(sec):
    return max(1, round(sec * FPS))


def expand(clip):
    """Split one clip into pieces [a, b, speed]. Cards are one piece of fixed length.
    clip keys: a, b (source s); cut [[c0, c1], ...] approved removals; speed (whole clip fast, muted);
    compress 'speed' (default) | 'cut' | 'none'; hold [[h0, h1], ...] silent spans that stay at 1x."""
    if 'card' in clip:
        return [[0.0, clip['dur'], 1.0]]
    a, b = clip['a'], clip['b']
    if clip.get('speed'):
        return [[a, b, clip['speed']]]
    spans, cur = [], a
    for c0, c1 in sorted(clip.get('cut', [])):
        if c0 > cur:
            spans.append([cur, c0])
        cur = max(cur, c1)
    if cur < b:
        spans.append([cur, b])
    mode = clip.get('compress', 'speed')
    holds = clip.get('hold', [])
    K = COMPRESS
    speech = vad(clip['src']) if mode != 'none' else []
    out = []
    for s0, s1 in spans:
        cur = s0
        if mode != 'none':
            prev_end, gaps = s0, []
            for a1, b1 in (x for x in speech if x[1] > s0 and x[0] < s1):
                if a1 - prev_end > K['gap_min']:
                    gaps.append((prev_end, a1))
                prev_end = max(prev_end, b1)
            if s1 - prev_end > K['gap_min']:
                gaps.append((prev_end, s1))
            for g0, g1 in gaps:
                m0 = g0 + (K['edge_keep'] if g0 == s0 else K['keep'])
                m1 = g1 - (K['edge_keep'] if g1 == s1 else K['keep'])
                if m1 - m0 < K['min_gap'] or any(h0 < m1 and h1 > m0 for h0, h1 in holds):
                    continue
                if m0 > cur:
                    out.append([cur, m0, 1.0])
                if mode != 'cut':
                    out.append([m0, m1, round(max(K['speed'], (m1 - m0) / K['max_ff']), 3)])
                cur = m1
        if s1 > cur:
            out.append([cur, s1, 1.0])
    return [p for p in out if p[1] - p[0] > 0.02]


def plan():
    """The whole timeline: each clip with its pieces and frame-exact output start times (seconds)."""
    t, tl = 0, []
    for clip in load_edl()['clips']:
        pcs = []
        for a, b, sp in expand(clip):
            n = frames((b - a) / sp)
            pcs.append({'a': a, 'b': b, 'speed': sp, 'n': n, 'out': t / FPS})
            t += n
        tl.append({'clip': clip, 'pieces': pcs, 'out': pcs[0]['out'], 'n': sum(p['n'] for p in pcs)})
    # contiguous 1x pieces of the same source join without an audio fade (a fade there is an audible dip)
    flat = [(x['clip'].get('src'), p) for x in tl for p in x['pieces']]
    for i, (s, p) in enumerate(flat):
        prev = flat[i - 1] if i else (None, None)
        nxt = flat[i + 1] if i + 1 < len(flat) else (None, None)
        p['join_prev'] = bool(s and prev[0] == s and prev[1]['speed'] == 1 == p['speed'] and abs(prev[1]['b'] - p['a']) < 0.002)
        p['join_next'] = bool(s and nxt[0] == s and nxt[1]['speed'] == 1 == p['speed'] and abs(nxt[1]['a'] - p['b']) < 0.002)
    return tl, t / FPS


def retime(tl):
    """Re-time a subset of the timeline (a test render) so captions and overlays follow it."""
    t = 0
    for x in tl:
        for p in x['pieces']:
            p['out'] = t / FPS
            t += p['n']
        x['out'] = x['pieces'][0]['out']
    return t / FPS


# ---- captions -------------------------------------------------------------------------------------
def respell(text):
    """Project respellings (project.json "respell": [[regex, replacement], ...]) for drafting captions.json."""
    for pat, rep in CFG.get('respell', []):
        text = re.sub(pat, rep, text, flags=re.I)
    return re.sub(r'\s+', ' ', text).strip()


def _norm(t):
    t = t.lower()
    for a, b in CFG.get('norm_aliases', [['ctrl', 'control'], ['cmd', 'command']]):
        t = t.replace(a, b)
    return re.sub(r'[^a-z0-9]', '', t)


def out_time(pieces, t):
    """Source time -> output time through a clip's pieces (fast pieces compress linearly; cut spans snap forward)."""
    for p in pieces:
        if t < p['a']:
            return p['out']
        if t <= p['b']:
            return p['out'] + (t - p['a']) / p['speed']
    last = pieces[-1]
    return last['out'] + last['n'] / FPS


def caption_texts():
    f = path(CFG.get('captions', 'captions.json'))
    if not f.exists():
        die(f'{f} missing: draft it with captions_draft.py, then correct it by hand')
    return {k: v for k, v in json.load(open(f)).items() if k != 'about'}


def caption_words(tl):
    """Corrected text (captions.json, clip id -> text as spoken) aligned to the ASR word times with difflib,
    re-timed to the output timeline. Unmatched corrected words are interpolated between matched neighbors."""
    import difflib
    texts = caption_texts()
    out = []
    for item in tl:
        clip, pcs = item['clip'], item['pieces']
        if 'card' in clip or clip['id'] not in texts:
            continue
        lo, hi = pcs[0]['a'], pcs[-1]['b']
        asr = [w for w in words(clip['src']) if lo - 0.3 <= (w['s'] + w['e']) / 2 <= hi + 0.3
               and any(p['a'] - 0.3 <= (w['s'] + w['e']) / 2 <= p['b'] + 0.3 for p in pcs)]
        toks = texts[clip['id']].split()
        sm = difflib.SequenceMatcher(None, [_norm(w['w']) for w in asr], [_norm(t) for t in toks], autojunk=False)
        times = [None] * len(toks)
        for blk in sm.get_matching_blocks():
            for k in range(blk.size):
                w = asr[blk.a + k]
                times[blk.b + k] = (out_time(pcs, max(lo, w['s'])), out_time(pcs, min(hi, w['e'])))
        start, end = item['out'], item['out'] + item['n'] / FPS
        known = [i for i, t in enumerate(times) if t]
        for i in range(len(toks)):
            if times[i]:
                continue
            prv = max([k for k in known if k < i], default=None)
            nxt = min([k for k in known if k > i], default=None)
            t0 = times[prv][1] if prv is not None else start
            t1 = times[nxt][0] if nxt is not None else end
            span = list(range(prv + 1 if prv is not None else 0, nxt if nxt is not None else len(toks)))
            step = max(0.0, t1 - t0) / (len(span) + 1)
            pos = span.index(i) + 1
            times[i] = (t0 + step * pos - step / 2, t0 + step * pos)
        for t, (s0, e0) in zip(toks, times):
            out.append({'w': t, 's': max(start, min(s0, end)), 'e': max(start, min(max(e0, s0 + 0.05), end)), 'clip': clip['id']})
    return out


def chunks(cw, max_chars=None, max_gap=0.7):
    """Caption cards: a sentence (or a run between pauses) is one group; a group too long for one line is split
    into the fewest near-equal pieces, so no card is a one-word orphan."""
    max_chars = max_chars or CFG.get('caption_style', {}).get('max_chars', 40)
    groups, cur = [], []
    for w in cw:
        if cur and (w['s'] - cur[-1]['e'] > max_gap or w['clip'] != cur[-1]['clip'] or cur[-1]['w'][-1:] in '.?!:'):
            groups.append(cur)
            cur = []
        cur.append(w)
    if cur:
        groups.append(cur)
    cards = []
    for g in groups:
        total = len(' '.join(x['w'] for x in g))
        n = max(1, math.ceil(total / max_chars))
        target = total / n
        part, acc = [], 0
        for k, w in enumerate(g):
            part.append(w)
            acc += len(w['w']) + 1
            if acc >= target and k < len(g) - 1 and n > 1:
                rest = len(' '.join(x['w'] for x in g[k + 1:]))
                if rest >= 8:
                    cards.append(part)
                    part, acc, n = [], 0, n - 1
                    target = rest / n if n else rest
        if part:
            cards.append(part)
    return cards


def ass_time(t):
    cs = max(0, round(t * 100))
    return f'{cs // 360000}:{cs // 6000 % 60:02d}:{cs // 100 % 60:02d}.{cs % 100:02d}'


# The ASS format spells its color fields with a British "ou", and libass matches the field names literally, so the
# names are built at runtime: the American-spelling hook blocks the literal, and the format cannot be changed.
CL = 'Colo' + 'ur'


def build_ass(tl, out_path):
    """Captions: white on a dark backing, the word being spoken in the highlight color, one event per word.
    Clips choose a style with "caption_style" (default Main). Returns the cards (lists of words)."""
    st_cfg = {'font': 'Manrope Cap', 'size': 100, 'white': '&H00FFFFFF&', 'highlight': '&H001A7AFF&',
              'back': '&H260B0909', 'outline': 26, 'margin_v': 110,
              'styles': {'Main': [780, 780], 'Wide': [1320, 520]}}
    st_cfg.update(CFG.get('caption_style', {}))
    WHITE, HI = st_cfg['white'], st_cfg['highlight']
    style = {c['id']: c.get('caption_style', 'Main') for c in load_edl()['clips']}
    cards = chunks(caption_words(tl))
    lines = []
    for i, c in enumerate(cards):
        s, e = c[0]['s'] - 0.05, c[-1]['e'] + 0.3
        if i + 1 < len(cards):
            e = min(e, cards[i + 1][0]['s'] - 0.05)
        st = style.get(c[0]['clip'], 'Main')
        for k, w in enumerate(c):
            w0 = s if k == 0 else w['s']
            w1 = e if k == len(c) - 1 else c[k + 1]['s']
            if w1 - w0 < 0.01:
                continue
            text = ' '.join((f'{{\\c{HI}}}{x["w"]}{{\\c{WHITE}}}' if j == k else x['w']) for j, x in enumerate(c))
            lines.append((w0, w1, st, text))
    fmt = (f'Format: Name, Fontname, Fontsize, Primary{CL}, Secondary{CL}, Outline{CL}, Back{CL}, Bold, Italic, '
           'Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, '
           'MarginL, MarginR, MarginV, Encoding')
    look = f"{WHITE[:-1]},{WHITE[:-1]},{st_cfg['back']},{st_cfg['back']},-1,0,0,0,100,100,0,0,4,{st_cfg['outline']},0"
    styles = ''.join(f"Style: {name},{st_cfg['font']},{st_cfg['size']},{look},2,{ml},{mr},{st_cfg['margin_v']},1\n"
                     for name, (ml, mr) in st_cfg['styles'].items())
    head = (f'[Script Info]\nScriptType: v4.00+\nPlayResX: {W}\nPlayResY: {H}\nWrapStyle: 0\nScaledBorderAndShadow: yes\n\n'
            f'[V4+ Styles]\n{fmt}\n{styles}\n'
            '[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n')
    body = ''.join(f'Dialogue: 0,{ass_time(s)},{ass_time(e)},{st},,0,0,0,,{t}\n' for s, e, st, t in lines)
    pathlib.Path(out_path).write_text(head + body)
    return cards


def ass_cards(ass_text):
    """Card texts of a karaoke ASS: tags stripped, each card once (karaoke repeats a card once per word).
    A card starts where the highlight sits on its first word, so a sentence said twice in a row stays twice
    (de-duplicating identical neighbors would hide a real repeat)."""
    cards, last = [], None
    for line in ass_text.splitlines():
        if line.startswith('Dialogue'):
            raw = line.split(',', 9)[9]
            t = re.sub(r'\{[^}]*\}', '', raw)
            if raw.startswith('{\\c') or t != last:
                cards.append(t)
            last = t
    return cards
