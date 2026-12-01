#!/usr/bin/env python3
"""Add motion to an existing HTML brand card and render it as a PNG frame sequence with headless Chrome.

The card is reused exactly as built. This script only (1) wraps the characters of named elements in
inline-block spans so they can be staggered without reflow, (2) appends a motion stylesheet before </style>,
and (3) freezes every Web Animation at the frame's time before Chrome takes the screenshot.

Source, one of:
  --html card.html                       a finished card page
  --builder build-cards.py --var OPEN_A  a builder module, imported (its main() must be guarded), read the
                                         string variable; CHROME, W, H, SAFE and BRIGHT are picked up from it

  python animate_card.py --builder path/to/build-cards.py --var OPEN_A \\
      --css opening.css --stagger wordmark:0.30:0.05 --duration 4.0 --out work/cards/opening \\
      --hits sting-hits.json
  python animate_card.py … --frames 0,15,30,45,60,119      # smoke test: render only these frames

Writes  <out>/f_0000.png …  (W*scale x H*scale, 3840x2160 by default)
        <out>/contact-sheet.png   six frames sampled across the animation, labeled with their times
        <out>/motion-report.json  the animation schedule read back from Chrome, the hits it was set against,
                                  title-safe results, and the final-frame vs still comparison
Existing frames are kept (resume); --force re-renders them.

Every rendered frame is checked for size and for bright content inside the title-safe inset (default 64 css
px, BRIGHT 130 luminance, the same rule as build-cards.py, scaled by --scale). The last frame is compared with
a render of the untouched card: if the settled card differs from the ruled still, motion restyled it.
"""
import argparse
import concurrent.futures as cf
import html as htmllib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import numpy as np
from PIL import Image, ImageDraw

DEFAULT_CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'

FREEZE = """<script>
document.fonts.ready.then(() => { const t = %f;
  for (const a of document.getAnimations()) { a.pause(); a.currentTime = t * 1000; }
  document.title = 'ready'; });
</script>"""

SCHEDULE = """<script>
document.fonts.ready.then(() => {
  const rows = document.getAnimations().map(a => {
    const e = a.effect, t = e.getTiming(), el = e.target;
    const cls = el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\\s+/).join('.') : '';
    const txt = el.textContent || '';
    return { el: el.tagName.toLowerCase() + cls + (txt.length >= 1 && txt.length <= 2 ? '[' + txt + ']' : ''),
             name: a.animationName || '', delay: t.delay / 1000, dur: t.duration / 1000 };
  });
  const p = document.createElement('pre'); p.id = 'sched'; p.textContent = JSON.stringify(rows);
  document.body.appendChild(p);
});
</script>"""


# ---------------------------------------------------------------- source ---

def load_source(a):
    meta = {'CHROME': DEFAULT_CHROME, 'W': 1920, 'H': 1080, 'SAFE': 64, 'BRIGHT': 130}
    if a.html:
        page = a.html.read_text()
        src = str(a.html)
    else:
        spec = importlib.util.spec_from_file_location('card_builder', a.builder)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        page = getattr(mod, a.var, None)
        if not isinstance(page, str):
            names = [k for k, v in vars(mod).items() if isinstance(v, str) and '<html' in v]
            sys.exit(f'{a.builder}: no HTML string named {a.var}. Card variables found: {", ".join(names)}')
        for k in meta:
            if isinstance(getattr(mod, k, None), (int, str)):
                meta[k] = getattr(mod, k)
        src = f'{a.builder}:{a.var}'
    if a.size:
        meta['W'], meta['H'] = (int(v) for v in a.size.lower().split('x'))
    if a.chrome:
        meta['CHROME'] = a.chrome
    if '</style>' not in page or '</body>' not in page:
        sys.exit(f'{src}: the card needs a </style> and a </body> to inject motion into')
    return page, src, meta


TOKEN = re.compile(r'&#?\w+;|.', re.S)


def stagger(page, cls, start, step):
    """Wrap every character of the first element carrying class `cls` in an inline-block span with its own
    animation-delay. Tags inside the element (a <br>, say) are kept as they are."""
    pat = re.compile(r"(<(\w+)[^>]*\bclass=(['\"])(?:[^'\"]*\s)?" + re.escape(cls) + r"(?:\s[^'\"]*)?\3[^>]*>)(.*?)(</\2>)", re.S)
    m = pat.search(page)
    if not m:
        sys.exit(f'--stagger: no element with class "{cls}" in the card')
    inner, out, k = m.group(4), [], 0
    for part in re.split(r'(<[^>]+>)', inner):
        if part.startswith('<'):
            out.append(part)
            continue
        for ch in TOKEN.findall(part):
            if ch in '\n\r\t':
                out.append(ch)
                continue
            out.append(f"<span style='display:inline-block;white-space:pre;animation-delay:{start + k * step:.3f}s'>{ch}</span>")
            k += 1
    if k == 0:
        sys.exit(f'--stagger: element "{cls}" has no text to stagger')
    return page[:m.start(4)] + ''.join(out) + page[m.end(4):], k


# ---------------------------------------------------------------- chrome ---

def chrome(meta, scale, args, timeout, retries, label):
    """Run headless Chrome with its own throwaway profile. Headless Chrome occasionally hangs: kill the whole
    process group on timeout and retry."""
    last = ''
    for attempt in range(1, retries + 1):
        prof = tempfile.mkdtemp(prefix='bca-chrome-')
        cmd = [meta['CHROME'], '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
               '--no-default-browser-check', '--mute-audio', f'--user-data-dir={prof}',
               f'--force-device-scale-factor={scale}', f"--window-size={meta['W']},{meta['H']}",
               '--virtual-time-budget=2000', *args]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err = p.communicate(timeout=timeout)
            if p.returncode == 0:
                return out
            last = f'exit {p.returncode}: {err.decode(errors="replace")[-300:]}'
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            last = f'timed out after {timeout}s'
        finally:
            shutil.rmtree(prof, ignore_errors=True)
        print(f'  {label}: attempt {attempt}/{retries} failed ({last})', flush=True)
        time.sleep(attempt)
    raise RuntimeError(f'{label}: Chrome failed {retries} times, last: {last}')


def shot(meta, scale, page, png, timeout, retries, label):
    """Screenshot `page` to `png` through unique temp names, so parallel shots never collide and a half
    written frame never looks finished."""
    tag = uuid.uuid4().hex[:10]
    tmp_html = png.parent / f'.{png.stem}.{tag}.html'
    tmp_png = png.parent / f'.{png.stem}.{tag}.png'
    tmp_html.write_text(page)
    try:
        chrome(meta, scale, [f'--screenshot={tmp_png}', tmp_html.as_uri()], timeout, retries, label)
        with Image.open(tmp_png) as im:
            want = (meta['W'] * scale, meta['H'] * scale)
            if im.size != want:
                raise RuntimeError(f'{label}: got {im.size}, expected {want}')
        tmp_png.replace(png)
    finally:
        tmp_html.unlink(missing_ok=True)
        tmp_png.unlink(missing_ok=True)


def luma(png):
    with Image.open(png) as im:
        return np.asarray(im.convert('L'), dtype=np.int16)


def bleed(png, meta, scale):
    """Edges where content brighter than BRIGHT crosses the title-safe inset (build-cards.py's rule)."""
    y, s, b = luma(png), int(meta['SAFE']) * scale, int(meta['BRIGHT'])
    edges = {'left': y[:, :s], 'right': y[:, -s:], 'top': y[:s, :], 'bottom': y[-s:, :]}
    return [e for e, px in edges.items() if (px > b).any()]


# ---------------------------------------------------------------- report ---

def schedule(meta, scale, page, out, timeout, retries):
    tmp = out / f'.schedule.{uuid.uuid4().hex[:10]}.html'
    tmp.write_text(page.replace('</body>', SCHEDULE + '</body>', 1))
    try:
        dom = chrome(meta, 1, ['--dump-dom', tmp.as_uri()], timeout, retries, 'schedule').decode(errors='replace')
    finally:
        tmp.unlink(missing_ok=True)
    m = re.search(r'<pre id="sched">(.*?)</pre>', dom, re.S)
    return json.loads(htmllib.unescape(m.group(1))) if m else []


def collapse(rows):
    """Fold per-letter rows (same element class and animation) into one line with a delay range."""
    groups = {}
    for r in rows:
        key = (re.sub(r'\[.*\]$', '[letters]', r['el']), r['name'], r['dur'])
        groups.setdefault(key, []).append(r['delay'])
    return sorted(({'el': k[0], 'name': k[1], 'dur': round(k[2], 3), 'start': round(min(d), 3),
                    'last_start': round(max(d), 3), 'end': round(max(d) + k[2], 3), 'count': len(d)}
                   for k, d in groups.items()), key=lambda g: g['start'])


def contact_sheet(out, n, fps, picks, path):
    tw, th = 640, 360
    sheet = Image.new('RGB', (tw * 3, (th + 28) * 2), (24, 24, 27))
    d = ImageDraw.Draw(sheet)
    for k, i in enumerate(picks):
        with Image.open(out / f'f_{i:04d}.png') as im:
            thumb = im.convert('RGB').resize((tw, th), Image.LANCZOS)
        x, y = (k % 3) * tw, (k // 3) * (th + 28)
        sheet.paste(thumb, (x, y + 28))
        d.text((x + 8, y + 8), f'f_{i:04d}  {i / fps:.2f} s', fill=(230, 230, 230))
    sheet.save(path)


# ------------------------------------------------------------------ main ---

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--html', type=pathlib.Path)
    src.add_argument('--builder', type=pathlib.Path)
    ap.add_argument('--var', help='HTML string variable in the builder module (e.g. OPEN_A)')
    ap.add_argument('--css', type=pathlib.Path, required=True, help='motion stylesheet (keyframes + selectors)')
    ap.add_argument('--stagger', action='append', default=[], metavar='CLASS:START:STEP',
                    help='wrap the letters of the element with this class; delays START + i*STEP seconds')
    ap.add_argument('--duration', type=float, required=True, help='seconds; match the audio length')
    ap.add_argument('--fps', type=int, default=30)
    ap.add_argument('--scale', type=int, default=2, help='device scale factor (2 gives 4K from a 1080p card)')
    ap.add_argument('--out', type=pathlib.Path, required=True)
    ap.add_argument('--frames', help='comma list of frame indexes to render (smoke test); default all')
    ap.add_argument('--hits', type=pathlib.Path, help='audio_hits.py JSON; recorded in the report next to the schedule')
    ap.add_argument('--jobs', type=int, default=6)
    ap.add_argument('--timeout', type=float, default=60, help='seconds per Chrome call before it is killed')
    ap.add_argument('--retries', type=int, default=3)
    ap.add_argument('--size', help='WxH of the card in css px when not given by the builder')
    ap.add_argument('--chrome', help='Chrome binary')
    ap.add_argument('--force', action='store_true', help='re-render frames that already exist')
    ap.add_argument('--max-final-diff', type=float, default=0.5,
                    help='percent of pixels the settled last frame may differ from the still (default 0.5)')
    a = ap.parse_args()
    if a.builder and not a.var:
        ap.error('--builder needs --var')
    if not a.css.exists():
        sys.exit(f'{a.css}: not found')

    page, src_name, meta = load_source(a)
    still = page
    letters = {}
    for spec in a.stagger:
        try:
            cls, start, step = spec.split(':')
            page, letters[cls] = stagger(page, cls, float(start), float(step))
        except ValueError:
            sys.exit(f'--stagger {spec}: expected CLASS:START:STEP, e.g. wordmark:0.30:0.05')
    motion = a.css.read_text()
    page = page.replace('</style>', motion + '\n</style>', 1)

    out = a.out
    out.mkdir(parents=True, exist_ok=True)
    n = round(a.duration * a.fps)
    idx = list(range(n)) if not a.frames else sorted({int(v) for v in a.frames.split(',')})
    bad = [i for i in idx if not 0 <= i < n]
    if bad:
        sys.exit(f'--frames {bad}: outside 0..{n - 1}')
    todo = [i for i in idx if a.force or not (out / f'f_{i:04d}.png').exists()]

    print(f'{src_name}: {n} frames at {a.fps} fps, {meta["W"] * a.scale}x{meta["H"] * a.scale}; '
          f'rendering {len(todo)} of {len(idx)} requested', flush=True)

    def work(i):
        png = out / f'f_{i:04d}.png'
        shot(meta, a.scale, page.replace('</body>', (FREEZE % (i / a.fps)) + '</body>', 1), png,
             a.timeout, a.retries, f'f_{i:04d}')
        return i, bleed(png, meta, a.scale)

    bleeds, failed = {}, []
    with cf.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        futs = {ex.submit(work, i): i for i in todo}
        for k, f in enumerate(cf.as_completed(futs), 1):
            try:
                i, e = f.result()
                if e:
                    bleeds[i] = e
            except Exception as exc:          # one frame failing must not hide the others; reported below
                failed.append((futs[f], str(exc)))
            if k % 30 == 0 or k == len(todo):
                print(f'  {k}/{len(todo)}', flush=True)
    if failed:
        for i, msg in sorted(failed):
            print(f'  FAILED f_{i:04d}: {msg}')
        sys.exit(f'{len(failed)} frames failed; rerun the same command to resume')

    # read the real schedule back from Chrome, set it against the hits
    sched = collapse(schedule(meta, a.scale, page, out, a.timeout, a.retries))
    hits = json.loads(a.hits.read_text()) if a.hits else None
    hit_times = [h['t'] for h in hits['hits']] if hits else []
    print('schedule (start -> end, nearest hit):')
    late = []
    for g in sched:
        near = min(hit_times, key=lambda t: abs(t - g['start'])) if hit_times else None
        g['nearest_hit'] = near
        g['offset'] = round(g['start'] - near, 3) if near is not None else None
        rng = f"{g['start']:.2f}-{g['last_start']:.2f}" if g['count'] > 1 else f"{g['start']:.2f}"
        hit = f"   hit {near:.2f} ({g['offset']:+.2f})" if near is not None else ''
        print(f"  {g['el']:<28} {g['name']:<10} start {rng:<11} end {g['end']:.2f}{hit}")
        if g['end'] > a.duration + 1e-6:
            late.append(g['el'])
    if late:
        print(f'  WARNING: animations still running at the card end ({a.duration:.2f} s): {", ".join(late)}')

    # settled last frame vs the untouched still, only when the last frame was rendered
    final = None
    last = out / f'f_{n - 1:04d}.png'
    if last.exists():
        ref = out / '.still.png'
        shot(meta, a.scale, still, ref, a.timeout, a.retries, 'still')
        diff = np.abs(luma(last) - luma(ref)) > 24
        pct = float(diff.mean() * 100)
        ys, xs = np.nonzero(diff)
        box = [int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())] if xs.size else None
        final = {'percent_pixels_changed': round(pct, 3), 'box': box, 'limit': a.max_final_diff}
        ref.unlink(missing_ok=True)
        print(f'final frame vs ruled still: {pct:.3f}% of pixels differ' + (f' inside {box}' if box else ''))

    rendered = sorted(int(p.stem[2:]) for p in out.glob('f_*.png') if p.stem[2:].isdigit())
    picks = [rendered[round(k * (len(rendered) - 1) / 5)] for k in range(6)] if len(rendered) >= 6 else rendered
    if picks:
        contact_sheet(out, n, a.fps, picks, out / 'contact-sheet.png')
        print(f'contact sheet: {out / "contact-sheet.png"} (frames {", ".join(map(str, picks))})')

    report = {'source': src_name, 'css': str(a.css), 'stagger': letters, 'duration': a.duration, 'fps': a.fps,
              'frames_total': n, 'frames_rendered': len(rendered), 'scale': a.scale,
              'size': [meta['W'] * a.scale, meta['H'] * a.scale], 'hits': hits, 'schedule': sched,
              'late': late, 'title_safe_bleed': {f'f_{i:04d}': e for i, e in sorted(bleeds.items())},
              'final_vs_still': final, 'contact_sheet_frames': picks}
    (out / 'motion-report.json').write_text(json.dumps(report, indent=1))

    problems = []
    if bleeds:
        problems.append(f'title-safe bleed on {len(bleeds)} frames, first f_{min(bleeds):04d} {bleeds[min(bleeds)]}')
    if final and final['percent_pixels_changed'] > a.max_final_diff:
        problems.append(f'settled frame differs from the still by {final["percent_pixels_changed"]}% '
                        f'(limit {a.max_final_diff}%): motion changed the layout or style')
    if problems:
        sys.exit('FAIL: ' + '; '.join(problems))
    print(f'ok: {len(rendered)} frames in {out}')


if __name__ == '__main__':
    main()
