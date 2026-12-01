#!/usr/bin/env python3
"""Find every on-screen press of one modifier key (for example Command) in screen recordings,
by template-matching the key glyph inside the recorder's key display (Screen Studio's keycap
overlay, bottom left). Built for flub counters: the transcript is not a reliable source of which
keys were pressed, the key display is.

Proven on a real tutorial edit: Command pressed where Ctrl was meant, 2704 x 1756 Screen Studio
source, key display at x 0, y 1360, w 440, h 336; the Command glyph at x 55-205, y 100-240 of
that box.

Method:
  1. Template: the glyph cropped from one known keycap frame (--template-from FILE:SECONDS),
     or a glyph-sized PNG already cut (--template).
  2. Decode each screen file at --fps, cropped to the glyph window, gray, rawvideo pipe with
     -fps_mode passthrough (without it ffmpeg may duplicate or drop frames and the clock drifts).
  3. Normalized cross-correlation of each frame against the template; frames with std < 5
     (blank key display) are skipped; score > --threshold is a hit.
  4. Hits within --gap seconds of each other are one event.
  5. A contact sheet of each event's full key display, so a person (or Claude reading the image)
     reads the WHOLE chord (Cmd R, Cmd A, Cmd S, Cmd Space) and decides slip versus legit use.

Validation is not optional. Pass at least one --known FILE:SECONDS where the key is known to be
on screen; the script fails (exit 2) if any known positive is not inside an event. A zero-hit
file is only trusted after the detector has found a known positive. The template's own frame
does not count as a known positive (it matches itself by construction). --unvalidated skips the
requirement and stamps the output as unvalidated.

Optional mapping into the edit: --timeline timeline.json (the overlays_engine schema) with one
--clip CLIP_ID=SCREEN_FILE per clip. Each event then lists, per clip cut from its file, the
output time, or "cut" when the press falls in a removed span.

Usage:
  keystroke_scan.py SCREEN.mp4 [...] --template-from take01.mp4:660 --known take02.mp4:42.5 \
      --out scan/ [--key-box 0,1360,440,336] [--glyph-box 55,100,150,140] [--threshold 0.6] [--fps 4]

Writes OUT/events.json and OUT/events.png (contact sheet), and OUT/template.png.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

BLANK_STD = 5.0          # key display empty: nothing to match
KNOWN_TOL = 1.0          # a known positive counts if an event spans within this many seconds of it
SHEET_H = 336


def ffmpeg_bin():
    ff = os.environ.get('FFMPEG') or shutil.which('ffmpeg')
    if not ff:
        venv = Path.home() / '.cache/youtube-recut/venv/lib/python3.11/site-packages/imageio_ffmpeg/binaries'
        found = sorted(venv.glob('ffmpeg-*')) if venv.exists() else []
        ff = str(found[0]) if found else None
    if not ff:
        sys.exit('keystroke_scan: no ffmpeg found (set FFMPEG=)')
    return ff


def box(s):
    v = [int(x) for x in s.split(',')]
    if len(v) != 4 or v[2] <= 0 or v[3] <= 0:
        raise argparse.ArgumentTypeError(f'box must be x,y,w,h with positive w,h: {s}')
    return v


def file_time(s):
    f, _, t = s.rpartition(':')
    if not f:
        raise argparse.ArgumentTypeError(f'expected FILE:SECONDS, got {s}')
    return f, float(t)


def probe_size(ff, path):
    probe = shutil.which('ffprobe') or str(Path(ff).with_name('ffprobe'))
    if not Path(probe).exists() and not shutil.which(probe):
        return None
    r = subprocess.run([probe, '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=width,height',
                        '-of', 'csv=p=0', path], capture_output=True, text=True)
    try:
        w, h = r.stdout.strip().split(',')[:2]
        return int(w), int(h)
    except ValueError:
        return None


def grab(ff, path, t, crop):
    """One gray frame at t seconds, cropped to x,y,w,h, as a uint8 array."""
    x, y, w, h = crop
    r = subprocess.run([ff, '-v', 'error', '-ss', f'{t:.3f}', '-i', path, '-frames:v', '1',
                        '-vf', f'crop={w}:{h}:{x}:{y},format=gray', '-f', 'rawvideo', '-'], capture_output=True)
    if r.returncode or len(r.stdout) < w * h:
        sys.exit(f'keystroke_scan: could not read a frame at {t}s from {path}: {r.stderr.decode()[-300:]}')
    return np.frombuffer(r.stdout[:w * h], np.uint8).reshape(h, w)


def norm(a):
    a = a.astype(float)
    sd = a.std()
    return None if sd < BLANK_STD else (a - a.mean()) / sd


def scan(ff, path, crop, tmpl, fps, threshold):
    x, y, w, h = crop
    p = subprocess.Popen([ff, '-v', 'error', '-i', path, '-vf', f'fps={fps},crop={w}:{h}:{x}:{y},format=gray',
                          '-fps_mode', 'passthrough', '-f', 'rawvideo', '-'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    hits, i, n = [], 0, w * h
    while True:
        b = p.stdout.read(n)
        if len(b) < n:
            break
        a = norm(np.frombuffer(b, np.uint8).reshape(h, w))
        if a is not None:
            s = float((a * tmpl).mean())
            if s > threshold:
                hits.append((round(i / fps, 3), round(s, 3)))
        i += 1
    err = p.stderr.read().decode()
    if p.wait() != 0:
        sys.exit(f'keystroke_scan: ffmpeg failed on {path}: {err[-300:]}')
    return hits, i


def group(hits, gap):
    events = []
    for t, s in hits:
        if events and t - events[-1]['end'] <= gap:
            e = events[-1]
            e['end'], e['peak'], e['frames'] = t, max(e['peak'], s), e['frames'] + 1
        else:
            events.append(dict(start=t, end=t, peak=s, frames=1))
    return events


def map_to_edit(events, path, clips, timeline, fps_out):
    sys.path.insert(0, str(Path(__file__).parent))
    from overlays_engine import out_time
    for e in events:
        e['edit'] = []
        for cid, f in clips.items():
            if Path(f).resolve() != Path(path).resolve() or cid not in timeline:
                continue
            pcs = timeline[cid]
            mid = (e['start'] + e['end']) / 2
            inside = any(pc['a'] <= mid <= pc['b'] for pc in pcs)
            e['edit'].append(dict(clip=cid, out=round(out_time(pcs, mid, fps_out), 3) if inside else 'cut'))


def sheet(ff, rows, key_box, out_png):
    if not rows:
        Image.new('RGB', (440, 60), 'white').save(out_png)
        return
    tiles = []
    for path, e in rows:
        t = min(e['start'] + 0.25, e['end'])
        img = Image.fromarray(grab(ff, path, t, key_box)).convert('RGB')
        img = img.resize((int(img.width * SHEET_H / img.height), SHEET_H))
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, img.width, 22], fill='black')
        d.text((4, 4), f'{Path(path).name[-28:]} {e["start"]:.2f}s  ncc {e["peak"]:.2f}', fill='white')
        tiles.append(img)
    W = sum(t.width for t in tiles)
    out = Image.new('RGB', (W, SHEET_H), 'white')
    x = 0
    for t in tiles:
        out.paste(t, (x, 0))
        x += t.width
    out.save(out_png)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('screens', nargs='+')
    ap.add_argument('--key-box', type=box, default=[0, 1360, 440, 336], help='key display x,y,w,h in source px')
    ap.add_argument('--glyph-box', type=box, default=[55, 100, 150, 140], help='glyph x,y,w,h inside the key box')
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--template', help='glyph-sized PNG (same w,h as --glyph-box)')
    g.add_argument('--template-from', type=file_time, help='FILE:SECONDS of a frame with the key on screen')
    ap.add_argument('--known', type=file_time, action='append', default=[], help='FILE:SECONDS known positive (repeat)')
    ap.add_argument('--unvalidated', action='store_true', help='run without a known positive; output is stamped')
    ap.add_argument('--threshold', type=float, default=0.6)
    ap.add_argument('--fps', type=float, default=4.0)
    ap.add_argument('--gap', type=float, default=1.0, help='hits closer than this are one event (s)')
    ap.add_argument('--timeline', help='overlays_engine timeline JSON, to map events into the edit')
    ap.add_argument('--clip', action='append', default=[], help='CLIP_ID=SCREEN_FILE (repeat), used with --timeline')
    ap.add_argument('--edit-fps', type=float, default=30.0)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    tpl_path = a.template_from[0] if a.template_from else None
    knowns = [k for k in a.known if not (a.template_from and Path(k[0]).resolve() == Path(tpl_path).resolve()
                                         and abs(k[1] - a.template_from[1]) <= KNOWN_TOL)]
    if len(knowns) < len(a.known):
        print('keystroke_scan: a --known at the template frame does not count (it matches itself by construction)')
    if not knowns and not a.unvalidated:
        sys.exit('keystroke_scan: refusing to run without a known positive. Pass --known FILE:SECONDS for a press '
                 'you have seen on screen (not the template frame), or --unvalidated to accept an untrusted result.')
    missing = [k[0] for k in knowns if Path(k[0]).resolve() not in {Path(s).resolve() for s in a.screens}]
    if missing:
        sys.exit(f'keystroke_scan: known positive files must also be scanned: {missing}')

    ff = ffmpeg_bin()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    kx, ky, kw, kh = a.key_box
    gx, gy, gw, gh = a.glyph_box
    if gx + gw > kw or gy + gh > kh:
        sys.exit('keystroke_scan: --glyph-box leaves --key-box')
    crop = [kx + gx, ky + gy, gw, gh]

    if a.template:
        t_img = np.asarray(Image.open(a.template).convert('L'))
        if t_img.shape != (gh, gw):
            sys.exit(f'keystroke_scan: template is {t_img.shape[1]}x{t_img.shape[0]}, glyph box is {gw}x{gh}')
    else:
        t_img = grab(ff, tpl_path, a.template_from[1], crop)
    Image.fromarray(t_img).save(out / 'template.png')
    tmpl = norm(t_img)
    if tmpl is None:
        sys.exit('keystroke_scan: template is blank (std < 5); the key is not on screen at that frame')

    clips = dict(c.split('=', 1) for c in a.clip)
    timeline = None
    if a.timeline:
        timeline = {x['id']: x['pieces'] for x in json.loads(Path(a.timeline).read_text())}
        for cid in clips:
            if cid not in timeline:
                print(f'keystroke_scan: warning, clip {cid} is not in the timeline')

    result = dict(validated=not a.unvalidated or bool(knowns), threshold=a.threshold, fps=a.fps, gap=a.gap,
                  key_box=a.key_box, glyph_box=a.glyph_box,
                  template=f'{tpl_path}:{a.template_from[1]}' if a.template_from else a.template, files={})
    rows = []
    for s in a.screens:
        size = probe_size(ff, s)
        if size and (kx + kw > size[0] or ky + kh > size[1]):
            sys.exit(f'keystroke_scan: key box {a.key_box} leaves the {size[0]}x{size[1]} frame of {s}')
        hits, frames = scan(ff, s, crop, tmpl, a.fps, a.threshold)
        ev = group(hits, a.gap)
        if timeline:
            map_to_edit(ev, s, clips, timeline, a.edit_fps)
        result['files'][s] = dict(frames=frames, seconds=round(frames / a.fps, 2), events=ev)
        rows += [(s, e) for e in ev]
        print(f'{Path(s).name}: {frames} frames, {len(hits)} hits, {len(ev)} events', flush=True)
        for e in ev:
            print(f'   {e["start"]:8.2f} to {e["end"]:8.2f} s  peak {e["peak"]:.2f}  {e.get("edit", "")}')

    failed = []
    for f, t in knowns:
        evs = next(v['events'] for k, v in result['files'].items() if Path(k).resolve() == Path(f).resolve())
        ok = any(e['start'] - KNOWN_TOL <= t <= e['end'] + KNOWN_TOL for e in evs)
        print(f'known positive {Path(f).name}:{t} -> {"FOUND" if ok else "MISSED"}')
        if not ok:
            failed.append(f'{f}:{t}')
    result['known'] = [dict(file=f, t=t, found=f'{f}:{t}' not in failed) for f, t in knowns]
    if failed:
        result['validated'] = False
    (out / 'events.json').write_text(json.dumps(result, indent=1))
    sheet(ff, rows, a.key_box, out / 'events.png')
    print(f'wrote {out / "events.json"} and {out / "events.png"} ({len(rows)} events)')
    if a.unvalidated and not knowns:
        print('UNVALIDATED: zero-hit files prove nothing until the detector finds a known positive')
    if failed:
        print(f'keystroke_scan: detector missed known positives {failed}; lower --threshold or recut the template, '
              'and trust nothing from this run', file=sys.stderr)
        sys.exit(2)


if __name__ == '__main__':
    main()
