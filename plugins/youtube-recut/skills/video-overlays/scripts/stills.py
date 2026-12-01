#!/usr/bin/env python3
"""Cheap stills before any video render: each overlay element composited over the real frame at its anchor.
One decoded frame per element, no video encode. Use it to judge placement, zones and legibility before spending a render.

  python3 stills.py PLAN.json --bg-video edit.mp4 [--timeline T.json] [--zones] [--only a,b] [--out DIR]
  python3 stills.py PLAN.json --bg-image screenshot.png [--zones]          (layout check before the edit exists)

--bg-video is a render of the edit WITHOUT overlays, read at OUTPUT time (the same clock the overlays land on).
--zones draws the zone map (key display, captions, camera) as outlines so collisions are visible.
Writes OUT/NN-<name>.jpg and OUT/sheet.jpg. Takes the frame-job lock: it refuses to run while a frame job runs.
"""
import argparse, pathlib, subprocess, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import overlays_engine as E  # noqa: E402
from sfx_mix import find_ffmpeg  # noqa: E402

try:
    from PIL import Image, ImageDraw
except ImportError:
    sys.exit('stills.py needs Pillow: pip install pillow')

# fraction of the element's duration to show: after the entrance settles, before the exit starts
STILL_FRAC = {'checklist': 0.97, 'confetti': 0.35}
DEFAULT_FRAC = 0.55
ZONE_COLOR = (255, 60, 60, 255)


def grab(ff, video, t, path, size):
    p = subprocess.run([ff, '-v', 'error', '-y', '-ss', f'{t:.3f}', '-i', str(video), '-frames:v', '1', str(path)],
                       capture_output=True, text=True)
    if p.returncode or not path.exists():
        raise RuntimeError(f'could not grab {video} at {t:.2f}s: {p.stderr[-400:]}')
    return Image.open(path).convert('RGBA').resize(size)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('plan')
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--bg-video')
    src.add_argument('--bg-image')
    ap.add_argument('--timeline')
    ap.add_argument('--zones', action='store_true')
    ap.add_argument('--only')
    ap.add_argument('--out')
    ap.add_argument('--workers', type=int, default=4)
    a = ap.parse_args()
    plan = E.load_plan(a.plan, a.timeline)
    errs, warns = E.check(plan)
    for x in warns + errs:
        print(('ERROR ' if x in errs else 'WARN  ') + x)
    out = pathlib.Path(a.out or pathlib.Path(plan['out_dir']).parent / 'stills')
    out.mkdir(parents=True, exist_ok=True)
    only = set(a.only.split(',')) if a.only else None
    s, canvas = plan['_scale'], tuple(plan['canvas'])
    ff = find_ffmpeg() if a.bg_video else None
    shots = []
    with E.FrameJobLock(plan['out_dir'], 'stills.py'):
        for k, p in enumerate(E.placements(plan)):
            e, spec = p['e'], p['spec']
            if only and e['name'] not in only:
                continue
            d, n, _ = E.render_element(plan, spec, a.workers)
            i = min(n - 1, int(n * e.get('still_frac', STILL_FRAC.get(e['kind'], DEFAULT_FRAC))))
            fg = Image.open(d / f'f_{i:04d}.png').convert('RGBA')
            if spec.get('opaque'):
                bg = fg
            else:
                if a.bg_video:
                    tmp = out / f'.bg-{k}.png'
                    bg = grab(ff, a.bg_video, p['t'] + i / plan['fps'], tmp, canvas)
                    tmp.unlink()
                else:
                    bg = Image.open(a.bg_image).convert('RGBA').resize(canvas)
                xy = e.get('xy') or [0, 0]
                bg.alpha_composite(fg, (xy[0] * s, xy[1] * s))
            if a.zones:
                dr = ImageDraw.Draw(bg)
                for z, (x, y, w, h) in plan['_zones'].items():
                    dr.rectangle([x * s, y * s, (x + w) * s, (y + h) * s], outline=ZONE_COLOR, width=3 * s)
                    dr.text((x * s + 8, y * s + 6), z, fill=ZONE_COLOR)
            f = out / f'{k:02d}-{e["name"]}.jpg'
            bg.convert('RGB').resize(tuple(plan['design'])).save(f, quality=88)
            shots.append(f)
            print(f'{E._fmt(p["t"])}  {f.name}')
    if not shots:
        sys.exit('no stills made')
    cols = 4
    rows = (len(shots) + cols - 1) // cols
    sheet = Image.new('RGB', (cols * 640, rows * 360), (20, 20, 20))
    for j, f in enumerate(shots):
        sheet.paste(Image.open(f).resize((640, 360)), ((j % cols) * 640, (j // cols) * 360))
    sheet.save(out / 'sheet.jpg', quality=85)
    print(len(shots), 'stills;', out / 'sheet.jpg')


if __name__ == '__main__':
    main()
