#!/usr/bin/env python3
"""Prove a cutout's matte lines up with its camera on EVERY frame, using the real filter graph.

  validate_alignment.py --meta work/mattes/take02-12-20.json [--size 660x880] [--no-mirror] [--fade 0.22]

A still cannot validate a cutout: a single frame cannot drift. This runs three checks:

  A. Frame count: the matte file has round(min(span, duration - start) * fps) frames (+/- 2).
  B. Graph pairing: the real cutout graph (camera + matte -> alphamerge) is run, its alpha is pulled
     out with alphaextract into a raw pipe (with -fps_mode passthrough), and compared frame by frame
     to the matte file put through the same matte chain alone. Offset 0 must disagree by < 1% on
     every frame AND be the best of offsets -2..+2 (a one-frame slip on a still presenter measured
     only 0.35%, under the 1% bar, so the bar alone would miss it).
  C. Content (default on, --samples 0 to skip): sampled camera frames are segmented again by Vision,
     straight from the camera, and matched to the matte file at offsets -2..+2. The best match must be
     offset 0. This catches drift inside the matte file itself, which B cannot see.

Disagreement = fraction of pixels whose alpha is on opposite sides of 50%.
Exit 0 on pass, 1 on fail. Only python3 + numpy + ffmpeg (+ the segment binary for C).
"""
import argparse
import pathlib
import shutil
import subprocess
import sys

import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cutout_filter as CF  # noqa: E402
import make_matte as MM  # noqa: E402

MAX_DISAGREE = 0.01
OFFSETS = range(-2, 3)
CONTENT_MARGIN = 0.002       # offset 0 may lose to a neighbor by at most this much in check C


def raw_frames(cmd, w, h):
    assert '-fps_mode' in cmd and cmd[cmd.index('-fps_mode') + 1] == 'passthrough', 'raw pipe without passthrough (rule 1)'
    p = subprocess.run(cmd, capture_output=True)
    if p.returncode:
        sys.exit(f'ffmpeg failed:\n{p.stderr.decode(errors="replace")[-2000:]}')
    data = np.frombuffer(p.stdout, dtype=np.uint8)
    if data.size % (w * h):
        sys.exit(f'raw output is not a whole number of {w}x{h} frames')
    return data.reshape(-1, h, w)


def disagree(a, b):
    return float(np.mean((a > 127) != (b > 127)))


def table(A, B):
    """rows[k][o] = disagreement of A[k] against B[k+o], None when out of range."""
    rows = []
    for k in range(len(A)):
        rows.append({o: disagree(A[k], B[k + o]) if 0 <= k + o < len(B) else None for o in OFFSETS})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--meta', required=True, help='sidecar JSON from make_matte.py')
    ap.add_argument('--size', default='660x880')
    ap.add_argument('--mirror', dest='mirror', action='store_true', default=True)
    ap.add_argument('--no-mirror', dest='mirror', action='store_false')
    ap.add_argument('--fade', type=float, default=CF.DEFAULT_FADE)
    ap.add_argument('--samples', type=int, default=5, help='frames to re-segment for check C (0 skips)')
    ap.add_argument('--segment')
    ap.add_argument('--ffmpeg')
    ap.add_argument('--ffprobe', default=shutil.which('ffprobe') or 'ffprobe')
    a = ap.parse_args()

    ff = CF.ffmpeg_bin(a.ffmpeg)
    meta = CF.load_meta(a.meta)
    fps, crop, start, span = meta['fps'], meta['crop'], meta['start'], meta['span']
    cam, matte = meta['camera'], meta['matte']
    w, h = (int(v) for v in a.size.lower().split('x'))
    failed = []

    # A. frame count
    info = MM.probe(a.ffprobe, cam, 'format=duration', stream=False)
    want = MM.expected_frames(span, float(info['format']['duration']), start, fps)
    got = MM.count_frames(a.ffprobe, matte)
    print(f'A  frame count: matte {got}, expected {want}', 'PASS' if abs(got - want) <= MM.FRAME_TOLERANCE else 'FAIL')
    if abs(got - want) > MM.FRAME_TOLERANCE:
        failed.append('A')

    # B. real graph alpha vs matte through the same chain
    graph = (CF.cutout_chain('0:v', '1:v', 'presenter', crop, w, h, fps, a.mirror, a.fade)
             + ';[presenter]alphaextract,format=gray[a]')
    comp = [ff, '-v', 'error', '-ss', f'{start:.3f}', '-t', f'{span:.3f}', '-i', cam, '-i', matte,
            '-filter_complex', graph, '-map', '[a]', '-fps_mode', 'passthrough', '-f', 'rawvideo', '-pix_fmt', 'gray', '-']
    ref = [ff, '-v', 'error', '-i', matte, '-filter_complex', CF.matte_chain('0:v', 'm', w, h, fps, a.mirror, a.fade),
           '-map', '[m]', '-fps_mode', 'passthrough', '-f', 'rawvideo', '-pix_fmt', 'gray', '-']
    A = raw_frames(comp, w, h)
    B = raw_frames(ref, w, h)
    rows = table(A, B)
    zero = [r[0] for r in rows if r[0] is not None]
    worst = int(np.argmax(zero)) if zero else -1
    print(f'B  graph pairing: {len(A)} composite frames, {len(B)} matte frames')
    for o in OFFSETS:
        vals = [r[o] for r in rows if r[o] is not None]
        if vals:
            print(f'     offset {o:+d}: mean {np.mean(vals):.4%}  max {np.max(vals):.4%}')
    # a one-frame slip on a still presenter can stay under 1%, so offset 0 must also be the best match
    slips = [k for k, r in enumerate(rows) if r[0] is not None and min(v for v in r.values() if v is not None) < r[0]]
    okB = bool(zero) and max(zero) < MAX_DISAGREE and len(A) == len(B) and not slips
    print(f'   offset 0 worst frame {worst}: {max(zero) if zero else float("nan"):.4%}', 'PASS' if okB else 'FAIL')
    if not okB:
        bad = [k for k, r in enumerate(rows) if r[0] is not None and r[0] >= MAX_DISAGREE]
        print(f'   frames over {MAX_DISAGREE:.0%}: {bad[:20]}{" ..." if len(bad) > 20 else ""}')
        if slips:
            print(f'   frames where a neighbor offset matches better than 0: {slips[:20]}')
        if len(A) != len(B):
            print('   frame counts differ: the graph dropped or duplicated frames')
        failed.append('B')

    # C. content: re-segment sampled camera frames, best offset must be 0
    if a.samples > 0 and len(B) > 4:
        seg = MM.find_segment(a.segment)
        mw, mh = meta['matte_size']
        idx = sorted(set(np.linspace(2, len(B) - 3, a.samples).round().astype(int).tolist()))
        x0, y0, cw, ch = crop
        sel = '+'.join(f'eq(n\\,{i})' for i in idx)
        dec = [ff, '-v', 'error', '-ss', f'{start:.3f}', '-t', f'{span:.3f}', '-i', cam, '-an',
               '-vf', f"fps={fps},setpts=PTS-STARTPTS,crop={cw}:{ch}:{x0}:{y0},scale={mw}:{mh},select='{sel}'",
               '-fps_mode', 'passthrough', '-f', 'rawvideo', '-pix_fmt', 'rgba', '-']
        p1 = subprocess.Popen(dec, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p2 = subprocess.run([seg, str(mw), str(mh), meta.get('quality', 'accurate')], stdin=p1.stdout, capture_output=True)
        p1.wait()
        fresh = np.frombuffer(p2.stdout, dtype=np.uint8)
        fresh = fresh.reshape(-1, mh, mw) if fresh.size and fresh.size % (mw * mh) == 0 else np.empty((0, mh, mw), np.uint8)
        raw = raw_frames([ff, '-v', 'error', '-i', matte, '-fps_mode', 'passthrough', '-f', 'rawvideo', '-pix_fmt', 'gray', '-'], mw, mh)
        okC = len(fresh) == len(idx)
        print(f'C  content: re-segmented {len(fresh)} of {len(idx)} sampled frames {idx}')
        for f, i in zip(fresh, idx):
            d = {o: disagree(f, raw[i + o]) for o in OFFSETS if 0 <= i + o < len(raw)}
            best = min(d, key=d.get)
            ok = d[0] - d[best] <= CONTENT_MARGIN
            okC &= ok
            print(f'     frame {i}: ' + '  '.join(f'{o:+d}:{v:.3%}' for o, v in d.items()) + f'  best {best:+d}', 'ok' if ok else 'SLIP')
        print('   ', 'PASS' if okC else 'FAIL')
        if not okC:
            failed.append('C')

    print('RESULT', 'PASS' if not failed else 'FAIL ' + ','.join(failed))
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
