#!/usr/bin/env python3
"""ffmpeg filter strings for a presenter camera over a screen recording: a rounded bubble, or a
background-free cutout driven by a person matte from make_matte.py.

Importable (validate_alignment.py uses it) and a CLI:

  # cutout: reads the crop, fps and camera from the matte's sidecar so the two branches cannot disagree
  cutout_filter.py cutout --meta work/cam-12.000-20.000.json --canvas 3840x2160 --size 660x880 \
      --corner br --margin 40 --fade 0.22 [--no-mirror]

  # bubble: square crop centered on the face, round or rounded-square mask
  cutout_filter.py bubble-mask --size 540 --shape circle --out work/bubble-540.png
  cutout_filter.py bubble --crop 1900,1000,1700 --size 540 --canvas 3840x2160 --corner br --margin 64

Each prints the -filter_complex text for the camera part plus a full example command on stderr.
Input labels default to: base video [base], camera [1:v], matte or mask [2:v]; override with flags.

Guards enforced here (numbers match SKILL.md):
  Rule 3: the matte branch never uses tmix or any temporal average; it is threshold, erosion, blur.
  Rule 4: both camera and matte get setpts=N/(FPS*TB), so pairing is by frame index, not container time.
  Rule 6: mirror applies hflip to camera AND matte together, never one alone.
"""
import argparse
import json
import pathlib
import shutil
import subprocess
import sys

FPS = 30
LUT_LO, LUT_HI = 150, 220          # keep only pixels Vision is confident about: (val-150)*255/70
BLUR_SIGMA = 1.0
DEFAULT_FADE = 0.22                # bottom fraction of the cutout that fades out (lower torso)
MATTE_W, MATTE_H = 756, 1008       # 3:4, the shape Vision's mask comes back in


def ffmpeg_bin(explicit=None):
    """ffmpeg to use: --ffmpeg flag, then $CAMERA_CUTOUT_FFMPEG, then PATH."""
    import os
    path = explicit or os.environ.get('CAMERA_CUTOUT_FFMPEG') or shutil.which('ffmpeg')
    if not path:
        sys.exit('ffmpeg not found: pass --ffmpeg or set CAMERA_CUTOUT_FFMPEG')
    return path


def three_four_crop(src_w, src_h, center_x, y0=0, crop_h=None):
    """A 3:4 portrait crop (x0, y0, w, h) of the source, full height by default, centered on center_x and clamped."""
    h = crop_h or src_h
    w = round(h * 3 / 4)
    w -= w % 2
    if w > src_w:
        sys.exit(f'source {src_w}x{src_h} is too narrow for a 3:4 crop {w}x{h}')
    x0 = max(0, min(src_w - w, round(center_x - w / 2)))
    return x0, y0, w, h


def check_three_four(w, h, what):
    if abs(w / h - 0.75) > 0.005:
        sys.exit(f'{what} is {w}x{h} ({w / h:.4f}); it must be 3:4 (0.75). Vision center-crops other shapes (rule 2)')


def matte_chain(matte_in, out, w, h, fps=FPS, mirror=True, fade=DEFAULT_FADE, lo=LUT_LO, hi=LUT_HI, erode=1, blur=BLUR_SIGMA):
    """Matte file -> alpha plane at the cutout size. No temporal filters, by design (rule 3)."""
    if not 0 <= lo < hi <= 255:
        sys.exit(f'bad threshold {lo}..{hi}')
    parts = [f'setpts=N/({fps}*TB)', 'format=gray']
    if mirror:
        parts.append('hflip')
    parts.append(f'scale={w}:{h}')
    parts.append(f"lut=y='clip((val-{lo})*255/{hi - lo},0,255)'")
    parts += ['erosion'] * erode
    if blur > 0:
        parts.append(f'gblur=sigma={blur}')
    if fade > 0:
        parts.append(f"geq=lum='lum(X,Y)*clip((H-Y)/(H*{fade}),0,1)'")
    chain = ','.join(parts)
    if 'tmix' in chain or 'tblend' in chain or 'atadenoise' in chain:
        raise AssertionError('temporal averaging in the matte chain ghosts old positions (rule 3)')
    return f'[{matte_in}]{chain}[{out}]'


def camera_chain(cam_in, out, crop, w, h, fps=FPS, mirror=True):
    """Camera -> RGBA at the cutout size, frame-indexed timestamps (rule 4), same crop the matte was made from."""
    x0, y0, cw, ch = crop
    flip = 'hflip,' if mirror else ''
    return (f'[{cam_in}]fps={fps},setpts=N/({fps}*TB),crop={cw}:{ch}:{x0}:{y0},{flip}'
            f'scale={w}:{h}:flags=lanczos,format=rgba[{out}]')


def cutout_chain(cam_in, matte_in, out, crop, w, h, fps=FPS, mirror=True, fade=DEFAULT_FADE, lo=LUT_LO, hi=LUT_HI,
                 erode=1, blur=BLUR_SIGMA, tag='cut'):
    """Presenter with no background: camera branch + matte branch, alphamerged. Output label [out] is RGBA."""
    check_three_four(w, h, 'cutout size')
    check_three_four(crop[2], crop[3], 'camera crop')
    return ';'.join([camera_chain(cam_in, f'{tag}c', crop, w, h, fps, mirror),
                     matte_chain(matte_in, f'{tag}m', w, h, fps, mirror, fade, lo, hi, erode, blur),
                     f'[{tag}c][{tag}m]alphamerge[{out}]'])


def bubble_chain(cam_in, mask_in, out, crop_sq, size, fps=FPS, mirror=False, tag='bub'):
    """Rounded bubble: square crop (center_x, center_y, side) of the camera, alpha from a mask image."""
    cx, cy, s = crop_sq
    flip = 'hflip,' if mirror else ''
    return (f'[{cam_in}]fps={fps},setpts=N/({fps}*TB),crop={s}:{s}:{cx - s // 2}:{cy - s // 2},{flip}'
            f'scale={size}:{size}:flags=lanczos,format=rgba[{tag}c];'
            f'[{mask_in}]format=gray,scale={size}:{size}[{tag}m];[{tag}c][{tag}m]alphamerge[{out}]')


def position(canvas, size, corner='br', margin=40, bottom_flush=False):
    """Overlay x, y for a corner. A cutout usually sits flush on the bottom edge (bottom_flush)."""
    cw, ch = canvas
    w, h = size
    x = margin if corner[1] == 'l' else cw - w - margin
    if corner[0] == 't':
        y = margin
    else:
        y = ch - h if bottom_flush else ch - h - margin
    return x, y


def overlay(base, top, out, xy):
    return f'[{base}][{top}]overlay={xy[0]}:{xy[1]}:format=auto[{out}]'


def write_bubble_mask(path, size, shape='circle', radius=None, ffmpeg=None):
    """One gray PNG: white inside the bubble, anti-aliased edge. shape circle or rounded (radius in px)."""
    r = radius if radius is not None else size // 5
    if shape == 'circle':
        expr = f"255*clip({size}/2-hypot(X-{size}/2+0.5,Y-{size}/2+0.5)+0.5,0,1)"
    elif shape == 'rounded':
        dx = f"max(abs(X+0.5-{size}/2)-({size}/2-{r}),0)"
        dy = f"max(abs(Y+0.5-{size}/2)-({size}/2-{r}),0)"
        expr = f"255*clip({r}-hypot({dx},{dy})+0.5,0,1)"
    else:
        sys.exit(f'unknown shape {shape}')
    cmd = [ffmpeg_bin(ffmpeg), '-v', 'error', '-y', '-f', 'lavfi', '-i', f'color=c=black:s={size}x{size}',
           '-frames:v', '1', '-vf', f"format=gray,geq=lum='{expr}'", str(path)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode:
        sys.exit(f'bubble mask failed: {p.stderr[-1500:]}')
    return path


def load_meta(path):
    meta = json.loads(pathlib.Path(path).read_text())
    for k in ('camera', 'start', 'span', 'crop', 'fps', 'matte'):
        if k not in meta:
            sys.exit(f'{path} is missing "{k}"; make it with make_matte.py')
    return meta


def _wh(s):
    w, h = s.lower().split('x')
    return int(w), int(h)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    c = sub.add_parser('cutout', help='filter text for the background-free cutout')
    c.add_argument('--meta', required=True, help='sidecar JSON written by make_matte.py')
    c.add_argument('--size', default='660x880', help='cutout size on the canvas, 3:4 (default 660x880 for 4K)')
    c.add_argument('--fade', type=float, default=DEFAULT_FADE, help='bottom fade fraction, 0 for none')
    c.add_argument('--lo', type=int, default=LUT_LO)
    c.add_argument('--hi', type=int, default=LUT_HI)

    b = sub.add_parser('bubble', help='filter text for a rounded camera bubble')
    b.add_argument('--crop', required=True, help='center_x,center_y,side of the square camera crop')
    b.add_argument('--size', type=int, default=540)

    m = sub.add_parser('bubble-mask', help='write the bubble mask PNG')
    m.add_argument('--size', type=int, default=540)
    m.add_argument('--shape', choices=['circle', 'rounded'], default='circle')
    m.add_argument('--radius', type=int)
    m.add_argument('--out', required=True)
    m.add_argument('--ffmpeg')

    for p in (c, b):
        p.add_argument('--canvas', default='3840x2160')
        p.add_argument('--corner', choices=['br', 'bl', 'tr', 'tl'], default='br')
        p.add_argument('--margin', type=int, default=None)
        p.add_argument('--mirror', dest='mirror', action='store_true', default=None)
        p.add_argument('--no-mirror', dest='mirror', action='store_false')
        p.add_argument('--fps', type=int, default=None)
        p.add_argument('--base', default='base', help='label of the screen layer')
        p.add_argument('--cam-in', default='1:v')
        p.add_argument('--alpha-in', default='2:v', help='matte (cutout) or mask (bubble) input label')
        p.add_argument('--out', default='comp')

    a = ap.parse_args()
    if a.cmd == 'bubble-mask':
        print(write_bubble_mask(a.out, a.size, a.shape, a.radius, a.ffmpeg))
        return

    canvas = _wh(a.canvas)
    if a.cmd == 'cutout':
        meta = load_meta(a.meta)
        fps = a.fps or meta['fps']
        mirror = True if a.mirror is None else a.mirror
        size = _wh(a.size)
        margin = 40 if a.margin is None else a.margin
        text = cutout_chain(a.cam_in, a.alpha_in, 'presenter', meta['crop'], *size, fps, mirror, a.fade, a.lo, a.hi)
        text += ';' + overlay(a.base, 'presenter', a.out, position(canvas, size, a.corner, margin, bottom_flush=True))
        example = (f"ffmpeg -ss <t> -t {meta['span']} -i <screen.mp4> -ss {meta['start']} -t {meta['span']} -i '{meta['camera']}' "
                   f"-i '{meta['matte']}' -filter_complex \"[0:v]fps={fps},setpts=N/({fps}*TB)[base];{text}\" -map [{a.out}] ...")
    else:
        cx, cy, s = (int(v) for v in a.crop.split(','))
        fps = a.fps or FPS
        mirror = False if a.mirror is None else a.mirror
        margin = 64 if a.margin is None else a.margin
        text = bubble_chain(a.cam_in, a.alpha_in, 'presenter', (cx, cy, s), a.size, fps, mirror)
        text += ';' + overlay(a.base, 'presenter', a.out, position(canvas, (a.size, a.size), a.corner, margin))
        example = (f"ffmpeg -ss <t> -t <span> -i <screen.mp4> -ss <t> -t <span> -i <camera.mp4> -loop 1 -t <span> -i <bubble-mask.png> "
                   f"-filter_complex \"[0:v]fps={fps},setpts=N/({fps}*TB)[base];{text}\" -map [{a.out}] ...")
    print(text)
    print('\nexample:\n' + example, file=sys.stderr)


if __name__ == '__main__':
    main()
