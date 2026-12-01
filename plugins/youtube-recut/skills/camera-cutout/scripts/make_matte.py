#!/usr/bin/env python3
"""Person matte for one window of a camera file, via Apple Vision (scripts/segment), as a lossless
FFV1 .mkv of 8-bit gray frames, one per output frame, plus a JSON sidecar with the crop and timing.

  make_matte.py CAMERA --start 12.0 --span 20.0 --center-x 1900 --out work/mattes/take02-12-20.mkv
  make_matte.py CAMERA --start 12.0 --span 20.0 --crop 1090,0,1620,2160 --out ...

Pipeline (no shell, so paths with spaces are safe):
  ffmpeg -ss START -t SPAN -i CAMERA -vf fps=F,setpts=PTS-STARTPTS,crop=3:4,scale=756x1008
         -fps_mode passthrough -f rawvideo -pix_fmt rgba -
    | segment 756 1008 accurate
    | ffmpeg -f rawvideo -pix_fmt gray -s 756x1008 -r F -i - -c:v ffv1 OUT.part.mkv

Guards (rule numbers match SKILL.md):
  1  every raw pipe carries -fps_mode passthrough; the frame count is checked with ffprobe -count_frames
     and the run fails if it differs from round(min(span, duration - start) * fps) by more than 2.
  2  the crop and the matte size must both be 3:4; segment's reported mask aspect must match.
  An existing OUT is reused only if its sidecar matches every argument; otherwise use --force.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cutout_filter as CF  # noqa: E402

FRAME_TOLERANCE = 2
SEGMENT_CACHE = pathlib.Path.home() / '.cache' / 'camera-cutout' / 'segment'


def probe(ffprobe, path, entries, stream=True):
    args = [ffprobe, '-v', 'error']
    if stream:
        args += ['-select_streams', 'v:0']
    args += ['-show_entries', entries, '-of', 'json', str(path)]
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode:
        sys.exit(f'ffprobe failed on {path}: {p.stderr[-800:]}')
    return json.loads(p.stdout)


def count_frames(ffprobe, path):
    p = subprocess.run([ffprobe, '-v', 'error', '-count_frames', '-select_streams', 'v:0', '-show_entries',
                        'stream=nb_read_frames', '-of', 'csv=p=0', str(path)], capture_output=True, text=True)
    try:
        return int(p.stdout.strip().split(',')[0])
    except ValueError:
        sys.exit(f'could not count frames in {path}: {p.stderr[-800:]}')


def expected_frames(span, duration, start, fps):
    return round(min(span, duration - start) * fps)


def find_segment(explicit):
    for cand in (explicit, os.environ.get('CAMERA_CUTOUT_SEGMENT'), SEGMENT_CACHE, HERE / 'segment'):
        if cand and pathlib.Path(cand).is_file() and os.access(cand, os.X_OK):
            return str(cand)
    sys.exit(f'segment binary not found. Build it once:\n  mkdir -p "{SEGMENT_CACHE.parent}" && '
             f'swiftc -O "{HERE / "segment.swift"}" -o "{SEGMENT_CACHE}"\nor pass --segment / set CAMERA_CUTOUT_SEGMENT')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('camera')
    ap.add_argument('--start', type=float, required=True, help='seconds into the camera file')
    ap.add_argument('--span', type=float, required=True, help='seconds of matte to make')
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--center-x', type=float, help='presenter center in source pixels; makes a full-height 3:4 crop')
    g.add_argument('--crop', help='explicit x0,y0,w,h crop of the source (must be 3:4)')
    ap.add_argument('--matte-size', default=f'{CF.MATTE_W}x{CF.MATTE_H}', help='frame size fed to Vision, 3:4')
    ap.add_argument('--fps', type=int, default=CF.FPS)
    ap.add_argument('--quality', choices=['accurate', 'balanced', 'fast'], default='accurate')
    ap.add_argument('--out', required=True, help='output .mkv')
    ap.add_argument('--segment', help='path to the compiled segment binary')
    ap.add_argument('--ffmpeg')
    ap.add_argument('--ffprobe', default=shutil.which('ffprobe') or 'ffprobe')
    ap.add_argument('--hwaccel', action='store_true', help='decode with videotoolbox')
    ap.add_argument('--force', action='store_true', help='rebuild even if OUT exists')
    a = ap.parse_args()

    ff = CF.ffmpeg_bin(a.ffmpeg)
    seg = find_segment(a.segment)
    cam = pathlib.Path(a.camera).resolve()
    if not cam.is_file():
        sys.exit(f'no such camera file: {cam}')
    if a.span <= 0 or a.start < 0:
        sys.exit('start must be >= 0 and span > 0')

    info = probe(a.ffprobe, cam, 'stream=width,height,r_frame_rate:format=duration')
    st = info['streams'][0]
    src_w, src_h = st['width'], st['height']
    duration = float(info['format']['duration'])
    num, den = (int(v) for v in st['r_frame_rate'].split('/'))
    if abs(num / den - a.fps) > 0.01:
        print(f'warning: source is {num / den:.3f} fps, matte is resampled to {a.fps}', file=sys.stderr)
    if a.start >= duration:
        sys.exit(f'start {a.start} is past the end of the camera ({duration:.2f}s)')

    if a.crop:
        crop = tuple(int(v) for v in a.crop.split(','))
        if len(crop) != 4 or crop[0] < 0 or crop[1] < 0 or crop[0] + crop[2] > src_w or crop[1] + crop[3] > src_h:
            sys.exit(f'crop {crop} does not fit inside {src_w}x{src_h}')
    else:
        crop = CF.three_four_crop(src_w, src_h, a.center_x)
    CF.check_three_four(crop[2], crop[3], 'camera crop')
    mw, mh = (int(v) for v in a.matte_size.lower().split('x'))
    CF.check_three_four(mw, mh, 'matte size')

    out = pathlib.Path(a.out).resolve()
    meta_path = out.with_suffix('.json')
    meta = {'camera': str(cam), 'start': round(a.start, 3), 'span': round(a.span, 3), 'crop': list(crop),
            'fps': a.fps, 'matte_size': [mw, mh], 'quality': a.quality, 'matte': str(out)}
    if out.exists() and not a.force:
        if meta_path.exists():
            old = json.loads(meta_path.read_text())
            if all(old.get(k) == v for k, v in meta.items()):
                print(f'reusing {out} ({old.get("frames")} frames)')
                return
        sys.exit(f'{out} exists with different or unknown settings; pass --force or choose another --out')
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.stem + '.part.mkv')

    x0, y0, cw, ch = crop
    dec = [ff, '-v', 'error'] + (['-hwaccel', 'videotoolbox'] if a.hwaccel else []) + [
        '-ss', f'{a.start:.3f}', '-t', f'{a.span:.3f}', '-i', str(cam), '-an',
        '-vf', f'fps={a.fps},setpts=PTS-STARTPTS,crop={cw}:{ch}:{x0}:{y0},scale={mw}:{mh}',
        '-fps_mode', 'passthrough', '-f', 'rawvideo', '-pix_fmt', 'rgba', '-']          # rule 1: passthrough
    assert '-fps_mode' in dec and dec[dec.index('-fps_mode') + 1] == 'passthrough'
    enc = [ff, '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'gray', '-s', f'{mw}x{mh}', '-r', str(a.fps),
           '-i', '-', '-c:v', 'ffv1', str(tmp)]

    p1 = subprocess.Popen(dec, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p2 = subprocess.Popen([seg, str(mw), str(mh), a.quality], stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p1.stdout.close()
    p3 = subprocess.Popen(enc, stdin=p2.stdout, stderr=subprocess.PIPE)
    p2.stdout.close()
    e3 = p3.communicate()[1].decode(errors='replace')
    e2 = p2.stderr.read().decode(errors='replace')
    p2.wait()
    e1 = p1.stderr.read().decode(errors='replace')
    p1.wait()
    if p1.returncode or p2.returncode or p3.returncode:
        tmp.unlink(missing_ok=True)
        sys.exit(f'matte pipeline failed (decode {p1.returncode}, segment {p2.returncode}, encode {p3.returncode})\n'
                 f'{e1[-1200:]}\n{e2[-1200:]}\n{e3[-1200:]}')
    if 'WARNING' in e2:                                                                 # rule 2
        tmp.unlink(missing_ok=True)
        sys.exit(f'Vision mask aspect does not match the input; the matte would not map 1:1\n{e2}')

    want = expected_frames(a.span, duration, a.start, a.fps)
    got = count_frames(a.ffprobe, tmp)
    if abs(got - want) > FRAME_TOLERANCE:                                               # rule 1 guard
        tmp.unlink(missing_ok=True)
        sys.exit(f'matte has {got} frames for a {a.span:.2f}s window, {want} expected. '
                 'A raw pipe dropped or duplicated frames (missing -fps_mode passthrough?)')
    tmp.rename(out)
    meta['frames'] = got
    meta['mask_report'] = [ln for ln in e2.splitlines() if 'mask' in ln][:1]
    meta_path.write_text(json.dumps(meta, indent=1))
    print(f'{out}  {got} frames (expected {want})  crop {crop}  sidecar {meta_path.name}')


if __name__ == '__main__':
    main()
