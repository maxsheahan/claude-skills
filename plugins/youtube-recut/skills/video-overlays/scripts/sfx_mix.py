#!/usr/bin/env python3
"""Peak-leveled sound effects into a voice track, timed from the same anchors as the overlays.

Short effects are leveled by PEAK, never by integrated loudness: a 0.4 s pop measures as nearly silent in LUFS
(the gating throws most of it away), so loudness-matching boosts it into clipping. Each effect is set so its peak lands
on its target (dBFS), then delayed to its time with adelay. Run the final two-pass loudnorm on the mix AFTER this.

As a library (inside a render script):
    import sfx_mix
    ins, filters, labels = sfx_mix.build(events, sfx_files, base_inputs=args_so_far, ff=FF)
    graph = ';'.join(filters) + ';' + sfx_mix.amix('[0:a]', labels)

As a CLI:
    python3 sfx_mix.py --voice voice.wav --plan plan.json [--timeline t.json] --sfx-map sfx.json -o mix.wav [--dry-run]
    sfx.json: {"whoosh": "assets/sfx/whoosh.mp3", ...} paths relative to sfx.json; optional "_targets": {"pop": -24}
"""
import argparse, json, os, pathlib, re, shutil, subprocess, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import overlays_engine as E  # noqa: E402

# dBFS peak targets before the final loudnorm, from a real tutorial mix (approved by ear)
DEFAULT_TARGETS = {'whoosh': -22, 'pop': -24, 'tick': -26, 'horn': -12, 'card': -20}
FALLBACK_TARGET = -24
SR = 48000


def find_ffmpeg():
    for c in (os.environ.get('FFMPEG'), shutil.which('ffmpeg'),
              str(pathlib.Path.home() / '.cache/youtube-recut/venv/lib/python3.11/site-packages/imageio_ffmpeg/binaries/ffmpeg-macos-aarch64-v7.1')):
        if c and pathlib.Path(c).exists():
            return c
    sys.exit('no ffmpeg found; set FFMPEG=/path/to/ffmpeg')


PREP = f'aresample={SR},aformat=channel_layouts=stereo'   # same conversion the mix applies; a mono file upmixes below its own peak


def peak_db(path, ff):
    """Peak in dBFS of the file AFTER the mix's own resample and stereo conversion, so the target lands where it says."""
    p = subprocess.run([ff, '-v', 'info', '-i', str(path), '-af', f'{PREP},astats=measure_overall=Peak_level:measure_perchannel=0',
                        '-f', 'null', '-'], capture_output=True, text=True)
    found = re.findall(r'Peak level dB: (-?[\d.]+|-inf)', p.stderr)
    if p.returncode or not found:
        raise RuntimeError(f'could not measure peak of {path}:\n{p.stderr[-800:]}')
    if found[-1] == '-inf':
        raise RuntimeError(f'{path} is silent')
    return float(found[-1])


def build(events, sfx_files, base_inputs, ff, targets=None, label='sfx'):
    """events: [(kind, seconds)]. base_inputs: the ffmpeg args that precede these inputs (indexes come from counting '-i').
    Returns (extra_inputs, filter_strings, output_labels)."""
    targets = {**DEFAULT_TARGETS, **(targets or {})}
    peaks, ins, filters, labels = {}, [], [], []
    for j, (kind, t) in enumerate(events):
        if kind not in sfx_files:
            raise KeyError(f'no file for sound {kind!r}; known: {sorted(sfx_files)}')
        f = sfx_files[kind]
        if f not in peaks:
            peaks[f] = peak_db(f, ff)
        idx = E.count_inputs(base_inputs) + E.count_inputs(ins)
        ins += ['-i', str(f)]
        ms = max(0, round(t * 1000))
        gain = targets.get(kind, FALLBACK_TARGET) - peaks[f]
        out = f'{label}{j}'
        filters.append(f'[{idx}:a]{PREP},volume={gain:.2f}dB,adelay={ms}|{ms},apad[{out}]')
        labels.append(out)
    return ins, filters, labels


def amix(voice_label, labels, out='mix'):
    """normalize=0 keeps every level as set; duration=first ends the mix with the voice."""
    return voice_label + ''.join(f'[{x}]' for x in labels) + f'amix=inputs={len(labels) + 1}:normalize=0:duration=first[{out}]'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--voice', required=True)
    ap.add_argument('--plan', required=True)
    ap.add_argument('--timeline')
    ap.add_argument('--sfx-map', required=True)
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--ff')
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()
    ff = a.ff or find_ffmpeg()
    plan = E.load_plan(a.plan, a.timeline)
    m = pathlib.Path(a.sfx_map).resolve()
    raw = json.loads(m.read_text())
    targets = raw.pop('_targets', {})
    files = {k: str(m.parent / v) for k, v in raw.items()}
    events = E.sfx_plan(plan)
    base = ['-i', a.voice]
    ins, filters, labels = build(events, files, base, ff, targets)
    if not labels:
        sys.exit('the plan has no sound effects')
    graph = ';'.join(filters) + ';[0:a]aresample=48000,aformat=channel_layouts=stereo[v];' + amix('[v]', labels)
    for (kind, t), f in zip(events, filters):
        print(f'{E._fmt(t)}  {kind:8} gain {f.split(",volume=")[1].split(",")[0]}')
    if a.dry_run:
        print(graph)
        return
    if pathlib.Path(a.out).exists():
        sys.exit(f'refusing to overwrite {a.out}')
    p = subprocess.run([ff, '-v', 'error', '-y', *base, *ins, '-filter_complex', graph, '-map', '[mix]', '-c:a', 'pcm_f32le', a.out],
                       capture_output=True, text=True)
    if p.returncode:
        sys.exit(p.stderr[-2000:])
    print('wrote', a.out, '- now run the final two-pass loudnorm on it')


if __name__ == '__main__':
    main()
