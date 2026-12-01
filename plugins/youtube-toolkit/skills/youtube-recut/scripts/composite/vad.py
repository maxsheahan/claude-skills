"""Silero VAD speech segments per source (the model bundled with faster-whisper). Cached; never overwrites.

  $PY vad.py <project> [source-key ...]               (default: every source in project.json)
Writes <vad_dir>/vad-<key>.json = [[start, end], ...] in source seconds. cutlib.expand compresses the gaps between
these segments. Why not word times: Whisper medium stretches a word's end across the silence after it, so a
word-time gap reads shorter than the real air and a word-time edge can land in a breath.
Defaults (project.json "vad"): threshold 0.5, min_silence_ms 300, speech_pad_ms 60.
"""
import json, pathlib, subprocess, sys
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    from faster_whisper.vad import VadOptions, get_speech_timestamps
    v = {'threshold': 0.5, 'min_silence_ms': 300, 'speech_pad_ms': 60}
    v.update(C.CFG.get('vad', {}))
    opts = VadOptions(threshold=v['threshold'], min_silence_duration_ms=v['min_silence_ms'], speech_pad_ms=v['speech_pad_ms'])
    out_dir = C.path(C.CFG.get('vad_dir', 'work'))
    out_dir.mkdir(parents=True, exist_ok=True)
    for k in sys.argv[2:] or list(C.CFG['sources']):
        out = out_dir / f'vad-{k}.json'
        if out.exists():
            print('cached', out.name)
            continue
        raw = subprocess.run([C.FF, '-v', 'error', '-i', C.src(k, 'screen'), '-map', '0:a:0', '-ac', '1', '-ar', '16000',
                              '-f', 's16le', '-'], capture_output=True, check=True).stdout
        audio = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768
        segs = [[round(s['start'] / 16000, 2), round(s['end'] / 16000, 2)] for s in get_speech_timestamps(audio, opts)]
        tmp = out.with_suffix('.part')
        json.dump(segs, open(tmp, 'w'))
        tmp.rename(out)
        print(f'VAD {k}: {len(segs)} speech segments, {sum(b - a for a, b in segs) / 60:.1f} min of speech', flush=True)


if __name__ == '__main__':
    main()
