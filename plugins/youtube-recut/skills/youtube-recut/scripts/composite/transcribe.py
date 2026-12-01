"""Word-timed transcripts for composite sources (faster-whisper medium.en, int8, VAD filter). Cached; never overwrites.

  $PY transcribe.py <project> [source-key ...]       (default: every source in project.json)
Writes <words_dir>/<key>.json = {"source": key, "words": [{"w", "s", "e"}]} from the SCREEN file's audio.
medium.en, not small.en: small misheard key names ("control are" for Ctrl R) often enough to cost a caption pass.
Word END times still stretch across silence: gap compression uses vad.py, never these times.
"""
import json, pathlib, subprocess, sys, tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    keys = sys.argv[2:] or list(C.CFG['sources'])
    out_dir = C.path(C.CFG.get('words_dir', 'words'))
    out_dir.mkdir(parents=True, exist_ok=True)
    model = None
    for k in keys:
        out = out_dir / f'{k}.json'
        if out.exists():
            print('cached', out.name)
            continue
        if model is None:
            from faster_whisper import WhisperModel
            model = WhisperModel('medium.en', device='cpu', compute_type='int8', cpu_threads=12)
        with tempfile.TemporaryDirectory() as d:
            wav = pathlib.Path(d) / 'a.wav'
            subprocess.run([C.FF, '-v', 'error', '-i', C.src(k, 'screen'), '-map', '0:a:0', '-ac', '1', '-ar', '16000', str(wav)], check=True)
            segs, info = model.transcribe(str(wav), word_timestamps=True, vad_filter=True)
            words = [{'w': w.word.strip(), 's': round(w.start, 2), 'e': round(w.end, 2)} for s in segs for w in s.words if w.word.strip()]
        tmp = out.with_suffix('.part')
        json.dump({'source': k, 'words': words}, open(tmp, 'w'))
        tmp.rename(out)
        print(f'TRANSCRIPT {k}: {len(words)} words, {info.duration / 60:.1f} min', flush=True)


if __name__ == '__main__':
    main()
