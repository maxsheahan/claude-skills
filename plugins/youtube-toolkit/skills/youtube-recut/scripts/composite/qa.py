"""QA gate for a composite render: $PY qa.py <project> <render.mp4> <render work dir>

Checks: duration vs the planned timeline; video frame count vs planned; loudness (target +-1 LUFS, true peak <= -1);
black frames; frozen video longer than 4 s; the render's own audio re-transcribed and compared with the caption text
(karaoke ASS stripped of tags, one entry per card, so repeats are not counted once per word); a contact sheet every
10 s at review/<name>-sheet.jpg. Prints QA PASS or QA FAIL with reasons; exit 1 on FAIL.
A PASS is not a handover: read review/<name>-textdiff.txt and the sheet first.
"""
import difflib, json, pathlib, re, subprocess, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    render, work = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    target = C.CFG.get('audio', {}).get('target_lufs', -14)
    fails, notes = [], []
    dur = float(subprocess.run(['ffprobe', '-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', str(render)],
                               capture_output=True, text=True).stdout)
    tl = json.load(open(work / 'timeline.json'))
    n_planned = sum(p['n'] for x in tl for p in x['pieces'])
    planned = n_planned / C.FPS
    notes.append(f'duration {dur:.2f}s, planned {planned:.2f}s')
    if abs(dur - planned) > 0.2:
        fails.append(f'duration off by {dur - planned:+.2f}s')
    n_got = int(subprocess.run(['ffprobe', '-v', 'error', '-count_packets', '-select_streams', 'v:0', '-show_entries',
                                'stream=nb_read_packets', '-of', 'csv=p=0', str(render)], capture_output=True, text=True).stdout.strip())
    notes.append(f'video frames {n_got}, planned {n_planned}')
    if abs(n_got - n_planned) > 2:
        fails.append(f'frame count off by {n_got - n_planned:+d}')

    err = subprocess.run([C.FF, '-v', 'info', '-i', str(render), '-af', 'loudnorm=print_format=json', '-f', 'null', '-'],
                         capture_output=True, text=True).stderr
    ln = json.loads(err[err.rindex('{'):err.rindex('}') + 1])
    notes.append(f"loudness {ln['input_i']} LUFS, true peak {ln['input_tp']} dBTP")
    if abs(float(ln['input_i']) - target) > 1:
        fails.append(f"loudness {ln['input_i']} LUFS (target {target})")
    if float(ln['input_tp']) > -1.0:
        fails.append(f"true peak {ln['input_tp']}")

    err = subprocess.run([C.FF, '-v', 'info', '-i', str(render), '-vf', 'blackdetect=d=0.3:pix_th=0.05,freezedetect=n=0.001:d=4',
                          '-an', '-f', 'null', '-'], capture_output=True, text=True).stderr
    blacks = re.findall(r'black_start:([\d.]+) black_end:([\d.]+)', err)
    freezes = re.findall(r'freeze_start: ([\d.]+)', err)
    notes.append(f'black spans {blacks or "none"}; freezes >4s at {freezes or "none"} (cards and held screens may freeze; read them)')
    if blacks:
        fails.append(f'black frames at {blacks}')

    from faster_whisper import WhisperModel
    cache = work / 'qa-heard.txt'              # the re-transcription is the slow part: keep it per render
    if cache.exists() and cache.stat().st_mtime > render.stat().st_mtime:
        heard = cache.read_text()
    else:
        wav = work / 'qa.wav'
        subprocess.run([C.FF, '-v', 'error', '-y', '-i', str(render), '-ac', '1', '-ar', '16000', str(wav)], check=True)
        segs, _ = WhisperModel('medium.en', device='cpu', compute_type='int8', cpu_threads=12).transcribe(str(wav), vad_filter=True)
        heard = ' '.join(s.text for s in segs)
        cache.write_text(heard)
    ass = sorted(work.glob('*.ass'))
    if not ass:
        fails.append(f'no .ass captions in {work}')
    else:
        said = ' '.join(C.ass_cards(ass[0].read_text()))
        norm = lambda t: [w for w in (C._norm(x) for x in t.split()) if w]  # noqa: E731
        a, b = norm(said), norm(heard)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        diffs = [(op, ' '.join(a[i1:i2]), ' '.join(b[j1:j2])) for op, i1, i2, j1, j2 in sm.get_opcodes() if op != 'equal']
        ratio = sm.ratio()
        notes.append(f'caption text vs re-heard audio: {ratio:.1%} match, {len(diffs)} differing spans')
        (C.HERE / 'review' / f'{render.stem}-textdiff.txt').write_text(
            '\n'.join(f'{op:8} captions: {x!r}  heard: {y!r}' for op, x, y in diffs) + '\n')
        if ratio < C.CFG.get('qa_min_text_match', 0.85):
            fails.append(f'caption/audio match only {ratio:.1%}')

    subprocess.run([C.FF, '-v', 'error', '-y', '-i', str(render), '-vf', 'fps=1/10,scale=480:-1,tile=6x10', '-frames:v', '1',
                    str(C.HERE / 'review' / f'{render.stem}-sheet.jpg')], check=True)
    for n in notes:
        print(' ', n)
    if fails:
        print('QA FAIL: ' + '; '.join(fails))
        sys.exit(1)
    print(f'QA PASS (read review/{render.stem}-textdiff.txt and review/{render.stem}-sheet.jpg before handover)')


if __name__ == '__main__':
    main()
