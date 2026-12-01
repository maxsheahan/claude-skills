"""Audio energy around cut edges, from the source audio (decodes 1.2 s of audio per edge; no video).

  $PY env.py <project> <src> t1 t2 ...         RMS envelope (40 ms steps) around source times; '|' marks the time
  $PY env.py <project> --edl [--only id,id]    every 1x edge in the EDL; FLAG where the edge itself sits in speech

Whisper word end-times stretch across silence, so a word-based edge can land inside a breath or the next word.
Legend: ' ' < -50 dBFS, '.' < -42, ':' < -34, '+' < -26, '#' louder. A clean edge has quiet ('.' or ' ') at the mark.
The FLAG threshold (edge_flag_db, default -34) is advisory: listen to or re-place any flagged edge.
"""
import pathlib, subprocess, sys
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402

STEP, HALF = 0.04, 0.6


def envelope(key, t):
    raw = subprocess.run([C.FF, '-v', 'error', '-ss', f'{max(0, t - HALF):.3f}', '-t', f'{2 * HALF}', '-i', C.src(key, 'screen'),
                          '-map', '0:a:0', '-ac', '1', '-ar', '16000', '-f', 's16le', '-'], capture_output=True).stdout
    a = np.frombuffer(raw, dtype=np.int16).astype(float) / 32768
    w = int(16000 * STEP)
    return [20 * np.log10(np.sqrt((a[i:i + w] ** 2).mean()) + 1e-9) for i in range(0, len(a) - w + 1, w)]


def draw(dbs):
    ch = lambda db: ' ' if db < -50 else '.' if db < -42 else ':' if db < -34 else '+' if db < -26 else '#'  # noqa: E731
    mid = len(dbs) // 2
    return ''.join(map(ch, dbs[:mid])) + '|' + ''.join(map(ch, dbs[mid:]))


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    if sys.argv[2] != '--edl':
        key = sys.argv[2]
        for t in map(float, sys.argv[3:]):
            print(f'{t:9.2f} ' + draw(envelope(key, t)))
        return
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    thr = C.CFG.get('edge_flag_db', -34)
    tl, _ = C.plan()
    flags = 0
    for x in tl:
        c = x['clip']
        if 'card' in c or (only and c['id'] not in only):
            continue
        # a contiguous join to the same source (a layout switch mid-sentence) is not a cut: skip it
        edges = sorted({e for p in x['pieces'] if p['speed'] == 1
                        for e, joined in ((p['a'], p.get('join_prev')), (p['b'], p.get('join_next'))) if not joined})
        for e in edges:
            dbs = envelope(c['src'], e)
            mid = len(dbs) // 2
            at = max(dbs[max(0, mid - 1):mid + 1]) if dbs else -99
            mark = 'FLAG' if at > thr else '    '
            flags += mark == 'FLAG'
            print(f"{mark} {c['id']:24} {e:9.2f} {at:6.1f} dB  {draw(dbs)}")
    print(f'\n{flags} edge(s) in speech (advisory; check each by ear or move it to a quiet frame)')


if __name__ == '__main__':
    main()
