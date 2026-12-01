"""Read the ASR words while writing the EDL (cheap; no decode).

  $PY words.py <project> <src> <t0> <t1>     words with times between t0 and t1: word@start-end
  $PY words.py <project> <src> --lines       whole transcript as lines split at pauses >= 0.6 s
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    ws = C.words(sys.argv[2])
    if sys.argv[3] == '--lines':
        line, prev = [], None
        for w in ws + [None]:
            if w is None or (prev is not None and w['s'] - prev['e'] >= 0.6):
                if line:
                    print(f"[{line[0]['s']:8.2f}-{line[-1]['e']:8.2f}] " + ' '.join(x['w'] for x in line))
                if w is not None:
                    print(f"           ~ {w['s'] - prev['e']:.1f}s")
                line = []
            if w is not None:
                line.append(w)
                prev = w
        return
    t0, t1 = float(sys.argv[3]), float(sys.argv[4])
    print(' '.join(f"{w['w']}@{w['s']:.2f}-{w['e']:.2f}" for w in ws if t0 <= w['s'] <= t1))


if __name__ == '__main__':
    main()
