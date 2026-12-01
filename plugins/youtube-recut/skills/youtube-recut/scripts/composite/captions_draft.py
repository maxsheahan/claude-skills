"""Draft the corrected-captions file from the ASR words each clip keeps, respelled with project.json "respell".

  $PY captions_draft.py <project>
Writes captions.draft.json beside captions.json (never captions.json itself). Correct it by hand into captions.json:
text exactly as spoken in the kept audio, product and key names spelled right, filler you do not want captioned
removed. cutlib aligns that text back to the word times, so a removed filler is simply not captioned.
"""
import json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    tl, _ = C.plan()
    out = {'about': 'DRAFT from ASR. Correct by hand, save as captions.json (clip id -> text as spoken).'}
    for x in tl:
        c = x['clip']
        if 'card' in c:
            continue
        kept = [w['w'] for w in C.words(c['src'])
                if any(p['speed'] == 1 and p['a'] <= (w['s'] + w['e']) / 2 < p['b'] for p in x['pieces'])]
        if kept:
            out[c['id']] = C.respell(' '.join(kept))
    dest = C.path(C.CFG.get('captions', 'captions.json')).with_name('captions.draft.json')
    if dest.exists():
        dest = dest.with_name(f'captions.draft-{len(list(dest.parent.glob("captions.draft*.json")))}.json')
    json.dump(out, open(dest, 'w'), indent=1, ensure_ascii=False)
    print(f'DRAFT {dest} ({len(out) - 1} clips)')


if __name__ == '__main__':
    main()
