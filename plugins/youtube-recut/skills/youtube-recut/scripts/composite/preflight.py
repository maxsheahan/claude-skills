"""Cheap checks before any composite render: config, inputs, timeline, boundary words, captions, optional stills.

  $PY preflight.py <project> [--only id,id] [--stills]

Writes review/preflight.txt and review/captions-preview.ass; with --stills, frames/still-NN-<id>.jpg (one decoded
frame per clip; stills check layout only, never motion). Prints PREFLIGHT PASS or PREFLIGHT FAIL. Exit 1 on FAIL.
FLAGS (a word split by an edge, words inside a fast piece) are for a human read; they do not fail the gate alone.
"""
import pathlib, shutil, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402


def config_checks():
    """Every referenced file and key exists. Returns a list of failures."""
    fails = []
    edl = C.load_edl()
    if not shutil.which('ffprobe'):
        fails.append('ffprobe not on PATH (frame-count guards need it)')
    clips = edl.get('clips', [])
    ids = [c.get('id') for c in clips]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        fails.append(f'duplicate clip ids: {sorted(dup)}')
    srcs = {c['src'] for c in clips if 'src' in c}
    for k in sorted(srcs):
        for kind in ('screen', 'camera'):
            f = C.CFG.get('sources', {}).get(k, {}).get(kind)
            if not f or not C.path(f).exists():
                fails.append(f'source {k}.{kind} missing: {f}')
        if k not in edl.get('cam_crop', {}):
            fails.append(f'no cam_crop for source {k}')
        for d, name in ((C.CFG.get('words_dir', 'words'), f'{k}.json'), (C.CFG.get('vad_dir', 'work'), f'vad-{k}.json')):
            if not (C.path(d) / name).exists():
                fails.append(f'{d}/{name} missing (transcribe.py / vad.py)')
    graphics = C.CFG.get('graphics', {})
    cards = C.CFG.get('cards', {})
    for c in clips:
        if 'card' in c:
            spec = cards.get(c['card'])
            if not spec:
                fails.append(f"{c['id']}: card {c['card']!r} not in project.json cards")
            elif 'png' in spec and not C.path(spec['png']).exists():
                fails.append(f"{c['id']}: card image missing {spec['png']}")
            elif 'frames' in spec:
                n = len(list(C.path(spec['frames']).glob('f_*.png')))
                if n < C.frames(c['dur']):
                    fails.append(f"{c['id']}: card frames {n} < {C.frames(c['dur'])} needed")
            elif 'element' in spec and not C.CFG.get('overlays_module'):
                fails.append(f"{c['id']}: element card needs project.json overlays_module")
            if c.get('music') and c['music'] not in C.CFG.get('music', {}):
                fails.append(f"{c['id']}: music {c['music']!r} not in project.json music")
            continue
        lay = c.get('layout', 'screen')
        if lay not in ('screen', 'camera') and lay not in graphics:
            fails.append(f"{c['id']}: unknown layout {lay!r}")
        elif lay in graphics and not C.path(graphics[lay]).exists():
            fails.append(f"{c['id']}: graphic missing {graphics[lay]}")
        for z in (c.get('zoom'), (c.get('ease') or {}).get('from')):
            if z and z != 'FIT' and z not in edl.get('zoom_boxes', {}):
                fails.append(f"{c['id']}: zoom box {z!r} not in edl zoom_boxes")
        if c.get('overlay') and c['overlay'] not in C.CFG.get('overlay_images', {}):
            fails.append(f"{c['id']}: overlay {c['overlay']!r} not in project.json overlay_images")
        if c['b'] <= c['a']:
            fails.append(f"{c['id']}: b <= a")
    if edl.get('camera_style', C.CFG.get('camera', {}).get('style')) == 'cutout':
        tool = C.CFG.get('camera', {}).get('cutout', {}).get('matte_tool')
        if not tool or not C.path(tool).exists():
            fails.append(f'camera style cutout but matte_tool missing: {tool}')
    for kind, f in edl.get('v2', {}).get('sfx', {}).items():
        if not C.edl_path(f).exists():
            fails.append(f'sfx {kind} missing: {f}')
    bed = edl.get('v2', {}).get('bed')
    if bed and not C.edl_path(bed['file']).exists():
        fails.append(f"bed missing: {bed['file']}")
    try:
        texts = C.caption_texts()
        stray = sorted(set(texts) - set(ids))
        if stray:
            fails.append(f'captions.json ids not in the EDL: {stray}')
    except SystemExit as e:
        fails.append(str(e))
    return fails


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    out = []

    def say(s=''):
        out.append(s)
        print(s)

    fails = config_checks()
    if fails:
        say('CONFIG FAILS:')
        for f in fails:
            say('  ' + f)
        (C.HERE / 'review' / 'preflight.txt').write_text('\n'.join(out) + '\nPREFLIGHT FAIL\n')
        print('PREFLIGHT FAIL')
        sys.exit(1)
    tl, total = C.plan()
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    if only:
        tl = [x for x in tl if x['clip']['id'] in only]
        total = C.retime(tl)
    say(f'TOTAL {total // 60:.0f}:{total % 60:04.1f}  ({len(tl)} clips)')
    beats = {}
    for x in tl:
        beats.setdefault(x['clip'].get('beat', '?'), x['out'])
    say('beat starts: ' + '  '.join(f'{b} {t // 60:.0f}:{t % 60:04.1f}' for b, t in beats.items()))
    flags = []
    for x in tl:
        c = x['clip']
        d = x['n'] / C.FPS
        ff = sum(p['n'] for p in x['pieces'] if p['speed'] != 1) / C.FPS
        say(f"\n[{x['out'] // 60:.0f}:{x['out'] % 60:04.1f}] {c['id']}  {d:.1f}s  ({len(x['pieces'])} pieces, {ff:.1f}s fast)")
        if 'card' in c:
            continue
        ws = C.words(c['src'])
        for p in x['pieces']:
            if p['speed'] != 1:
                inside = [w['w'] for w in ws if p['a'] < (w['s'] + w['e']) / 2 < p['b']]
                if inside and not c.get('speed'):
                    flags.append(f"{c['id']}: words inside a fast piece {p['a']:.2f}-{p['b']:.2f}: {' '.join(inside)}")
            else:
                for edge in (p['a'], p['b']):
                    for w in ws:
                        if w['s'] + 0.04 < edge < w['e'] - 0.04:
                            flags.append(f"{c['id']}: edge {edge:.2f} splits '{w['w']}' {w['s']:.2f}-{w['e']:.2f} "
                                         f"(word times stretch across silence: check with env.py before moving it)")
        kept = [w for w in ws if any(p['speed'] == 1 and p['a'] <= (w['s'] + w['e']) / 2 < p['b'] for p in x['pieces'])]
        if kept:
            say('   IN : ' + ' '.join(w['w'] for w in kept[:8]))
            say('   OUT: ' + ' '.join(w['w'] for w in kept[-8:]))
        for c0, c1 in c.get('cut', []):
            before = [w['w'] for w in ws if w['e'] <= c0 + 0.05][-4:]
            after = [w['w'] for w in ws if w['s'] >= c1 - 0.05][:4]
            gone = [w['w'] for w in ws if c0 < (w['s'] + w['e']) / 2 < c1]
            say(f"   cut {c0:.2f}-{c1:.2f}: ...{' '.join(before)} | {' '.join(after)}...   removed: {' '.join(gone)}")
    say('\nFLAGS: ' + ('none' if not flags else f'{len(flags)} (read each)'))
    for f in flags:
        say('  ' + f)
    cards = C.build_ass(tl, C.HERE / 'review' / 'captions-preview.ass')
    say(f'\ncaptions: {len(cards)} cards (review/captions-preview.ass)')
    (C.HERE / 'review' / 'preflight.txt').write_text('\n'.join(out) + '\nPREFLIGHT PASS\n')
    if '--stills' in sys.argv:
        import render as R
        for i, x in enumerate(tl):
            c = x['clip']
            if 'card' in c:
                continue
            p = max(x['pieces'], key=lambda p: (p['speed'] == 1, p['b'] - p['a']))
            R.still(c, (p['a'] + p['b']) / 2, C.HERE / 'frames' / f"still-{i:02d}-{c['id']}.jpg")
        print('stills written to frames/ (layout only: test-render the hardest clips for motion)')
    print('PREFLIGHT PASS')


if __name__ == '__main__':
    main()
