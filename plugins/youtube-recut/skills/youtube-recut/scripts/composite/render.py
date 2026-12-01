"""Render a two-source composite cut (screen recording + camera) from the project's EDL. Ask the user before every run.

  $PY render.py <project> <version> [--only id,id,...] [--no-4k]

1. Each clip is composited once into a ProRes LT intermediate in .mkv (renders/clips/, cached by the clip's CONTENT,
   never its list position). Layouts: screen (screen fitted, camera bubble or cutout bottom right; optional zoom box,
   eased zoom, key-display patch), camera (camera full frame), a graphic layout (a project.json "graphics" image with
   the camera over it), card (brand card: PNG, frame sequence, or an overlay-module element).
   Silent gaps inside a clip play fast and muted (cutlib.expand). Every intermediate passes a frame-count guard.
2. Clips are joined; the voice is denoised (DeepFilterNet); card music, SFX (leveled by PEAK) and an optional ducked
   bed are mixed; the mix is limited and normalized (two-pass linear loudnorm).
3. Overlays (optional project module, see the video-overlays skill) and karaoke captions are burned once.
   Outputs: <exports>/<prefix>-<version>[-test].mp4 (1080p H.264) and -4K.mp4 (2160p HEVC), plus
   renders/<tag>/ with the .ass, timeline.json and render.log. Nothing is ever overwritten.
"""
import hashlib, importlib.util, json, pathlib, re, subprocess, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cutlib as C  # noqa: E402

PADX = 160                      # padded margin (terminal background) so eased zooms can start wider than the fit


def geom():
    """Screen geometry from project.json "screen": source size, menu strip cropped off the top, fit scale."""
    s = C.CFG.get('screen', {})
    sw, sh = s.get('src_size', [2704, 1756])
    menu = s.get('menu_strip', 0)
    scale = C.H / (sh - menu)
    sx0 = (C.W - round(sw * scale / 2) * 2) // 2
    fit_box = (PADX - (C.W / scale - sw) / 2, menu, C.W / scale, sh - menu)
    return dict(sw=sw, sh=sh, menu=menu, scale=scale, sx0=sx0, fit_box=fit_box, bg=s.get('bg', '0x000000'),
                keys=s.get('keys_box'), key_sim=s.get('key_similarity', [0.025, 0.01]))


def cam_cfg():
    c = {'style': 'bubble', 'mirror': True, 'bubble': 540, 'margin': 64, 'bubble_mask': None,
         'cutout': {'src_w': 1620, 'w': 660, 'h': 880, 'right': 40, 'fade': 0.22, 'matte_tool': None,
                    'matte_size': [756, 1008], 'matte_mode': 'accurate'}}
    user = dict(C.CFG.get('camera', {}))
    c['cutout'].update(user.pop('cutout', {}))
    c.update(user)
    c['style'] = C.load_edl().get('camera_style', c['style'])
    return c


def run(cmd, log=None):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if log:
        with open(log, 'a') as f:
            f.write(' '.join(map(str, cmd)) + '\n' + p.stderr[-4000:] + '\n')
    if p.returncode:
        sys.exit(f'ffmpeg failed ({p.returncode}):\n{p.stderr[-3000:]}')
    return p


def probe(args, f):
    return subprocess.run(['ffprobe', '-v', 'error', *args, '-of', 'csv=p=0', str(f)], capture_output=True, text=True).stdout.strip()


def flip():
    # Screen Studio records the camera UN-mirrored while its preview is mirrored; when the presenter points at the
    # screen, only the mirrored image points the right way. Set camera.mirror false for a take that was mirrored.
    return ',hflip' if cam_cfg()['mirror'] else ''


# ---- camera: cutout (person matte) or bubble -------------------------------------------------------
def cut_x0(crop):
    cw = cam_cfg()['cutout']['src_w']
    return max(0, min(C.W - cw, crop[0] - cw // 2))


def matte_for(key, a0, span, crop):
    """Person matte for the camera crop over [a0, a0+span]: one gray frame per output frame, cached.
    The matte tool (camera-cutout skill: Apple Vision segmenter) reads raw RGBA on stdin and writes gray on stdout."""
    cc = cam_cfg()['cutout']
    tool = cc.get('matte_tool')
    if not tool or not C.path(tool).exists():
        C.die(f'camera style is cutout but camera.cutout.matte_tool {tool!r} is missing (build it with the camera-cutout skill)')
    mattes = C.HERE / 'work' / 'mattes'
    mattes.mkdir(parents=True, exist_ok=True)
    w, h = cc['matte_size']
    out = mattes / f"{key}-{a0:.3f}-{span:.3f}-{cut_x0(crop)}-{w}x{h}-{cc['matte_mode']}.mkv"
    if out.exists():
        return out
    tmp = out.with_suffix('.part.mkv')
    # setpts on the input: a seeked input keeps its original timestamps, which left the overlay missing at clip starts.
    # -fps_mode passthrough: the raw pipe's default rate (25) silently dropped 1 frame in 6.
    cmd = (f"'{C.FF}' -v error -hwaccel videotoolbox -ss {a0:.3f} -t {span:.3f} -i '{C.src(key, 'camera')}' "
           f"-vf 'fps={C.FPS},setpts=PTS-STARTPTS,crop={cc['src_w']}:{C.H}:{cut_x0(crop)}:0,scale={w}:{h}' "
           f"-fps_mode passthrough -f rawvideo -pix_fmt rgba - "
           f"| '{C.path(tool)}' {w} {h} {cc['matte_mode']} "
           f"| '{C.FF}' -v error -y -f rawvideo -pix_fmt gray -s {w}x{h} -r {C.FPS} -i - -c:v ffv1 '{tmp}'")
    p = subprocess.run(['/bin/zsh', '-c', cmd], capture_output=True, text=True)
    if p.returncode:
        sys.exit(f'matte failed: {p.stderr[-2000:]}')
    cam_dur = float(probe(['-show_entries', 'format=duration'], C.src(key, 'camera')))
    want = round(min(span, cam_dur - a0) * C.FPS)
    got = int(probe(['-count_frames', '-select_streams', 'v:0', '-show_entries', 'stream=nb_read_frames'], tmp))
    if abs(got - want) > 2:
        sys.exit(f'matte {out.name}: {got} frames for a {span:.2f}s window ({want} expected)')
    tmp.rename(out)
    return out


def cutout_chain(cam_in, matte_in, crop, out):
    """The presenter cut out of the background (no box), on the bottom edge, lower torso fading out."""
    cc = cam_cfg()['cutout']
    return (f"[{cam_in}]crop={cc['src_w']}:{C.H}:{cut_x0(crop)}:0{flip()},scale={cc['w']}:{cc['h']}:flags=lanczos,format=rgba[bc];"
            f"[{matte_in}]setpts=N/({C.FPS}*TB),format=gray{flip()},scale={cc['w']}:{cc['h']},"
            f"lut=y='clip((val-150)*255/70,0,255)',erosion,gblur=sigma=1.0,"
            f"geq=lum='lum(X,Y)*clip((H-Y)/(H*{cc['fade']}),0,1)'[bmk];[bc][bmk]alphamerge[{out}]")


def bubble_chain(cam_in, crop, out):
    cx, cy, s = crop
    b = cam_cfg()['bubble']
    return (f'[{cam_in}]crop={s}:{s}:{cx - s // 2}:{cy - s // 2}{flip()},scale={b}:{b}:flags=lanczos,format=rgba[bc];'
            f'[bm]format=gray,scale={b}:{b}[bmk];[bc][bmk]alphamerge[{out}]')


def bubble_mask():
    """A round mask for the bubble (made once, under work/)."""
    cc = cam_cfg()
    m = C.path(cc['bubble_mask']) if cc.get('bubble_mask') else C.HERE / 'work' / f"bubble-mask-{cc['bubble']}.png"
    if not m.exists():
        b = cc['bubble']
        run([C.FF, '-v', 'error', '-y', '-f', 'lavfi', '-i', f'color=black:s={b}x{b}', '-vf',
             f"format=gray,geq=lum='255*lte(hypot(X-{b / 2},Y-{b / 2}),{b / 2 - 1})'", '-frames:v', '1', str(m)])
    return m


def cam_overlay(base, bub, out):
    cc = cam_cfg()
    if cc['style'] == 'cutout':
        k = cc['cutout']
        return f"[{base}][{bub}]overlay={C.W - k['w'] - k['right']}:{C.H - k['h']}:format=auto[{out}]"
    return f"[{base}][{bub}]overlay={C.W - cc['bubble'] - cc['margin']}:{C.H - cc['bubble'] - cc['margin']}:format=auto[{out}]"


# ---- screen: fit, zoom, eased zoom, key display ----------------------------------------------------
def eased_chain(base, box0, box1, dur, out):
    """Zoom from box0 to box1 (padded-source boxes, 16:9) over dur seconds with smoothstep, then hold box1.
    pad + scale(eval=frame) + crop expressions: one smooth move, no per-frame re-encode tricks."""
    g = geom()
    k = f'(if(gte(t,{dur}),1,(t/{dur})*(t/{dur})*(3-2*t/{dur})))'
    bw = f'({box0[2]:.2f}+({box1[2] - box0[2]:.2f})*{k})'
    bx = f'({box0[0]:.2f}+({box1[0] - box0[0]:.2f})*{k})'
    by = f'({box0[1]:.2f}+({box1[1] - box0[1]:.2f})*{k})'
    S = f'({C.W}/{bw})'
    return (f"{base},pad={g['sw'] + 2 * PADX}:{g['sh']}:{PADX}:0:color={g['bg']},"
            f"scale=w='2*trunc(iw*{S}/2)':h='2*trunc(ih*{S}/2)':eval=frame:flags=bicubic,"
            f"crop={C.W}:{C.H}:x='{bx}*{S}':y='{by}*{S}'[{out}]")


def keys_patch(src_label, under, out):
    """Screen Studio's key display, re-laid at fit scale over a zoomed frame. The colorkey is tight on purpose:
    a loose key ate the dark keycaps; the patch is skipped on zooms where it would paste the wrong background."""
    g = geom()
    kx, ky, kw, kh = g['keys']
    sim, blend = g['key_sim']
    return (f"[{src_label}]crop={kw}:{kh}:{kx}:{ky},colorkey={g['bg']}:{sim}:{blend},"
            f"scale={round(kw * g['scale'])}:{round(kh * g['scale'])}[kk];"
            f"[{under}][kk]overlay={g['sx0']}:{round((ky - g['menu']) * g['scale'])}[{out}]")


def screen_chain(scr_in, zoom, out, keys=True, ease=None):
    g = geom()
    keys = keys and bool(g['keys']) and bool(zoom)
    base = f'[{scr_in}]fps={C.FPS},setpts=PTS-STARTPTS,setsar=1'
    if ease:
        to_box = g['fit_box'] if not zoom else (zoom[0] + PADX, zoom[1], zoom[2], zoom[3])
        frm = ease['from_box']
        from_box = g['fit_box'] if frm is None else (frm[0] + PADX, frm[1], frm[2], frm[3])
        if not keys:
            return eased_chain(base, from_box, to_box, ease['dur'], out)
        return eased_chain(f'{base},split[ea][zk];[ea]null', from_box, to_box, ease['dur'], 'ez') + ';' + keys_patch('zk', 'ez', out)
    if not zoom:
        return (f"{base},crop={g['sw']}:{g['sh'] - g['menu']}:0:{g['menu']},scale={C.W - 2 * g['sx0']}:{C.H}:flags=lanczos,"
                f"pad={C.W}:{C.H}:{g['sx0']}:0:color={g['bg']}[{out}]")
    zx, zy, zw, zh = zoom
    if not keys:
        return f'{base},crop={zw}:{zh}:{zx}:{zy},scale={C.W}:{C.H}:flags=lanczos[{out}]'
    return (f'{base},split[za][zk];[za]crop={zw}:{zh}:{zx}:{zy},scale={C.W}:{C.H}:flags=lanczos[zz];' + keys_patch('zk', 'zz', out))


# ---- clips ----------------------------------------------------------------------------------------
def clip_key(clip, pieces):
    """Content key: the clip spec, its pieces, the camera crop and every config block that changes the picture.
    Keyed by content so inserting one clip does not invalidate every clip after it."""
    edl = C.load_edl()
    cfg = {k: C.CFG.get(k) for k in ('screen', 'camera', 'graphics', 'overlay_images', 'cards', 'frame', 'fps', 'layout_version')}
    blob = json.dumps({'c': clip, 'p': [(p['a'], p['b'], p['speed'], p['n']) for p in pieces], 'cfg': cfg,
                       'style': edl.get('camera_style'), 'zoom': edl.get('zoom_boxes', {}).get(clip.get('zoom', ''), None),
                       'cam': edl.get('cam_crop', {}).get(clip.get('src', ''), None)}, sort_keys=True)
    return hashlib.sha1(blob.encode()).hexdigest()[:10]


def n_inputs(ins):
    return ins.count('-i')


def build_graph(clip, a0, span):
    """Inputs and filter lines that composite one clip from source time a0; returns (ins, graph, last label).
    Both inputs get setpts normalization (seeked inputs keep their original timestamps otherwise)."""
    edl = C.load_edl()
    cc = cam_cfg()
    key, layout = clip['src'], clip.get('layout', 'screen')
    graphics = C.CFG.get('graphics', {})
    if layout not in ('screen', 'camera') and layout not in graphics:
        C.die(f"clip {clip['id']}: unknown layout {layout!r} (screen, camera, or a project.json graphics key)")
    crop = edl['cam_crop'][key]
    cut = cc['style'] == 'cutout' and layout != 'camera'
    ins = ['-ss', f'{a0:.3f}', '-t', f'{span:.3f}', '-i', C.src(key, 'screen'),
           '-hwaccel', 'videotoolbox', '-ss', f'{a0:.3f}', '-t', f'{span:.3f}', '-i', C.src(key, 'camera')]
    if cut:
        ins += ['-i', str(matte_for(key, a0, span, crop))]
        g = []
    else:
        ins += ['-loop', '1', '-t', f'{span:.3f}', '-i', str(bubble_mask())]
        g = ['[2:v]copy[bm]']
    if layout == 'screen':
        ease = None
        if clip.get('ease'):
            fb = clip['ease']['from']
            ease = {'from_box': None if fb == 'FIT' else edl['zoom_boxes'][fb], 'dur': clip['ease']['dur']}
        no_keys = set(edl.get('no_key_patch', [])) | set(C.CFG.get('no_key_patch', []))
        g.append(screen_chain('0:v', edl.get('zoom_boxes', {}).get(clip.get('zoom')), 'base',
                              keys=clip.get('zoom') not in no_keys and not clip.get('no_key_patch'), ease=ease))
        g.append(f'[1:v]fps={C.FPS},setpts=N/({C.FPS}*TB)[cam]')
        g.append(cutout_chain('cam', '2:v', crop, 'bub') if cut else bubble_chain('cam', crop, 'bub'))
        g.append(cam_overlay('base', 'bub', 'comp0'))
    elif layout == 'camera':
        g.append(f'[1:v]fps={C.FPS},setpts=PTS-STARTPTS{flip()},setsar=1[comp0]')
        g.append('[0:v]nullsink')
        g.append('[bm]nullsink')
    else:
        ins += ['-loop', '1', '-t', f'{span:.3f}', '-i', str(C.path(graphics[layout]))]
        gi = n_inputs(ins) - 1
        g.append(f'[{gi}:v]scale={C.W}:{C.H}:flags=lanczos,fps={C.FPS},format=yuv420p[base]')
        g.append(f'[1:v]fps={C.FPS},setpts=N/({C.FPS}*TB)[cam]')
        g.append(cutout_chain('cam', '2:v', crop, 'bub') if cut else bubble_chain('cam', crop, 'bub'))
        g.append(cam_overlay('base', 'bub', 'comp0'))
        g.append('[0:v]nullsink')
    last = 'comp0'
    if clip.get('overlay'):
        img = C.CFG.get('overlay_images', {}).get(clip['overlay'])
        if not img:
            C.die(f"clip {clip['id']}: overlay {clip['overlay']!r} not in project.json overlay_images")
        ins += ['-loop', '1', '-t', f'{span:.3f}', '-i', str(C.path(img))]
        oi = n_inputs(ins) - 1
        g.append(f'[{oi}:v]scale={C.W}:{C.H}:flags=lanczos,format=rgba[ov];[{last}][ov]overlay=0:0:format=auto[comp1]')
        last = 'comp1'
    return ins, g, last


def overlays_module():
    """The project's overlay module (video-overlays skill), or None. It must expose overlay_plan() -> [{t, x, y, dir}],
    sfx_plan() -> [(kind, out_seconds)], and render_element((name, dur), opaque) -> (frames_dir, n, meta)."""
    m = C.CFG.get('overlays_module')
    if not m:
        return None
    spec = importlib.util.spec_from_file_location('overlays', C.path(m))
    mod = importlib.util.module_from_spec(spec)
    sys.modules['overlays'] = mod
    spec.loader.exec_module(mod)
    return mod


def card_input(clip, total):
    """Inputs for a card: project.json cards.<name> is {"png": f} | {"frames": dir of f_%04d.png} | {"element": name}."""
    spec = C.CFG.get('cards', {}).get(clip['card'])
    if not spec:
        C.die(f"card {clip['card']!r} not in project.json cards")
    d = total / C.FPS
    if 'png' in spec:
        return ['-loop', '1', '-t', f'{d + 1:.3f}', '-i', str(C.path(spec['png']))], False
    if 'frames' in spec:
        seq = C.path(spec['frames'])
        nseq = len(list(seq.glob('f_*.png')))
    else:
        seq, nseq, _ = overlays_module().render_element((spec['element'], d), opaque=True)
        seq = pathlib.Path(seq)
    if nseq < total:
        C.die(f"card {clip['card']}: {nseq} frames for {total}")
    return ['-framerate', str(C.FPS), '-i', str(seq / 'f_%04d.png')], spec.get('has_fade_in', False)


def count_frames(f):
    return int(probe(['-count_packets', '-select_streams', 'v:0', '-show_entries', 'stream=nb_read_packets'], f))


def render_clip(idx, item, log):
    """One clip -> one ProRes LT .mkv (prores_ks; the VideoToolbox ProRes encoder and the .mov edit list each lost
    the final frame). A frame-count guard refuses an intermediate whose length is not the planned length."""
    clip, pieces = item['clip'], item['pieces']
    clips_dir = C.HERE / 'renders' / 'clips'
    clips_dir.mkdir(parents=True, exist_ok=True)
    key = clip_key(clip, pieces)
    out = clips_dir / f"{idx:03d}-{clip['id']}-{key}.mkv"
    hit = [f for f in clips_dir.glob(f"*-{clip['id']}-{key}.mkv") if not f.name.endswith('.part.mkv')]
    if hit:                                   # keyed by content; the index prefix is only for sorting
        return hit[0]
    total = sum(p['n'] for p in pieces)
    tmp = out.with_suffix('.part.mkv')
    venc = ['-c:v', 'prores_ks', '-profile:v', '1', '-vendor', 'apl0']
    if 'card' in clip:
        d = total / C.FPS
        fade = clip.get('fade', 0.3)
        src_in, has_in = card_input(clip, total)
        fin = '' if has_in else f'fade=t=in:d={fade},'
        vf = (f'[0:v]scale={C.W}:{C.H}:flags=lanczos,fps={C.FPS},format=yuv420p,trim=end_frame={total},'
              f'{fin}fade=t=out:st={d - fade:.3f}:d={fade}[v]')
        run([C.FF, '-v', 'error', '-y', *src_in, '-f', 'lavfi', '-t', f'{d:.3f}', '-i', 'anullsrc=r=48000:cl=stereo',
             '-filter_complex', vf, '-map', '[v]', '-map', '1:a', *venc, '-c:a', 'pcm_s16le', str(tmp)], log)
    else:
        a0 = pieces[0]['a']
        span = max(p['b'] for p in pieces) - a0 + 0.5
        ins, g, last = build_graph(clip, a0, span)
        k = len(pieces)
        g.append(f'[{last}]format=yuv420p,split={k}' + ''.join(f'[v{i}]' for i in range(k)) if k > 1 else f'[{last}]format=yuv420p[v0]')
        g.append(f'[0:a]aresample=48000,asplit={k}' + ''.join(f'[a{i}]' for i in range(k)) if k > 1 else '[0:a]aresample=48000[a0]')
        cat = ''
        for i, p in enumerate(pieces):
            ra, rb, sp, n = p['a'] - a0, p['b'] - a0, p['speed'], p['n']
            L = n / C.FPS
            g.append(f'[v{i}]trim=start={ra:.4f}:end={rb:.4f},setpts=(PTS-STARTPTS)/{sp},fps={C.FPS},'
                     f'tpad=stop_mode=clone:stop=4,trim=end_frame={n},setpts=PTS-STARTPTS[pv{i}]')
            if sp == 1.0:
                g.append(f'[a{i}]atrim=start={ra:.4f}:end={rb:.4f},asetpts=PTS-STARTPTS,apad=whole_dur={L:.6f},'
                         f'atrim=duration={L:.6f}' + ('' if p.get('join_prev') else ',afade=t=in:d=0.015')
                         + ('' if p.get('join_next') else f',afade=t=out:st={max(0, L - 0.015):.6f}:d=0.015') + f'[pa{i}]')
            else:                              # fast pieces are muted
                g.append(f'[a{i}]anullsink;anullsrc=r=48000:cl=stereo,atrim=duration={L:.6f}[pa{i}]')
            cat += f'[pv{i}][pa{i}]'
        g.append(f'{cat}concat=n={k}:v=1:a=1[v][a]')
        run([C.FF, '-v', 'error', '-y', *ins, '-filter_complex', ';'.join(g), '-map', '[v]', '-map', '[a]',
             *venc, '-c:a', 'pcm_s16le', '-ac', '2', str(tmp)], log)
    got = count_frames(tmp)
    if abs(got - total) > 1:
        sys.exit(f'{clip["id"]}: {got} frames, planned {total} (intermediate kept at {tmp} for inspection)')
    if got != total:
        print(f'  warning: {clip["id"]} {got} frames, planned {total}', flush=True)
    tmp.rename(out)
    return out


def still(clip, t, out_path):
    """One composited frame of a clip at source time t. A still checks layout, never motion: test-render the
    hardest clips before calling a motion fix verified."""
    ins, g, last = build_graph(clip, t, 1.0)
    g.append(f'[{last}]format=rgb24,scale=1920:1080[o]')
    run([C.FF, '-v', 'error', '-y', *ins, '-filter_complex', ';'.join(g), '-map', '[o]', '-frames:v', '1', str(out_path)])


# ---- audio ----------------------------------------------------------------------------------------
def peak_db(f):
    err = run([C.FF, '-v', 'info', '-i', str(f), '-af', 'astats=measure_overall=Peak_level:measure_perchannel=0', '-f', 'null', '-']).stderr
    return float(re.findall(r'Peak level dB: (-?[\d.]+)', err)[-1])


def loudness(f, extra=''):
    a = audio_cfg()
    err = run([C.FF, '-v', 'info', '-i', str(f), '-af', f"{extra}loudnorm=I={a['target_lufs']}:TP={a['true_peak']}:LRA=11:print_format=json",
               '-f', 'null', '-']).stderr
    return json.loads(err[err.rindex('{'):err.rindex('}') + 1])


def audio_cfg():
    a = {'target_lufs': -14, 'true_peak': -1.5, 'denoise_atten_db': 12, 'limit': 0.79, 'music_under_voice_db': 3}
    a.update(C.CFG.get('audio', {}))
    return a


def mix_audio(tl, work, only, log):
    """Voice (denoised) + card music + SFX + optional bed -> work/final.wav at the target loudness."""
    A = audio_cfg()
    voice = work / 'voice.wav'
    run([C.FF, '-v', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', str(work / 'concat.txt'), '-vn',
         '-c:a', 'pcm_s16le', '-ar', '48000', str(voice)], log)
    dfdir = work / 'df'
    dfdir.mkdir()
    run([C.yr.deepfilter_bin(), '--atten-lim', str(A['denoise_atten_db']), '-o', str(dfdir), str(voice)], log)
    den = next(dfdir.glob('*.wav'))
    vi = float(loudness(den)['input_i'])
    ins, filt, labels = [], [], []
    voice_label = '[0:a]'

    def add_input(extra, f):
        ins.extend(extra + ['-i', str(f)])
        return ins.count('-i')               # count '-i', never tokens: inputs carry 2 or 4 tokens each

    music = C.CFG.get('music', {})
    for item in tl:
        c = item['clip']
        if c.get('music'):
            wav = C.path(music[c['music']])
            mi = float(loudness(wav)['input_i'])
            n = add_input([], wav)
            ms = round(item['out'] * 1000)
            filt.append(f"[{n}:a]aresample=48000,volume={vi - A['music_under_voice_db'] - mi:.2f}dB,adelay={ms}|{ms},apad[m{n}]")
            labels.append(f'm{n}')
    v2 = C.load_edl().get('v2', {})
    ov = overlays_module() if (v2 and not only) else None
    if ov:
        sfx_gain = v2.get('sfx_gain', {})
        for kind, t in ov.sfx_plan():
            wav = C.edl_path(v2['sfx'][kind])
            sp = peak_db(wav)                  # short SFX are leveled by PEAK: integrated loudness of a 0.4 s pop is meaningless
            n = add_input([], wav)
            ms = round(t * 1000)
            filt.append(f'[{n}:a]aresample=48000,aformat=channel_layouts=stereo,volume={sfx_gain.get(kind, -20) - sp:.2f}dB,'
                        f'adelay={ms}|{ms},apad[m{n}]')
            labels.append(f'm{n}')
        bed = v2.get('bed')
        if bed:
            t0 = next(x['out'] for x in tl if x['clip']['id'] == bed['start'])
            L = bed['dur'] if bed.get('dur') else next(x['out'] + x['n'] / C.FPS for x in tl if x['clip']['id'] == bed['end']) - t0
            bf = C.edl_path(bed['file'])
            bi = float(loudness(bf)['input_i'])
            n = add_input(['-stream_loop', '-1'] if bed.get('loop', True) else [], bf)
            ms = round(t0 * 1000)
            filt.append('[0:a]asplit=2[vo][sc]')
            voice_label = '[vo]'
            filt.append(f"[{n}:a]aresample=48000,aformat=channel_layouts=stereo,atrim=duration={L:.3f},"
                        f"volume={vi + bed.get('gain', -22) - bi:.2f}dB,afade=t=in:d=2,afade=t=out:st={L - 2.5:.3f}:d=2.5,"
                        f"adelay={ms}|{ms},apad[bedraw]")
            filt.append('[bedraw][sc]sidechaincompress=threshold=0.02:ratio=6:attack=30:release=600[mbed]')
            labels.append('mbed')
    pre = work / 'mix.wav'
    if labels:
        mix = ';'.join(filt) + ';' + voice_label + ''.join(f'[{l}]' for l in labels) + \
            f'amix=inputs={len(labels) + 1}:normalize=0:duration=first[o]'
        run([C.FF, '-v', 'error', '-y', '-i', str(den), *ins, '-filter_complex', mix, '-map', '[o]', '-c:a', 'pcm_f32le', str(pre)], log)
    else:
        run([C.FF, '-v', 'error', '-y', '-i', str(den), '-c:a', 'pcm_f32le', str(pre)], log)
    lim = f"alimiter=limit={A['limit']}:attack=5:release=80:level=0,"
    gain = f"volume={A['target_lufs'] - float(loudness(pre)['input_i']):.2f}dB,"
    m = loudness(pre, gain + lim)
    ln = (f"{gain}{lim}loudnorm=I={A['target_lufs']}:TP={A['true_peak']}:LRA=11:measured_I={m['input_i']}:"
          f"measured_TP={m['input_tp']}:measured_LRA={m['input_lra']}:measured_thresh={m['input_thresh']}:"
          f"offset={m['target_offset']}:linear=true")
    final_wav = work / 'final.wav'
    run([C.FF, '-v', 'error', '-y', '-i', str(pre), '-af', ln + ',aresample=48000', '-c:a', 'pcm_s16le', str(final_wav)], log)
    return final_wav, ov


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    C.init(sys.argv[1])
    import preflight
    bad = preflight.config_checks()          # a missing file must stop the render now, not 25 minutes in
    if bad:
        C.die('config check failed (run preflight.py):\n  ' + '\n  '.join(bad))
    ver = sys.argv[2]
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else None
    tl, dur = C.plan()
    if only:
        missing = set(only) - {x['clip']['id'] for x in tl}
        if missing:
            C.die(f'--only names clips not in the EDL: {sorted(missing)}')
        tl = [x for x in tl if x['clip']['id'] in only]
        dur = C.retime(tl)
    exports = C.path(C.CFG.get('exports', 'exports'))
    exports.mkdir(parents=True, exist_ok=True)
    tag = f"{C.CFG.get('export_prefix', 'cut')}-{ver}" + ('-test' if only else '')
    out1080, out4k = exports / f'{tag}.mp4', exports / f'{tag}-4K.mp4'
    for o in (out1080, out4k):
        if o.exists():
            sys.exit(f'refusing to overwrite {o}')
    work = C.HERE / 'renders' / tag
    work.mkdir(parents=True, exist_ok=False)
    log = work / 'render.log'
    json.dump([{'id': x['clip']['id'], 'pieces': x['pieces']} for x in tl], open(work / 'timeline.json', 'w'), indent=1)

    files = []
    edl_clips = C.load_edl()['clips']
    for i, item in enumerate(tl):
        print(f"[{i + 1}/{len(tl)}] {item['clip']['id']}", flush=True)
        files.append(render_clip(edl_clips.index(item['clip']), item, log))
    (work / 'concat.txt').write_text(''.join(f"file '{f}'\n" for f in files))
    planned = sum(x['n'] for x in tl)
    got = sum(count_frames(f) for f in files)
    if abs(got - planned) > len(files):
        sys.exit(f'joined clips hold {got} frames, planned {planned}')

    final_wav, ov = mix_audio(tl, work, only, log)

    ass = work / f'{tag}.ass'
    C.build_ass(tl, ass)
    vf = f"ass='{ass}':fontsdir='{C.FONTS}'"
    ov_in, chain, last = [], [], '0:v'
    if ov:
        plan_ = ov.overlay_plan()
        for i, o in enumerate(plan_):
            ov_in += ['-itsoffset', f"{o['t']:.3f}", '-framerate', str(C.FPS), '-i', str(pathlib.Path(o['dir']) / 'f_%04d.png')]
            chain.append(f"[{last}][{2 + i}:v]overlay={o['x']}:{o['y']}:eof_action=pass:format=auto[o{i}]")
            last = f'o{i}'
        (work / 'overlays.json').write_text(json.dumps(plan_, indent=1))
    pre_v = (';'.join(chain) + f';[{last}]') if chain else '[0:v]'
    common = [C.FF, '-v', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', str(work / 'concat.txt'), '-i', str(final_wav), *ov_in]
    h264 = ['-c:v', 'libx264', '-preset', 'slow', '-crf', '17', '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-b:a', '256k', '-movflags', '+faststart']
    want4k = '--no-4k' not in sys.argv
    if want4k:
        cmd = common + ['-filter_complex', f'{pre_v}{vf},split[x][y];[y]scale=1920:1080:flags=lanczos[s]',
                        '-map', '[s]', '-map', '1:a', *h264, str(out1080),
                        '-map', '[x]', '-map', '1:a', '-c:v', 'hevc_videotoolbox', '-b:v', '45M', '-tag:v', 'hvc1',
                        '-c:a', 'aac', '-b:a', '256k', '-movflags', '+faststart', str(out4k)]
    else:
        cmd = common + ['-filter_complex', f'{pre_v}{vf},scale=1920:1080:flags=lanczos[s]', '-map', '[s]', '-map', '1:a', *h264, str(out1080)]
    run(cmd, log)
    print(f'RENDERED {out1080} ({dur:.1f} s)' + (f' and {out4k}' if want4k else ''))
    print(f'next: $PY qa.py {C.HERE} {out1080} {work}')


if __name__ == '__main__':
    main()
