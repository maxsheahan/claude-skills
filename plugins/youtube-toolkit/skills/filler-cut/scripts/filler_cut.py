#!/usr/bin/env python3
"""filler-cut: remove filler words and shorten dead air in a talking video.

    filler_cut.py plan   <video> [--out DIR] [options]   transcribe, find cuts, write cuts.json + cuts-review.md
    filler_cut.py render <video> <cuts.json> <out.mp4>   cut the video (refuses to overwrite)
    filler_cut.py qa     <video> <cuts.json> <out.mp4>   re-transcribe the render and check nothing else was lost

Needs ffmpeg/ffprobe on PATH, numpy, and faster-whisper.
"""
import argparse, difflib, json, os, re, subprocess, sys, tempfile

import numpy as np

# Always cut: sounds that carry no meaning.
FILLERS = {"um", "umm", "ummm", "uh", "uhh", "uhm", "er", "erm", "ah", "ahh", "hmm", "mm", "mhm"}
# Flag only: words that are filler in some sentences and meaning in others.
SOFT_FILLERS = {"like", "basically", "actually", "literally", "so", "right", "okay", "ok"}
SOFT_PHRASES = [("you", "know"), ("i", "mean"), ("kind", "of"), ("sort", "of")]
FILLER_PROMPT = "Um, uh, so, like, you know, I mean, uh, um, er, hmm."
SR = 16000


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, **kw)


def norm(w):
    return re.sub(r"[^a-z0-9']", "", w.lower())


def probe(path):
    out = run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_type,r_frame_rate,width,height:format=duration",
               "-of", "json", path]).stdout
    d = json.loads(out)
    video = next((s for s in d["streams"] if s["codec_type"] == "video"), None)
    fps = None
    if video:
        n, m = video["r_frame_rate"].split("/")
        fps = float(n) / float(m) if float(m) else None
    return {"duration": float(d["format"]["duration"]), "has_video": video is not None, "fps": fps,
            "has_audio": any(s["codec_type"] == "audio" for s in d["streams"])}


def load_audio(path):
    raw = run(["ffmpeg", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", str(SR), "-f", "f32le", "-"]).stdout
    return np.frombuffer(raw, dtype=np.float32).copy()


def transcribe(audio, model_name, language):
    from faster_whisper import WhisperModel
    model = WhisperModel(model_name, device="auto", compute_type="int8")
    # No VAD: voice-activity filtering drops exactly the short sounds this tool is looking for.
    segs, _ = model.transcribe(audio, language=language, word_timestamps=True, vad_filter=False,
                               initial_prompt=FILLER_PROMPT, condition_on_previous_text=False)
    words = []
    for s in segs:
        for w in s.words or []:
            if norm(w.word):
                words.append({"w": w.word.strip(), "n": norm(w.word), "start": round(w.start, 3),
                              "end": round(w.end, 3), "p": round(w.probability, 3)})
    return words


def silences(audio, threshold_db, min_len):
    hop = int(SR * 0.02)
    n = len(audio) // hop
    if n == 0:
        return []
    frames = audio[: n * hop].reshape(n, hop)
    rms = np.sqrt((frames ** 2).mean(axis=1) + 1e-12)
    db = 20 * np.log10(rms)
    quiet = db < threshold_db
    runs, i = [], 0
    while i < n:
        if quiet[i]:
            j = i
            while j < n and quiet[j]:
                j += 1
            if (j - i) * 0.02 >= min_len:
                runs.append([round(i * 0.02, 3), round(j * 0.02, 3)])
            i = j
        else:
            i += 1
    return runs


def quiet_mask(audio, threshold_db):
    hop = int(SR * 0.02)
    n = len(audio) // hop
    frames = audio[: n * hop].reshape(n, hop)
    return 20 * np.log10(np.sqrt((frames ** 2).mean(axis=1) + 1e-12)) < threshold_db


def snap(mask, lo, hi, forward):
    """First (forward) or last quiet 60 ms window inside [lo, hi]; None if the stretch is never quiet."""
    i0, i1 = int(lo / 0.02), int(hi / 0.02)
    rng = range(i0, i1 - 2) if forward else range(i1 - 3, i0 - 1, -1)
    for i in rng:
        if 0 <= i and i + 3 <= len(mask) and mask[i:i + 3].all():
            return round((i if forward else i + 3) * 0.02, 3)
    return None


def frames_gray(path, rate=5, w=480, h=270):
    """Gray frames sampled at `rate` fps on a 480x270 copy (a terminal character stays a few pixels)."""
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-an", "-vf",
                        f"fps={rate},scale={w}:{h}:flags=area,format=gray", "-f", "rawvideo", "-"],
                       capture_output=True, check=True)
    buf = np.frombuffer(p.stdout, dtype=np.uint8)
    n = len(buf) // (w * h)
    return rate, buf[: n * w * h].reshape(n, h, w)


def screen_action(frames, rate, a, b, min_px, big_px):
    """Did something happen on screen between a and b?

    Counts pixels that end the pause different from how they started AND changed only once, watching a
    second either side so a blinking cursor (which flips back and forth) is never mistaken for typing.
    Typing, command output and a finished page load change pixels once and leave them changed. A single
    frame-to-frame jump of big_px or more (a scroll, a window opening) also counts.
    Returns (acted, settled_px, biggest_jump_px)."""
    if frames is None or len(frames) < 2:
        return False, 0, 0
    i, j = int(a * rate), min(len(frames) - 1, int(b * rate))
    if j <= i:
        return False, 0, 0
    lo, hi = max(0, i - rate), min(len(frames) - 1, j + rate)
    wide = frames[lo:hi + 1].astype(np.int16)
    flips = (np.abs(np.diff(wide, axis=0)) > 24).sum(axis=0)
    seg = frames[i:j + 1].astype(np.int16)
    settled = int(((np.abs(seg[-1] - seg[0]) > 24) & (flips <= 1)).sum())
    steps = (np.abs(np.diff(seg, axis=0)) > 24).sum(axis=(1, 2))
    big = int(steps.max()) if steps.size else 0
    return (settled >= min_px or big >= big_px), settled, big


def context(words, i, j, k=5):
    before = " ".join(w["w"] for w in words[max(0, i - k):i])
    hit = " ".join(w["w"] for w in words[i:j])
    after = " ".join(w["w"] for w in words[j:j + k])
    return f"{before} [{hit}] {after}".strip()


def ts(t):
    m, s = divmod(t, 60)
    return f"{int(m)}:{s:05.2f}"


def plan(args):
    info = probe(args.video)
    if not info["has_audio"]:
        sys.exit("no audio stream")
    out = os.path.abspath(args.out or os.path.splitext(args.video)[0] + "-filler-cut")
    os.makedirs(out, exist_ok=True)
    cuts_path = os.path.join(out, "cuts.json")
    if os.path.exists(cuts_path) and not args.force:
        sys.exit(f"{cuts_path} exists; pass --force to re-plan (it overwrites your review edits)")
    audio = load_audio(args.video)
    words_path = os.path.join(out, "words.json")
    if os.path.exists(words_path):
        words = json.load(open(words_path))["words"]
        print(f"reusing transcript {words_path}")
    else:
        print("transcribing (this is the slow step)...", flush=True)
        words = transcribe(audio, args.model, args.language)
        json.dump({"source": os.path.abspath(args.video), "model": args.model, "words": words},
                  open(words_path, "w"), indent=1)
    dur = info["duration"]
    keep = args.keep_pause
    guard = 0.04  # never cut closer than this to a kept word

    cuts, flags, flag_items = [], [], []
    mask = quiet_mask(audio, args.silence_db)

    def kept_bounds(i, j):
        prev_end = words[i - 1]["end"] if i > 0 else 0.0
        next_start = words[j]["start"] if j < len(words) else dur
        return prev_end, next_start

    # 1. Fillers: cut the gap between the kept neighbors, leaving `keep` seconds of air.
    i = 0
    while i < len(words):
        if words[i]["n"] in FILLERS:
            j = i
            while j < len(words) and words[j]["n"] in FILLERS:
                j += 1
            prev_end, next_start = kept_bounds(i, j)
            # Word timestamps drift by tens of milliseconds, so start the cut in real quiet after the
            # previous word and end it in real quiet before the next one. No quiet means no safe join.
            qa_ = snap(mask, prev_end, words[i]["start"] + 0.05, True) if i > 0 else 0.0
            qb_ = snap(mask, words[j - 1]["end"] - 0.05, next_start, False) if j < len(words) else dur
            item = {"text": " ".join(w["w"] for w in words[i:j]), "context": context(words, i, j)}
            if qa_ is None or qb_ is None:
                flag_items.append({**item, "start": round(prev_end + guard, 3), "end": round(next_start - guard, 3),
                                   "reason": "filler, no quiet gap to cut in (run-on)", "cut": False})
            else:
                a = qa_ + (keep / 2 if i > 0 else 0)
                b = qb_ - (keep / 2 if j < len(words) else 0)
                if b - a >= 0.08:
                    cuts.append({**item, "start": round(a, 3), "end": round(b, 3), "reason": "filler"})
            i = j
        else:
            i += 1

    # 2. Soft fillers and repeats: flagged for a human, never cut automatically.
    for i, w in enumerate(words):
        nxt = words[i + 1]["n"] if i + 1 < len(words) else None
        if (w["n"], nxt) in SOFT_PHRASES:
            flags.append((i, i + 2, "maybe filler"))
        elif w["n"] in SOFT_FILLERS:
            flags.append((i, i + 1, "maybe filler"))
        elif nxt == w["n"] and w["n"] not in FILLERS:
            flags.append((i, i + 2, "repeated word"))
    for i, j, why in flags:
        prev_end, next_start = kept_bounds(i, j)
        flag_items.append({"start": round(prev_end + guard, 3), "end": round(next_start - guard, 3), "reason": why,
                           "text": " ".join(x["w"] for x in words[i:j]), "context": context(words, i, j),
                           "cut": False})

    # 3. Dead air: shorten every quiet stretch longer than --max-pause to --keep-pause,
    #    unless the screen is changing during it (silent typing, a page loading on purpose).
    rate, frames = frames_gray(args.video) if info["has_video"] else (5, None)
    for a, b in silences(audio, args.silence_db, args.max_pause):
        # shrink the quiet run so it never overlaps a transcribed word
        for w in words:
            if w["end"] > a and w["start"] < b:
                if w["start"] <= a:
                    a = max(a, w["end"])
                else:
                    b = min(b, w["start"])
        if b - a <= args.max_pause:
            continue
        ca, cb = a + keep / 2, b - keep / 2
        acted, changed, big = screen_action(frames, rate, a, b, args.min_changed_px, args.big_change_px)
        item = {"start": round(ca, 3), "end": round(cb, 3), "reason": "dead air",
                "text": f"{b - a:.1f}s quiet", "context": f"{ts(a)} to {ts(b)}"}
        if acted and not args.cut_action:
            item.update(reason="quiet but the screen changes", cut=False,
                        text=f"{b - a:.1f}s quiet; {changed} px changed and stayed, biggest jump {big} px")
            flag_items.append(item)
        else:
            cuts.append(item)

    # merge overlapping cuts
    cuts.sort(key=lambda c: c["start"])
    merged = []
    for c in cuts:
        if merged and c["start"] <= merged[-1]["end"] + 0.01:
            m = merged[-1]
            m["end"] = max(m["end"], c["end"])
            m["reason"] = m["reason"] if m["reason"] == c["reason"] else f"{m['reason']} + {c['reason']}"
            m["text"] = f"{m['text']}; {c['text']}"
        else:
            merged.append(dict(c))
    for n, c in enumerate(merged, 1):
        c["id"] = f"c{n:03d}"
        c["keep"] = False
    flag_items.sort(key=lambda c: c["start"])
    for n, f in enumerate(flag_items, 1):
        f["id"] = f"f{n:03d}"

    removed = sum(c["end"] - c["start"] for c in merged)
    doc = {"source": os.path.abspath(args.video), "duration": round(dur, 3),
           "settings": {"keep_pause": keep, "max_pause": args.max_pause, "silence_db": args.silence_db,
                        "min_changed_px": args.min_changed_px, "big_change_px": args.big_change_px,
                        "model": args.model},
           "how_to_review": "Set \"keep\": true on any cut to leave it in. Set \"cut\": true on any flag to remove it.",
           "cuts": merged, "flags": flag_items}
    json.dump(doc, open(cuts_path, "w"), indent=1)

    lines = [f"# Filler cut review: {os.path.basename(args.video)}", "",
             f"Source {ts(dur)}. Auto cuts: {len(merged)}, removing {removed:.1f}s "
             f"(new length about {ts(dur - removed)}). Flags for a human: {len(flag_items)}.", "",
             "Edit `cuts.json`: `\"keep\": true` leaves a cut in; `\"cut\": true` removes a flag.", "",
             "## Auto cuts", "", "| id | at | reason | removes | context |", "|---|---|---|---|---|"]
    for c in merged:
        lines.append(f"| {c['id']} | {ts(c['start'])} | {c['reason']} | {c['end'] - c['start']:.2f}s | {c['context']} |")
    lines += ["", "## Flags (not cut unless you say so)", "", "| id | at | reason | context |", "|---|---|---|---|"]
    for f in flag_items:
        lines.append(f"| {f['id']} | {ts(f['start'])} | {f['reason']} | {f['context']} |")
    open(os.path.join(out, "cuts-review.md"), "w").write("\n".join(lines) + "\n")
    print(f"PLAN: {len(merged)} cuts, {removed:.1f}s removed, {len(flag_items)} flags")
    print(f"review: {os.path.join(out, 'cuts-review.md')}")
    print(f"edit:   {cuts_path}")


def active_cuts(doc):
    spans = [(c["start"], c["end"]) for c in doc["cuts"] if not c.get("keep")]
    spans += [(f["start"], f["end"]) for f in doc["flags"] if f.get("cut")]
    spans = sorted((max(0.0, a), min(doc["duration"], b)) for a, b in spans if b > a)
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def keep_segments(doc, fps=None):
    """Kept stretches of the source. With a frame rate, every edge sits on a frame boundary, so each
    video piece and its audio piece are the same length and sync cannot drift across hundreds of cuts."""
    snap_ = (lambda t: round(round(t * fps) / fps, 4)) if fps else (lambda t: round(t, 3))
    segs, t = [], 0.0
    for a, b in active_cuts(doc):
        if a - t > 0.05:
            segs.append((snap_(t), snap_(a)))
        t = b
    if doc["duration"] - t > 0.05:
        segs.append((snap_(t), round(doc["duration"], 3)))
    return [(a, b) for a, b in segs if b > a]


def render(args):
    if os.path.exists(args.out):
        sys.exit(f"{args.out} exists; every render is a new file")
    doc = json.load(open(args.cuts))
    info = probe(args.video)
    segs = keep_segments(doc, info["fps"] if info["has_video"] else None)
    fade = 0.008  # short audio fades at every join stop clicks
    parts, labels = [], []
    for k, (a, b) in enumerate(segs):
        if info["has_video"]:
            parts.append(f"[0:v]trim=start={a}:end={b},setpts=PTS-STARTPTS[v{k}];")
            labels.append(f"[v{k}]")
        parts.append(f"[0:a]atrim=start={a}:end={b},asetpts=PTS-STARTPTS,"
                     f"afade=t=in:st=0:d={fade},afade=t=out:st={max(0, b - a - fade):.3f}:d={fade}[a{k}];")
        labels.append(f"[a{k}]")
    v = 1 if info["has_video"] else 0
    graph = "".join(parts) + "".join(labels) + f"concat=n={len(segs)}:v={v}:a=1" + ("[v][a]" if v else "[a]")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write(graph)
        script = fh.name
    cmd = ["ffmpeg", "-v", "error", "-stats", "-i", args.video, "-filter_complex_script", script]
    cmd += (["-map", "[v]", "-c:v", "libx264", "-crf", str(args.crf), "-preset", args.preset, "-pix_fmt", "yuv420p"]
            if v else [])
    cmd += ["-map", "[a]", "-c:a", "aac", "-b:a", "256k", "-movflags", "+faststart", args.out]
    print(f"rendering {len(segs)} segments ...", flush=True)
    subprocess.run(cmd, check=True)
    os.unlink(script)
    # map of source time -> new time, for chapters and captions made from the source
    mp, t = [], 0.0
    for a, b in segs:
        mp.append({"src_start": a, "src_end": b, "new_start": round(t, 3)})
        t += b - a
    json.dump({"source": doc["source"], "render": os.path.abspath(args.out), "segments": mp,
               "expected_duration": round(t, 3)}, open(os.path.splitext(args.out)[0] + ".timemap.json", "w"), indent=1)
    print(f"RENDERED {args.out} ({ts(t)} expected)")


def qa(args):
    doc = json.load(open(args.cuts))
    words_path = os.path.join(os.path.dirname(os.path.abspath(args.cuts)), "words.json")
    src_words = json.load(open(words_path))["words"]
    cut = active_cuts(doc)

    def is_cut(w):
        mid = (w["start"] + w["end"]) / 2
        return any(a <= mid <= b for a, b in cut)

    expected = [w for w in src_words if not is_cut(w)]
    info = probe(args.out)
    src = probe(args.video)
    exp_dur = sum(b - a for a, b in keep_segments(doc, src["fps"] if src["has_video"] else None))
    problems = []
    if abs(info["duration"] - exp_dur) > 0.25:
        problems.append(f"length {info['duration']:.2f}s, expected {exp_dur:.2f}s")
    # A cut that lands inside a kept word would show here: the kept word is mostly inside a cut.
    for w in src_words:
        if w["n"] in FILLERS:
            continue
        for a, b in cut:
            overlap = min(w["end"], b) - max(w["start"], a)
            if overlap > 0.5 * (w["end"] - w["start"]) and overlap > 0.05:
                problems.append(f"cut {ts(a)}-{ts(b)} covers most of the word '{w['w']}' at {ts(w['start'])}")
    # Every join must sit in quiet source audio on both sides, or it can click or clip a sound.
    mask = quiet_mask(load_audio(args.video), json.load(open(args.cuts))["settings"]["silence_db"])
    for a, b in cut:
        for edge, lo, hi in (("start", a - 0.04, a), ("end", b, b + 0.04)):
            if lo <= 0 or hi >= doc["duration"]:
                continue
            seg = mask[int(lo / 0.02):int(hi / 0.02) + 1]
            if seg.size and not seg.all():
                problems.append(f"join at the {edge} of cut {ts(a)}-{ts(b)} is not in quiet audio")
    print("re-transcribing the render ...", flush=True)
    new_words = transcribe(load_audio(args.out), json.load(open(words_path)).get("model", "small.en"), args.language)
    content = lambda ws: [w["n"] for w in ws if w["n"] not in FILLERS]
    a_seq, b_seq = content(expected), content(new_words)
    sm = difflib.SequenceMatcher(a=a_seq, b=b_seq, autojunk=False)
    missing, varied = [], []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "delete":
            missing.append(" ".join(a_seq[i1:i2]))
        elif op == "replace":
            was, now = " ".join(a_seq[i1:i2]), " ".join(b_seq[j1:j2])
            # "control r" heard as "controller" is the transcriber, not the cut
            if difflib.SequenceMatcher(a=was.replace(" ", ""), b=now.replace(" ", "")).ratio() >= 0.75:
                varied.append(f"'{was}' heard as '{now}'")
            else:
                missing.append(f"{was} (heard: {now})")
    leftover = [w for w in new_words if w["n"] in FILLERS]
    print(f"words expected {len(a_seq)}, heard {len(b_seq)}, match {sm.ratio():.1%}")
    for v_ in varied:
        print(f"  transcriber variation (not counted): {v_}")
    for m in missing:
        print(f"  NOT HEARD in render: '{m}' (listen: a cut may have clipped it, or the transcriber varied)")
    if leftover:
        print(f"  fillers still heard: {len(leftover)} (" +
              ", ".join(f"{w['w']} at {ts(w['start'])}" for w in leftover[:10]) + ")")
    for p in problems:
        print(f"  PROBLEM: {p}")
    if problems or missing:
        print("QA FLAGS: listen to each flagged spot before handing the render over")
        sys.exit(1)
    print("QA PASS")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("video")
    p.add_argument("--out")
    p.add_argument("--model", default="small.en")
    p.add_argument("--language", default="en")
    p.add_argument("--keep-pause", type=float, default=0.3, help="air left where something was cut (s)")
    p.add_argument("--max-pause", type=float, default=0.7, help="quiet longer than this is shortened (s)")
    p.add_argument("--silence-db", type=float, default=-40.0, help="below this level counts as quiet (dBFS)")
    p.add_argument("--min-changed-px", type=int, default=20,
                   help="a pause in which this many pixels (at 480x270) change once and stay changed is kept")
    p.add_argument("--big-change-px", type=int, default=1500,
                   help="a pause with one frame-to-frame jump this big (a scroll, a page load) is kept")
    p.add_argument("--cut-action", action="store_true", help="shorten quiet stretches even when the screen moves")
    p.add_argument("--force", action="store_true")
    r = sub.add_parser("render")
    r.add_argument("video"); r.add_argument("cuts"); r.add_argument("out")
    r.add_argument("--crf", type=int, default=16)
    r.add_argument("--preset", default="medium")
    q = sub.add_parser("qa")
    q.add_argument("video"); q.add_argument("cuts"); q.add_argument("out")
    q.add_argument("--language", default="en")
    args = ap.parse_args()
    {"plan": plan, "render": render, "qa": qa}[args.cmd](args)


if __name__ == "__main__":
    main()
