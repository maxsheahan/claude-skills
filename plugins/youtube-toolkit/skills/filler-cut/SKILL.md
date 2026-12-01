---
name: filler-cut
description: "Remove filler words (um, uh, er, hmm) and shorten dead air in a talking-head, screen-recorded or audio-only video, with no reference edit needed. Plans every cut first for a human to review, leaves silent moments where the screen is changing (typing, output, a page loading), renders at the source's resolution, then re-transcribes the result to prove no real word was clipped. Use when someone says 'cut the ums', 'remove filler words', 'tighten the pauses', 'cut the dead air', 'clean up this recording'. For a full recut against a reference edit, with cards and captions, use youtube-recut instead."
---

# filler-cut

Three steps, each a command, each writing a file. The script lives beside this file at `scripts/filler_cut.py`.
Nothing is cut until a person has seen the plan, and nothing is handed over until the QA step passes.

## Setup (once per machine)

`ffmpeg` and `ffprobe` on PATH, and Python with `numpy` and `faster-whisper`:

    pip install numpy faster-whisper

The first run downloads the `small.en` speech model. If `youtube-recut`'s environment is already built, use its
Python (`~/.cache/youtube-recut/venv/bin/python`); it has both.

## 1. Plan

    python scripts/filler_cut.py plan <video>

Writes a folder beside the video, `<name>-filler-cut/`, with:

- `words.json`: the transcript with a time for every word (reused on re-plans; delete it to re-transcribe).
- `cuts.json`: the cuts and flags. This is the file a person edits.
- `cuts-review.md`: the same thing as a table, with five words of context on each side of every cut.

What it decides, and why:

- **Fillers are cut** (um, uh, er, erm, ah, hmm, mm). The cut starts in real quiet after the previous word and
  ends in real quiet before the next one, found from the audio, not from the transcript's word times, which drift
  by tens of milliseconds. A filler run straight into a word with no quiet gap is flagged, not cut.
- **"Maybe fillers" are only flagged**: like, so, basically, actually, literally, right, okay, you know, I mean,
  kind of, sort of, and repeated words ("the the"). Each is filler in some sentences and meaning in others, so a
  person decides.
- **Dead air is shortened, not removed.** Quiet longer than 0.7 s is cut down to 0.3 s, so speech keeps a breath
  between thoughts. An over-trimmed video is more noticeable than an under-edited one.
- **A pause where the screen changes is kept and flagged.** In a screen recording, silence is often the point:
  typing, a command running, a page loading. The script watches the picture during each pause. Pixels that change
  once and stay changed mean something happened; a blinking cursor flips back and forth and is ignored.

Options worth knowing: `--keep-pause 0.4` leaves more air; `--max-pause 1.0` shortens only longer pauses;
`--silence-db -35` for a noisy room (quiet must be below this level); `--cut-action` shortens pauses even when
the screen changes; `--model medium.en` for a better transcript at the cost of time.

## 2. Review (a person, not the script)

Show the person the totals from the plan (cuts, seconds removed, new length, flags) and the flags table. Ask, in one
round, which flags to cut and whether any auto cut should stay. Then edit `cuts.json`:

- `"keep": true` on a cut leaves it in.
- `"cut": true` on a flag removes it.

Read every "quiet but the screen changes" flag against the video before cutting it: that is where a viewer
watches something happen.

## 3. Render, then QA

Confirm before rendering anything long. Then:

    python scripts/filler_cut.py render <video> <folder>/cuts.json <out>-v1.mp4
    python scripts/filler_cut.py qa     <video> <folder>/cuts.json <out>-v1.mp4

- The render keeps the source's resolution and frame rate, encodes H.264 at CRF 16 (`--crf 14` for an upload
  master), and puts an 8 ms fade on the audio at every join so cuts do not click. Every cut edge is snapped to a
  frame boundary, so audio and picture cannot drift apart however many cuts there are. It refuses to overwrite:
  every render is a new versioned file. It also writes `<out>.timemap.json`, mapping source times to new times,
  for chapters or captions made from the source.
- QA checks, and fails on: a render length that does not match the plan, a cut covering most of a kept word, and
  a join that does not sit in quiet source audio. It then re-transcribes the render and lists any word from the
  source that is not heard. A word heard differently ("control r" as "controller") is reported as transcriber
  variation and not counted.

Hand the render over only after `QA PASS`. If QA flags a spot, listen to it before deciding: a flag is a lead,
not a verdict. Fix it by setting `"keep": true` on that cut and rendering a new version.

## Handing it over

Say how long the source was, how long the cut is, how many fillers and pauses were removed, what was flagged and
left in, and that QA passed. Name the file.

## Limits

- The filler list is English. For another language, pass `--language` and expect fewer fillers found.
- Whisper sometimes leaves a filler out of the transcript entirely; a filler it never wrote down cannot be cut.
  Pauses are found from the audio, so dead air is not affected.
- The screen-change check was built for screen recordings and tested on one. On a webcam-only video, the speaker
  shifting in frame may count as a change and keep a pause; if pauses are kept that should not be, pass
  `--cut-action`.
