---
name: brand-card-animation
description: Add motion to an existing static HTML brand card (logo mark, wordmark, rule, tagline, button) timed to the card's own audio, a logo sting or a bumper, and render it as a 4K PNG frame sequence the video pipeline uses in place of the still. Measures the audio's RMS envelope in 100 ms steps to find the hits, lands each element on a hit with CSS keyframes, freezes every Web Animation per frame in headless Chrome, and proves it with a six-frame contact sheet. Use when the user says "animate the logo card", "animated intro card", "animated outro card", "make the brand card move", "sting animation", "time the card to the sting/bumper", or when an edit still has a static opening or closing card. Not for designing or restyling a card (the card builder owns that) and not for thumbnails.
metadata:
  version: 0.1.0
---

# brand-card-animation

The card is already ruled. This skill adds motion and nothing else: the settled last frame must match the still, every element lands on a beat the user can hear, and the frames drop into the edit where the PNG used to go.

Python with numpy and Pillow: `PY=~/.cache/youtube-recut/venv/bin/python`. Chrome: `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`. Scripts live in `scripts/` beside this file.

## Required reads (obligatory, not optional)

1. `references/motion-recipes.md` before writing any CSS. It has the six recipes, the two easings, and the two schedules that shipped.
2. The card builder's README, for the brand-token provenance. Every color, font and the mark should be READ from the brand's live site or brand guide, never chosen. Motion may not introduce a value that is not in that table.
3. `examples/` in this folder, once it has entries: the approved runs are what good looks like.
4. The project's decision record before touching an edit: `git log` or the edit script's comments for rulings on the cards (for example a ruling that the opening has no fade-in).

## Process

### 1. Find the card and its audio

Locate the card source: a builder module with HTML string variables (for example `build-cards.py` with `OPEN_A` opening and `CLOSE_B` closing) or a finished card `.html`. Locate the audio that plays under it in the edit (for example a 4 s logo sting and a 10 s bumper). The card's duration in the edit equals the audio length unless the edit says otherwise. If either is missing, stop and ask; never animate a card that was not the ruled one.

### 2. Measure the hits

```
$PY scripts/audio_hits.py sting.wav --json work/cards/opening-hits.json
$PY scripts/audio_hits.py bumper.wav --curve      # whole envelope when the hit list looks wrong
```

It prints the peak, where the energy stops holding, where the audio goes silent, and each hit with its jump in dB. Two shapes exist:

- **Hit track** (the bumper: 0.40, 0.90, 2.10, 2.60, 3.50, 3.90, 4.80 s). Each element lands on its own hit.
- **Swell** (the sting: one onset, holds to 2.10 s, then decays). No hits to land on, so all motion settles inside the hold and the card sits still through the decay.

Report the hits to the user in chat with the numbers, before writing CSS.

### 3. Write the motion spec

One `.css` file per card, built from `references/motion-recipes.md`. Each element's delay is a measured hit. Put all of one element's animations in a single `animation:` declaration. Use `both` fill on entrances.

Human in the loop: offer the user two or three schedules through `AskUserQuestion` (for example "everything on the first three hits", "one element per hit", "lockup together, button alone"), each with its hit mapping written out, and recommend one. He reacts; he does not write timings from scratch.

### 4. Render

```
$PY scripts/animate_card.py --builder path/to/build-cards.py --var OPEN_A \
    --css work/cards/opening.css --stagger wordmark:0.30:0.05 --duration 4.0 \
    --hits work/cards/opening-hits.json --out work/cards/opening
```

Run a smoke test first with `--frames` (six indexes spread across the card, including the last), then the full render in the background. It renders at device scale 2 (3840x2160 from a 1920x1080 card), six Chrome shots in parallel, each with its own throwaway profile, unique temp names, a timeout that kills the process group, and three retries. Existing frames are kept, so a rerun resumes.

It reads the real animation schedule back out of Chrome and prints each element's start and end next to the nearest hit, so a typo in a delay shows up as an offset.

### 5. Verify before handing over

`animate_card.py` fails the run when any frame puts bright content inside the 64 px title-safe inset (the builder's own rule, scaled) or when the settled last frame differs from the untouched still by more than 0.5% of pixels. Then:

- Open `contact-sheet.png` (six frames sampled across the animation) and look at it. Every tile must show the ruled card at some stage of entering, nothing cropped, nothing restyled.
- Read the schedule table against the hit list and say which hits were used and which were left unused, and why.
- Report the final-frame difference number. On one real opening card it was 0.12%: letter spans drop kerning pairs, so letters sit 1 device px off. Name it rather than hide it.

### 6. Swap into the edit

Replace the still input with the sequence, same length, same scale:

```
# before:  -loop 1 -t <d> -i card.png
# after:   -framerate 30 -i work/cards/opening/f_%04d.png
```

Assert the sequence has at least as many frames as the card's slot. Fades: the animation is the entrance, so do not also fade in a card whose motion already starts from empty ground, and do not add a CSS exit when the edit's cut applies its own fade-out. When the opening card is followed by a hard cut, keep one fade at most, never a CSS fade stacked on an ffmpeg fade. E01 does exactly this: `fin = ''` for the animated opening, the closing keeps its 0.3 s fade-in (render.py, the `fin` line).

Ask before the full video render (house rule from `youtube-recut`). This skill renders card frames only.

## Rules

1. **Reuse the ruled card exactly.** Inject CSS and a freeze script; never edit the builder, never change a color, size, font, margin or position. The settled frame must match the still (the script checks it).
2. **Tokens are read, never chosen.** Any color in a keyframe (a pulse ring, say) is an existing brand token from the builder README.
3. **Stagger letters as inline-block spans.** `--stagger` writes them; never animate letter-spacing, width or margins, which reflow the line.
4. **Timings come from the audio.** Every delay is a measured hit or sits inside the measured hold. Report the hits used.
5. **Title-safe holds on every frame,** including overshoot frames from `POP` and `settle`.
6. **Chrome shots are guarded.** Timeout, process-group kill, retry, unique temp names, throwaway profile. Never strip these to make a render faster.
7. **Verify with the contact sheet before handing over.** Six frames across the animation, looked at, not just generated.
8. **No double fades.** One entrance treatment and one exit treatment per card.
9. **Stop what you start.** No Chrome left running after a render (`pgrep -fl bca-chrome` must be empty).
10. **Reading the named references is obligatory** at the steps that name them.
11. **Human-in-the-loop steps return variations.** Two to four schedules through `AskUserQuestion`, recommended one marked.
12. **Self-update.** When the user rules that this skill should not do something, add it to this Rules section in the same turn.
13. **Save good runs.** At the end of every run, ask through `AskUserQuestion`: save this output as a good example? Yes, Yes with notes, No. On yes, write the card, audio, hits, CSS, schedule and contact-sheet path to `examples/YYYY-MM-DD-HHMM.md`.

## Files

- `scripts/audio_hits.py`: RMS envelope in 100 ms steps, hit list, hold end, silence start. Reads WAVE_FORMAT_EXTENSIBLE (many logo stings and bumpers are 24 bit stereo extensible, which the stdlib `wave` module rejects).
- `scripts/animate_card.py`: card (HTML file or builder variable) + motion CSS + duration to a frame directory, contact sheet and `motion-report.json`.
- `references/motion-recipes.md`: mark bloom, letter rise, rule sweep, button pop, glow pulse, settle, with the CSS.
- `examples/`.
