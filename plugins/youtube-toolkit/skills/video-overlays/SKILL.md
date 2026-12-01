---
name: video-overlays
description: Design, render and composite on-screen graphics for a tutorial or screen-recorded video (step chips, keycap callouts, "your turn" pauses, recap checklists, chevrons pointing at a line, counters, one confetti payoff, an objectives card) as HTML/CSS in the brand's own fonts, rendered to transparent PNG frames in headless Chrome, anchored to SOURCE time so they follow recuts, and mixed with peak-leveled sound effects. Use when the user says "add overlays", "on-screen graphics", "keycap callouts", "motion graphics for the video", "lower thirds", "pop-ups on screen", "add sound effects to the overlays", "flub counter", "count every time I press X", or when a recut needs graphics that survive the next edit.
metadata:
  version: 0.2.0
---

# video-overlays

On-screen graphics for tutorial videos that each do a named job. Every element is a small HTML piece in the brand's own fonts, animated with CSS, frozen frame by frame in headless Chrome into a transparent PNG sequence, placed by a source-time anchor (clip id plus source seconds) mapped through the edit, and composited in ffmpeg before captions. Sound effects take their times from the same anchors, so picture and sound never drift apart after a recut.

The engine is `scripts/overlays_engine.py`. It reads one JSON plan. It never picks a color or a font; those come from a brand file whose `source` field says where they were read.

## Required reads

Read these at the step that names them. They are obligatory, not optional.

- `references/element-catalog.md` before choosing any element (Step 2).
- `references/zone-map.md` before placing any element (Step 3).
- The brand source the brand file points to, before writing or trusting a brand file (Step 1).
- `examples/` before Step 2, once it holds approved plans.
- `assets/example-plan.json`, `assets/example-brand.json`, `assets/example-timeline.json` as the schema reference.

## Tools

- Google Chrome at `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` (override with `CHROME=`).
- ffmpeg (Homebrew, or the youtube-recut venv binary; override with `FFMPEG=`).
- Python 3 with Pillow (stills) and fontTools plus brotli (glyph check). Without fontTools the glyph check is skipped with a loud warning.

## Process

### Step 1. Brand file

Write `brand.json` from the brand's own source (site CSS, theme tokens, a brand build script). Fields: `source` (where every value was read, with the date), `fonts_css` (a CSS file with base64-embedded faces, so headless Chrome renders offline), `display_font`, `ui_font`, and `tokens`: `ground accent accent_hi accent_deep ink ink_dim ink_soft line panel key_top key_bottom key_border`. Any token you could not trace to the source goes in `_unsourced`; the engine warns about each one on every run until it is confirmed. Never choose a value by eye. Human in the loop: none, unless a token cannot be traced, then ask the user.

### Step 2. Element list with jobs

Watch or read the transcript of the edit. Draft the element list as a table: element, JOB, anchor, and whether the job is learning, fun or polish. Every row names what in the footage it serves. A row that cannot name its job is cut. Add an "Out, and why" section for what was considered and rejected. Human in the loop: the user approves the table. Offer two or three alternative treatments for any contested row (for example keycap versus chip versus nothing) rather than one answer.

### Step 3. Plan JSON

Turn the table into `plan.json` (schema in the engine docstring). Anchor to source time: `{"clip": id, "t": source_seconds}`. Use `{"out": seconds}` only when there is no edit. Place each element in the zone map, then run:

```
python3 scripts/overlays_engine.py check plan.json --timeline timeline.json
python3 scripts/overlays_engine.py list  plan.json --timeline timeline.json
```

`check` refuses: an element without a job, a second confetti, a box that leaves the frame, a box inside a zone without a written `zone_ok` reason, an unknown kind, an anchor to a clip that is not in the edit. It warns: glyphs the font lacks, two elements on screen at once that overlap, unsourced brand tokens.

### Step 4. Stills before any render

```
python3 scripts/stills.py plan.json --timeline timeline.json --bg-video edit-without-overlays.mp4 --zones
```

Each element composited over the real frame at its anchor, plus a contact sheet. This renders each element's frames (cached by content hash) but encodes no video. Human in the loop: the user reviews the sheet. Fix placement here, where a fix costs seconds.

### Step 5. Render frames

```
python3 scripts/overlays_engine.py render plan.json --timeline timeline.json [--workers 6]
```

Frames land in `out_dir/<kind>-<hash>/f_0000.png ...` at `canvas / design` scale (2x for 4K). A finished element writes `.complete` with rendered versus copied counts, and is reused on the next run.

### Step 6. Composite and mix

In the final ffmpeg pass, overlays go on BEFORE the caption filter, so captions sit on top:

```python
import overlays_engine as E, sfx_mix
plan = E.load_plan('plan.json', 'timeline.json')
ovs = E.overlay_plan(plan)                                  # renders anything not cached
ins, chain, last = E.overlay_args(ovs, base_inputs, plan['fps'])   # -itsoffset t -framerate fps -i dir/f_%04d.png
# filter: chain + f';[{last}]ass=...'   each overlay is overlay=x:y:eof_action=pass:format=auto
s_ins, s_filters, s_labels = sfx_mix.build(E.sfx_plan(plan), sfx_files, voice_inputs, ff)
# mix: ';'.join(s_filters) + ';' + sfx_mix.amix('[0:a]', s_labels), then the two-pass loudnorm on the mix
```

`eof_action=pass` lets the video through once an element's frames run out; `-itsoffset` puts frame 0 at the anchor. Full-frame opaque cards (`objectives_card`) are cut in as their own clip, not overlaid.

### Step 7. QA

Watch the export at every element. If the video has karaoke captions, run caption QA as below. Then ask the user (with `AskUserQuestion`): save this plan as a good example? Yes, yes with notes, or no. On yes, copy the plan, the element table and the stills sheet path to `examples/YYYY-MM-DD-<video>.md`.

## Counting on-screen keystrokes (flub counters)

Use when the user asks for a counter of a key slip ("every time I type command instead of ctrl"). Proven on a real tutorial edit.

**The source is the key display, not the transcript.** Screen Studio draws each chord as a keycap in the bottom-left key display, so the screen file records what was pressed. The transcript does not: the user said "command R" once with no press, and several slips were silent.

1. **Template.** Find one frame where the key is on screen and cut its glyph. Values from one real edit (2704 x 1756 Screen Studio source): key display box `0,1360,440,336`; Command glyph `55,100,150,140` inside that box. Re-measure both for any other recorder layout or resolution.
2. **Scan with a known positive.**

   ```
   python3 scripts/keystroke_scan.py take*-screen.mp4 --template-from take01-s0-screen.mp4:660 \
       --known take02-screen.mp4:42.5 --out scan/ [--timeline timeline.json --clip b4-chrome=take02-screen.mp4]
   ```

   Decodes at 4 fps, cropped to the glyph, gray, rawvideo with `-fps_mode passthrough`; normalized cross-correlation against the template; skips blank frames (std < 5); hits over 0.6 grouped into events within 1 s. Writes `events.json` and `events.png`, a contact sheet of each event's full keycap. It refuses to run without a `--known` press you have seen (the template frame does not count, it matches itself), and exits 2 if any known press is missed. `--unvalidated` overrides and stamps the output.
3. **Read every chord on the contact sheet.** Command R, Command A, Command S, Command Space. Decide slip versus legit use from the chord AND what app is on screen. Legit uses are dropped (Command S in TextEdit, Command Space for Spotlight).
4. **Map into the edit.** With `--timeline` and `--clip`, each event lists its output time per clip, or `cut` when the press sits in a removed span. Number only slips the viewer will see; a slip in a cut is not counted.
5. **Anchor to the reaction.** The counter element goes on at the presenter's spoken reaction (word timings), not the keypress, so the number lands when the joke does. Use the `counter` kind with one name and an incrementing `n` (see the catalog, "Running-gag counter").

Human in the loop: the user confirms the final slip list from the contact sheet before any counter is placed; offer the borderline events as a short list to rule on.

Failure modes:

- **The transcript says a key that was never pressed.** Never add a counter from words alone; every number needs a keycap on the contact sheet.
- **Silent slips.** The presenter does not always react. A slip with no reaction is still visible in the key display; ask the user whether it gets a number (anchor it to the press plus a beat) or is left out.
- **Legit shortcuts.** The same modifier is used correctly too. Read the whole chord and the app; the detector only finds the modifier.
- **Chords score lower than the template's own chord.** On a real edit the Command R template scored 0.96 on Command R and 0.64 on Command Space (the glyph sits differently next to a wide key). Do not raise the threshold above 0.6 without re-running the known positives.
- **Zero hits proves nothing until a known positive was found** in the same run with the same template and threshold.
- **A recorder with no key display** (or one turned off for a take) cannot be scanned; say so rather than falling back to the transcript.

## Rules

1. **Every element names its job.** Learning (helps a key or idea stick), fun (only where the footage already has the joke), or polish (orientation, rhythm). Tied to a moment in the footage. Be intentional, not on a whim. The engine refuses an element without `job.type` and `job.ties_to`.
2. **One confetti per video.** One use keeps it a payoff. Enforced in `check`.
3. **Never copy another editor's signature look.** Study what an element does, then design it fresh in this brand. No borrowed layouts, colors or motion signatures.
4. **Brand tokens come from the brand source, never from the eye.** Untraced tokens are listed in `_unsourced` and warned on every run.
5. **Check the glyphs.** A display-font subset can lack characters. One edit rendered numbers as broken glyphs in its embedded display font, so numbers use the UI font (class `n`). `check` decodes every embedded face, treats a mapped glyph with no outline as missing, and names each character that would fall back. Arrows (U+2192) and check marks (U+2713) were missing from that subset; the checklist draws its check as inline SVG for that reason.
6. **Headless Chrome hangs now and then on one screenshot.** Each shot has a 45 second timeout and two retries. Temp pages and temp PNGs are named per process and per thread, so two jobs never collide, and a frame file appears only once it is complete.
7. **Never run the stills tool while a frame job runs.** Both take `out_dir/.frame-job.lock`; the second one refuses and names the first.
8. **Copy idle frames, do not render them.** Each builder declares the windows where something moves; frames outside them are copies of the previous frame. One checklist went from 1,200 renders to about 150; the generalized recap checklist renders 87 of 1,242.
9. **Respect the zone map.** Key display bottom left, captions bottom center, camera bottom right, and long terminal lines wherever they run. Verify with stills over the real frame at the anchor, not over a blank canvas.
10. **Level short sound effects by PEAK, never by integrated loudness.** A 0.4 s pop measured as nearly silent and got boosted into clipping. Targets (dBFS peak, before the final loudnorm): whoosh -22, pop -24, tick -26, horn -12, card whoosh -20. The peak is measured after the same 48 kHz stereo conversion the mix applies, so a mono file lands on target instead of 3 dB under it.
11. **Count ffmpeg inputs by counting `-i` tokens, never list length.** A `-stream_loop -1 -i` input broke the index math. Use `overlays_engine.count_inputs`.
12. **Caption QA strips override tags and de-duplicates per-word events first.** Karaoke captions repeat each line once per highlighted word with `{\c&H...&}` tags. Before comparing to a re-transcription:

    ```python
    import re
    def caption_text(ass_lines):
        out, prev = [], None
        for ln in ass_lines:
            if not ln.startswith('Dialogue:'):
                continue
            t = re.sub(r'\{[^}]*\}', '', ln.split(',', 9)[9]).strip()
            if t != prev:
                out.append(t)
            prev = t
        return ' '.join(out)
    ```
13. **Sound effects files.** Use Mixkit sound effects (mixkit.co, Mixkit Sound Effects Free License, no attribution required) or another source whose license allows video use. This skill ships no audio. Log each file, its source and license in the project's `assets/LICENSES.md` as it is downloaded.
14. **Human in the loop returns variations.** Where the user decides (element table, a contested treatment, placement), offer two to four options, not one.
15. **Self update.** When the user defines a thing this skill should not do, add it to these rules the same session. At the end of every run, ask whether to save the output as an example.

## Files

- `scripts/overlays_engine.py`: builders, checks, render, placement, ffmpeg overlay args, SFX plan.
- `scripts/stills.py`: composited stills and contact sheet before any render.
- `scripts/sfx_mix.py`: peak-leveled effects into a voice track, as filter strings or a finished WAV.
- `scripts/keystroke_scan.py`: finds every on-screen press of one modifier in the key display, validated against a known press, with a contact sheet and edit times.
- `references/element-catalog.md`: each element's job, when to use it, when not to.
- `references/zone-map.md`: the zones, how they were measured, how to re-measure for a new layout.
- `assets/example-*.json`: a working brand file, plan and timeline.
- `examples/`: approved plans from earlier runs.
