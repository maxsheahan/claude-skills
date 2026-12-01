---
name: camera-cutout
description: Put a presenter's webcam over a screen recording on macOS, either as a rounded camera bubble or as a background-free cutout ("green screen without a green screen") made with Apple Vision person segmentation and composited in ffmpeg, with frame-by-frame proof that the matte stays locked to the camera. Use when the user says "cut me out of the background", "remove my background", "green screen", "no green screen", "camera bubble", "webcam bubble", "face cam", "presenter overlay", "picture in picture", "put me over the screen recording", or when a Screen Studio or other screen-plus-camera recording needs the camera composited. Not for still images or generated sprites.
metadata:
  version: 0.1.0
---

# camera-cutout

Two looks for a presenter camera over a screen recording:

- **Bubble.** A square crop of the face, scaled down, masked to a circle or rounded square, in a corner. Cheap, no segmentation.
- **Cutout.** The presenter with no background, sitting on the bottom edge of the frame, lower torso fading out. Apple Vision (`VNGeneratePersonSegmentationRequest`, accurate) makes a gray matte per frame; ffmpeg alphamerges it onto the camera.

The cutout looks easy and is not. Every rule below cost hours on a real edit, and most failures are invisible on a still frame. The scripts enforce what they can; the rest is on you.

## Requirements

- macOS 12 or later (Vision person segmentation), `swiftc` (Xcode command line tools).
- `ffmpeg` and `ffprobe`. If the youtube-recut setup has run, its libass build is under `~/.cache/youtube-recut/venv/lib/python3.11/site-packages/imageio_ffmpeg/binaries/`; point the scripts at it with `--ffmpeg` or `CAMERA_CUTOUT_FFMPEG`. `ffprobe` comes from Homebrew.
- `python3` with `numpy` (only `validate_alignment.py` needs numpy). The youtube-recut venv has it: `~/.cache/youtube-recut/venv/bin/python`.

## Scripts

| Script | Does |
|---|---|
| `scripts/segment.swift` | Vision segmenter. Raw RGBA frames on stdin, 8-bit gray mattes on stdout. Reports the mask size on stderr and warns if its aspect differs from the input. |
| `scripts/make_matte.py` | One matte file (.mkv, FFV1) for a camera window, plus a JSON sidecar with crop, start, span, fps. Enforces rules 1 and 2. |
| `scripts/cutout_filter.py` | Emits the ffmpeg `-filter_complex` text for the cutout or the bubble, and writes the bubble mask PNG. Enforces rules 3, 4 and 6. |
| `scripts/validate_alignment.py` | The only validation that counts (rule 5): frame count, real-graph pairing, and Vision re-segmentation of sampled frames. Exit 1 on fail. |

## Workflow

1. **Build the segmenter once.** `mkdir -p ~/.cache/camera-cutout && swiftc -O scripts/segment.swift -o ~/.cache/camera-cutout/segment`. `make_matte.py` finds it there, or at `--segment` / `CAMERA_CUTOUT_SEGMENT`.
2. **Probe the camera.** `ffprobe` the camera file for size, `r_frame_rate` and duration. Note whether it is 30 fps; the scripts resample to `--fps` (default 30) and warn if the source differs.
3. **Find the presenter.** Pull one still and read the presenter's center x in source pixels (for the bubble also center y and a square side). Offer the user two or three crop and size candidates as stills; they pick. A still is fine for framing. It is never proof of a cutout (rule 5).
4. **Decide mirror.** Ask whether the presenter points at things on screen. If yes, mirror (rule 6). The cutout script defaults to mirrored, the bubble to unmirrored, matching the reference edit.
5. **Make the mattes before the render.** One `make_matte.py` call per clip window, all before the render starts, so the render never waits on Vision:
   `make_matte.py CAMERA --start 12.0 --span 20.5 --center-x 1900 --out work/mattes/take02-12.000-20.500.mkv`
   Pad the span by about half a second past the last frame you will use. Mattes run near real time at 756x1008 on Apple Silicon (2 s of 4K camera took 2.3 s). An existing matte is reused only when its sidecar matches every argument.
6. **Validate before any long render.** `validate_alignment.py --meta work/mattes/take02-12.000-20.500.json` with the same `--size`, mirror and `--fade` the render will use. It must print `RESULT PASS`. Do not start a long render on a fail.
7. **Emit the filter.** `cutout_filter.py cutout --meta <sidecar> --canvas 3840x2160 --size 660x880 --corner br --margin 40 --fade 0.22` prints the camera part of `-filter_complex` (inputs `[1:v]` camera, `[2:v]` matte, `[base]` the screen layer; change with `--cam-in`, `--alpha-in`, `--base`). Camera input gets the same `-ss START -t SPAN` as the sidecar; the matte input gets no `-ss`. For a bubble: `cutout_filter.py bubble-mask --size 540 --out mask.png`, then `cutout_filter.py bubble --crop CX,CY,SIDE --size 540`, with the mask as `-loop 1 -t SPAN -i mask.png`.
8. **Render a short proof, then the real thing.** Render 2 to 5 seconds of the hardest moment (fast hands, a lean) and show the user that clip, not a still. Then the full render.
9. **After the run, ask the user whether to save this as a good example** (yes, yes with notes, no) and write it to `examples/YYYY-MM-DD-HHMM.md` with the commands, sizes and their notes. Read `examples/` on the next run.

## Guards (numbered; each cost hours)

1. **Every raw pipe carries `-fps_mode passthrough`.** ffmpeg writing `-f rawvideo` to stdout with no output rate assumes 25 fps and silently drops one frame in six from 30 fps video (measured: 51 frames instead of 60 for 2 s). That applies to matte generation AND every test harness. Detector: `make_matte.py` counts the matte with `ffprobe -count_frames` and fails if it differs from `round(min(span, camera_duration - start) * fps)` by more than 2; both scripts assert passthrough on their raw commands.
2. **Feed Vision a 3:4 crop.** Vision returns a 3:4 mask (1512x2016 for portrait input; 4:3 for square input) and center-crops any other input shape, so the mask stops mapping back 1:1. Use a full-height 3:4 crop of the camera (1620x2160 from 4K) scaled to 756x1008. Detector: `make_matte.py` refuses a non 3:4 crop or matte size; `segment` warns when its mask aspect differs from the input, and `make_matte.py` fails on that warning.
3. **Never average mattes over time.** `tmix` and friends ghost earlier positions as see-through halos. The matte chain is: `setpts=N/(fps*TB)`, `hflip` if mirrored, `scale`, `lut=y='clip((val-150)*255/70,0,255)'` (confident pixels only), `erosion`, `gblur=sigma=1`, optional bottom fade via `geq`. Detector: `cutout_filter.matte_chain` raises if a temporal filter appears.
4. **Pair camera and matte by frame index.** `setpts=N/(FPS*TB)` on BOTH branches. Container timestamps are rounded to the millisecond and misalign every third frame otherwise. Detector: built into `cutout_chain`; `validate_alignment.py` check B fails on any slip.
5. **Stills cannot validate a cutout.** A single frame cannot drift. Run `validate_alignment.py`: it runs the real graph, pulls the cutout's alpha with `alphaextract` into a raw pipe (with passthrough), and compares it frame by frame to the matte file: offset 0 must disagree by under 1% on every frame and be the best of offsets -2..+2. A one-frame slip on a still presenter measured only 0.35%, so the 1% bar alone would miss it. Check C re-segments sampled camera frames and confirms the matte file itself has not drifted (Vision is deterministic per frame: re-segmenting gave 0.000% disagreement at offset 0).
6. **Mirror camera and matte together, or neither.** Screen Studio's raw camera track is un-mirrored while its preview was mirrored. If the presenter points at the screen, hflip both. Caveat: text on clothing and hats reads backwards; tell the user before they see it.
7. **Fast motion blur beats Vision.** Hands moving fast blur, and Vision drops them. With the hard threshold a blurred hand may thin out for a frame; it never shows the wall. Do not lower the threshold to save the hand; that brings the wall back.

## Rules for running this skill

- Reading `references/failure-modes.md` is obligatory before diagnosing any cutout defect. Match the symptom there first.
- Reading `examples/` (when it has files) is obligatory at step 3.
- Decisions the user makes (crop, size, corner, mirror, fade) are offered as two to four variations, never one answer.
- Every question to the user goes through the AskUserQuestion tool when it is available.
- When the user names something this skill should not do, add it to this Rules section the same session.
- Keep tests short while another render is running on the machine (two seconds is enough for every check here).

## References

- `references/failure-modes.md`: each failure with symptom, measured cause, fix and detector.
