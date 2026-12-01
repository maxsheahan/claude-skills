---
type: reference
date: 2026-10-23
status: active
tags: [skill, video, ffmpeg, vision]
---

# camera-cutout failure modes

Each entry: what you see, what was measured, the fix, and what catches it. Measurements are from a real tutorial edit (4K HEVC camera at 30 fps from Screen Studio, Apple Silicon) unless noted.

## 1. Matte drifts later and later through a clip

- **Symptom.** The cutout starts fine, then the outline lags the body, then the background peeks through on one side and the body is clipped on the other. Worse the longer the clip. Looks perfect on the first still.
- **Measured cause.** `-f rawvideo` to stdout with no output rate makes ffmpeg assume 25 fps and drop frames from 30 fps input: 51 matte frames for a 2 s, 60 frame window (rebuilt on purpose without passthrough). Each missing frame shifts every later matte frame one step early.
- **Fix.** `-fps_mode passthrough` on every raw pipe, including any harness you write to test it.
- **Detector.** `make_matte.py` frame count (fails beyond +/- 2). `validate_alignment.py` check A (count) and check C (re-segmented frames match a neighbor better than offset 0: on the broken matte, frame 48 matched offset -2 at 1.45% against 2.16% at offset 0).

## 2. The mask is offset or squashed against the body

- **Symptom.** The outline is shifted sideways or the head is cut at the wrong height, the same amount on every frame.
- **Measured cause.** Vision returns its mask in a fixed 3:4 shape (1512x2016 for 756x1008 input) and center-crops input of any other shape before segmenting. Scaling that mask back over a 16:9 frame maps the wrong pixels.
- **Fix.** Crop the camera to 3:4 first (full height: 1620x2160 from 4K), scale to 756x1008, and use the same crop on the camera branch of the composite. The sidecar JSON carries the crop so the two cannot disagree.
- **Detector.** `make_matte.py` refuses a non 3:4 crop or matte size; `segment` prints `input WxH, mask WxH` and a WARNING on aspect mismatch, and `make_matte.py` fails on that warning.

## 3. See-through halos where the presenter was a moment ago

- **Symptom.** A faint ghost outline trails a moving head or hand; the background shows through a semi-transparent band.
- **Measured cause.** Temporal averaging of the matte (`tmix`) to calm flicker blends earlier positions into the current alpha.
- **Fix.** No temporal filter on the matte. Calm flicker with the hard threshold instead: `lut=y='clip((val-150)*255/70,0,255)'`, then `erosion`, then `gblur=sigma=1`.
- **Detector.** `cutout_filter.matte_chain` raises on `tmix`, `tblend` or `atadenoise`.

## 4. Every third frame is a frame off

- **Symptom.** Slight shimmer at the outline in motion, a regular rhythm, invisible on any still.
- **Measured cause.** Camera and matte were paired by container timestamps, which are rounded to the millisecond; 1/30 s does not land on whole milliseconds, so the framesync picks the neighbor on a repeating pattern.
- **Fix.** `setpts=N/(FPS*TB)` on both the camera branch and the matte branch, so frames pair by index.
- **Detector.** `validate_alignment.py` check B. A deliberate one-frame shift of the matte branch failed B with offset 0 at 54.9% on frame 0 and a better neighbor on every frame.

## 5. "It looked right on the still"

- **Symptom.** A still frame or contact sheet passes; the video drifts.
- **Cause.** A single frame cannot show drift. Also, a one-frame slip on a presenter who is mostly still measured only 0.35% mean disagreement, under any reasonable pixel bar.
- **Fix.** Validate the video: `validate_alignment.py`, which requires offset 0 to be under 1% AND the best of offsets -2..+2 on every frame, then watch a short rendered clip of the busiest moment.
- **Detector.** `validate_alignment.py` exit code.

## 6. Pointing at the wrong side of the screen

- **Symptom.** The presenter points left at something that is on the right.
- **Cause.** Screen Studio shows a mirrored camera preview while recording, but the raw camera track is not mirrored.
- **Fix.** Mirror camera and matte together (`hflip` on both; the scripts do both or neither). Tell the user that text on clothing or a hat will read backwards.
- **Detector.** None automatic. Ask the user whether they point at the screen before choosing.

## 7. A fast hand thins out or vanishes for a frame

- **Symptom.** During a quick gesture the hand goes partly transparent for one or two frames.
- **Cause.** Motion blur; Vision does not classify the smeared pixels as person with confidence.
- **Fix.** Accept it. With the hard threshold the hand thins out, it never shows the wall. Lowering the threshold to keep the hand lets background through elsewhere. If a gesture matters, choose the bubble for that clip.
- **Detector.** None automatic; watch the proof clip at the fast moments.

## 8. Unverified or inherited notes

- Square input reportedly returns a 4:3 mask (from earlier session notes; not re-measured here). Moot if you always feed 3:4.
- The reference project also tried a fresh `VNGeneratePersonSegmentationRequest` per frame (`segment_fresh.swift`). Re-segmenting isolated frames with a reused request gave 0.000% disagreement against the matte, so the request carries no visible state between frames; the shipped segmenter reuses one request.
