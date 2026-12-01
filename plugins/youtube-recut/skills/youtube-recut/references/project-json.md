# project.json

One file per project folder. Paths may use `~`. Start from `assets/project.template.json`.

| Field | Meaning |
|---|---|
| `sources` | key -> raw footage file. Keys are what beats use as `src` (e.g. `v1`, `v3o` for a separate opening segment). Use RAW footage (no music, no captions), every segment. |
| `brand.preset` | a file in `assets/presets/` (copy `example.json` and fill it in); any key set beside it overrides the preset (e.g. `"series": "..."`). `theme_wav` and `outro_wav` are your own music files and must exist: the intro card plays the first seconds of the theme, the bed continues it under the voice per `music` (seconds after the card starts: duck from `duck_start` to `duck_end` by `duck_db`, fade out from `fade_start` to `fade_end`), and the outro card plays `outro_wav`. Tune `cards` frame counts and `music` times to your music. |
| `asr_prompt` | optional top-level string that primes the QA transcriber, e.g. `"Um, uh, so, <product names and jargon you say>."`. Keep the fillers in it. |
| `audio` | `target_lufs` (YouTube: -14), `true_peak`, `limit_dbfs` (voice limiter before normalize), `denoise_atten_db` (DeepFilterNet attenuation cap). |
| `tracks.<t>.n` / `title` | card label "<series> · Track n" and the intro card title. |
| `tracks.<t>.target_min` | [min, max] minutes; preflight warns outside it. |
| `tracks.<t>.words` | source key -> transcript file in `transcripts/` (made by transcribe.py). |
| `tracks.<t>.reference` | the edit to match: `src` (which source it was cut from), `master` (the edited video, for cut alignment), `vtt` (its hand-corrected transcript, for caption spelling, repeat removal and the text diff). Omit when there is no reference edit (then no filler/pause cuts are recovered; plan tightly). |
| `tracks.<t>.coming_up` / `promise` | optional on-screen "Coming up: ..." line, shown 3 s into beat `promise`. |
| `tracks.<t>.privacy` | `{"boxes": [[[m_lo, m_hi], [[x, y, w, h], ...]], ...], "name": null}`: black boxes (3840x2160 px) during reference-master time windows. Pieces there never zoom. `name` = a word to mute and recaption (rarely; ask). |
| `tracks.<t>.ocr_scan` | run the email OCR gate even without privacy boxes (default on when privacy is set). |
| `tracks.<t>.corrections` | optional `transcripts/<file>.json` of caption fixes keyed by raw word start: `{"corrections": [{"raw_s", "correct", "merge_next"}]}`. |

## Composite mode (`scripts/composite/`)

A composite project is a folder with its own `project.json` (`"mode": "composite"`), an `edl.json` and a
`captions.json`. Relative paths resolve against the project folder; paths written inside the EDL (sfx, bed)
resolve against the EDL's folder.

| Field | Meaning |
|---|---|
| `fps`, `frame` | output rate and size (default 30, [3840, 2160]). |
| `sources.<key>` | `{"screen": file, "camera": file}` per take (Screen Studio exports). Clips name a key as `src`. |
| `edl`, `captions` | the cut and the corrected caption text (clip id -> text as spoken). |
| `words_dir`, `vad_dir` | where `transcribe.py` and `vad.py` write `<key>.json` and `vad-<key>.json`. |
| `exports`, `export_prefix` | output folder and file prefix: `<prefix>-<version>[-test].mp4` and `-4K.mp4`. |
| `screen` | `src_size` [w, h], `menu_strip` px cropped off the top, `bg` terminal background (pad and colorkey), `keys_box` [x, y, w, h] of Screen Studio's key display (re-laid over zooms), `key_similarity` [sim, blend]. |
| `no_key_patch` | zoom names where the key-display patch is skipped (it pasted the wrong background). |
| `camera` | `style` bubble or cutout (the EDL's `camera_style` wins), `mirror` (default true: raw camera is un-mirrored), `bubble`, `margin`, `bubble_mask`; `cutout`: `src_w`, `w`, `h`, `right`, `fade`, `matte_tool` (camera-cutout skill), `matte_size`, `matte_mode`. |
| `graphics` | layout name -> full-frame image under the camera (for example `sheet`, `nextweek`). |
| `overlay_images` | name -> full-frame PNG laid over a clip with `"overlay": name`. |
| `cards.<name>` | `{"png": f}`, or `{"frames": dir of f_%04d.png, "has_fade_in": bool}` (brand-card-animation), or `{"element": name}` (from the overlay module). |
| `music.<name>` | WAV laid on a card with `"music": name`, 3 dB under the voice. |
| `overlays_module` | optional Python file (video-overlays skill) exposing `overlay_plan()`, `sfx_plan()`, `render_element()`. |
| `audio` | `target_lufs`, `true_peak`, `denoise_atten_db`, `limit` (linear, before loudnorm). |
| `compress` | VAD gap compression: `gap_min`, `keep`, `edge_keep`, `speed`, `max_ff`, `min_gap`. |
| `vad` | `threshold`, `min_silence_ms`, `speech_pad_ms`. |
| `caption_style` | `font`, `size`, `white`, `highlight` (ASS BGR), `back`, `outline`, `margin_v`, `max_chars`, `styles` {name: [marginL, marginR]}. |
| `respell`, `norm_aliases` | caption drafting respellings, a list of `[regex, replacement]` pairs, and matching aliases, a list of `[from, to]` pairs. |
| `edge_flag_db`, `qa_min_text_match` | env.py speech threshold at an edge (default -34) and the QA caption match floor (0.85). |

EDL (`edl.json`): `zoom_boxes` {name: [x, y, w, h] in source px}, `cam_crop` {src: [cx, cy, size]}, optional
`camera_style`, `no_key_patch`, `v2` {`sfx`, `sfx_gain`, `bed`}, and `clips`. A clip is
`{"id", "beat", "src", "a", "b"}` plus optional `layout` (screen, camera, or a graphics key), `zoom`,
`ease` {`from`: zoom name or `FIT`, `dur`}, `cut` (list of `[c0, c1]`), `hold` (list of `[h0, h1]`), `speed`, `compress`
(speed, cut, none), `overlay`, `caption_style`. A card is `{"id", "beat", "card", "dur", "fade", "music"}`.
Start from `assets/composite.project.template.json`.
