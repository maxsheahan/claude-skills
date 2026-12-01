---
type: reference
date: 2026-10-23
status: active
---

# Element catalog

Each element in `scripts/overlays_engine.py`, the job it does, when to use it and when not to. Sizes are design-space CSS px (1920 x 1080); frames render at canvas scale. Source of the jobs: the approved element plan of a real tutorial edit.md`). Part of the video-overlays skill.

Rule zero for every row: if you cannot write the job and the moment in the footage it serves, the element does not go in.

## chip (760 x 110, 3.2 s, slides in from the right)

- Args: `step`, `total`, `keys` (list, may be empty), `text`, `dur`.
- Job (learning / polish): orientation and progress. "Step 3/7 · Ctrl R · search history" tells the viewer where they are and matches the chapters.
- Use: at every beat start, the same way every time, with a whoosh. The consistency is the point; viewers learn the rhythm.
- Do not: use it mid-beat, or as a title card. Do not put more than one key and three words in it.

## keycap (720 x 330, 2.0 s, pops in, key presses down)

- Args: `keys` (one or two), `label` (three words or so: what the key does), `dur`.
- Job (learning): pairs the key with what it does at the moment it is used.
- Use: the FIRST time a key is taught, anchored to the press, with a pop.
- Do not: repeat it every time the key is pressed (the key display already shows presses); stack two keycaps within two seconds.

## your_turn (760 x 300, 3 to 6 s, rises in, countdown dots dim one per second)

- Args: `question`, `dur`, optional `eyebrow`.
- Job (learning): retrieval practice. Guessing before the answer is what makes it stick.
- Use: only where the speaker actually asks and the footage holds for about three seconds before the answer. Size `dur` to that hold.
- Do not: invent a pause the footage does not have, or put the answer on screen.

## checklist (640 wide, 120 + 74 per row, as long as the recap)

- Args: `items` (list of `[keys, label]`), `ticks` (seconds from element start when each item is named), `dur`, optional `title`.
- Job (learning): turns a long spoken recap into a visual summary; each row ticks as it is named.
- Use: during a recap where the speaker names the keys in order. Compute `ticks` through the edit (output time of each naming minus the element's start), so they follow recuts.
- Do not: use it for fewer than three items, or when the recap is short enough that the chip covers it.
- Render note: the check mark is inline SVG (the brand font has no U+2713), and only the windows around each tick render; the rest are copies.

## chevron (220 x 90, 2.4 s, three nudges)

- Args: `dur`.
- Job (learning): directs the eye to the one line that matters on a busy screen.
- Use: on an error line, a config key, a confirmation message. Its xy sits on a specific screen line, so keep chevron positions next to the zoom data in the edit, and check each one with a still.
- Do not: point at something the zoom already isolates, or use more than one on screen.

## counter (560 x 150, 2.6 s, pops in, number ticks)

- Args: `name`, `n`, `dur`.
- Job (fun): makes the speaker's own on-camera gag visible ("one for the mouse counter").
- Use: only when the speaker said it. The number is in the UI font on purpose.
- Do not: invent a running joke the footage does not have.

## Running-gag counter (counter, numbered as a series)

- Args: the same `counter` kind, one `name` per gag ("Command counter", "Mouse counter"), `n` incrementing 1, 2, 3 across the video.
- Job (fun): makes the presenter's own on-camera gag visible, the slip they already react to, so the viewer is in on it.
- Use: only for slips the viewer will see in the edit. Count from evidence, not the transcript (for key slips, `scripts/keystroke_scan.py` and its contact sheet). Anchor each number to the presenter's spoken reaction, not the keypress, so it lands with the joke. Keep the same name and position for the whole series.
- Do not: number a slip that was cut (the viewer would see 2 then 4), number a legit use of the same key, or start a series the presenter never jokes about.

## confetti (full frame, 2.8 s, transparent)

- Args: `dur`, `n`, `seed`, optional `palette` (defaults to brand accent and ink tokens).
- Job (fun): celebrates the payoff the viewer waited for. Pair with one party horn.
- Use: once per video. The engine refuses a second one.
- Do not: use it for a routine success; it stops being a payoff.

## objectives_card (full frame, OPAQUE, 5 s)

- Args: `eyebrow`, `title`, `lede`, `rows` (list of `[key_a, key_b or "", text]`), `dur`.
- Job (learning): states the promise, what the viewer can do by the end.
- Use: right after the sting, cut in as its own clip (it is not overlaid; `overlay_plan` skips opaque elements). Give it a card whoosh.
- Do not: run it longer than the rows take to land, or use it as a section divider. Full-screen section cards stop the flow and break spoken bridges; chips do that job.

## Considered and left out in an earlier edit (reasons carry over)

- Logo watermark: competes with the camera and terminal; the cards carry the brand.
- Bottom gradient strip: collides with captions and the key display.
- Full-screen section cards: stop the flow.

## Adding an element kind

Write a builder that returns `dict(w, h, html, dur, windows)` (add `opaque=True` for full-frame cards), use brand tokens only, put display text in class `d` and numbers in class `n` so the glyph check knows which font draws them, declare tight `windows`, and register it in `MAKERS`. Then add a section here with its job, use and do-not.
