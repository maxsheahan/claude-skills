---
type: reference
date: 2026-10-23
status: active
---

# Zone map

Where overlays may not go, in design space (1920 x 1080), as `[x, y, w, h]`. These are the defaults in `DEFAULT_ZONES` in `scripts/overlays_engine.py`; a plan can replace them with `"zones": "zones.json"`. Part of the video-overlays skill.

```
+--------------------------------------------------------------+
|  terminal text runs here (left, top)        chips: top right |
|                                              keycaps, turns, |
|                                              counters: right |
|                                              middle          |
| +--------+ +--------------------------------+ +----------+   |
| | keys   | |           captions             | |  camera  |   |
| +--------+ +--------------------------------+ +----------+   |
+--------------------------------------------------------------+
```

| Zone | Rect | Measured from (the reference edit's render code) |
|---|---|---|
| key_display | [80, 810, 320, 250] | Screen Studio key display `KEYS_SRC = (0, 1360, 440, 336)` in the source screen, scaled by 2160/1696 and offset 198 px at 4K: about x 99 to 379, y 828 to 1042 in design space, padded |
| captions | [390, 880, 1140, 200] | ASS style `Main`: MarginL and MarginR 780, MarginV 110 at 3840 x 2160, font 100, two lines, bottom center |
| camera | [1570, 640, 330, 440] | cutout layout `CUT_W, CUT_H, CUT_RIGHT = 660, 880, 40` at 4K, sitting on the bottom edge |
| camera (bubble layout) | [1600, 760, 320, 320] | `BUB, MARGIN = 540, 64` at 4K |

Long terminal lines have no fixed rect: they run wherever the prompt is. That is why stills over the real frame at each anchor are required, not optional.

## Safe homes that worked in the reference edit

- Chip: [1128, 30], top right.
- Keycap and your-turn: right middle, about x 1120 to 1840, y 300 to 630. The original keycap at y 330 overlapped the cutout zone by 20 px of transparent padding; the example plan uses y 300.
- Counter: right middle, or center left at [560, 420] when the right side is busy.
- Checklist: [1200, 230], right, above the camera.
- Chevron: on the line it points at, from the edit's own data.

## How the check works

`overlays_engine.py check` compares each element's full box (including transparent padding, so it is conservative) against every zone and refuses an overlap unless the element carries `"zone_ok": {"<zone>": "<reason>"}`. A written reason is the only override, for example: "transparent padding only; label ends at y 595, verified in still 03".

## Re-measuring for a new layout

1. Read the numbers from the render code that draws each fixed thing (camera, key display, captions), not from a screenshot.
2. Convert to design space (divide 4K values by 2).
3. Run `stills.py --zones` over a frame where all three are visible and confirm each outline sits on its thing.
4. Write the result to the project's `zones.json` and point the plan at it.
