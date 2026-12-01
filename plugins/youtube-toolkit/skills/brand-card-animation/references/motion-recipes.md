---
type: reference
skill: brand-card-animation
date: 2026-10-23
status: active
---

# Motion recipes for brand cards

Six recipes, each proven on a real channel's cards (`animate_cards.py`, opening OPEN_A on the 4 s sting, closing CLOSE_B on the 10 s bumper). Every recipe animates only `transform`, `opacity`, `box-shadow` or `scaleX`, so the settled frame is the ruled card, pixel for pixel. None of them sets a color, size, font, margin or position the card did not already have.

Two easings cover everything:

- `EASE = cubic-bezier(.2,.8,.2,1)`: fast out, long soft landing. The default for anything entering.
- `POP = cubic-bezier(.34,1.56,.64,1)`: overshoots about 6% then lands. Buttons only.

Use `both` fill on every entrance so the element is invisible before its delay and stays put after it. The delay is the hit time from `audio_hits.py`.

## 1. Mark bloom

The logo mark scales up from 82% while fading in; the background glow fades in under it more slowly. Lands on the onset (0.00 s on a sting).

```css
@keyframes markin { from { opacity:0; transform:scale(.82); } 60% { opacity:1; } to { opacity:1; transform:scale(1); } }
@keyframes glowin { from { opacity:0; } to { opacity:1; } }
.glow { animation: glowin 1.2s cubic-bezier(.2,.8,.2,1) 0s both; }
.mark { animation: markin .7s cubic-bezier(.2,.8,.2,1) 0s both; }
```

Do not put `filter` in these keyframes: the brand glow is the mark's `drop-shadow` filter, and a keyframe that sets `filter` overrides it while the animation runs. The E01 reference wrote `filter:none` in the `from` frame, so its glow grew in from nothing across the 0.7 s instead of arriving with the mark. The recipe above leaves it out and keeps the ruled glow on every frame.

## 2. Letter rise

Each letter of the wordmark rises 28 px and fades in, staggered 50 ms apart starting at 0.30 s. The letters are wrapped by `animate_card.py --stagger wordmark:0.30:0.05`, which writes each one as `<span style="display:inline-block;white-space:pre;animation-delay:…">`. Inline-block is what lets `transform` move a letter without reflowing its neighbors; `white-space:pre` keeps the space between words.

```css
@keyframes rise { from { opacity:0; transform:translateY(28px); } to { opacity:1; transform:none; } }
.wordmark span { animation: rise .5s cubic-bezier(.2,.8,.2,1) both; }
```

The CSS gives duration and easing; the per-letter `animation-delay` comes from the inline style and wins over the shorthand. Measured cost on OPEN_A: wrapping letters in boxes drops the font's kerning pairs, so letters sit 1 device px (half a CSS px at 4K) off the still and the wordmark is 2 px wider (0.12% of pixels differ, limit 0.5%). Report it; it is under the limit and invisible at playback.

## 3. Rule sweep

The ember rule draws open from its center.

```css
@keyframes sweep { from { transform:scaleX(0); } to { transform:scaleX(1); } }
.rule { transform-origin:center; animation: sweep .45s cubic-bezier(.2,.8,.2,1) 1.0s both; }
```

For a left-aligned card (OPEN_B, OPEN_C) use `transform-origin:left` so it draws from the text edge.

## 4. Button pop

The call to action pops in with a slight overshoot on its own hit (2.10 s on the bumper).

```css
@keyframes pop { from { opacity:0; transform:scale(.6); } to { opacity:1; transform:scale(1); } }
.btn { animation: pop .55s cubic-bezier(.34,1.56,.64,1) 2.1s both; }
```

Check the title-safe result on the overshoot frames: at 106% a wide button on a narrow card can cross the inset for two frames. `animate_card.py` checks every frame, not only the last.

## 5. Glow pulse

An ember ring expands off the button and fades, once per hit (3.50 and 3.90 s on the bumper). Uses `box-shadow`, which the button already has; the pulse replaces it only while it runs and the button's own shadow returns after.

```css
@keyframes pulse { 0% { box-shadow:0 0 0 0 rgba(255,122,26,.55); } 100% { box-shadow:0 0 0 38px rgba(255,122,26,0); } }
.btn { animation: pop .55s cubic-bezier(.34,1.56,.64,1) 2.1s both,
                  pulse .9s ease-out 3.5s 1,
                  pulse .9s ease-out 3.9s 1; }
```

The ring color is the ember token (`#ff7a1a` as rgb 255,122,26). Never invent a new color for it.

## 6. Settle

A small breath on the last hit before the bed (4.80 s on the bumper): up 6%, back to rest. Signals "this is the thing to click" and then lets the card sit still.

```css
@keyframes settle { 0% { transform:scale(1); } 40% { transform:scale(1.06); } 100% { transform:scale(1); } }
.btn { animation: pop .55s cubic-bezier(.34,1.56,.64,1) 2.1s both,
                  pulse .9s ease-out 3.5s 1, pulse .9s ease-out 3.9s 1,
                  settle .5s cubic-bezier(.2,.8,.2,1) 4.8s 1; }
```

All of an element's animations go in ONE `animation:` declaration, comma separated. A second `.btn { animation: … }` rule replaces the first instead of adding to it.

## Supporting text

Taglines, URLs and sub lines use the letter-rise keyframe on the whole element, a little smaller and later than the thing they support:

```css
.tag { animation: rise .6s cubic-bezier(.2,.8,.2,1) 1.3s both; }   /* opening: after the rule */
.sub { animation: rise .5s cubic-bezier(.2,.8,.2,1) 2.6s both; }   /* closing: on the hit after the button */
.lockup { animation: rise .6s cubic-bezier(.2,.8,.2,1) .4s both; } /* closing: mark and wordmark as one */
```

## The two proven schedules

| Card | Audio | Measured | Schedule |
|---|---|---|---|
| Opening OPEN_A, 4.0 s | Logo sting | one onset, energy holds to 2.10 s, decays to 4.0 s | mark and glow 0.00; letters 0.30 to 1.05; rule 1.00; tag 1.30; all settled by 1.90; hold, no exit animation |
| Closing CLOSE_B, 10.0 s | Bumper | hits 0.40, 0.90, 2.10, 2.60, 3.50, 3.90, 4.80; silent from 8.80 s | glow 0.20; lockup 0.40; button pop 2.10; url 2.60; pulses 3.50, 3.90; settle 4.80 |

The 0.90 s bumper hit is deliberately unused: the lockup is still landing then, and a second entrance would crowd it. Not every hit needs an element; every element needs a hit (or, on a swell with no hits, a place inside the hold).
