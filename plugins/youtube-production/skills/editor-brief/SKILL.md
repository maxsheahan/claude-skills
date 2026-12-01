---
name: editor-brief
description: "Turn a video's episode plan into the brief a creator sends their editor with the raw footage: the promise, a beat-by-beat table of talking points (not a word-for-word script), which file each beat lives in (screen or camera), edit cues the editor can build a shot list from, and the retention and call-to-action plan. Use when someone says 'editor brief', 'brief for my editor', 'talking points for the edit', 'send the editor the storyboard', or hands over takes for an episode. Not for writing exact spoken words, not for Shorts-only scripts, not for publishing copy."
---

# Editor brief

The creator records; someone else edits. The editor needs three things: the storyboard, a checklist of talking points, and the screen and camera as separate files so they can shape the edit themselves. This skill produces the first two and names the third.

It adapts a standard YouTube scripting method (the `youtube-scripts` skill in astDeniss/business-skills) with two changes: talking points replace a word-for-word script, and the visual column is written for the person cutting, not the person filming.

## What changed from the scripting method, and why

| Scripting method | This skill | Why |
|---|---|---|
| Word-for-word SCRIPT column | TALKING POINTS: the point to land plus the anchor line, quoted only where the wording is fixed | Editors want a checklist, not a script. The creator speaks from points; the take is the source of truth for wording. |
| VISUAL column for the filmer | SOURCE (screen file, camera file, or both) plus EDIT cue (cut, zoom, overlay, card, pause) | The files are separate. Each beat must say which file carries it so the editor can lay out the timeline. |
| Packaging decided in the brief | Packaging copied from the episode plan, marked "for reference" | Title and thumbnail are the creator's call. The brief only tells the editor the promise the edit has to keep. |
| Generic hook, one subscribe ask at 40 to 60% | The channel's own house rules win where they differ (for example, payoff in the first 15 seconds, brand card only after the first on-screen action) | A channel with measured rules should follow them. Where the method and a house rule disagree, the brief follows the rule and lists the disagreement for the creator. |
| Words-per-minute target | Target times per beat, from the plan | Tutorials run on actions, not word count. |

Kept from the method: the promise sentence, the retention skeleton, a visual change at least every 30 to 60 seconds, one main open loop that pays off, an end-screen-safe last 20 seconds, chapters from 0:00 with real names, and the rule to flag missing facts instead of inventing them.

## Inputs

Read these in order, and say which ones were missing:

1. The episode plan or shoot guide (the storyboard part matters most).
2. The channel's house rules, if the user keeps a file of them. These bind.
3. The take log for the episode, once takes exist. Before the shoot, the brief carries target times; after it, real ones.
4. Anything the creator decided after the plan was written (session notes, a project file). A newer decision beats the plan.

## Process

1. **Promise.** One sentence: "By the end, the viewer can ___." Every beat in the table must serve it.
2. **Files.** Name the takes and what each file holds. Recorded order and edit order often differ (a cold open is often recorded last); say so.
3. **Beat table.** One row per beat in EDIT order with: target time, SOURCE, what is on screen, keys pressed (for a keyboard tutorial), TALKING POINTS, the anchor line if fixed, and the EDIT cue. Mark any mistakes that stay in on purpose.
4. **Retention pass.** Find any stretch over 60 seconds with no new action on screen and write an edit cue for it (zoom on the line, cut the dead air, overlay the key). Flag stretches the footage may not be able to fill.
5. **Hand-offs.** List what the editor needs that the footage does not contain: cards, overlays, graphics, end card copy, brand asset timings, a caption spelling list, chapters, the Short spec, the due time, the delivery format, and the review step.
6. **Disagreements.** List every place this brief departs from the plan or the method, and every open question the creator has not decided, under "for the creator". Never fold an undecided change into the beat table as if it were settled.

## Output

One markdown file, `<episode>-editor-brief-vN.md`, in this order:

1. Header: episode; record, review and publish dates; the promise.
2. Files you get: names, what each holds, how they sync, resolution and codec.
3. Beat table (edit order).
4. Edit notes: brand assets and when they play, captions and spelling, chapters, the Short, the end screen, and things to flag back (private information visible on screen).
5. Open items for the creator (not for the editor): undecided changes and disagreements.

## Checks before sending

- [ ] Every beat names its source file.
- [ ] No beat says "exact words" unless the line is a fixed anchor.
- [ ] Mistakes that stay in are marked so the editor does not cut them.
- [ ] Every 60-second stretch has an action or an edit cue.
- [ ] The house rules on the opening are met (payoff timing, brand card placement).
- [ ] Chapters start at 0:00, there are at least three, and each runs 10 seconds or longer.
- [ ] Nothing in the brief invents a number, a result or a link; unknowns are marked [TBD].
- [ ] Undecided changes appear only under "Open items for the creator".
