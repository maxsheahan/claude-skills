---
name: preview-animatic
description: "Use when a creator wants to see and hear what a planned screen-recorded video will look like before filming: builds a short animated rough preview (MP4) narrated in their own cloned voice, with the terminal actually changing as keys are pressed. Triggers: 'preview the episode', 'animatic', 'show me what this will look like before I film'."
---

# Preview animatic

Build a short MP4 that shows the finished episode in edit order, narrated in the creator's cloned voice, with the screen changing when keys are pressed. It is a picture of the result, not a script.

## What it needs

- A cloned voice the creator owns, in a text-to-speech service they are signed into (this was built on ElevenLabs, reached through a browser). Ask which voice to use; never fall back to a stock voice without saying so.
- The episode's editor brief or storyboard.
- `ffmpeg`, Python with Pillow, and faster-whisper.

## Rules

- **Audio is required.** A silent preview does not answer the question the creator is asking.
- **Only things the creator would say.** Anchor lines, talking points from the brief, and key names spoken as they are pressed. Never narrate actions ("Delete the hash", "Tab finishes it").
- **No editor directions on screen.** No beat labels, footers or title cards that will not be in the real video. Only what will be there: the terminal, the face tile, key chips, overlays, end cards.
- **Show what happens on screen.** Animate terminal beats: typing, cursor jumps (Ctrl A, Ctrl E), deletions (Ctrl W, Ctrl U), reverse search filling in (Ctrl R), output appearing, an editor opening for a config change. Still frames alone are not acceptable.

## Steps

1. Pull the beats, anchor lines and talking points from the episode's brief, and any storyboard frames (face tile, graphics, end cards).
2. Write one narration script, with beats separated by pause tags the voice model honors (`[long pause]` on ElevenLabs v3-class models). Write "Control", not "Ctrl". Generate the audio once.
3. Download the audio. If the browser asks where to save, ask the user to click Save (one click), then bring the file into the workspace.
4. Transcribe with faster-whisper (convert to 16 kHz mono WAV first; pass a float array) to get line and word timings. Cut any narrated action with ffmpeg's `aselect` on the word timestamps.
5. Split the beats on the largest silences (`silencedetect=noise=-38dB:d=0.45`).
6. Render the frames with Pillow in the look of the creator's terminal: its background and text colors, its monospace font, a title bar, a block cursor, a key chip in one corner, and the face tile on camera beats. Time each key event to the moment the voice says it; pad the audio with silence where an action needs more time.
7. Join the frames with ffmpeg's concat demuxer (one duration per frame), add the audio, and export 1920x1080 H.264.
8. Check it: sample frames at several timestamps to make sure the text fits its windows, and transcribe the result again to confirm each line lands on its beat. Then send the file.

## Delivery

One or two sentences: what the preview shows and how long it runs, and that the real cut will run longer because the creator fills each beat on camera.
