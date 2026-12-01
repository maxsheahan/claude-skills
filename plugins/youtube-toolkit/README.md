# youtube-toolkit

Every YouTube skill in this marketplace, in the order you would use them on one video. They were built for a screen-recorded terminal tutorial series, recorded by one person.

| Skill | When | What you get |
| --- | --- | --- |
| `tutorial-shoot-prep` | Right before filming | The terminal, demo project, key overlay and apps checked and fixed, plus a short list of what only you can do |
| `preview-animatic` | Before filming, once the plan exists | A rough MP4 of the episode in edit order, narrated in your cloned voice |
| `filler-cut` | After filming, for a quick clean-up | Fillers cut and dead air shortened, every cut reviewed first, and a QA pass that proves no real word was clipped |
| `youtube-recut` | After filming, if you cut it yourself | A retention-first edit rebuilt from the raw footage, with captions, cards, zooms and privacy masks, and gates before any render is handed over |
| `camera-cutout` | With youtube-recut | The presenter over the screen as a rounded camera bubble or a background-free cutout |
| `video-overlays` | With youtube-recut | On-screen graphics (step chips, keycaps, recap checklists) in your brand's fonts, tied to source time so they follow recuts |
| `brand-card-animation` | With youtube-recut | Motion for a static brand card, timed to the card's own audio |
| `editor-brief` | After filming, if someone else cuts it | A beat-by-beat brief with talking points, source files and edit cues |
| `youtube-channel-read` | 48 hours and 7 days after publishing, or any time | A plain-language read of why videos got the exposure they did, with the numbers behind it |

## Install

    /plugin marketplace add maxsheahan/claude-skills
    /plugin install youtube-toolkit@sheahan-skills

This plugin replaces the earlier `youtube-recut` and `youtube-production` plugins. If you installed either, uninstall it and install this one.

## What they need

- `youtube-recut`: macOS, `ffmpeg`, `uv`, Chrome, and a large one-time Python setup. Its own README, in `skills/youtube-recut/README.md`, has the full list and its known limits.
- `filler-cut`: `ffmpeg`, Python with `numpy` and `faster-whisper`. Works on video or audio alone.
- `youtube-channel-read`: a browser signed into YouTube Studio with access to the channel. It reads only.
- `preview-animatic`: a cloned voice you own in a text-to-speech service (built on ElevenLabs), `ffmpeg`, Python with Pillow, and faster-whisper.
- `tutorial-shoot-prep`: a Mac and access to the folders the episode uses.
- `editor-brief`: the episode plan. A file of your channel's house rules helps.

## What was removed from the private versions

- The channel's name and ID, the editor's name, and the people on the team.
- File paths into a private notes vault and a private episode folder layout.
- Rule codes that pointed at a private research file. The rules they stood for are written out in the skills.
- Video titles, IDs and exact impression counts from the channel these were built on. The patterns in `youtube-channel-read` keep the ranges.
- The name of the creator's own cloned voice.
- From `youtube-recut`: the channel's brand preset and its product-name speech prompt (its README lists the rest).

`editor-brief` adapts the `youtube-scripts` skill in astDeniss/business-skills; the table at the top of that skill says what changed and why.
