# youtube-production

Four skills for the work around a YouTube video that is not the edit itself. They were built for a screen-recorded terminal tutorial series, recorded by one person and cut by a separate editor. For the edit, see `youtube-recut`.

| Skill | When | What you get |
| --- | --- | --- |
| `tutorial-shoot-prep` | Right before filming | The terminal, demo project, key overlay and apps checked and fixed, plus a short list of what only you can do |
| `preview-animatic` | Before filming, once the plan exists | A rough MP4 of the episode in edit order, narrated in your cloned voice |
| `editor-brief` | When you hand over the footage | A beat-by-beat brief with talking points, source files and edit cues |
| `youtube-channel-read` | 48 hours and 7 days after publishing, or any time | A plain-language read of why videos got the exposure they did, with the numbers behind it |

## What they need

- `youtube-channel-read`: a browser signed into YouTube Studio with access to the channel. It reads only.
- `preview-animatic`: a cloned voice you own in a text-to-speech service (built on ElevenLabs), `ffmpeg`, Python with Pillow, and faster-whisper.
- `tutorial-shoot-prep`: a Mac and access to the folders the episode uses.
- `editor-brief`: the episode plan. A file of your channel's house rules helps.

## What was removed from the private version

- The channel's name and ID, the editor's name, and the people on the team.
- File paths into a private notes vault and a private episode folder layout.
- Rule codes that pointed at a private research file. The rules they stood for are written out in the skills.
- Video titles, IDs and exact impression counts from the channel these were built on. The patterns in `youtube-channel-read` keep the ranges.
- The name of the creator's own cloned voice.

`editor-brief` adapts the `youtube-scripts` skill in astDeniss/business-skills; the table at the top of that skill says what changed and why.
