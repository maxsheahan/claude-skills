# Claude Skills

Skills I use in Claude Code and Claude Cowork, packaged as an installable marketplace. Most of these started as tools I built for my own work and then cleaned up to share.

## Install

    /plugin marketplace add blueandyellow44/claude-skills
    /plugin install writing-toolkit@sheahan-skills

Then run a skill. Plugin skills are namespaced by their plugin, so `draft-critic` becomes `/writing-toolkit:draft-critic`.

## What is inside

| Plugin | Skills | For |
| --- | --- | --- |
| `writing-toolkit` | `draft-critic` | Finding what makes a nonfiction draft read as generated |
| `voice-toolkit` | `voice-corpus-extractor`, `voice-profile-builder`, `voice-profile-iteration` | Capturing and reproducing a writing voice |
| `document-toolkit` | `dossier`, `polished-pdf` | Researching a person into a brief, and laying out designed PDFs |
| `secure-core` | `secure-launch`, `security-inventory`, `launch-security-audit` | Mapping a repo's attack surface and running the whole security suite into one ledger |
| `secure-secrets` | `secret-scan`, `transcript-secret-guard`, `secret-rotation` | Keeping key values out of repos and saved sessions, and rotating them |
| `secure-supply-chain` | `dependency-audit`, `built-code-load-check` | Dependency risk without automatic upgrades |
| `secure-app` | `asvs-lite`, `auth-gate-check`, `abuse-and-spend`, `ai-route-metering`, `outbound-fetch-guard`, `mcp-tool-scope`, `mutation-proven-tests` | App-layer holes, open proxies, paid APIs with no spending cap, and MCP tools that read or write past the caller's scope |
| `secure-platform` | `cloudflare-pages-workers`, `cloudflare-account`, `nextjs-opennext`, `fly-supabase`, `google-apps-script`, `railway` | Platform settings, one adapter per host |
| `secure-gate` | `secure-gate` | Refusing a launch while any check is failing or unknown |
| `secure-ai` | `ai-attack-surface`, `ai-redteam` | How an app feeds and trusts a model, and prompt-injection probes against a local dev server |
| `voice-gate` | `voice-gate`, `voice-gate-reviser`, `voice-gate-builder`, `voice-gate-interview` | Checking a finished draft against a voice profile (lives in its own repo) |
| `second-brain` | 15 skills, from `session-wrap` to `vault-doctor`, plus session hooks | A session manager for a markdown vault |
| `youtube-toolkit` | `tutorial-shoot-prep`, `preview-animatic`, `filler-cut`, `youtube-recut`, `camera-cutout`, `video-overlays`, `brand-card-animation`, `editor-brief`, `youtube-channel-read` | Every YouTube skill: shoot prep, a voiced preview before filming, filler and dead-air cuts, a gated recut with its camera, overlay and card parts, the editor's brief, and reading Studio afterward |
| `news-scoring` | `litmus-editorial-analyzer`, `ph-balance-scorer` | Scoring how a news article is written, not what it covers |

### writing-toolkit

`draft-critic` reads a newsletter, essay, post, or memo and finds the tells: the sentence that explains what the example already showed, the abstraction standing where a specific belongs, the rhythm that never changes, the paragraphs that keep landing on a neat verdict. A stdlib Python script counts what can be counted first, then the skill grades six dimensions and returns a quoted, line-by-line flag list. It never rewrites, and it never invents an example to make a line more concrete.

### voice-toolkit

Three stages, in order.

`voice-corpus-extractor` is the deterministic front end. Point it at a folder of speaker-attributed sources, scripts, transcripts, plays, or prose, and it pulls one speaker's complete cited corpus with countable metrics: turn-length distribution, short-turn share, aria frequency. It counts and it does not interpret.

`voice-profile-builder` turns that corpus into a profile. Core traits, anti-rules, register variants, a lexicon, and a calibration set, with every trait carrying a real quote. No quote, no trait.

`voice-profile-iteration` hardens an existing profile by writing one original example per register, having you grade each, and iterating until the set locks. It proves the profile generates the voice rather than merely describing it.

The design rule underneath all three is that nothing grades its own output. The extractor counts, the builder interprets, and a human closes the calibration gate.

### document-toolkit

`dossier` researches a real person before a meeting, interview, or sales call and builds a short PDF brief in their organization's colors. Every fact carries its source, single-source claims are flagged, and thin results are reported as thin rather than padded.

`polished-pdf` lays out reports, letters, and planning documents as HTML and renders them to PDF through headless Chrome. It can match an organization's brand from its site or brand guide, or offer directions from an aesthetic library, and it checks every rendered page before handing the file over. `dossier` uses its renderer.

### Secure Launch (six plugins)

A security pass to run before a site goes live. `secure-core` is the front door and every other `secure-*` plugin needs it, so install it first:

    /plugin install secure-core@sheahan-skills

Then add the plugins for what you ship. `/secure-launch` maps the attack surface, runs every check that applies, and writes one findings ledger. Each check reports PASS, FAIL, or UNKNOWN with its evidence. UNKNOWN is never folded into a pass: it means the check could not run, and the ledger says why. Every check has been seen to FAIL on a planted bad case before it is allowed to PASS, and the scripts never print a secret value.

`secure-gate` turns the ledger into a gate (a GitHub Actions workflow, a deploy-script check, or a pre-push hook) that refuses while anything is failing, or unknown and not accepted by the owner with a reason and a date.

Each plugin carries its own tests: `bash plugins/<plugin>/tests/run_tests.sh`. The checks use `gitleaks` and `npm` where they need them and report UNKNOWN when either is missing.

### voice-gate

Installs from [its own repo](https://github.com/blueandyellow44/voice-gate) through this marketplace. It scores a finished nonfiction draft against a supplied voice profile and gives one verdict. It diagnoses and never edits; a separate reviser applies approved findings, and two builder skills make the profile from a corpus or by interview.

### second-brain

A session manager for a markdown vault that opens in Obsidian. It keeps what a Claude Code session did, decided, and left open in files you own: a daily log, a todo list, one hub note per project, a lessons file, and a short rules file. Set `SECOND_BRAIN_VAULT` to your vault, or run `vault-setup` to scaffold one. The skills expect the layout in the plugin README and do not adapt to a different one. Since 1.7.0 it ships hooks: at session start they deliver the rules, today's daily, open todos, the newest lessons and the working folder's project hub into context; after compaction or a resume they bring back the hub and the session ledger; on every prompt they name any file that changed under the session. The per-prompt lesson and skill retrieval the private version runs is not included; the plugin README says what that costs.

### youtube-toolkit

All the YouTube skills, in one plugin, in the order you would use them on one video. `tutorial-shoot-prep` checks and fixes the machine before a screen-recorded shoot and leaves planted mistakes alone. `preview-animatic` renders a rough MP4 of the episode narrated in your own cloned voice, so you can see it before you film it. `filler-cut` removes ums and uhs and shortens dead air without a reference edit, keeps pauses where the screen is changing, and re-transcribes the result to prove no real word was clipped. `youtube-recut` rebuilds a retention-first edit from raw screen-and-webcam footage, with captions, cards, zooms and privacy masks, and preflight and QA gates before a render is handed over; it needs `ffmpeg` and a local speech model, and a composite mode cuts an episode from separate screen and camera takes, and its known limit is stated in its README: the text gate has passed a render with one spoken word removed. Three smaller skills work with it: `camera-cutout` puts the presenter over the screen as a bubble or a background-free cutout, `video-overlays` builds on-screen graphics in your brand's fonts, and `brand-card-animation` times a brand card's motion to its own audio. `editor-brief` turns the plan into a beat table of talking points, source files and edit cues for whoever cuts the footage. `youtube-channel-read` reads YouTube Studio without changing anything and explains, with the n behind every number, why a video got the exposure it did.

This plugin replaces the earlier `youtube-recut` and `youtube-production` plugins.

### news-scoring

Two scales for how a news article is written. `litmus-editorial-analyzer` scores from Informing to Manipulating on a checklist; `ph-balance-scorer` is the earlier Practical-to-Hysterical tone scale. The scoring has improved and is imperfect. Every example headline is invented.

## Notes

These are practitioner tools, not a framework. They assume Claude Code or Claude Cowork. If one is useful to you, take it and adapt it.

## License

MIT
