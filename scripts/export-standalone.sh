#!/usr/bin/env bash
# Export standalone skills from their private sources into plugins/,
# then apply the public scrub:
#   plugins/youtube-toolkit/skills/{youtube-recut,camera-cutout,video-overlays,brand-card-animation}
#                           the recut skill and its three parts (the recut plugin's README goes
#                           inside the youtube-recut skill folder; the toolkit's other skills,
#                           plugin.json and README are hand-owned and untouched)
#   plugins/news-scoring    litmus-editorial-analyzer and ph-balance-scorer
# Edit the sources, never these copies; re-run this to refresh them.
#
# Left behind: change-tracker.md, .backups/, .history/, STATE.md, tests/results/,
# *.bak*, __pycache__, *.pyc, .DS_Store, logs, media (video, audio, subtitles),
# the recut plugin's brand presets (a channel's identity; the public copy gets a
# placeholder preset from the scrub), the recut plugin's channel-specific skills
# (intent-*, episode-preproduction), and every other skill in the source plugins.
# The scrub (scripts/standalone-public/scrub.py, patches.json) fails loudly,
# writing nothing, if any source file changed under it.
#
#   export-standalone.sh              export, scrub, replace news-scoring and the recut skill folder
#   export-standalone.sh --raw <dir>  write the unscrubbed copy to <dir> and stop
#                                     (the input for `scrub.py make`; keep it out of the repo)
set -euo pipefail
recut="${YOUTUBE_RECUT_SRC:-$HOME/.claude/local-marketplaces/second-brain/youtube-recut}"
litmus="${LITMUS_ANALYZER_SRC:-$HOME/Political Ap/skills/litmus-editorial-analyzer}"
ph="${PH_SCORER_SRC:-$HOME/Political Ap/skills/ph-balance-scorer}"
ph_installed="${PH_SCORER_INSTALLED:-$HOME/.claude/skills/ph-balance-scorer}"
root="$(cd "$(dirname "$0")/.." && pwd)"

[ -f "$recut/.claude-plugin/plugin.json" ] || { echo "no plugin at $recut" >&2; exit 1; }
plugins=(news-scoring)
for d in "$litmus" "$ph"; do
  [ -f "$d/SKILL.md" ] || { echo "no skill at $d" >&2; exit 1; }
done
# The scorer exists in two places. They must agree, or the choice is not ours to make.
if [ -f "$ph_installed/SKILL.md" ] && ! cmp -s "$ph/SKILL.md" "$ph_installed/SKILL.md"; then
  echo "ph-balance-scorer differs between $ph and $ph_installed; set PH_SCORER_SRC to the one to publish and PH_SCORER_INSTALLED to the same path" >&2
  exit 1
fi

copy() { # copy <src> <dst> [more tar excludes], leaving junk, state and media behind
  local src="$1" dst="$2"; shift 2
  mkdir -p "$dst"
  (cd "$src" && tar cf - "$@" \
    --exclude='./change-tracker.md' --exclude='change-tracker.md' --exclude='.backups' --exclude='.history' \
    --exclude='STATE.md' --exclude='./tests/results' --exclude='*.bak*' --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='.DS_Store' --exclude='*.log' --exclude='*.tmp' \
    --exclude='*.mp4' --exclude='*.mov' --exclude='*.mkv' --exclude='*.wav' --exclude='*.mp3' --exclude='*.m4a' \
    --exclude='*.aiff' --exclude='*.vtt' --exclude='*.srt' --exclude='*.ass' .) | tar xf - -C "$dst"
}

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
copy "$recut" "$tmp/out/youtube-recut" --exclude='./skills/youtube-recut/assets/presets' \
  --exclude='./skills/intent-*' --exclude='./skills/episode-preproduction'
copy "$litmus" "$tmp/out/news-scoring/skills/litmus-editorial-analyzer"
copy "$ph" "$tmp/out/news-scoring/skills/ph-balance-scorer"

if [ "${1:-}" = "--raw" ]; then
  [ -n "${2:-}" ] || { echo "usage: $0 --raw <dir>" >&2; exit 1; }
  raw="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$2")"
  case "$raw/" in "$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$root")"/*) echo "refusing to write the unscrubbed copy inside the repo" >&2; exit 1;; esac
  rm -rf "${raw:?}"; mkdir -p "$raw"; (cd "$tmp/out" && tar cf - .) | tar xf - -C "$raw"
  echo "raw (UNSCRUBBED, private) copy written to $raw"; exit 0
fi

python3 "$root/scripts/standalone-public/scrub.py" apply "$tmp/out"

for p in "${plugins[@]}"; do
  rm -rf "${root:?}/plugins/$p"
  mkdir -p "$root/plugins/$p"
  (cd "$tmp/out/$p" && tar cf - .) | tar xf - -C "$root/plugins/$p"
done
ver() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$1"; }
for p in "${plugins[@]}"; do echo "exported $p $(ver "$root/plugins/$p/.claude-plugin/plugin.json") to $root/plugins/$p"; done

# youtube-recut and its three parts live as skills inside youtube-toolkit: replace only those skill folders.
for s in youtube-recut camera-cutout video-overlays brand-card-animation; do
  dst="$root/plugins/youtube-toolkit/skills/$s"
  rm -rf "${dst:?}"
  mkdir -p "$dst"
  (cd "$tmp/out/youtube-recut/skills/$s" && tar cf - .) | tar xf - -C "$dst"
done
recut_dst="$root/plugins/youtube-toolkit/skills/youtube-recut"
sed 's#`skills/youtube-recut/SKILL.md` has the stage table#`SKILL.md` has the stage table#' \
  "$tmp/out/youtube-recut/README.md" > "$recut_dst/README.md"
echo "exported youtube-recut $(ver "$tmp/out/youtube-recut/.claude-plugin/plugin.json") with camera-cutout, video-overlays, brand-card-animation into plugins/youtube-toolkit (bump its version by hand)"
