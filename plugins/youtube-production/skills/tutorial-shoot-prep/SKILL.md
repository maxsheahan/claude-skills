---
name: tutorial-shoot-prep
description: "Use right before filming a screen-recorded terminal or coding tutorial to check that the Mac, terminal, demo project, key overlay, mic and apps are camera-ready, fixing what Claude can fix directly. Triggers: 'are we ready to film', 'shoot prep', 'set up for the shoot', 'I'm about to record an episode'."
---

# Tutorial shoot prep

Run this when the user is about to film a screen-recorded tutorial. Do the work directly on their machine; do not hand them commands for things Claude can do itself. Hand them only the steps Claude cannot do (quitting and reopening the terminal, pressing keys inside it, renaming folders in their home folder if that is outside what Claude can reach).

## Read the plan first

1. Read the episode's plan: the outline, the storyboard, and any quick-reference sheet. These hold the beats, anchor lines, recording order, open loops, and the editor's notes.
2. List every **open loop**: something deliberately broken early and fixed on camera later (a key binding that misfires at 0:30 and gets fixed in a later beat, say). Never fix a planted loop before the shoot, even if the user asks for the convenience. Explain the loop and why the setting has to stay broken.
3. List any folder or file the episode **creates on camera**. It must not exist before recording.

## Check and fix (Claude does these)

- **Terminal config.** Matches the shoot plan (including any setting the plan leaves broken on purpose), font size large enough to read on a phone (around 20 pt), and no stray lines. If the config file appears on camera, it has to look clean. Other sessions may quietly change it, so check again right before recording, and validate the file after every edit.
- **Shoot shell history.** If the plan relies on Up arrow or Ctrl R, point the shell at a shoot-only history file that holds only the warm-up commands the beats use. Back up the old one first. Nothing unrelated should surface on camera. Remind the user to restart the terminal so the history reloads.
- **Demo project.** The files the episode uses are present, the git repo has commits, `git status` is clean, and generated output is ignored. Flag time-sensitive commands (for example, `git log --since=yesterday` stops showing commits once they are over a day old).
- **Output folders.** The raw-footage folder exists, and any graphics the plan calls for are in place.
- **Key overlay** (KeyCastr or similar): running, set to show all modified keys (a "command keys only" mode hides Option and Control combinations), and positioned outside the storyboard's crops.
- **Running apps.** The screen recorder is open. List the apps likely to pop notifications and tell the user to turn on Do Not Disturb.

## Tell the user (Claude cannot do these)

- Quit and reopen the terminal after config or history changes. Then test the planted loop still misfires, and test that Ctrl R finds the warm-up command (then press Ctrl C).
- Put the terminal in full screen if the storyboard crops assume it.
- Mic: on a side-address USB mic (a Blue Yeti, say), talk into the side with the logo, not the top; cardioid pattern; noise sources behind the mic, not behind you; gain lower and mouth 4 to 6 inches away; a 10-second headphone test before take 1.
- If a folder the episode creates on camera already exists, rename it out of the way first.

## After the take

Offer to split the recorder's project into separate screen and camera files, and confirm the two files match in length. Keep the recorder's original project.

## Delivery

Report in four groups: fixed now / checked and ready / for you / could not check. Plain language, no planning jargon.
