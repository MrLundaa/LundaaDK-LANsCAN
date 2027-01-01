# Copilot instructions for LANsCAN

Shared rules for all agents (ownership, git, review, handoffs, release checklist) are in
[`AGENTS.md`](../AGENTS.md). This file only adds Copilot-specific instructions.

## Google Play screenshots

- `packaging/android/play-store/screenshots/` holds the Play Store screenshots (phone, 7-inch and 10-inch tablet).
- Regenerate them whenever the app version changes, and after visible Android UI changes, before the release is tagged:
  `python3 packaging/android/play-store/capture_screenshots.py --serial <emulator-serial> --build`
- Use an emulator: the script clears the debug app's data. It uses the debug-only demo network
  (`android/app/src/debug/.../demo/`), so real network data never appears in store assets.
- Check that `screenshots/README.md` shows the current `VERSION`, then review the images before committing them.
