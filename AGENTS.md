# AGENTS.md — Multi-Agent Working Agreement for LANsCAN

This file records the working agreement between **MrLundaa** (repository owner), **Antigravity**, and **GitHub Copilot** so all rules survive session resets. See also `.github/copilot-instructions.md` for Copilot-specific Android Studio and Play screenshot instructions.

---

## 1. Ownership Split

| Area | Primary Owner | Required Reviewer / Second Opinion |
| :--- | :--- | :--- |
| CI/workflows (`.github/workflows/`), packaging, `scripts/`, publishing, release audits | **Antigravity** | **Copilot** reviews Android build/signing steps (`verify_android_signing.py`, `build-android`, `verify-android`) |
| Desktop app (`netscan/`, `main.py`, `tests/`) | **Antigravity** | **Copilot** on request or shared-logic changes |
| Android app (`android/`), debugging, on-device & emulator testing, Play screenshots | **Copilot** | **Antigravity** reviews read-only |
| `android/app/build.gradle.kts` | **Copilot** *(deps, lint, R8, signing)* / **Antigravity** *(`versionCode`/`versionName` bumps only)* | Both |
| `CHANGELOG.md` | **Antigravity** *(assembles release notes from handoff bullets)* | **Copilot** reviews Android bullets before tagging |
| Docs (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `CODE_SIGNING_POLICY.md`, Desktop/CLI/Hub manual) | **Antigravity** | **Copilot** on Android/signing/Play overlaps |
| Docs (`store-listing.md`, `android/GOOGLE_PLAY_COMPLIANCE.md`, Android manual sections) | **Copilot** | **Antigravity** read-only |
| `PRIVACY.md` | **Shared** | **Both** must review any change |

**Cross-boundary defects:** Default to **report only**; only edit the other agent's owned files with MrLundaa's explicit OK.

---

## 2. Hard Workspace & Git Rules

1. **Untracked local Gradle file:** `android/gradle/gradle-daemon-jvm.properties` is machine-specific, untracked, and not ignored. **Never edit, delete, stage, commit, or add it to `.gitignore`.**
2. **Explicit staging only:** Always stage files by explicit path (`git add <file>...`). **Never** run `git add -A` or `git add .`. Verify `git status --short` before every commit.
3. **Owner approval gates (Rule L2):** Never push, create/push a tag, publish/edit/delete a GitHub Release, change CI secrets or branch protection, alter permissions/data sent off-device, or change signing/store-listing text without **MrLundaa's explicit OK**.
4. **Pull requests & SHAs:** Use pull requests (`gh pr create`) on feature branches (`fix/<area>-<topic>`, `feat/<area>-<topic>`, `docs/<topic>`, `release-prep-X.Y.Z`) so CI (`verify-linux`, `verify-windows`, `verify-android`) runs before merging to `main`. Parallel work uses separate git worktrees; the branch owner deletes its branch and worktree right after merge. Preserve reviewed commit SHAs (`--ff-only` or `--no-ff`, no rebase/squash after review sign-off).
5. **Temporary downloads (Rule 9):** Read-only `gh` commands are allowed for audits. Download release/run assets only to a temporary directory **outside** the repository (`/tmp/...`) and delete it before closing the audit.
6. **Device/emulator exclusivity:** Only Copilot runs `adb` / Android emulator sessions against physical Android test devices or AVDs.

---

## 3. Shared Engineering & Security Invariants

1. **Printer Safety Invariant:** Raw printer spooler ports (`515`, `9100–9107`) must **never** be actively probed on Desktop or Android.
2. **Primary-Source Rule for Security Logic (Rule D4):** Every CVE, EOL, or vulnerability-detection rule change must cite a primary source (vendor advisory ID/URL or upstream release note) in the spec and commit message. The reviewer must independently verify boundary test cases against that primary source, not trust the author's matrix alone.
3. **Cross-Platform Parity:** For shared engines (CVE/EOL/classifier/risk scoring), whoever finds the issue writes the shared rules and test vectors; each agent implements its own platform; both platforms must pass the same vectors before merge.
4. **Real-Tool Verification Rule (Rule M4):** Any new or modified wrapper around an external CLI tool (`apksigner`, `jarsigner`, `codesign`, `iscc`, `hdiutil`, `adb`, `uiautomator`) must be verified against a real artifact/runner (not mocks only) before tagging a release.
5. **Debug-Only Demo Isolation:** `DemoNetwork` lives strictly in `android/app/src/debug/`. Release builds must contain only no-op `DemoHooks` stubs and zero demo network data.

---

## 4. Read-Only Review & Handoff Protocol

- **Read-only review:** No edits, commits, pushes, or workflow dispatches. Running local unit tests (`unittest`, `./gradlew test...`) is allowed if tracked files stay unmodified and temporary artifacts are cleaned up. Always state explicitly what was **NOT** checked.
- **Severity scale:** `P0` (release blocker / data loss / security), `P1` (wrong user-visible results), `P2` (degraded behavior), `P3` (polish).
- **Handoff format (Rule 10 / C1 / C2 / C4):** Short structured block pasted in chat (never committed unless asked; external read-only file allowed for long >50-line docs) containing:
  - `state` (branch, `HEAD` SHA, pushed?, tagged?)
  - `workspace clean check` (`git status --short` confirming `gradle-daemon-jvm.properties` untouched)
  - `changed files`
  - `verified` (exact commands + results, exact CI run IDs + per-job conclusions; prefix `verified:` vs `claimed by <agent>:`)
  - `NOT verified`
  - `open issues`
  - `next action for <agent>`
  - `needs MrLundaa decision` (yes/no + question)
- **Disagreements (Rule L1):** Each agent writes one evidence-backed paragraph; MrLundaa decides; implement cleanly without re-arguing.

---

## 5. Release Checklist (Rule 12 — Split Pre-Tag & Post-Build)

### Pre-Tag Checklist (Before `git tag -a vX.Y.Z`)
1. Bump all 10 version files via `scripts/bump_version.py` (Android `versionCode = major*10000 + minor*100 + patch`) and write `CHANGELOG.md` `[X.Y.Z]`.
2. Copilot regenerates the 24 Play Store screenshots (`capture_screenshots.py`) so `packaging/android/play-store/screenshots/README.md` shows `**App version:** \`X.Y.Z\``, and reviews `scripts/extract_release_notes.py --version X.Y.Z` for Android accuracy (Rule F1/F4).
3. Run `python3 scripts/check_version_consistency.py --tag vX.Y.Z` (must pass with 0 errors) and verify `ci.yml` passes (`verify-linux`, `verify-windows`, `verify-android`) on the exact commit to be tagged.
4. **Conditional dry run (Rule F2):** If `.github/workflows/release.yml`, packaging scripts, signing scripts, or action versions changed since the last release, run a `workflow_dispatch` dry run of `release.yml`, confirm 8/8 jobs pass, and delete all dry-run artifacts (keep run logs) before tagging.
5. Obtain MrLundaa's explicit OK, create annotated tag `vX.Y.Z`, and push the tag.

### Post-Build Audit (After `release.yml` Publishes `vX.Y.Z`)
1. Verify all 8 `release.yml` jobs succeeded with no unexpected warnings.
2. Verify the published GitHub Release notes match `scripts/extract_release_notes.py --version X.Y.Z` verbatim.
3. Download all 10 published GitHub Release assets (9 packages + `SHA256SUMS.txt`) and the `play-store-aab` workflow artifact (`LANsCAN-<ver>-android-play.aab` + `.sha256`) from the `release.yml` run to a `/tmp/...` folder outside the repo and verify:
   - `sha256sum -c SHA256SUMS.txt` (9/9 `OK`) and `sha256sum -c LANsCAN-<ver>-android-play.aab.sha256` (`OK`).
   - macOS DMG: `Info.plist` version/bundle ID, `LANsCAN.icns`, `_CodeSignature/CodeResources`, bundled docs, and `codesign --verify --deep --strict` in `build-macos` logs.
   - Windows Portable ZIP docs (`LICENSE`, `PRIVACY.md`, `THIRD_PARTY_LICENSES.md`, `SECURITY.md`, `README.md`, `lanscan_portable.marker`, `_internal/docs/USER_MANUAL.md`) and PE version info in `LANsCAN.exe` and `LANsCAN-Setup-<ver>-x64.exe`.
   - Python wheel (`share/doc/lanscan/` + `dist-info/licenses/`), sdist docs + `packaging/lanscan.desktop`, and Linux package metadata.
   - Android APK + Play AAB via `scripts/verify_android_signing.py --expected-sha256 5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39`.
4. Delete the `/tmp/...` audit folder and confirm it is gone.
5. Hand off published APK and `play-store-aab` SHA-256 checksums to Copilot for independent `aapt2`/flavor/signing verification and physical-device post-release smoke test (Rule F5: version check, cold launch, real LAN scan, Host Detail, Health, IPAM/Topology/Timeline, Hub state intact).
