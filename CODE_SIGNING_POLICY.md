# Code Signing Policy — LANsCAN

This document describes the code signing policy for **LANsCAN** (`https://github.com/MrLundaa/LundaaDK-LANsCAN`), developed and maintained by **MrLundaa (LundaaDK)**.

## Windows Code Signing (SignPath Foundation)

> **Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).**

*(Status: SignPath Foundation Open Source application in preparation / pending approval. Automated signing in GitHub Actions activates immediately upon approval and secret configuration.)*

### Scope of Signed Artifacts
When enabled, Windows release signing applies exclusively to official release artifacts built from tagged releases (`v*`) on GitHub-hosted runners in [.github/workflows/release.yml](.github/workflows/release.yml):
- **`LANsCAN-Setup-<version>-x64.exe`** — Official Inno Setup Windows 10/11 installer produced from source in this repository.

No third-party or closed-source binaries are submitted for signing outside of the standard open-source Python runtime dependencies bundled by PyInstaller as documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

### Build Provenance & Security Controls
- **100% Public Source & Build:** All official releases are compiled exclusively on **GitHub-hosted runners** (`ubuntu-latest`, `windows-latest`, `macos-latest`, plus official `fedora:latest` and `archlinux:latest` build containers) directly from tagged commits on `main`.
- **Two-Factor Authentication (2FA):** All repository maintainers and SignPath approvers enforce 2FA on both GitHub and SignPath.
- **Manual Approval Gate:** Production signing requests submitted by GitHub Actions require explicit approval in SignPath before release signing completes.

### Team Roles
| Role | Member(s) | Responsibility |
|---|---|---|
| **Committer / Maintainer** | `MrLundaa` (LundaaDK) | Source code authorship, dependency auditing, and release tagging |
| **Reviewer / Approver** | `MrLundaa` (LundaaDK) | Verifying build provenance and approving signing requests in SignPath |

## macOS App Bundle Signing

Official macOS builds (`LANsCAN-<version>-macos.dmg`) are built on GitHub-hosted `macos-latest` runners. After patching `LANsCAN.app/Contents/Info.plist` with the release version and bundle identifier (`io.github.mrlundaa.lanscan`), CI re-signs the bundle with an ad-hoc signature (`codesign --force --deep --sign -`) and enforces `codesign --verify --deep --strict --verbose=2` before creating the DMG. Apple Developer ID signing and notarization are not yet configured, so macOS Gatekeeper may warn on first launch (always verify `SHA256SUMS.txt`).

## Android App Signing

Official Android builds (`LANsCAN-<version>-android.apk` published on GitHub Releases for FOSS / sideloading, and `LANsCAN-<version>-android-play.aab` produced in the same release run as the `play-store-aab` workflow artifact for Google Play Console upload) are built on GitHub-hosted `ubuntu-latest` runners and signed with the maintainer's private release upload keystore stored exclusively in encrypted GitHub Actions Secrets (with Google Play App Signing managing Play Store distribution keys). Neither release APKs nor release bundles may fall back to unsigned outputs or the debug key. Gradle expects `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`; local release APK and bundle builds fail fast if any release signing credential is not configured.

Every release build automatically runs `scripts/verify_android_signing.py` in CI (`apksigner verify` on the APK and `jarsigner -verify` + `keytool -printcert` on the Play AAB), failing the release immediately if either artifact is unsigned, debug-signed, mismatched, or does not match the pinned maintainer certificate:
- **Certificate DN:** `CN=MrLundaa, O=LundaaDK, C=DK`
- **Pinned SHA-256:** `5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39`

## Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. LANsCAN communicates solely with devices on the local network range initiated by the user and collects zero telemetry, analytics, or personal data.

See the full Privacy Policy in [PRIVACY.md](PRIVACY.md).
