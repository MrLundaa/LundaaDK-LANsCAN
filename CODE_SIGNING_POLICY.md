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
- **100% Public Source & Build:** All official releases are compiled exclusively on **GitHub-hosted runners** (`windows-latest`, `ubuntu-latest`) directly from signed/tagged commits on `main`.
- **Two-Factor Authentication (2FA):** All repository maintainers and SignPath approvers enforce 2FA on both GitHub and SignPath.
- **Manual Approval Gate:** Production signing requests submitted by GitHub Actions require explicit approval in SignPath before release signing completes.

### Team Roles
| Role | Member(s) | Responsibility |
|---|---|---|
| **Committer / Maintainer** | `MrLundaa` (LundaaDK) | Source code authorship, dependency auditing, and release tagging |
| **Reviewer / Approver** | `MrLundaa` (LundaaDK) | Verifying build provenance and approving signing requests in SignPath |

## Android App Signing

Official Android builds (`LANsCAN-<version>-android.apk` for FOSS / GitHub Releases and `LANsCAN-<version>-android-play.aab` for Google Play) are built on GitHub-hosted `ubuntu-latest` runners and signed with the maintainer's private release upload keystore stored exclusively in encrypted GitHub Actions Secrets (with Google Play App Signing managing Play Store distribution keys). Neither release APKs nor release bundles may fall back to unsigned outputs or the debug key. Gradle expects `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`; local release APK and bundle builds fail fast if any release signing credential is not configured.

## Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. LANsCAN communicates solely with devices on the local network range initiated by the user and collects zero telemetry, analytics, or personal data.

See the full Privacy Policy in [PRIVACY.md](PRIVACY.md).
