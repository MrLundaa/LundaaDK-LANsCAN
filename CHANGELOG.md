# Changelog

All notable changes to **LANsCAN** will be documented in this file.

This project follows **Semantic Versioning** (`MAJOR.MINOR.PATCH`):
- **MAJOR** (`X.0.0`): Major releases, architecture changes, or breaking updates.
- **MINOR** (`0.X.0`): New features, discovery protocols, or backwards-compatible UI/engine upgrades.
- **PATCH** (`0.0.X`): Bug fixes, printer/device safety improvements, and small polish updates.

## [2.0.16] - 2027-01-01

### Android Watchdog Webhook Parity, UPS/Solar/Powerwall Classification, Documentation Refresh & CI Hardening
- **Android — Watchdog Webhooks Parity, Gotify Fix & Redirect Safety (`WebhookFormatter.kt`, `WatchdogJobService.kt`, `SettingsScreen.kt`, `LanScanUnitTests.kt`):**
  - Fixed Gotify webhook delivery failures on Android Watchdog alerts (the generic JSON fallback previously omitted the required `message` field, and Gotify URLs now receive the Gotify JSON payload with `title`, `message`, and `priority`).
  - Added `WebhookFormatter.kt` matching desktop `netscan/watchdog.py:send_webhook_alert()` for Discord, Slack, Microsoft Teams (`MessageCard`), Telegram (`chat_id` moved from query to JSON body, appending `/sendMessage` if missing), Pushover (form-encoded `token`/`user` moved from query to body), ntfy (`Title`, `Priority` including `default`, `Tags: shield,warning`), Gotify, and generic JSON (now including `message` alongside `source`, `severity`, `title`, and `alerts`).
  - Disabled HTTP redirects (`instanceFollowRedirects = false`) on Android Watchdog webhook POST requests to match desktop's `_NoRedirectHandler`, verified with payload-parity tests and a local HTTP test server (`200` delivery and non-followed `302`).
- **Cross-Platform — UPS, Solar & Tesla Powerwall Classification Parity (`HostClassifier.kt`, `LanScanUnitTests.kt`, `tests/test_classification.py`):**
  - Added desktop `netscan/classifier.py`'s power/solar/EV vendor list (`American Power Conversion`, `APC `, `CyberPower`, `Eaton`, `Fronius`, `SMA Solar`, `SolarEdge`, `Enphase`, `Victron`, `Wallbox`, `Easee`) to Android's `POWER_IOT` rule so UPS and solar appliances (including the demo Eaton UPS exposing only SNMP and HTTPS) classify as **Power/IoT** instead of **Unknown**.
  - Added the `powerwall` keyword to Android's `POWER_IOT` rule so a Tesla Powerwall discovered as `powerwall-gateway.lan` classifies as **Power/IoT** instead of falling through to **Router/Gateway** on the `gateway` word.
  - Added matching UPS, solar, plain `Tesla, Inc.`, and `powerwall-gateway.lan` regression test cases to both Android and Desktop test suites.
- **Documentation Refresh, Governance & CI Hardening (`AGENTS.md`, `docs/`, `SECURITY.md`, `PRIVACY.md`, `android/GOOGLE_PLAY_COMPLIANCE.md`, `.github/workflows/ci.yml`):**
  - Refreshed the documentation library (`README.md`, `USER_MANUAL.md`, `GOOGLE_PLAY_GUIDE.md`, `GOOGLE_PLAY_COMPLIANCE.md`, `store-listing.md`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, `CODE_SIGNING_POLICY.md`, `THIRD_PARTY_LICENSES.md`, and the GitHub bug report template) and added the shared `AGENTS.md` working agreement.
  - Updated `.github/workflows/ci.yml` to run `:app:lintFossRelease` alongside `:app:lintPlayRelease` in `verify-android` and added the `edited` pull-request trigger so stacked PRs run CI automatically when retargeted to `main`.

## [2.0.15] - 2027-01-01

### Android Debian/Ubuntu SSH Revision Recognition Fix & Shared Test Parity
- **Android — Recognise Debian/Ubuntu SSH Revisions Without Distro Prefix (`CveEngine.kt`, `LanScanUnitTests.kt`):**
  - Fixed a false-positive `HIGH` regreSSHion (`CVE-2024-6387`) alert on Debian 12 hosts whose OpenSSH banners omit the literal `Debian` word (e.g. `SSH-2.0-OpenSSH_9.2p1 -2+deb12u10`), and a false `MEDIUM` on patched Ubuntu builds whose banners omit the `Ubuntu` prefix (e.g. `OpenSSH_8.9p1 -3ubuntu0.10`).
  - `CveEngine.regreSSHionDistroPatch()` now mirrors desktop `netscan/cve_engine.py:assess_openssh_regresshion()`: matches `+deb12uN` (`N >= 3`, Debian DSA-5724-1) anywhere after `OpenSSH_9.2p1`, matches Ubuntu revisions with or without the `Ubuntu` prefix (USN-6859-1), and treats `+debNu` and `Nubuntu` revision suffixes as distro markers, so unverified Debian builds without the `Debian` word report `MEDIUM` instead of `HIGH`.
- **Shared Cross-Platform Tests (`tests/test_ssh_debian_detection.py`, `LanScanUnitTests.kt`):**
  - Added 5 shared banner rows (`-2+deb12u10`, `-2+deb12u2`, `-3ubuntu0.10`, `-3ubuntu0.6`, and `OpenSSH_9.6p1 vendor-build-1`) to both Android and Desktop test suites.

## [2.0.14] - 2027-01-01

### Debian/Ubuntu SSH CVE & EOL Accuracy Parity + Automated Google Play Screenshot Pipeline
- **Cross-Platform SSH Banner EOL & regreSSHion (`CVE-2024-6387`) Accuracy (`netscan/cve_engine.py`, `netscan/eol_engine.py`, `CveEngine.kt`, `EolEngine.kt`):**
  - Stopped misinterpreting hyphenated Debian SSH package revisions (`Debian-N`, e.g. `OpenSSH_10.0p2 Debian-7`) as Debian OS release numbers; Debian releases are now inferred only from `+debNu` backport suffixes or explicit space/slash-separated release text.
  - Aligned Debian EOL rules identically across Desktop and Android: Debian ≤10 is EOL, Debian 11 (Bullseye) is EOL from `2026-08-31`, and Debian 12/13 are supported; added a Debian ≤8 (Jessie and older) EOL rule on both platforms and Ubuntu `20.04` to the SSH-banner EOL hint.
  - Scoped `CVE-2024-6387` (regreSSHion) strictly to OpenSSH `8.5p1–9.7p1` (excluding `8.4p1` and bare `OpenSSH_8.5`), suppressed false positives for verified fixed distro backports (Debian `9.2p1` `+deb12u3+`, Ubuntu `8.9p1` `3ubuntu0.10+`, `9.3p1` `1ubuntu3.6+`, `9.6p1` `3ubuntu13.3+` per Debian security tracker / USN-6859-1), downgraded other in-range Debian/Ubuntu builds to `MEDIUM` ("verify patch level"), and kept `HIGH` for in-range banners without a distro marker.
  - Applied the same backport-aware regreSSHion assessment to Desktop deep `openssh-server=...` package inventory checks, and added an identical 8-banner shared test matrix across both platforms (`tests/test_ssh_debian_detection.py` and `LanScanUnitTests.kt`).
- **Google Play Store Screenshot Pipeline & Debug-Only Demo Network (`android/app/src/debug/.../demo/`, `packaging/android/play-store/`):**
  - Added a debug-only offline fictional home-lab demo network (`DemoNetwork.kt` + no-op `release/DemoHooks.kt` stubs + `ScanDataSource.kt`) with demo-mode guards blocking ping, deep scan, Wake-on-LAN, Spy-Cam deep probe, and update checks so demo mode never sends probes to the invented demo addresses; the store screenshots contain only fictional demo data.
  - Added `packaging/android/play-store/capture_screenshots.py` and generated 24-bit RGB Play Store screenshots (8 phone `1080×1920`, 8 7-inch tablet `1920×1080`, 8 10-inch tablet `2560×1440`) plus `screenshots/README.md` with alt text.
- **CI Screenshot-Version Gate (`scripts/check_version_consistency.py`, `tests/test_packaging_scripts.py`):**
  - Added a Play Store screenshot version check that emits a non-fatal warning on normal CI runs and hard-fails when `--tag` is passed in `release.yml`, preventing stale screenshots from shipping in a tagged release.

## [2.0.13] - 2027-01-01

### Cross-Platform Packaging, CI/Release Pipeline, Signing Verification & Documentation
- **Windows Packaging (`packaging/windows/`, `.github/workflows/release.yml`):**
  - Bundled `LICENSE`, `PRIVACY.md`, `THIRD_PARTY_LICENSES.md`, `SECURITY.md`, and `README.md` into `LANsCAN-Portable-<ver>-win64.zip` for full GPLv3 compliance and made missing PyInstaller output fail loudly.
  - Embedded PE `VSVersionInfo` metadata (`FileVersion`, `ProductVersion`, `CompanyName`, `ProductName`, `FileDescription`, `LegalCopyright`, `OriginalFilename`) into `LANsCAN.exe` via PyInstaller `--version-file` and added `VersionInfo*` directives to `installer.iss` for `LANsCAN-Setup-<ver>-x64.exe`.
- **macOS Packaging (`scripts/build_macos_assets.py`, `.github/workflows/release.yml`):**
  - Generated a multi-resolution `.icns` app icon from `assets/netscan.svg`, passed `--icon` and `--osx-bundle-identifier io.github.mrlundaa.lanscan` to PyInstaller, bundled `LICENSE` and `THIRD_PARTY_LICENSES.md` inside `LANsCAN.app`, patched `CFBundleShortVersionString` / `CFBundleVersion` in `Info.plist`, and re-signed + strictly verified the bundle with `codesign --force --deep --sign -` and `codesign --verify --deep --strict --verbose=2` before creating the DMG.
- **Python Wheel, Sdist & Flatpak (`pyproject.toml`, `MANIFEST.in`, `netscan/ui/manual_dialog.py`, `packaging/flatpak/`):**
  - Raised `setuptools` build requirement to `>=77.0.3` for PEP 639 SPDX `license` / `license-files`, bundled `USER_MANUAL.md`, `PRIVACY.md`, `LICENSE`, `THIRD_PARTY_LICENSES.md`, and `SECURITY.md` into the wheel (`share/doc/lanscan` + `.dist-info/licenses/`), added `MANIFEST.in` so the sdist includes docs, changelog, and `packaging/lanscan.desktop`, and added wheel/Flatpak lookup paths in `manual_dialog.py`.
  - Fixed Flatpak `<launchable type="desktop-id">` in `io.github.mrlundaa.LANsCAN.metainfo.xml` to match `io.github.mrlundaa.LANsCAN.desktop` and installed docs into `/app/lib/lanscan/docs/` and `/app/share/doc/lanscan/`.
- **CI, Release Notes & Android Signing Verification (`.github/workflows/`, `scripts/`, `tests/test_packaging_scripts.py`):**
  - Upgraded all GitHub Actions in `ci.yml` and `release.yml` to Node.js 24-native majors (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/setup-java@v6`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `gradle/actions/setup-gradle@v6`, `softprops/action-gh-release@v3`).
  - Added `scripts/verify_android_signing.py` (verifying APK with `apksigner` and Play AAB with `jarsigner -verify` + `keytool -printcert`, asserting non-debug and pinned signer SHA-256 fingerprint), `scripts/check_version_consistency.py` (verifying `README.md`, Flatpak metainfo + `<launchable>`, Android `versionCode`, `CHANGELOG.md`, and tag match), and `scripts/extract_release_notes.py` (publishing GitHub Release notes directly from `CHANGELOG.md`).
- **Documentation & Android Hub Setup Guide (`docs/USER_MANUAL.md`, `README.md`, `packaging/android/play-store/store-listing.md`, `SettingsScreen.kt`):**
  - Updated `USER_MANUAL.md` for v2.0.12 accessibility, Timeline Undo/caps, Topology accessible side panel, IPAM non-color markers & adaptive Android grid, Health/Spy-Check scope caveats, and Enterprise Monitor grouped searchable sidebar; removed hardcoded `(v2.0.0)`.
  - Switched Docker Hub setup instructions in `USER_MANUAL.md` and Android `SettingsScreen.kt` to local `git clone` + `docker build -t lanscan .`, clarified that Flatpak and AppImage are local-build targets, and updated the Play Store listing wording and release-notes template.

## [2.0.12] - 2027-01-01

### Accessibility & Contrast Overhaul, Safe Timeline Undo, Hub/Local Result Separation & Data-Preservation Hardening
- **Android — Hub vs. Local Result Separation (`MainViewModel.kt`, `Screens.kt`, `ToolsScreen.kt`, `TopologyScreen.kt`):**
  - Hub snapshots no longer overwrite the phone's local scan target; Hub results are labeled (`Hub results` / `Disconnected Hub snapshot`) and tracked with their own target and gateway.
  - Hub hosts are enriched against the Hub's gateway and never against the phone's DNS servers (no false "Unconfigured DNS server" or secondary-router alerts); Topology, Spy-Cam, DNS-fix export, IPAM, Markdown and executive HTML reports use Hub provenance.
  - Hub results can never be saved as a local baseline, and starting a local scan clears Hub hosts, ping results and selection first, so a failed or stopped scan cannot leave Hub data masquerading as local results.
  - Disconnecting cancels in-flight Hub syncs and pending Remote Scan follow-ups (credentials can no longer be re-saved after Clear); a manual Sync cancels a pending follow-up; deep scans, local scans and Hub syncs are mutually exclusive.
  - Phone-measured ping, uptime and Spy-Cam probe results are cleared when switching between Hub and local results.
- **Android — Safe Timeline Undo & Corruption Handling (`AppPreferences.kt`, `ToolsScreen.kt`):**
  - Clearing the local timeline keeps an Undo copy; Undo merges newly recorded events and restores up to the 400-event limit, keeping any overflow in Undo.
  - Clearing is refused (with explanation) rather than silently dropping history when current events plus Undo exceed 400; explicit, confirmed permanent-delete actions are provided for current events and Undo separately.
  - Unreadable or structurally invalid stored timeline/Undo data is never silently overwritten; the error is shown with an explicit recovery action.
  - All timeline reads/writes are synchronized and committed off the main thread; Timeline refreshes when it becomes visible.
- **Android — Accessibility, Contrast & Large-Text Layout:**
  - WCAG AA contrast fixes (dark-mode Stop button, swipe-action labels, theme semantic colors, risk pills with non-color symbols).
  - Input + action rows, dialog button bars and IPAM candidate controls wrap or stack at large font scales; category picker no longer uses a fixed height.
  - Switch Panel ports are announced as single TalkBack items; Topology has an accessible device list, centroid-anchored pinch zoom, measured/ellipsized labels and edge labels that don't cover devices.
- **Android — Wi-Fi Heatmap Accuracy:** no estimated coverage grid until at least three readings; a non-map "Record current reading" option with position sliders and a list of recorded readings; stable tap handling and off-main-thread signal polling.
- **Android — Scan State:** resuming the app during a scan preserves live progress and the active baseline; IPAM only suggests candidates from confirmed completed-scan coverage.
- **Desktop — Accessibility & Contrast Overhaul (`netscan/ui/`):**
  - New WCAG 2.1 color utilities (`color_utils.py`) and theme tokens meeting AA contrast in Light and Dark themes, with visible keyboard focus rings; `system` theme now resolves to the matching Light/Dark stylesheet.
  - Responsive main-window action bar with overflow menu, accessible names across dialogs, non-color state markers in IPAM, sidebar navigation with search in the Enterprise monitor, and contrast-checked labels in Health, Heatmap, Wi-Fi, Switch Panel, Spy-Check, Toolbox and Host Detail.
  - Topology: theme-aware canvas, pill-backed edge labels, zoom controls and a keyboard/screen-reader Hosts & Links side panel.
  - Timeline: human-readable event labels, load-limit notice and safe Undo Clear that preserves events recorded after clearing (`storage.py`: `count_timeline_events`, `restore_timeline_events`).
  - Added `tests/test_ui_accessibility.py`.

## [2.0.11] - 2027-01-01

### Cross-Platform Security Hardening, Mode-Aware Baselines, SNMPv3 Verification & Release Signing Safeguards
- **Android Hardening, Stability & Locale Fixes (`android/`):**
  - Encrypted local storage of Hub Bearer tokens and Watchdog webhook URLs via Android Keystore (`AES-256-GCM`) with graceful recovery and auto-clearing if unreadable keystore data is encountered on startup.
  - Enforced strict Hub/webhook transport validation (HTTPS required for remote URLs; HTTP restricted to local/private LAN/VPN addresses with embedded credentials and redirect credential-leaks blocked).
  - Hardened scan scope, CIDR handling, OT-Safe restrictions, bounded deep scans, responsive cancellation, topology interaction, tool state retention, and Android HTML report sharing via `FileProvider`.
  - Fixed cold-start Compose crash (`BringIntoViewRequester` on hidden `ToolsScreen`) with lazy mounting + focus/semantics suppression, and fixed Danish/comma-decimal locale formatting in LAN SpeedTest (`DN 3.0\n`).
- **Desktop, CLI, Web Hub & MCP Hardening Parity (`netscan/`):**
  - Enforced OT-Safe target caps (`MAX_TARGET_HOSTS`), passive-only discovery, and non-privileged execution (disabling `pkexec` elevation in OT-Safe mode), plus bounded chunked Deep Scan port probing with responsive cancellation and safe CIDR/local `/24` discovery scope.
  - Scoped baselines, uptime samples, IP history/conflicts, and Watchdog deduplication snapshots by network + gateway across Desktop, CLI, Web Hub, Timeline, Prometheus `/metrics`, and MCP tools; fixed Desktop Watch Mode to honor host snoozes and persisted deduplication snapshots for both desktop alerts and webhooks.
  - Aligned EOL lifecycle rules (LTSC/IoT split, Windows 8/8.1, calibrated grades), hidden-camera verdict thresholds (unverified RTSP port alone -> `REVIEW RECOMMENDED`), unverified `:4444`/`:50050` risk calibration, IPAM scanned-range candidate bounds, executive HTML SVG accessibility (`aria-label`), and comma-decimal tolerance in `LanSpeedTestServer`.
- **Mode-Aware Baselines (Desktop & Android):**
  - Stored `scan_mode` with remembered baselines (defaulting legacy pre-v2.0.11 baselines to `full`) and constrained cross-mode diffs to comparable port sets while suppressing misleading offline, name-change, and risk-escalation noise when switching between `Full`, `Quick`, `OT-Safe`, and `Deep` scans.
- **SNMPv3 Strict Authentication & Privacy Verification (Desktop & Android):**
  - Enforced strict SNMPv3 USM response verification (`msgID`, username, engine ID, timeliness window, exact full-length HMAC digest — rejecting truncated `authParams` — and mandatory encrypted `ScopedPDU` + 8-byte salt when privacy is configured) and refused silent fallback to SNMPv2c.
  - Masked SNMPv2c community strings by default, escaped SNMP error banners in `SwitchPanelDialog`, and propagated SNMP auth/validation errors cleanly across hardware and front-panel walks.
- **CI, Documentation & Release Signing Safeguards (`android/app/build.gradle.kts`, `.github/workflows/`, `CODE_SIGNING_POLICY.md`, `docs/USER_MANUAL.md`):**
  - Blocked unsigned debug-key fallback for **both** Android release APKs (`package*Release`) and Play App Bundles (`sign*ReleaseBundle`).
  - Added `:app:lintPlayRelease` to `ci.yml`, added a `verify-release-gates` job and exact-path APK/AAB signing verification with `chmod 600` + `trap` keystore cleanup to `release.yml`, and synced `docs/USER_MANUAL.md` & `CODE_SIGNING_POLICY.md`.

## [2.0.10] - 2026-12-31

### Hardening, Qt6 Shutdown Stability, Web Hub Security & Test Suite Isolation
- **Qt6 Shutdown Crash Fixes (`netscan/ui/main_window.py`, `workers.py`, 5 worker dialogs):**
  - Eliminated all uncancelable `QTimer.singleShot` callbacks in `MainWindow` (converting startup disclaimer, update check, and retry timers to owned `QTimer(self)` members stopped in `closeEvent()`), preventing `RuntimeError: Internal C++ object already deleted` on rapid close.
  - Centralized `cleanup_qthread()` and `atexit`-registered `wait_detached_workers()` in `netscan/ui/workers.py` across all 5 worker dialogs and `MainWindow.closeEvent()`, eliminating `QThread: Destroyed while thread is still running` (`SIGABRT`) crashes on exit.
- **Web Hub 2.0 Security Hardening (`netscan/web_server.py`):**
  - Switched Bearer and `?token=` authentication checks to constant-time `hmac.compare_digest()`.
  - Clamped `Content-Length` on `POST /api/nodes/sync` (`max(0, min(..., 4_000_000))`) to block negative-length unbounded reads.
  - Added a strict `Content-Security-Policy` header alongside `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`.
- **Desktop & Core Resource Hardening (`main_window.py`, `tools.py`, `network_env.py`, `priv_helper.py`, `speedtest.py`):**
  - Expanded Linux terminal launcher to support `konsole`, `ptyxis`, `gnome-terminal`, `xfce4-terminal`, `kitty`, `alacritty`, and `xterm`.
  - Hardened macOS AppleScript notification escaping and closed sockets deterministically via context managers / error guards across all error paths.
  - Removed all remaining unused imports across the entire 88-file Python codebase.
- **Android Coroutine Cancellation Hardening (`LanScanner.kt`):**
  - Replaced all 11 passive-discovery `catch (_: Throwable)` wrappers with a `CancellationException`-safe `runPassiveProbe()` helper.
- **103-Test Python Suite Isolation & CI Guardrails (`tests/`, `.github/workflows/ci.yml`, packaging):**
  - Added `tests.isolated_storage()` and wrapped all 8 tests that previously touched `~/.config/netscan`; verified 103/103 pass under a read-only (`chmod 555`) `HOME`, reverse order, and shuffled order with `-W error::ResourceWarning` (now enforced in CI).
  - Bundled `PRIVACY.md` (and AppImage `USER_MANUAL.md`) across AppImage, Windows Inno Setup, and macOS release builds.

## [2.0.9] - 2026-12-31

### Final Deep-Dive Stability, Light-Mode UI, Memory-Bound & Cancellation Pass
- **Fixed Light-Mode Invisible Banner Text Across 7 Desktop Dialogs (`netscan/ui/theme.py`, `heatmap_dialog.py`, `ipam_dialog.py`, `spy_check_dialog.py`, `switch_panel_dialog.py`, `toolbox_dialog.py`, `topology_dialog.py`, `wifi_dialog.py`):**
  - Replaced hardcoded dark `#0f172a` banner backgrounds (which caused dark-on-dark unreadable text in Light Mode) with theme-aware `#infoBanner` QSS rules in both Dark and Light themes (plus explicit light text on the dark `SpyCheckDialog` verdict card).
- **24/7 Collector Memory Bounds (`netscan/flow_collector.py`, `netscan/passive_ot.py`):**
  - Added automatic top-talker / top-packet pruning bounds (`MAX_HOSTS = 4096`, `MAX_CONVERSATIONS = 8192`, per-host VLAN/JA4/SNI caps) so 24/7 NetFlow/sFlow and live SPAN monitors never grow unboundedly in RAM on long-running servers or Raspberry Pis.
- **macOS Terminal Quoting Hardening (`netscan/ui/main_window.py`):**
  - Switched `_run_in_terminal()` on macOS to `shlex.join(cmd)` with backslash + quote escaping for safe AppleScript Terminal invocation.
- **Responsive Android Scan Cancellation (`LanScanner.kt`, `MainViewModel.kt`):**
  - Stopped swallowing `kotlinx.coroutines.CancellationException` around coroutine `delay()` and `batchMdnsReversePtr()` blocks so tapping **Stop** cancels scans immediately.
- **CI Modernization (`.github/workflows/ci.yml`, `release.yml`):**
  - Upgraded `actions/setup-java@v4` → `actions/setup-java@v5`.

## [2.0.8] - 2026-12-31

### Packaging Fix
- **Included `docs/` and `PRIVACY.md` in Arch & RPM Source Tarballs (`scripts/build_arch.sh`, `scripts/build_rpm.sh`):** Fixed `build-arch` and `build-rpm` release staging so `docs/USER_MANUAL.md` and `PRIVACY.md` are packaged cleanly in `.pkg.tar.zst` and `.noarch.rpm` releases.

## [2.0.7] - 2026-12-31

### Final Cross-Platform Optimization, Hardening & Packaging Polish
- **Bundled Offline 15-Section User Manual Across ALL Installers (`netscan/ui/manual_dialog.py`, `scripts/build_deb.sh`, `packaging/rpm/lanscan.spec`, `packaging/arch/PKGBUILD`, `packaging/windows/build_windows.py`, `.github/workflows/release.yml`):**
  - Bundled `docs/USER_MANUAL.md` (and `PRIVACY.md`) into Debian/Ubuntu `.deb`, Fedora/RHEL `.rpm`, Arch `.pkg.tar.zst`, Windows `.exe`/Portable ZIP, and macOS `.dmg` packages, and taught `load_user_manual_markdown()` to resolve `sys._MEIPASS`, `/usr/lib/lanscan/docs/`, and `/usr/share/doc/lanscan/` so installed users always get the full offline manual instead of the fallback summary.
- **Web Hub 2.0 RBAC Security & Concurrency Hardening (`netscan/web_rbac.py`):**
  - Migrated `web_users.json` and `audit_log.json` to thread-safe atomic writes (`os.replace`), enforced `0600` file permissions on `web_users.json` on POSIX systems, and enforced a 24-hour expiration TTL on signed session cookies.
- **Python Resource & Code Hygiene (`netscan/priv_helper.py` + 12 modules, `pyproject.toml`, `Dockerfile`):**
  - Wrapped DHCP helper MAC file read and UDP socket in context managers (`with open` / `with socket.socket`), eliminated all 14 unused imports across `netscan/`, upgraded `pyproject.toml` classifiers to `Production/Stable` (Linux/Windows/macOS), and added a pure-Python `HEALTHCHECK` to `Dockerfile`.
- **Android Connection Hygiene, Safety & Zero-Warning KTX Lint (`NetTools.kt`, `WatchdogJobService.kt`, `UpdateChecker.kt`, `Wave2Probes.kt`, `Screens.kt`, `ToolsScreen.kt`, `TopologyScreen.kt`, `AppPreferences.kt`):**
  - Wrapped every remaining Android `HttpURLConnection` & stream reader in guaranteed `finally { disconnect() }` + `.use {}` blocks.
  - Removed the last non-null `!!` assertions in `Screens.kt`, replaced runtime `Color.parseColor()` calls in the `TopologyScreen` Canvas draw loop with compile-time ARGB ints, and migrated all `SharedPreferences`, `Uri`, and color calls to AndroidX KTX — bringing `:app:lintPlayRelease` down to **0 code warnings** (all 35 `UseKtx` notices eliminated).
- **Permanent Google Play Compliance Guardrails (`android/GOOGLE_PLAY_COMPLIANCE.md`, `LanScanUnitTests.kt`, `.github/workflows/ci.yml`):**
  - Added Android Studio-visible compliance checklist, permanent unit test assertions, and an automated CI gate ensuring future commits never regress Play Store readiness.

## [2.0.6] - 2026-12-31

### Google Play Submission Readiness & Android 16 Compliance
- **Upgraded Android Target to Android 16 (API 36) (`android/app/build.gradle.kts`, `themes.xml`):**
  - Updated `compileSdk = 36` and `targetSdk = 36` to satisfy Google Play's mandatory API 36 requirement; removed deprecated XML status/navigation bar color attributes (`enableEdgeToEdge()` handles edge-to-edge cleanly).
- **Private-LAN-Scoped TLS Verification (`LanTlsHelper.kt`, `ProtocolProbes.kt`, `Wave2Probes.kt`):**
  - Replaced empty trust-all `X509TrustManager` and unconditional `HostnameVerifier` implementations with `LanTlsHelper` — strictly delegating all non-private/public internet connections to Android's default system `X509TrustManager` and `HttpsURLConnection.getDefaultHostnameVerifier()` while preserving 100% local LAN self-signed certificate auditing across RFC1918, link-local, ULA, and Tailscale CGNAT IPs.
  - Eliminated all 4 `TrustAllX509TrustManager` Android Lint findings.
- **Android 13+ Notification Permission, Cloud-Backup Secret Exclusion & Monochrome Adaptive Icon (`AndroidManifest.xml`, `SettingsScreen.kt`, `WatchdogJobService.kt`, `NetworkEnv.kt`, `res/`):**
  - Added Android 13+ runtime `POST_NOTIFICATIONS` permission request when enabling Wi-Fi Watchdog, plus a crisp custom monochrome radar status-bar icon (`ic_stat_radar.xml`).
  - Added `res/xml/backup_rules.xml` & `res/xml/data_extraction_rules.xml` to exclude `lanscan_prefs.xml` (Hub Bearer tokens & Watchdog webhook URLs) from Android cloud Auto Backup.
  - Added Material You themed `<monochrome>` adaptive launcher icon (`ic_launcher_monochrome.xml`), moved `mipmap-anydpi-v26` → `mipmap-anydpi`, and replaced raw Wi-Fi standard integers with `ScanResult.WIFI_STANDARD_*` constants.
- **Privacy Policy, In-App Links & Play Store Listing (`PRIVACY.md`, `SettingsScreen.kt`, `packaging/android/play-store/store-listing.md`):**
  - Updated `PRIVACY.md` to accurately document all 6 Android permissions and all optional user-initiated internet tools (WAN IP, Cloudflare speed/bufferbloat test, WHOIS, self-hosted Hub, webhooks).
  - Added a direct **Privacy Policy** link inside Android Settings → About, clarified the in-app Spy Check guide, and refreshed `store-listing.md` with v2.x features and Play Console Reviewer Notes.
- **Verified:** 16 KB ELF alignment (`0x4000`) confirmed on bundled `arm64-v8a` & `x86_64` libs; R8 confirmed stripping external Sponsor & GitHub Updater URLs from `playRelease` DEX; added `LanTlsHelper` unit tests in `LanScanUnitTests.kt`.

## [2.0.5] - 2026-12-31

### Desktop UI Polish
- **Upgraded Desktop Top-Left Brand Identity (`netscan/ui/icons.py`, `netscan/ui/main_window.py`, `netscan/ui/theme.py`):**
  - Replaced the small monochrome `22px` top-left icon with a crisp `44×44` 2x-HiDPI pure-`QPainter` rendering of the official multi-color LANsCAN radar emblem (`get_brand_logo_pixmap`).
  - Upgraded the brand wordmark to bold `22px` dual-tone **`LANsCAN`** alongside the version pill and a subtle `Network Discovery & Security Suite` tagline, cleanly adapted for both Dark and Light themes (plus cleaned Light-mode `QComboBox::drop-down` border styling).

## [2.0.4] - 2026-12-31

### Cross-Platform Hardening, Accuracy & Reliability Pass
- **EOL & Security Risk Accuracy Overhaul (Desktop & Android — `netscan/eol_engine.py`, `netscan/security.py`, `EolEngine.kt`, `HostClassifier.kt`):**
  - Fixed a live bug in `evaluate_host_lifecycle()` that skipped `ServiceInfo` dataclass instances when checking SSH/HTTP banners for EOL software, and added support for both camelCase `sysDescr` and snake_case `sys_descr` SNMP metadata.
  - Eliminated false-positive EOL matches on friendly device hostnames (e.g., `buster-iphone`, `focal-speaker`) by excluding user-assigned `best_name` and tightening distro codename regexes to require OS context.
  - Updated Android `EolEngine.evaluateHost()` to use the live system date instead of a static default date.
  - Deduplicated overlapping risk findings across `security.py` / `HostClassifier.kt`, `CveEngine`, and `EolEngine` (Deprecated TLS, SMBv1/EternalBlue, EOL SSH distro banners, PHP & MikroTik RouterOS) so hosts are never double-penalized for the same weakness.
- **Crash-Safe Atomic JSON Persistence (`netscan/storage.py`):**
  - Migrated all 8 JSON write paths (settings, annotations, baselines, snapshots, timeline, remote sites, uptime, IP history) to atomic write-temp-and-replace (`os.replace`) so sudden power loss or crash can never corrupt user data.
- **Qt6 UI Rendering & Clean Thread Teardown (`netscan/ui/*.py`):**
  - Fixed the Qt ghost-widget defect across all 5 dynamic layouts (`main_window.py`, `host_detail.py`, `colors_dialog.py`, `ipam_dialog.py`, `switch_panel_dialog.py`) by hiding and unparenting widgets prior to `deleteLater()` — eliminating stretched ghost outlines behind rebuilt category chips.
  - Hardened `QThread` & background sensor shutdown across `MainWindow`, `EnterpriseMonitorDialog`, `TopologyDialog`, `IpamDialog`, `SpyCheckDialog`, `SwitchPanelDialog`, and `WifiAnalyzerDialog` so closing any window mid-probe never crashes Qt or leaks background threads.
- **Socket, HTTP Connection & Web Hub 2.0 Security Hardening (`netscan/web_server.py`, `netscan/engine.py`, `probes_wave2.py`, `dhcp_monitor.py`, `service_monitor.py`, `netbox_dcim.py`, `hypervisor_sync.py`, Android `ProtocolProbes.kt`):**
  - Added standard HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`) to all Web Hub 2.0 HTML, JSON, Prometheus `/metrics`, service-worker, and diagram export responses.
  - Closed every caught `urllib.error.HTTPError` response across Python probes/connectors (zero `ResourceWarning`s under `python3 -W error::ResourceWarning`) and wrapped all Android `HttpURLConnection` / `SSLSocket` probes in guaranteed `finally { disconnect()/close() }` + `.use {}` stream closures.
- **Permanent Hardening Regression Tests (`tests/test_ui_smoke.py`, `LanScanUnitTests.kt`):**
  - Added automated coverage for atomic storage hygiene, EOL false-positive immunity, CVE/EOL/TLS/SMB deduplication, Web Hub 2.0 security headers, and zero orphaned Qt ghost buttons.

## [2.0.3] - 2026-12-31

### Desktop UI Polish
- **Redesigned Desktop Top Command Header (`netscan/ui/main_window.py`, `netscan/ui/theme.py`):**
  - Replaced the crowded single-row toolbar with a crisp, framed **2-row Command Header Card**:
    - **Row 1 (Navigation & App Bar):** Brand emblem + `LANsCAN` title + version badge on the left; uniformly sized (`32px` height, `94px` min-width) logically grouped buttons on the right: `Topology · Tools · History · Export` | `Colors · Theme` | `Manual · Updates · About · Support`.
    - **Row 2 (Scan Controls):** `Interface · Target · Profiles · Mode · Root (pkexec) · Scan Network · Watch`, all locked to exact `32px` height with zero double dropdown arrows (`QToolButton::menu-indicator` cleaned).
  - Updated `_apply_ui_theme()` to automatically adapt all top-bar icon tints and checkbox indicators cleanly across Dark, Light, and System themes.

## [2.0.2] - 2026-12-31

### Bugfix
- **Fixed Desktop/CLI Scan `NameError: name 'cfg' is not defined` (`netscan/engine.py`):** Passed `mode: str = "full"` cleanly into `_fingerprint_host_services()` instead of referencing undefined `cfg.mode` during EtherNet/IP & BACnet OT probing.
- **Added Permanent Whole-Codebase AST Undefined-Name Guard & `_fingerprint_host_services` Smoke Test (`tests/test_ui_smoke.py`):** Statically verifies zero undefined variable names across every Python file in `netscan/` on every CI run.

## [2.0.1] - 2026-12-31

### Quality Assurance, Live Wiring & Bugfix Patch
- **Fixed Critical Desktop Crash (`netscan/ui/enterprise_dialog.py`):** Added missing `QTextEdit` import that caused `NameError` when opening *Tools → Enterprise Monitor*; added permanent full-dialog Qt6 instantiation smoke test (`tests/test_ui_smoke.py`) covering all 12 Desktop dialogs so no missing import can ever slip through CI.
- **Wired Offline EOL Engine Live into Desktop & Android Scans (`netscan/security.py`, `HostClassifier.kt`, `enterprise_dialog.py`):** End-of-Life OS & deep-package CVE alerts now automatically run on every scan across Desktop, Android, and Deep SSH/WinRM Inventory.
- **Wired Remaining OT, Hybrid Cloud, Portable & MCP Hooks (`netscan/engine.py`, `enterprise_dialog.py`, `main_window.py`, `mcp_server.py`):**
  - Invoked read-only **EtherNet/IP CIP (`UDP 44818`)** and **BACnet/IP (`UDP 47808`)** probes live in `engine.py`.
  - Added **TrueNAS SCALE** selector in *Hypervisor & Storage*, **Promiscuous Sniffer Check** button in *Field Pro & Plugins*, `[Portable USB]` badge in `MainWindow` title, and `get_eol_report` / `list_plugins` tools in `mcp_server.py`.
- **Android & Docs Polish (`SettingsScreen.kt`, `docs/USER_MANUAL.md`, `tests/test_wave7_v15.py`):** Fixed stale `"17 built-in types"` → `"19 built-in types"` label on Android, fixed deterministic loopback socket shutdown in `test_wave7_v15.py`, and documented every remaining CLI flag and feature in `docs/USER_MANUAL.md`.

## [2.0.0] - 2026-12-31

### Major Release — Rock-Solid Android First-Scan Naming, Offline OS/Package EOL Engine, Hybrid Cloud Connectors (TrueNAS / K8s / Tailscale / Hyper-V), BACnet & EtherNet/IP OT Decoders & Web Hub 2.0 (RBAC + Audit Log + Browser IPAM + Installable iOS PWA)

#### Fixed
- **Android First-Scan Device Naming Reliability (`LanScanner.kt`, `ProtocolProbes.kt`):**
  - Eliminated the issue where sleeping Wi-Fi devices took 2–3 scans to resolve their hostnames on Android:
    - Added **post-wake batched multicast mDNS reverse-PTR (`batchMdnsReversePtr`)** immediately after Stage 1/1b wakes sleeping devices up.
    - Smoothed Stage 2 concurrency (`12 → 8`), upgraded `probePtrUdp` (`950ms/1200ms` with DNS transaction-ID verification & jittered retry backoff), upgraded `probeMdnsPtr` & `probeNetbios` to 2-attempt retries, and added a 200ms DTIM wake pause before 2nd-chance naming retries.
    - Added a calm, low-contention **Post-Stage-3 Naming Rescue Pass** (`Semaphore(4)`) targeting only the handful of hosts still unnamed after Stage 3 TCP/HTTP/TLS probing has warmed every ARP entry and Wi-Fi radio.

#### Added
- **100% Offline OS/App End-of-Life (EOL) & Deep-Package CVE Engine (`netscan/eol_engine.py`, `cli.py`, `web_server.py`, Android `EolEngine.kt`):**
  - Offline lifecycle grading (`A–F`) for Windows 7/8/10, Server 2012/2016, Ubuntu 18/20/22.04, Debian 9/10/11, CentOS 7/8, Proxmox VE 6/7, VMware ESXi 6.5/6.7/7.0, MikroTik RouterOS v6, OpenSSL 1.1.1, and PHP 7/8.0/8.1, plus installed-package CVE checks (`--eol-report`, `GET /api/eol`).
- **Hybrid Cloud & Infrastructure Connectors (`netscan/hypervisor_sync.py`):**
  - Added pure-stdlib read-only parsers & connectors for **TrueNAS SCALE** (`/api/v2.0/pool` & `vm`), **Kubernetes / k3s** (`/api/v1/nodes` & `services`), **Tailscale / Headscale mesh VPN** (`tailscale status --json`), and **Windows Hyper-V** (`Get-VM`).
- **Expanded Read-Only Industrial & Building OT Decoders (`netscan/passive_ot.py`):**
  - Pure-stdlib read-only **BACnet/IP (`UDP 47808` Who-Is / I-Am)** and **EtherNet/IP CIP (`UDP 44818` ListIdentity)** probes alongside Modbus TCP & OPC UA.
- **Web Hub 2.0 (`netscan/web_rbac.py`, `netscan/web_server.py`, `cli.py`):**
  - Optional pure-stdlib **Multi-User RBAC** (`viewer` / `operator` / `admin` via `--web-add-user USER:ROLE:PASS`, PBKDF2-HMAC-SHA256 password hashing, signed HttpOnly cookies, and `GET /api/audit-log`), native **SMTP/STARTTLS email alerting** (`send_smtp_alert`), live **Browser `/24` IPAM Quick Map**, and **Installable Mobile / iOS PWA** (`/manifest.json` + `/sw.js`).

## [1.9.0] - 2026-12-31

### Major Release — Field Sysadmin & Live Passive Power: Portable USB Mode, Live SPAN Streaming & Promiscuous Detector, Cross-Router SNMP ARP / Safe Printer-MIB / SMB2 Audit, Declarative JSON Plugins & Expanded Manual + Android 24/7 Hub Guide

#### Added
- **Zero-Install Portable USB Mode (`netscan/storage.py`, `app.py`, `cli.py`, `.github/workflows/release.yml`):**
  - Pass `--portable`, set `LANSCAN_PORTABLE=1`, or drop a `lanscan_portable.marker` file beside LANsCAN to store all configs, baselines, plugins, and reports inside `./lanscan_data/` with zero footprint on host PCs.
  - Automated GitHub Releases now also build **`LANsCAN-Portable-<ver>-win64.zip`** alongside the Windows `.exe` installer.
- **Live Continuous SPAN/TAP Mirror Streaming & Promiscuous Sniffer Detector (`netscan/passive_ot.py`, `web_server.py`, `cli.py`):**
  - `LiveSpanMonitor` (`--web --span-iface <nic>`, `GET /api/span`) continuously decodes 802.1Q VLAN tags (alerting on newly observed VLANs), p0f-style TCP SYN passive OS guesses, and JA4 TLS ClientHello fingerprints + SNIs off a switch mirror port.
  - Pure-stdlib **Promiscuous NIC Detector** (`build_promiscuous_arp_probe` / `classify_promiscuous_arp_reply` / `detect_promiscuous_hosts`) catches hosts responding to non-broadcast `FF:FF:FF:FF:FF:FE` ARP probes.
- **Field Sysadmin Pro Suite (`netscan/sysadmin_pro.py`, `enterprise_dialog.py`, `cli.py`, Android `SnmpTelemetry.kt`):**
  - **Cross-Router SNMP ARP MAC Resolver (`--router-arp-snmp`):** Walks `IP-MIB::ipNetToMediaPhysAddress` (`1.3.6.1.2.1.4.22.1.2`) to resolve MAC addresses & IEEE OUI vendors across Layer-3 routed VLANs.
  - **Safe Read-Only SNMP `Printer-MIB` Telemetry (`--printer-supplies`):** Polls toner/ink %, low-supply alerts (`≤ 15%`), serial numbers, and lifetime page counts strictly over UDP 161 (raw printer ports `515, 9100–9107` remain strictly blocked).
  - **Pure-Stdlib SMB2 Signing & Writable Share Risk Auditor:** Probes SMB2/3 Negotiate dialect & `signing_required` posture and flags anonymous writable shares as `HIGH` ransomware/lateral-movement risks.
- **Declarative Zero-Code-Execution JSON Discovery Plugin SDK (`netscan/plugin_sdk.py`, `classifier.py`, `enterprise_dialog.py`, `web_server.py`, `cli.py`, Android `PluginEngine.kt`):**
  - Safely extend host classification, summary tags, and custom security advisories by dropping validated `.json` rule files into `<CONFIG_DIR>/plugins/` (`--list-plugins`, `--create-sample-plugin`, `GET /api/plugins`) with zero arbitrary code execution risk.
- **Complete 15-Section User Manual, Independence Hardening & Android 24/7 Hub Guide (`docs/USER_MANUAL.md`, `manual_dialog.py`, `SettingsScreen.kt`, `THIRD_PARTY_LICENSES.md`, `Dockerfile`):**
  - Confirmed 100% clean-room independence across all platforms, removed `nmap`/`dnsutils` from `Dockerfile`, hardened pure-Python `port_spec` (`OT-Safe` / `Deep`) and RFC 1035 PTR fallbacks when optional CLI tools are absent, expanded the full 15-section User Manual, and added an inline expandable **24/7 LANsCAN Hub Setup Guide** directly inside the Android app.

## [1.8.0] - 2026-12-31

### Major Release — Deep SSH/WinRM Inventory, UniFi/MikroTik Wi-Fi AP Auto-Topology, SPAN/PCAP JA4 & p0f Passive Decoder, OT-Safe Industrial Mode & macOS Docs

#### Added
- **Expanded Opt-In Deep SSH / WinRM Asset Inventory (`netscan/ssh_inspector.py`, `enterprise_dialog.py`):**
  - Key-only Linux SSH (`BatchMode=yes`) and opt-in Windows WinRM/PowerShell deep host audits collecting hardware model/vendor/BIOS serial (automatically saved into Mini-DCIM), installed package counts & samples (`dpkg` / `rpm` / `pacman` / Windows Registry), pending OS updates/hotfixes, and mounted disk / ZFS pool health alerts (`≥ 85%` WARNING, `≥ 95%` CRITICAL).
- **UniFi & MikroTik Wi-Fi Client → Access Point Auto-Topology (`netscan/wifi_controller.py`, `topology_dialog.py`):**
  - Pure-stdlib read-only UniFi Controller (`/api/login` + `/api/s/<site>/stat/sta` + `stat/device`) and MikroTik RouterOS REST API (`/rest/interface/wireless/registration-table` & `/rest/interface/wifi/registration-table`) connectors.
  - Maps wireless clients by MAC/IP directly to their exact Access Point in the Topology Map with `SSID · Band · RSSI dBm` dashed purple links (zero stored credentials).
- **SPAN/TAP Passive Packet Decoder & Offline `.pcap` Analyzer (`netscan/passive_ot.py`, `enterprise_dialog.py`, `cli.py`):**
  - Pure-stdlib Ethernet + 802.1Q VLAN tag decoder, p0f-style TCP SYN passive OS fingerprinter (TTL, window size, MSS, WSCALE, option layout), JA4-format TLS ClientHello fingerprinter (version, SNI, cipher/extension counts, ALPN, SHA-256 hashes), and offline `.pcap` file analyzer (`--analyze-pcap` & *Enterprise Monitor → Deep Asset & PCAP*).
- **Explicit `OT-Safe (Low-Impact)` Scan Mode + Read-Only Industrial Probes (`netscan/passive_ot.py`, `engine.py`, `cli.py`, `main_window.py`, Android `Models.kt` & `LanScanner.kt`):**
  - Dedicated rate-capped `ot_safe` scan profile across Desktop, CLI (`--mode ot_safe`), and Android tailored for fragile PLCs, RTUs, medical, and legacy IoT devices — strictly excluding raw printer spooler ports (`515, 9100–9107`).
  - Pure-stdlib read-only **Modbus TCP (`:502` MEI 43/14)** Device Identification (Vendor, Product Code, Revision) and **OPC UA (`:4840` HEL/ACK)** server identification probes.
- **Documentation & Packaging Automation (`README.md`, `scripts/bump_version.py`, `docs/USER_MANUAL.md`):**
  - Added dedicated **macOS (Apple Silicon & Intel — `.dmg`)** installation section to `README.md` (`LANsCAN-1.8.0-macos.dmg`) with Gatekeeper first-launch instructions.
  - Enhanced `scripts/bump_version.py` to keep all `README.md` download filenames in sync across releases and preserve prior release history in Flatpak `metainfo.xml`.

## [1.7.1] - 2026-12-31

### Added & Improved — Unified Desktop & Android "LANsCAN Family" Visual Identity & Icon Parity
- **Desktop Shared Vector Icon Library (`netscan/ui/icons.py`, `color_utils.py`, `main_window.py`):**
  - Built a clean-room pure-PySide6 vector icon renderer matching LANsCAN Android's Material 3 iconography 1-to-1 across the top toolbar (`Radar`, `Watch`, `Topology`, `Tools`, `Manual`, `Colors`, `Theme`, `History`, `Export`, `Support`, `Updates`, `About`), main tabs (`Hosts`, `Health & Security`), category filter chips, and `CategoryPillDelegate` badges (19 distinct device-category glyphs).
- **Unified LANsCAN Family Theme Across Desktop & Android (`netscan/ui/theme.py`, `Theme.kt`, `Screens.kt`, `HostDetailScreen.kt`):**
  - Applied LANsCAN's signature Midnight Slate (`#0B1120` / `#0F172A` / `#111C32`) + Royal Blue (`#2563EB`) + Electric Sky (`#38BDF8`) design system across Desktop (with a new 1-click toolbar **Dark / Light / System** theme switcher matching Android!).
  - Aligned Android's `TopAppBar` brand radar emblem, Royal Blue `#2563EB` primary Scan CTA button, `#111C32` Navy-Slate host cards, and 19 matching device-category icons inside `HostRowCard`, Category Filter chips, and `HostDetailScreen`.

## [1.7.0] - 2026-12-31

### Major Release — Offline CISA KEV Updater, Authorized Infrastructure Quarantine (Zero ARP Spoofing), Live IP-Conflict & Lease History Audit, and BLE Tracker & Covert-Camera Scanner

#### Added
- **1-Click Offline CISA KEV & Vulnerability Pack Updater (`netscan/cve_engine.py`, `CveEngine.kt`, `enterprise_dialog.py`, `web_server.py`, `cli.py`, `mcp_server.py`):**
  - Keeps scanning 100% offline by default while adding an opt-in 1-click updater (`--update-cve-db`, Desktop *Enterprise Monitor → Threat Intel & Quarantine*, Web `POST /api/cve-pack/update`) that downloads and SHA-256-verifies the public-domain CISA Known Exploited Vulnerabilities (KEV) catalog into `~/.config/netscan/cve_pack.json`.
  - Automatically tags matched CVEs with `[CISA KEV]` and escalates known-ransomware KEVs to `CRITICAL` on both Desktop and Android (with built-in offline KEV coverage even on air-gapped networks).
- **Opt-In Authorized Host Quarantine & Release — Zero ARP Spoofing (`netscan/quarantine.py`, `enterprise_dialog.py`):**
  - Pure-stdlib infrastructure quarantine engine supporting **SNMPv2c Switch Port Admin-Down/Up** (`IF-MIB::ifAdminStatus` RFC 1905 `SetRequest`), **UniFi OS / Network Controller** (`block-sta` / `unblock-sta`), **AdGuard Home** (`disallowed_clients`), and **OPNsense Firewall Alias** (`add`/`delete`).
  - Guarded by mandatory exact target IP/MAC confirmation, stores zero credentials on disk, and logs `HOST_QUARANTINED` / `HOST_RELEASED` directly to the Event Timeline.
- **Live IP-Conflict Detector & Per-IP Historical Lease Audit (`netscan/passive_sensor.py`, `storage.py`, `ipam_dialog.py`, `web_server.py`, `cli.py`, `mcp_server.py`, Android `AppPreferences.kt` & `MainViewModel.kt`):**
  - Detects real-time ARP MAC flapping (`IP_CONFLICT` critical alerts) in the Passive Traffic Sensor and 24-hour multi-MAC conflicts across scans.
  - Records persistent per-IP MAC/hostname/vendor history (`ip_history.json`) with an interactive **Per-IP Lease History & Conflict Drawer** in the Visual `/24` IPAM Grid, CLI (`--ip-history`, `--ip-conflicts`), Web Hub (`/api/ip-history`, `/api/ip-conflicts`), and MCP (`get_ip_history`).
- **BLE Tracker & Covert-Camera Add-on Inside Travel Hidden Camera Check (`netscan/spy_check.py`, `spy_check_dialog.py`, Android `SpyCheck.kt`):**
  - Read-only nearby BLE tracker & covert-camera analyzer detecting Apple AirTag/Find My, Samsung SmartTag, Tile, Chipolo, Pebblebee, Eufy SmartTrack, V380, Tuya, and ESP32-CAM BLE beacons with RSSI proximity estimates (`Very Close` / `Same Room` / `Nearby`).

## [1.6.0] - 2026-12-30

### Major Release — Proxmox Hypervisor Auto-Topology & Storage/OOM Alerts, Zero-Cloud Android ↔ Hub Sync, Home Assistant MQTT Auto-Discovery & Editable Diagram Exports (`.drawio` / `.mmd` / `.vsdx`)

#### Added
- **Proxmox VE Hypervisor Auto-Topology Nesting & Storage/RAM Health Alerts (`netscan/hypervisor_sync.py`, `topology_dialog.py`, `enterprise_dialog.py`, `web_server.py`, `prometheus_exporter.py`, `cli.py`):**
  - Opt-in read-only Proxmox VE REST API (`PVEAPIToken`, never stored) and key-based SSH Docker/Podman container discovery.
  - Automatically matches QEMU VMs & LXC containers by MAC/IP/hostname and nests them directly under their parent hypervisor in the Interactive Topology Map (`VM <id>` / `LXC <id>` dashed violet links).
  - Monitors hypervisor storage pools (`WARNING` at `≥ 85%`, `CRITICAL` at `≥ 95%`) and host RAM (`≥ 90%`) with Timeline/Webhook alerts, `GET /api/hypervisor`, and Prometheus `lanscan_hypervisor_storage_used_pct` / `lanscan_hypervisor_ram_used_pct` metrics.
- **Zero-Cloud Android ↔ `--web` Hub Live Companion Sync (`HubSyncClient.kt`, `AppPreferences.kt`, `MainViewModel.kt`, `SettingsScreen.kt`, `web_server.py`):**
  - Connect the Android app directly to your self-hosted LANsCAN `--web` server over LAN, WireGuard, or Tailscale using a Hub URL (or `lanscan://hub?url=...&token=...` pairing URI) + optional Bearer token — zero third-party cloud or subscription.
  - Pulls Desktop/Docker-grade `/api/hosts`, `/api/events`, Proxmox VM nesting, and SNMP switch port mappings directly into Android and triggers remote scans (`POST /api/scan`) from your phone.
- **Home Assistant Pure-Stdlib OASIS MQTT 3.1.1 Auto-Discovery & Expanded Webhooks (`netscan/ha_mqtt.py`, `watchdog.py`, `enterprise_dialog.py`, `web_server.py`, `cli.py`):**
  - Zero-dependency MQTT 3.1.1 publisher exposing every scanned device as a Home Assistant `device_tracker` (`home` / `not_home` + rich JSON attributes) plus 5 Hub summary sensors (`Online Hosts`, `Offline Hosts`, `Security Grade`, `Security Findings`, `Down Services`).
  - Added auto-formatted webhook support for **Telegram Bot API**, **Pushover**, and **Microsoft Teams** alongside Discord, Slack, ntfy.sh, Gotify, and generic JSON.
- **Editable Topology Diagram Exports — Draw.io (`.drawio`), Mermaid (`.mmd`), and Visio (`.vsdx`) (`netscan/diagram_export.py`, `topology_dialog.py`, `web_server.py`, `cli.py`, `mcp_server.py`):**
  - Pure-stdlib exporters preserving custom drag-and-drop node positions, manual parent/Switch/AP/Hypervisor links, Wired vs. Wi-Fi vs. VM styles, and risk highlights across Desktop Topology *Export Diagram*, CLI `--export-diagram`, Web Hub `/api/topology.{drawio,mmd,vsdx}`, and MCP `export_topology_mermaid`.

## [1.5.0] - 2026-12-30

### Major Release — Android Missing-Device Fix, SNMP LLDP/VLAN Auto-Uplinks, Android Editable Topology, 30s Critical Service Monitor, NetBox Sync & Mini-DCIM Printable Rack/QR Labels

#### Fixed
- **Android Missing Sleeping Wi-Fi Devices Regression (`LanScanner.kt`):**
  - Skipped redundant Stage 1 active re-sweep on hosts already found passively in Stage 0 (~40% less Wi-Fi ARP congestion), lowered `/24` Stage 1 concurrency (`64 → 32`) and stealth concurrency (`32 → 24`), added stale negative-ARP cache detection (`elapsed < 80ms` allows 1 fresh retry while real ARP failures still short-circuit with zero ghosts), and added a post-Stage-1 late-ARP harvest.

#### Added
- **Automatic Switch-to-Switch Uplinks & VLAN Tag Discovery (`netscan/snmp_portmap.py`):**
  - Pure-stdlib IEEE 802.1AB `LLDP-MIB` neighbor discovery and `Q-BRIDGE-MIB` static VLAN name & native PVID mapping integrated directly into Switch Port Mapping and Topology `Auto-Link Switches (SNMP)`.
- **Android Editable Interactive Topology Map (`TopologyScreen.kt`, `AppPreferences.kt`):**
  - Long-press any device on Android Topology to assign its upstream Switch / AP / Gateway, toggle Wired (LAN) vs. Wireless (Wi-Fi), and set custom Port / AP labels persisted locally.
- **30-Second Critical Service Uptime Monitor (`netscan/service_monitor.py`, `enterprise_dialog.py`, `web_server.py`, `prometheus_exporter.py`):**
  - Monitors critical `http://`, `https://`, `tcp://host:port`, and `dns://host` endpoints every 30s with rolling uptime %, latency ms, `SERVICE_DOWN` / `SERVICE_RECOVERED` timeline & webhook alerts (respecting Quiet Hours), `GET /api/services`, and Prometheus `lanscan_service_up` / `lanscan_service_latency_ms` metrics.
- **NetBox 1-Click CSV & REST API Sync + Mini-DCIM Printable Rack & QR Asset Labels (`netscan/netbox_dcim.py`, `enterprise_dialog.py`, `storage.py`, `docs/USER_MANUAL.md`):**
  - Per-host physical Location, Rack-U, Serial #, and Warranty tracking, NetBox IPAM CSV export, opt-in NetBox REST API sync, and 1-click printable HTML Hardware Sticker Sheet with pure-SVG asset codes.

## [1.4.1] - 2026-12-30

### Added & Improved
- **Editable Interactive Network Topology Map (Linux, Windows 11, macOS — `topology_dialog.py`, `storage.py`):**
  - Full **drag-and-drop** node positioning with live-updating links saved per network.
  - **Right-click editing** on any device to assign upstream Switch / AP / Gateway, toggle **Wired (LAN)** (solid) vs. **Wireless (Wi-Fi)** (dashed purple), set custom Port / SSID labels, or reset to auto-detected.
  - Added 1-click **Auto-Link Switches (SNMP)** button to poll Bridge FDB tables directly from the topology window, plus double-click to inspect host details.
- **Complete Cross-Platform User Manual & In-App Setup Guides (`docs/USER_MANUAL.md`, `manual_dialog.py`, `main_window.py`, Android `SettingsScreen.kt`):**
  - Written comprehensive 11-chapter offline User Manual covering Linux, Windows 11, macOS, Android, CLI, Docker/Pi Web Agent, and MCP.
  - Added offline **Manual** toolbar button on Desktop and expandable **User Manual & Setup Guides** card in Android Settings.
  - Added collapsible **First-Time Switch SNMP Setup Guides** (UniFi, TP-Link Omada, Netgear, Cisco/Aruba, MikroTik) to both Desktop & Android Switch Front-Panel, plus step-by-step **2D Wi-Fi Floorplan Heatmap Guides** on Desktop & Android.
- **Android Naming, Security Readability & Speed Test UX (`LanScanner.kt`, `HealthScreen.kt`, `HostDetailScreen.kt`, `ToolsScreen.kt`):**
  - Lowered Stage 2 UDP concurrency (`20 → 12`) with a 2nd-chance naming retry (PTR/NetBIOS/mDNS/LLMNR) and added a 2nd-chance wakeup port scan (`620ms` on top 14 ports) for Wi-Fi DTIM power-save devices that returned 0 open ports.
  - Increased font sizes and line spacing across the Android Security Dashboard and `SecurityFindingCard` (`11–12sp → 13–14.5sp`) for comfortable mobile reading.
  - Put **1-Tap Internet (WAN) Speed & Bufferbloat (No Setup Needed)** first in Android Speed Tools and added a clear 2-step PC-server guide + `:5209`/`:5201` server auto-detection for Local LAN Speed Test.

## [1.4.0] - 2026-12-30

### Major Release — Prometheus `/metrics` & Grafana Dashboard, Syslog/SNMP Trap Receiver, NetFlow/sFlow Top-Talkers, Config Backup & Drift Diff, Maintenance Quiet Hours, Scheduled Reports, mDNS Explorer & AD/LDAP Enrichment

#### Added
- **Prometheus `/metrics` Exporter & Grafana Dashboard (`netscan/prometheus_exporter.py`, `packaging/grafana/lanscan_grafana_dashboard.json`):**
  - Zero-config OpenMetrics/Prometheus endpoint on `--web` (`GET /metrics`) and MCP (`get_prometheus_metrics`) exporting host counts, security grade score, finding counts by severity, per-host status/RTT/open-ports/uptime %, ISP status, Syslog/Trap counters, and NetFlow bandwidth totals, plus a ready-to-import Grafana JSON dashboard.
- **Built-In Syslog (RFC 3164/5424) & SNMP Trap (v1/v2c) Receiver (`netscan/trap_syslog.py`):**
  - Pure-stdlib UDP receiver (`--syslog-port`, `--trap-port`, `GET /api/alerts-stream`, Desktop Enterprise Monitor) capturing real-time switch/router/UPS/NAS alerts (`linkDown`, `authenticationFailure`, hardware faults) directly into the Event Timeline & webhooks.
- **Opt-In Router / Switch Config Backup & Drift Diff Tracker (`netscan/config_backup.py`, `host_detail.py`, `main_window.py`):**
  - Pulls running configs via existing SSH keys (`BatchMode=yes`, zero stored passwords) for MikroTik, Cisco IOS, UniFi/EdgeOS, OPNsense/pfSense, and Linux, storing timestamped local snapshots with unified line-by-line drift diffs.
- **NetFlow v5 (`:2055`) & sFlow v5 (`:6343`) Bandwidth Top-Talkers Collector (`netscan/flow_collector.py`):**
  - Pure-stdlib UDP flow decoder ranking Top Bandwidth Talkers and active conversations in `--web` (`--netflow-port`, `--sflow-port`, `GET /api/flows`) and Desktop Enterprise Monitor.
- **Maintenance Windows & Smart Alert Quiet Hours (`watchdog.py`, `storage.py`, `enterprise_dialog.py`, Android `AppPreferences.kt` & `WatchdogJobService.kt`):**
  - Same-day and overnight Quiet Hours (`23:00–06:00`) plus per-host maintenance snooze (`1h` / `4h` / `24h`) to prevent planned reboot webhook spam.
- **Scheduled Automated Executive Audit Reports (`netscan/report_scheduler.py`):**
  - `--report-schedule hourly|daily|weekly` in `--web` auto-saves timestamped Executive HTML & JSON reports locally with optional opt-in SMTP STARTTLS email delivery.
- **Live mDNS / Bonjour Service Explorer & Opt-In Active Directory / LDAPv3 Enrichment (`netscan/ldap_enrich.py`, `enterprise_dialog.py`, Android `ToolsScreen.kt`):**
  - Pure-stdlib RFC 4511 LDAPv3 computer query enriching Windows hosts with AD OS, OU, and Description, plus a searchable mDNS / Bonjour TXT service explorer on both Desktop and Android.

## [1.3.0] - 2026-12-30

### Major Release — Passive Real-Time Traffic Sensor, SNMPv3 AES-128 & OID Explorer, Windows WinRM Inspector, 2D Wi-Fi Floorplan Heatmap, DHCP Pool Monitor, Multi-Site Sync Nodes, WAN Bufferbloat/ISP Outage & Shadow-AI Audit

#### Added
- **Continuous Passive Real-Time Traffic Sensor (`--passive-sniffer`, `netscan/passive_sensor.py`):**
  - Zero-transmit real-time observer watching OS ARP/neighbor caches, multicast mDNS (`224.0.0.251:5353`), and SSDP (`239.255.255.250:1900`) — detects unseen arrivals (`HOST_JOINED`) and real-time IP→MAC swaps (`MAC_CHANGED` critical) within seconds between scheduled scans, logging to the Event Timeline and firing webhooks immediately.
  - Available standalone via `--passive-sniffer`, inside `--web` (`/api/passive`), and in the Desktop GUI (`Tools → Start Real-Time Passive Traffic Sensor`).
- **SNMPv3 `authPriv` (AES-128-CFB, RFC 3826) + Hardware Health & Interactive OID Explorer (`snmp_telemetry.py`, `switch_panel_dialog.py`, Android `SnmpTelemetry.kt` & `ToolsScreen.kt`):**
  - Pure-stdlib FIPS-197 AES-128-CFB on Desktop and `javax.crypto` AES/CFB/NoPadding on Android (zero external dependencies).
  - Queries RFC 2790/3433 switch hardware health sensors (CPU %, Temp °C, Fan RPM, PSU, SFP optical dBm) and provides an interactive SNMP OID subtree walker with sysadmin presets.
- **Opt-In Windows WinRM / PowerShell Inspector & Double-Confirmed Safe Remote Power Actions (`ssh_inspector.py`, `host_detail.py`, `main_window.py`):**
  - Read-only Windows host inspection (OS build, logged-on user, CPU/RAM/Disk, BitLocker status, uptime) via local WinRM or OpenSSH-for-Windows with zero stored passwords.
  - Authorized Remote Reboot / Shutdown for Linux (SSH) and Windows guarded by exact target-IP confirmation.
- **Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Painter (`wifi_heatmap.py`, `heatmap_dialog.py`, Android `WifiHeatmap.kt` & `ToolsScreen.kt`):**
  - Load any PNG/JPG floorplan image or room grid, click/tap rooms while recording live Wi-Fi RSSI dBm (zero location permission on Android), render a smooth IDW Green→Yellow→Red signal & dead-zone heatmap, and export to PNG on Desktop.
- **Live DHCP Pool Utilization Monitor & Multi-Site / Multi-VLAN Sync Nodes (`dhcp_monitor.py`, `ipam_dialog.py`, `web_server.py`, `cli.py`, `mcp_server.py`):**
  - Opt-in read-only DHCP connectors for AdGuard Home, Pi-hole v6, OPNsense, and UniFi showing pool utilization %, exhaustion warnings, and lease hostnames right inside the `/24` IPAM Grid.
  - Multi-Site/VLAN Sync Nodes (`--sync-to http://hub:8765 --site-name "VLAN20"`, `POST /api/nodes/sync`, `GET /api/nodes`, MCP `list_remote_sites`) streaming remote agents into one unified `--web` Hub dashboard.
- **Opt-In WAN Speed & Bufferbloat Grader, ISP Outage Monitor & Expanded Shadow-AI Discovery (`wan_diagnostics.py`, `probes_wave2.py`, `security.py`, `NetTools.kt`, `Wave2Probes.kt`, `LanScanner.kt`):**
  - 100% opt-in WAN download throughput + idle/loaded Bufferbloat grade (`A+`–`F`), plus optional `--isp-monitor` in `--web` logging `ISP_OUTAGE` / `ISP_RESTORED` timeline events.
  - Detects local Shadow-AI inference servers (**Ollama `:11434`, LM Studio `:1234`, ComfyUI `:8188`, Stable Diffusion `:7860`, vLLM/LocalAI `:8000/:8080`, Open WebUI `:3000`**) and flags unauthenticated LAN-exposed AI APIs in the Security Audit.
- **Mail Server Diagnostics — DKIM Selector Lookup & SMTP STARTTLS / TLS 1.3 (`net_tools.py`, `toolbox_dialog.py`, `mcp_server.py`, Android `NetTools.kt` & `ToolsScreen.kt`).**

## [1.2.2] - 2026-12-30

### Changed
- **Android Collapsible Hosts Workspace UI (`Screens.kt`):**
  - Replaced permanently stacked header controls with a slim (~46dp) sticky control bar featuring Scan/Stop, a tappable target & host-count summary, an expandable magnifier (`Search`/`Close`) toggle, and a Filters icon button with live active-filter count badge.
  - Added smooth `AnimatedVisibility` auto-collapse for the Scan Target/Mode drawer, Filters drawer, and empty Search bar on scan completion and as soon as the user scrolls down the host list (`rememberLazyListState()`), dedicating ~80–85% of the phone screen to discovered devices.
  - Condensed the Network Changes diff summary into a compact single-row strip shown only when changes exist.

## [1.2.1] - 2026-12-30

### Fixed
- **Android Naming, Ports & Service Discovery Stability (`LanScanner.kt`, `SnmpPortMapper.kt`, `MainViewModel.kt`):**
  - Replaced unsynchronized `LinkedHashMap` `hostMap` with `ConcurrentHashMap` and added per-host coroutine exception isolation across Stage 0, Stage 2, and Stage 3 so a single host error can never cancel remaining hosts mid-scan.
  - Replaced `10 hosts × 48` (480) concurrent TCP connects with a single global 48-socket budget and raised connect timeout (`220ms → 380ms`) so Android's 64-thread `Dispatchers.IO` pool and Wi-Fi TX queue are never saturated and open ports/services/HTTP/TLS details are captured reliably.
  - Split Stage 0 passive discovery into 2 non-colliding waves so Android's Wi-Fi multicast RX ring buffer stops dropping mDNS/SSDP/UBNT naming replies.
  - Short-circuited `probeReachableStandard` immediately on `EHOSTUNREACH` / `NoRouteToHostException` instead of probing 18 extra TCP ports on empty IPs.
  - Limited `SnmpPortMapper` to switches/routers that actually answered SNMP in Stage 2, eliminating 25+ second tail stalls on SNMP-disabled switches.
- **Android IPAM Grid Touch Ergonomics (`ToolsScreen.kt`):**
  - Defaulted the Visual `/24` IPAM Heatmap to a finger-friendly **Large `8×32` (`44.dp` tall)** layout displaying `.octet` + mini host name, with a 1-tap toggle to Compact `16×16`.

## [1.2.0] - 2026-12-30

### Major Release — Live Switch Front-Panel (SNMPv3 + PoE), Event Timeline & Uptime, Wi-Fi RF Analyzer, 24/7 Web Agent, MCP Server & Local LAN Speed Test (Desktop & Android)

#### Added — Live Telemetry, Timeline & RF Visibility (Desktop & Android)
- **Chronological Network Event Timeline & Per-Host Uptime History:**
  - Automatically logs `HOST_JOINED`, `HOST_OFFLINE`, `MAC_CHANGED`, `PORTS_CHANGED`, `RISK_ESCALATED`, and `HOST_CHANGED` across scans plus cumulative **Per-Host Uptime %** (`netscan/storage.py`, `netscan/ui/timeline_dialog.py`, Android `AppPreferences.kt` & `ToolsScreen.kt`).
- **Visual Managed Switch Front-Panel & SNMPv3 USM Telemetry (`netscan/snmp_telemetry.py`, `switch_panel_dialog.py`, `SnmpTelemetry.kt`):**
  - Pure-stdlib **SNMPv3 (RFC 3414 USM SHA-256 / SHA-1 auth + EngineID discovery)** and SNMPv2c queries for `IF-MIB` port link UP/DOWN, speed (`100M`/`1G`/`2.5G`/`10G`), traffic counters, and `POWER-ETHERNET-MIB` PoE power delivery/Watts — rendered as a live rack-switch faceplate showing connected devices per port.
- **Wi-Fi 2.4 / 5 / 6 GHz Channel Congestion & Evil-Twin SSID Detector (`netscan/wifi_analyzer.py`, `wifi_dialog.py`, Android `ToolsScreen.kt`):**
  - Zero-root OS Wi-Fi neighbor scanning (`nmcli` / `netsh wlan` / `system_profiler`), RF bell-curve channel overlap graph, cleanest 2.4/5 GHz channel recommendations, insecure WEP/Open alerts, and **Evil-Twin AP detection** (same SSID broadcast both encrypted and open).
  - Android live **Wi-Fi Signal Stability Graph** (1s dBm polling + band/channel/link-speed/Wi-Fi standard with zero location permissions).

#### Added — Always-On Homelab Agent, MCP Server & Power-Admin Tools
- **24/7 Self-Hosted Web Dashboard & Docker / Raspberry Pi Agent (`netscan/web_server.py`, `Dockerfile`, `docker-compose.yml`):**
  - `lanscan --web [--host 127.0.0.1] [--port 8765] [--target auto] [--interval 300] [--token SECRET]` runs an always-on dark Web Dashboard (Active Hosts, Security Grade, SVG Topology, Event Timeline, 1-click Scan Now) + JSON REST API (`/api/status`, `/api/hosts`, `/api/events`, `/api/health`, `POST /api/scan`) with optional Bearer/`?token=` auth.
- **Local Model Context Protocol (MCP) Server (`lanscan --mcp`, `netscan/mcp_server.py`):**
  - Pure-stdlib JSON-RPC 2.0 stdio MCP server exposing local LAN inventory, security findings, event timeline, live scans, hidden-camera checks, subnet calculator, and DNS lookups to MCP-compatible AI assistants and CLI agents.
- **Opt-In SSH Deep Host Inspector, IP List Import & Custom Host Actions (`netscan/ssh_inspector.py`):**
  - Uses existing SSH keys (`BatchMode=yes`, zero stored passwords) to inspect OS/Kernel, CPU cores/load, RAM, root disk %, uptime, running Docker containers, and reboot-required status; plus `.txt`/`.csv` target list import and safe `{ip}/{mac}/{hostname}/{ssh_port}` custom action templates.
- **Zero-Cloud Local LAN-to-LAN Throughput Benchmark (`netscan/speedtest.py`, `SpeedTest.kt`):**
  - Built-in TCP stream benchmark server (`lanscan --speedtest-server` or 1-click toggle inside Desktop Toolbox) & Desktop/Android client on port `5209` (plus optional `iperf3` support on Desktop) measuring Upload Mbps, Download Mbps, and RTT locally.

## [1.1.1] - 2026-12-30

### Fixed
- **Android Ghost Hosts & Slow Scan Fix (`LanScanner.kt` Stage 1b):**
  - Android's `libcore.io.IoBridge` wraps ARP-failed `EHOSTUNREACH (No route to host)` inside `java.net.ConnectException` rather than `NoRouteToHostException`. Stage 1b now strictly classifies `ConnectException` messages via `LanScanner.classifyConnectException()` so **only** `ECONNREFUSED` counts as a live host, eliminating false ghost IPs on unused subnet addresses and restoring fast scan times.
  - Lowered Stage 1b concurrency (`96 → 32`), increased timeout (`3.8s → 4.3s`) to prevent Wi-Fi ARP queue congestion, tightened calibration (`ehostUnreachCount >= max(3, quietIps / 3)` and `candidates <= 20`), and added a 2nd-pass low-contention confirmation on stealth candidates so genuine drop-all hosts are still discovered with zero false positives.
- **CI Workflow (`ci.yml`):** Installed `PySide6` with `QT_QPA_PLATFORM=offscreen` in `verify-linux` and `verify-windows` so runtime UI import tests run cleanly on every push.

## [1.1.0] - 2026-12-30

### Major Feature Release — Complete Sysadmin Toolbox, Visual IPAM, Offline CVE Engine, Hidden Camera Check & Executive Reports (Desktop & Android)

#### Added — Sysadmin Toolbox & IPAM Suite (Desktop & Android Parity)
- **SNMP Physical Switch Port Mapper (`MAC → Exact Switch Port`):**
  - Pure-stdlib SNMPv2c `GetNextRequest` walker for IEEE 802.1D `BRIDGE-MIB` (`dot1dTpFdbPort`), VLAN-aware `Q-BRIDGE-MIB` (`dot1qTpFdbPort`), and `IF-MIB` (`ifName`/`ifDescr`) with smart uplink-vs-edge port resolution (`netscan/snmp_portmap.py` & `SnmpPortMapper.kt`).
  - Displays exact `Switch · Port (VLAN)` in Host Detail and draws **physical switch-to-client edges with port labels** in both Desktop and Android Topology Maps.
- **Visual `/24` IPAM Subnet Utilization Heatmap Grid:**
  - Interactive 16×16 `/24` heatmap (`netscan/ui/ipam_dialog.py` & Android `ToolsScreen.kt`) with `/24` block selector, Online/Offline/Risk/Free color coding, utilization KPIs, click/tap-to-inspect, and **"Suggest Next Free Static IP"** with configurable start offset and 1-click copy.
- **Built-in Sysadmin Diagnostic Toolbox (`netscan/net_tools.py`, `toolbox_dialog.py`, `NetTools.kt`, `ToolsScreen.kt`):**
  - **Multi-Record RFC 1035 DNS Inspector** (`A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CNAME`, `PTR`) + automatic **SPF & DMARC health analysis**.
  - **Hop-by-Hop Traceroute** with `LAN / Private`, `CGNAT (100.64/10)`, and `Public Internet` hop tagging (including zero-root TTL-bounded ping traceroute on Android).
  - **Pure TCP:43 IANA-Referral WHOIS** + explicit opt-in **Public IP / rDNS / Double-NAT (CGNAT) Detector** (compares router UPnP WAN IP against public IP).
  - **IPv4 / IPv6 CIDR & VLAN Subnet Calculator** with instant recommended VLAN splits.
  - **10-Sample LAN Latency, RFC 3550 Jitter & Packet-Loss Stability Monitor** with live RTT sparkline chart.
- **One-Click Remote Admin Launchers (`RDP`, `VNC`, `SMB Shares`, `SFTP`):**
  - Cross-platform Linux/Windows/macOS launchers (`netscan/tools.py` & `host_detail.py`) and Android URI launcher chips (`HostDetailScreen.kt`) shown automatically when ports `3389`, `5900`/`5901`, `445`, or `22` are detected.

#### Added — Offline Intelligence, Travel Privacy Shield, Executive Reports & macOS Support
- **100% Offline CVE & Outdated/EOL Service Banner Risk Engine (`netscan/cve_engine.py` & `CveEngine.kt`):**
  - Matches collected banners completely offline against publicly documented CVE/EOL ranges (OpenSSH `CVE-2024-6387` regreSSHion & `< 7.4`, Apache `2.4.49/2.4.50` `CVE-2021-41773`, SMBv1 `CVE-2017-0144`, `vsftpd 2.3.4`, ProFTPD `1.3.5`, Dropbear `< 2020.81`, Exim `< 4.96.2`, RouterOS `CVE-2018-14847`, EOL IIS/Nginx/PHP/Linux banners, deprecated SSL/TLS) — fully integrated with Authorized Finding Suppression.
- **1-Click "Travel / Hotel / Airbnb Hidden Camera & Spy-Device Check" (`netscan/spy_check.py`, `spy_check_dialog.py`, `SpyCheck.kt`):**
  - Clear safety verdict (`ALL CLEAR`, `REVIEW RECOMMENDED`, `CAMERA DETECTED`), optional covert-camera port sweep (`554, 8554, 1935, 5000, 6668, 8899, 10554, 34567, 37777` — printer spooler ports `515, 9100–9107` strictly excluded), camera/IoT-chip OUI scoring, and physical privacy inspection tips.
- **Self-Contained Executive HTML / Print-to-PDF Audit Reports (`netscan/exporters.py` & `ReportExporter.kt`):**
  - Zero-CDN dark & `@media print` PDF-ready HTML report with **A+ to F Security Grade**, embedded vector **SVG Network Topology Diagram**, category breakdown chart, prioritized Security/CVE table, UPnP WAN forwards, TLS expiry table, and full Host Inventory.
- **IPv6 Full Neighbor Discovery (`ff02::1` / `ff02::2`) & Rogue-RA Detector (`netscan/ipv6_discovery.py`):**
  - Cross-platform Linux/macOS/Windows IPv6 neighbor discovery + alerts when a non-gateway MAC advertises as an IPv6 router.
- **Native macOS Support & `.dmg` Release Workflow:**
  - Added macOS (`darwin`) interface/gateway/DNS auto-detection (`ifconfig`, `route`, `scutil --dns`), `osascript` notifications, Terminal/RDP/VNC/SMB launchers, and a `build-macos` (`.app`/`.dmg`) GitHub Actions release job.

## [1.0.1] - 2026-12-30

### Fixed
- **Desktop Startup Hotfix (`ImportError` in `topology_dialog.py`):** Fixed `netscan/ui/topology_dialog.py` importing `DEFAULT_COLORS` (`DEFAULT_COLORS["risk"]`) instead of nonexistent `RISK_COLORS`, restoring clean Desktop startup on Linux and Windows.
- Added automated runtime UI module import verification (`test_ui_modules_import_cleanly`) to prevent future UI import regressions.

## [1.0.0] - 2026-12-30

### Major Release — Complete Sysadmin Network Discovery, Security, Topology & Watchdog Suite (Desktop & Android)

#### Added — Universal Device & Protocol Expansion (Desktop & Android Parity)
- **Enterprise Server BMC / Out-of-Band Management & NAS:**
  - Added read-only **IPMI (`UDP 623`)** RMCP/ASF Presence Ping and **DMTF Redfish (`/redfish/v1`)** probing for Dell iDRAC, HPE iLO, Supermicro IPMI, and Lenovo XCC.
  - Added **Synology Finder (`UDP 9999`)** and **QNAP Qfinder (`UDP 8097`)** broadcast discovery.
- **Smart Home, Consumer IoT, AI & Apple Hardware Decoding:**
  - Added **TP-Link Kasa/Tapo (`UDP 9999` XOR cipher)**, **LIFX (`UDP 56700`)**, **Yeelight (`UDP 1982`)**, **Shelly Gen1/2/3 (`/shelly`)**, **WLED (`/json/info`)**, **Philips Hue (`/api/0/config`)**, and **Ollama AI (`:11434/api/tags` — lists loaded LLMs)**.
  - Added **Apple Hardware Model ID Decoder** (`_device-info._tcp` `model=`) translating raw IDs (`Mac15,6`, `AppleTV14,1`, `AudioAccessory5,1`, etc.) to human-readable Mac / Apple TV / HomePod / iPhone / iPad / Vision Pro models.
- **Industrial OT, Pro AV, Medical & Enterprise Security Probes:**
  - Added **BACnet/IP (`UDP 47808`)**, **KNXnet/IP (`UDP 3671`)**, **Siemens S7 (`TCP 102`)**, **EtherNet/IP CIP (`TCP 44818`)**, **Art-Net DMX (`UDP 6454`)**, **NDI Video (`_ndi._tcp`)**, **Dante / AES67 Audio (`_netaudio-arc._udp` / `_dante-arc._udp`)**, **DICOM Medical Imaging (`TCP 104 / 11112`)**, **RabbitMQ (`5672 / 15672`)**, and **Apache Kafka (`9092`)**.
  - Added critical read-only security probes for **Unauthenticated MongoDB (`TCP 27017`)** and **Cisco Smart Install (`TCP 4786` — CVE-2018-0171)** while strictly keeping raw printer spooler ports (`515`, `9100–9107`) excluded.

#### Added — Flagship Sysadmin Capabilities (Desktop & Android)
- **UPnP IGD Internet Port-Forwarding Auditor:** Queries the router's UPnP `InternetGatewayDevice` (`WANIPConnection` / `WANPPPConnection`) to expose every active **WAN → LAN port forward**, flags exposed hosts (`HIGH` for RDP/SSH/SMB/DB, `MEDIUM` otherwise), and displays a dedicated **UPnP WAN Forwards** view in Health & Security.
- **Interactive Visual Network Topology Map:** Zoomable, pannable, click/tap-to-inspect hierarchical LAN graph (`Internet / WAN → Primary Gateway → Managed Switches/APs & Shadow NAT Routers → Clients`) with risk halos, UPnP WAN-forward links, and PNG export (Desktop).
- **Authorized Finding Whitelist / Suppression:** One-click **"✓ Authorize / Suppress"** and **"Restore"** on any security finding (persisted per host MAC/IP) so intentional lab equipment (sandbox routers, game servers, internal certs) stays clean while unexpected threats stand out immediately.
- **Continuous Watchdog Mode & Push Webhook Alerts:** Desktop tray + **Discord / Slack / ntfy.sh / Gotify / generic JSON webhook** alerts (with built-in Test Alert), plus zero-dependency Android Wi-Fi-only `JobScheduler` periodic Watchdog monitoring (`15m / 30m / 1h / 3h`) with local notifications and webhook pushes.
- **Passive DHCP Option 12 / 55 / 60 Fingerprinting (Desktop Privileged Mode):** Passively sniffs DHCP client Discover/Request options during the Layer-2 capture window to identify OS & device families with zero transmitted packets.

## [0.11.0] - 2026-12-30

### Added (Universal Managed-Switch Discovery Engine Across All Vendors)
- **SNMP IEEE 802.1D Bridge MIB & 30 Enterprise OIDs (Desktop & Android Parity):**
  - Expanded SNMPv2c queries to fetch `sysObjectID` (`.1.2.0`), `sysServices` (`.1.7.0`, proving L2 Managed Switch capability), and **`dot1dBaseNumPorts` (`.17.1.2.0`, reporting exact switch port counts such as `Managed Switch (24 ports · SNMP)`)**, backed by an expanded 30-vendor enterprise OID map (Cisco, HPE/ProCurve, Aruba, Juniper, Dell PowerSwitch, Extreme, Brocade/Ruckus, FortiSwitch, Meraki, Allied Telesis, Ubiquiti/Broadcom, MikroTik, Netgear, TP-Link, ZyXEL, D-Link, Huawei, QNAP).
- **Netgear NSDP (`UDP 63322`) & TP-Link Omada / JetStream (`UDP 29810`) Switch Discovery (Desktop & Android):**
  - Added read-only broadcast discovery and binary/JSON parsers for Netgear NSDP (extracting model, switch name, port count, firmware, and MAC) and TP-Link Omada/JetStream switches.
- **UBNT Discovery v2 (`0x02 0x08 0x00 0x00`) + Multicast (`233.89.188.1:10001`) (Desktop & Android):**
  - Added UBNT v2 discovery probe alongside v1 to discover modern UniFi gateways, switches, and APs.
- **Zero-Root Linux LLDP Neighbor Discovery (Desktop):**
  - Reads LLDP switch neighbor info (chassis MAC, system name, model/firmware `system_desc`, management IP, and switch port ID) via `lldpctl -f json` (`lldpd`) and `nmcli -m multiline device lldp` (NetworkManager) without requiring root privileges.
- **Clear Managed-Switch Naming & Management-Plane Intelligence (Desktop & Android):**
  - Replaces generic `"UniFi Device"` fallbacks with **`UniFi Managed Switch / AP`** (and **`<Vendor> Managed Switch / AP`** across Cisco, Aruba, Juniper, Netgear, TP-Link, ZyXEL, D-Link, HPE, etc.) whenever SSH, Web UI, SNMP, or LLDP management is detected.
  - Surfaces exact management-plane details in host summaries (`Managed Switch / AP (Controller-managed) • Dropbear SSH 2025.89`, `Cisco IOS SSH`, `MikroTik RouterOS SSH`, `HPE / Aruba Switch SSH`, `Web UI + SSH`, `SNMP`, and `LLDP`).

## [0.10.0] - 2026-12-30

### Added (Secondary / Shadow NAT Router Detection, Zero-Root Android Stealth Sweep & Universal Gaming Console Discovery)
- **Secondary / Downstream WAN Router & Shadow-Network Detection (Desktop & Android Parity):**
  - Automatically classifies non-gateway networking/router-vendor hosts (`Ubiquiti`, `MikroTik`, `Fortinet`, `Netgate`, `Cisco`, `GL.iNet`, `SonicWall`, `WatchGuard`, `Palo Alto`, `DrayTek`, `TP-Link`, `ASUS`, `Netgear`, etc.) running a 100% stealth drop-all WAN firewall (`0 open, 0 closed, filtered ≥ 20`, ICMP blocked, no switch/AP management) into **`Routers & Gateways` (`router_gw`)** as **`<Vendor> Router / Firewall (WAN)`** with summary **`Stealth WAN Firewall · Possible Downstream NAT Router`**.
  - Raises a **`MEDIUM` (`Shadow Network / NAT`)** security advisory for any non-gateway router (explaining the potential hidden NAT subnet blind spot behind a single IP, while excluding the primary gateway) and a **`LOW` (`Stealth / Filtered Host`)** advisory for unidentified drop-all hosts.
- **Zero-Root Calibrated Stealth-Firewall Host Discovery on Android (`LanScanner.kt`):**
  - Discovers 100% stealth drop-all hosts on directly connected local subnets (`<= 512` hosts) — including WAN-facing downstream routers (e.g., EdgeRouter/pfSense), sleeping Nintendo Switch consoles, Nest cameras, and strict Windows firewalls — using standard POSIX/Java `Socket.connect()` kernel behavior (`NoRouteToHostException` / `EHOSTUNREACH` on dead ARP at ~3.08s vs `SocketTimeoutException` on live stealth hosts at 3.8s), protected by an automatic self-calibration guard (`ehostUnreachCount > 0` and sane hit cap). Zero root, zero SELinux bypasses, 100% Play-Store compliant.
- **Universal Gaming Console, Handheld, VR & Retro Discovery Engine (Desktop & Android Parity):**
  - **Microsoft Xbox SmartGlass (`UDP 5050`):** Broadcasts & unicasts `0xDD00` discovery requests and parses `0xDD01` binary responses for exact **Console Name**, **Console Family** (`Xbox One / Series S|X`, `Xbox 360`, `Xbox DevKit`), **UUID**, and **Microsoft Corporation** vendor.
  - **Sony PlayStation DDP (`UDP 987` PS4 / `UDP 9302` PS5):** Parses `host-name`, `host-type`, formatted **firmware version** (`fw X.YY`), **Rest Mode (`620`)**, and currently running app/game (`running-app-name`).
  - **Valve Steam Deck / SteamOS / Steam Link (`UDP 27036` + `_steam-link._tcp`)** and **Meta Quest (`_oculusal_sp._tcp`) / Pico VR / Handheld PCs** (`ROG Ally`, `Legion Go`, `MSI Claw`, `Ayaneo`, `GPD Win`, `Bazzite`, `ChimeraOS`, `Retroid`, `Anbernic`) and **Retro / FPGA Consoles** (`RetroPie`, `Batocera`, `Recalbox`, `Lakka`, `MiSTer FPGA`, `Analogue Pocket`).
  - **Nintendo Switch / Console Polish:** Displays **`Nintendo Switch / Console (No inbound LAN ports)`** cleanly and excludes Nintendo consoles from generic stealth-firewall warnings.

## [0.9.0] - 2026-12-30

### Added (Defensive Threat & Rogue-Device Engine + Universal Thread / Matter / Smart Hub Discovery)
- **Defensive Threat, Rogue Device & "Bad Guest" Detection (Desktop & Android Parity, Strictly Read-Only):**
  - **Active Threat Protocol Probes** (added threat ports `1080`, `2323`, `3333`, `4444`, `5555`, `6667`, `6697`, `7547`, `8118`, `9050`, `9051`, `14444`, `50050`, while keeping raw printer spooler ports `515, 9100–9107` strictly excluded):
    - **Android ADB over TCP (`:5555`):** Detects unauthenticated ADB root/shell access (`CRITICAL`) or authenticated ADB over TCP (`MEDIUM`).
    - **Open Unauthenticated SOCKS5 / Tor Proxy (`:1080`, `:9050`)** & **Tor ControlPort (`:9051`)** (`HIGH`).
    - **Cryptominer / Stratum Pool Proxy (`:3333`, `:14444`)** JSON-RPC check (`HIGH`).
    - Added **Android parity** for unauthenticated **etcd (`:2379`, `CRITICAL`)** and **Memcached (`:11211`, `HIGH`)** detection.
  - **Network-Wide & Host Defensive Rules:**
    - **Gateway MAC Impersonation / ARP Spoofing (`CRITICAL`):** Flags any non-gateway host claiming the gateway's MAC address.
    - **Hardware Pentest / Implant Signatures (`HIGH`):** Flags WiFi Pineapple, Hak5 tools (LAN Turtle, Packet Squirrel, Shark Jack), Pwnagotchi, Flipper Zero, Wi-Fi Deauther, Evil Portal, Parrot Security OS, and word-boundary `kali` hosts (without false-positiving on `Kalico` 3D-printer firmware).
    - **Backdoor, Botnet & Router Exposure Ports:** Alternate IoT/Mirai Telnet `:2323` (`HIGH`), ISP TR-069/CWMP `:7547` (`HIGH`), Cobalt Strike Team Server `:50050` (`CRITICAL`), and generic `:4444` shell listeners (`HIGH`, excluding legitimate Selenium/WebDriver/I2P).
    - **MITM Proxy & C2 TLS Certificates:** Flags default C2 framework certificates (Cobalt Strike, Metasploit, Sliver, Covenant → `CRITICAL`) and TLS interception proxies (`mitmproxy`, PortSwigger/Burp, FiddlerRoot, Charles Proxy → `HIGH`).
    - **Rogue / Unconfigured DNS Server (`MEDIUM`):** Flags port `53` hosts that are neither the gateway nor listed in active DHCP DNS servers.
    - **Stealth / Unidentified Guest (`LOW`):** Flags hosts using a randomized/private MAC with no hostname or advertised LAN services.
- **Universal Thread Border Router (`_meshcop._udp`), Matter (`_matter._tcp`), HomeKit (`_hap._tcp`), Smart Hub (`_ihsp`/`_ihsh`), & TLS Subject `O=` Discovery (Desktop & Android):**
  - Parses standard Thread Border Router metadata (`vn`, `mn`, `tv`), Matter bridge/device presence, HomeKit model (`md`), and IKEA Home Smart (`DIRIGERA` firmware & hardware revision) into rich human-readable summaries on both Desktop and Android.
  - Extracts TLS certificate subject `Organization (O)` on Desktop (matching Android) and infers hardware `vendor` from non-CA TLS `O=` or Thread `_meshcop` `vn=` whenever MAC/OUI lookup is unavailable (including Android 11+ and routed subnets).

### Fixed & Improved
- **Desktop Multi-NIC Broadcast & iRobot Unicast Fix:** Updated `discover_roomba()`, `discover_mndp()`, `discover_miio()`, and `_discover_ubnt()` to transmit to both `255.255.255.255` and the active subnet directed broadcast (plus unicast to live hosts for iRobot UDP 5678), and continue receiving across timeout ticks — resolving dropped UDP discovery replies on Windows and multi-NIC Linux hosts.
- **Windows / Minimal-Linux Zeroconf Coverage:** Added `_meshcop._udp`, `_matterc._udp`, `_trel._udp`, `_ihsp._tcp`, `_ihsh._udp`, `_kdeconnect._udp`, `_mqtt._tcp`, `_coap._udp`, `_shelly._tcp`, `_wled._tcp`, `_daikin._tcp`, `_homeconnect._tcp`, and `_weave._tcp` to Desktop `discover_mdns_zeroconf()`.
- **Android Multi-Service & Dual-Stack IPv6 mDNS Fixes:** Added `_ihsh._udp` and `_trel._udp`, namespaced multi-service TXT keys, fixed Stage 2b active resolution to check per-instance TXT presence (so multi-service hubs don't skip `_meshcop`/`_ihsp`/`_hap` TXT records), and stopped dropping dual-stack IPv6 mDNS replies before extracting embedded IPv4 `A` records.
- **Generic HTTP Error Title Filter on Desktop:** Filtered `"Error"`, `"404 Not Found"`, `"403 Forbidden"`, `"Unauthorized"`, etc. from Desktop host summaries so API `404` endpoints no longer overwrite rich device descriptions with `"Error"`.

## [0.8.0] - 2026-12-30

### Added (Web Servers Category, Universal Smart Appliance/Vacuum Discovery & FQDN Consistency)
- **New 19th Built-in Category — `Web Servers & Proxies` (`web_server`) on Desktop & Android:**
  - Automatically classifies dedicated web servers & reverse proxies (**Apache**, **Nginx**, **OpenResty**, **Caddy**, **Microsoft IIS**, **LiteSpeed**, **lighttpd**, **HAProxy**, **Traefik**, **Envoy**, **Apache Tomcat**, **Nginx Proxy Manager**, **WordPress**, **Ghost**, and CA-signed HTTPS `:443` websites) with distinct colors across all 4 palettes and web-server software surfaced in the host summary, while keeping routers, DNS servers, mail servers, hypervisors, printers, cameras, smart-home hubs, and game servers cleanly in their dedicated categories.
- **Universal Robot Vacuum, MiIO & Smart Appliance / HVAC Discovery (Desktop & Android Parity):**
  - Added **iRobot Roomba / Braava UDP `5678` (`irobotmcs`)** broadcast discovery and **`_mqtt._tcp` `irobotmcs` TXT parsing** to **Desktop** (matching Android), with generic SKU family decoding (Roomba 600–900 / i / j / s / Combo / Combo Essential, Braava jet m6) and firmware version display on both platforms.
  - Added **Xiaomi / Roborock / Dreame / Yeelight MiIO (`UDP 54321`)** broadcast discovery to both **Desktop** and **Android**.
  - Expanded universal **Smart Appliance & HVAC** recognition (LG ThinQ, Daikin, Mitsubishi MELCloud, Bosch/Siemens Home Connect, Vaillant, NIBE, Tado, Sensibo, Ecobee, Gree, Midea, Roborock, Dreame, Ecovacs, Neato, Dyson) plus mDNS types `_mqtt._tcp`, `_coap._udp`, `_shelly._tcp`, `_wled._tcp`, `_daikin._tcp`, `_homeconnect._tcp` and Android vendor inference when ARP is restricted.

### Fixed & Improved
- **Consistent FQDN Naming Across Desktop & Android:** When a host's local short name (Cockpit/NetBIOS/mDNS) matches the prefix of its authoritative DNS PTR FQDN (e.g. `agh1` ↔ `agh1.example.org`), both Desktop and Android now consistently display the full PTR FQDN.
- **Android DNS PTR Retry & Cockpit Parity:** Added automatic UDP retry to Android's reverse-DNS PTR probe to prevent Wi-Fi packet loss on quiet IoT devices, and fixed Android's `probeCockpit` to check `/cockpit/login`, `/`, and TLS cert CN fallback cleanly.

## [0.7.0] - 2026-12-30

### Added (Universal Multi-Protocol Game Server Discovery & Authorized Use Notice)
- **Universal Multi-Engine Game Server Discovery Engine (Desktop & Android, zero root):**
  - **Single-Socket Multi-Protocol UDP Sweep:** Dynamically discovers dedicated game servers across **Valve / Steamworks `A2S_INFO`** (hundreds of Steam games + dynamic `open_port` / `open_port + 1` probing for custom ports), **Minecraft Bedrock / RakNet (`UDP 19132–19133`)**, **Quake 3 / id Tech / Call of Duty / Wolfenstein: ET / Xonotic (`UDP 26000 / 27960 / 28960`)**, and **GameSpy1 (`UDP 7778 / 27900`)** — merging **multiple game servers** hosted on the same machine.
  - **Protocol-Verified TCP / HTTP Game Probes & Management Panels:** Added **FiveM / RedM (`/info.json` on `:30120`)**, **Satisfactory 1.0+ HTTPS API (`POST /api/v1` on `:7777`)**, **Assetto Corsa (`/INFO` on `:8081`)**, expanded **Minecraft Java SLP (`:25565–25570`)**, and HTTP signatures for **Pterodactyl**, **Pelican**, **CubeCoders AMP**, **Crafty Controller**, **MCSManager**, **PufferPanel**, **Foundry VTT**, and **Dynmap / BlueMap**.
- **New 18th Built-in Category — `Game Servers` (`game_server`) + Banner & Policy Advisory:**
  - Added dedicated **`Game Servers`** category across all 4 color palettes on Desktop and Android, a vivid **`GAME SERVER`** callout banner in Host Detail, and an automatic **`LOW` Game Server / Policy** advisory finding in Security & Health dashboards to help sysadmins spot unauthorized shadow-IT game hosts.
- **First-Launch Authorized Use & Defensive Ethics Disclaimer (Desktop & Android):**
  - Added a one-time first-launch acknowledgment dialog requiring users to agree to authorized-networks-only, defensive LAN administration before using LANsCAN (with a **Decline & Exit** option).

### Fixed & Improved
- **Google Nest / Home Stereo-Pair Secondary Speakers (`_gmultichannel._tcp`):** Added `_gmultichannel` to Android's Stage 2b active mDNS `SRV`/`TXT` resolution, labeled secondary stereo speakers (`l=0`) clearly as `(Stereo Secondary)`, and inferred `Google, Inc.` vendor from Google/Nest Cast models even without ARP.
- **Cloud-Only Nest Labs Summary:** Added a clear `"Nest Labs (Cloud-only Camera / Protect / Thermostat)"` summary hint on Desktop when a Nest Labs device exposes zero LAN ports.

## [0.6.0] - 2026-12-30

### Added & Improved (Android Deep Scan Engine, Large `/16` Subnets & Swipe UX)
- **Scalable `/16` (`255.255.0.0`, 65,534 Hosts) Large-Subnet Engine (Desktop & Android):**
  - Lifted the 4,096-host limit up to full `/16` (`65,536` addresses) with O(1) range detection and instant `count_target_ips` / `countTargetIps` sizing.
  - Added **Passive-First + Prioritized Chunked Turbo Sweep** for subnets > 1,024 hosts: runs multicast/broadcast discovery first, prioritizes your local `/24` and gateway `/24` blocks so immediate neighbors appear in seconds, and streams live results chunk-by-chunk (fast `nmap -sn` chunks on Desktop; zero-subprocess high-concurrency coroutine chunks on Android).
  - Added a **Large Subnet Helper Banner** on both Desktop and Android with a 1-click **`Local /24 (254 hosts)`** quick-scope switch.
- **Supercharged Android Multi-Protocol Scan Engine:**
  - **2-Stage Active mDNS / DNS-SD Resolver:** Sends `_services._dns-sd._udp.local` meta-queries + 47 service types and actively resolves discovered instances with follow-up `SRV` + `TXT` queries (mirroring `avahi-browse -r`) to capture exact Google Cast models (`Google Home Mini`, `Google Nest Mini`, `Google Nest Audio`, `Google Nest Hub`), AirPrint `ty`, KDE Connect `type`/`name`, Apple `model`, and embedded MACs.
  - **Enhanced Google Cast Probe & Android 11+ Protocol MAC Harvesting:** Merges `:8008` + `:8443` `eureka_info?options=detail` and `:8008/ssdp/device-desc.xml` fallback and harvests real MAC addresses & manufacturers from Cast, Ubiquiti, NetBIOS, MNDP, mDNS, SSDP, Philips Hue, Sonos, Samsung TV, Roku, Denon/Marantz, and iRobot Roomba — plus **BER-parsed SNMP `sysObjectID` enterprise vendor mapping** and **TLS certificate `O=` organization fallback**.
  - **Enhanced Ubiquiti Discovery (`UDP 10001`):** Sends v1 + v2 probes via limited broadcast, subnet directed broadcast, UniFi L2 multicast (`233.89.188.1`), and unicast; parses and merges all TLVs (`0x01`, `0x02`, `0x03`, `0x0b`, `0x0c`, `0x14`, `0x15`, `0x16`).
  - **New Desktop-Parity Android Probes:** Unicast **LLMNR (`UDP 5355`)**, **iRobot Roomba (`UDP 5678`)**, dual-query **SSDP** (`ssdp:all` + `upnp:rootdevice`), explicit **ONVIF** probe, **RDP TLS cert hostname (`:3389`)**, **Elasticsearch (`:9200`)**, **InfluxDB (`:8086`)**, **Memcached (`:11211`)**, **etcd (`:2379`)**, **rsync (`:873`)**, **SIP (`:5060`)**, **Minecraft (`:25565`)**, and HTTP `<meta>` / `X-Powered-By` parsing.
- **Android Swipe Actions & Proper Back Navigation:**
  - Added full **`BackHandler`** navigation stack: swiping back exits Host Detail → Hosts list, secondary tabs → Hosts tab, active filters → clear filters, and requires double-back at the root to prevent accidental app exits.
  - Added **Pull-to-Refresh** on the Hosts list, **Swipe-Right** on host cards for Quick Ping (5×) / Wake-on-LAN, **Swipe-Left** on host cards for Quick Category Picker, and **Swipeable Detail Sub-tabs (`HorizontalPager`)** across Ports / Security / Protocols / Notes.

### Fixed (Classification Accuracy — Desktop & Android)
- **Google Home & Nest Smart Speakers → Smart Home:** Reclassified Google Home, Google Home Mini, Google Nest Mini, Google Nest Audio, Google Nest Hub, Amazon Echo, and Apple HomePod from **Audio & AV** into **Smart Home & Hubs** (keeping Chromecasts in **TV & Streaming** and Hi-Fi AV gear in **Audio & AV**).
- **Dropbear SSH Switches/APs → Switches & Wi-Fi APs:** Fixed Android 11+ misclassifying managed switches (such as UniFi switches running Dropbear SSH on port 22 without ARP MAC visibility) as **Servers/VMs** while keeping OpenSSH Linux VMs/containers in **Servers/VMs**.

## [0.5.1] - 2026-12-30

### Fixed & Improved (Automatic Update Notifications on Android & Desktop)
- **Android Warm-Resume & Startup Update Detection:** Added a `Lifecycle.Event.ON_RESUME` observer in `LanScanApp` so opening or returning to LANsCAN from Recents/Launcher automatically checks GitHub Releases (when stale or if an earlier check failed), plus an 800ms startup settle delay, automatic 4s retry on transient failures, and 8s HTTP timeouts.
- **Global Android Update Banner & Top-Bar Indicator:** Moved the Update Available banner & dialog to the top level of `LanScanApp` (visible across Hosts, Health, and Settings tabs) and added a `SystemUpdate` top-bar icon whenever an update is available.
- **Desktop Startup Retry & Periodic Re-Check:** Added an automatic 15s retry if startup update checks fail transiently (e.g., before Wi-Fi reconnects), a 4-hour periodic background check for long-running Watch Mode sessions, and an 8s timeout.

## [0.5.0] - 2026-12-30

### Added (Sysadmin Power Pack)
- **Headless CLI & Automation Mode (`netscan/cli.py`):** Run LANsCAN without launching Qt/GUI over SSH, cron, systemd timers, or monitoring pipelines:
  - `--scan <CIDR|range|auto>`, `--mode`, `--privileged`, `--format {table,json,csv,md}`, `--out <path>`, `--quiet`
  - `--diff` (compare against remembered per-network baseline) & `--accept-baseline`
  - `--fail-on-changes` (exit code `2` on `NEW`, `CHANGED`, or `OFFLINE` hosts) and `--fail-on-risk <level>` (exit code `3` on risk threshold violations)
  - `--wol <MAC> [--broadcast <IP>]`, `--list-profiles`, and `--list-networks`
- **Scheduled Watch Mode & Desktop Intruder Alerts (Desktop):** Auto-rescan every `2 / 5 / 15 / 30 min` from the top command bar with native tray / OS notifications (`QSystemTrayIcon` + Linux `notify-send` fallback) whenever new devices, changed ports/IPs/MACs, or offline hosts are detected.
- **Saved Subnet / VLAN Profiles (Desktop):** Save named VLAN/subnet profiles (range, gateway, preferred scan mode) via the new `Profiles ▾` menu and switch between them in 1 click.
- **Desktop Wake-on-LAN & Live Inline 5× Ping Diagnostics:** Added 1-click **Wake-on-LAN** (UDP magic packet) and inline **5× Ping Diagnostics** (min/avg/max RTT + packet loss banner) directly in the Host Inspector and right-click menu.

### Improved & Fixed (Engineering Foundation)
- **Automated Test Suites & CI Integration:** Added 25 Desktop Python `unittest` tests (`tests/`) and 10 Android JUnit tests (`android/app/src/test/`) covering all 17 categories, real-world LAN fixtures, raw printer port safety guardrails, context-aware risk scoring, per-network diffing, Wake-on-LAN, VLAN profiles, and CLI exit codes — all wired into GitHub Actions CI.
- **Codebase Modularization:** Extracted `netscan/classifier.py` and `HostClassifier.kt` out of the scan engines, and split Android's monolithic `Screens.kt` into focused Compose files (`Screens.kt`, `HostDetailScreen.kt`, `HealthScreen.kt`, `SettingsScreen.kt`, `CategoryDialogs.kt`).
- **Cast Smart-Display Classification Fix:** Included `cast_model` / `castModel` in the classification text blob on both Desktop and Android so Google Nest Hub & Lenovo Smart Clock devices discovered via Cast always classify cleanly as **Smart Home & Hubs**.

## [0.4.3] - 2026-12-30

### Improved (Android Identification Parity with Desktop)
- **Full 38,930-Entry Offline IEEE OUI Database on Android:** Bundled the complete IEEE OUI registry (`assets/oui.txt`, ~397 KB compressed in APK) plus 6-source MAC harvesting (Ubiquiti, NetBIOS, MikroTik MNDP TLV `0x01`, mDNS TXT/names like `[b8:27:eb:...]` & `ethmac=`, `/proc/net/arp`, and `ip neigh show`) for reliable offline vendor identification even on Android 11–16.
- **Full Multicast mDNS/Bonjour + TXT Parsing + Unicast mDNS Reverse-PTR:** Android now joins `224.0.0.251:5353` on the active Wi-Fi interface, queries 31 service types (including `_kdeconnect._udp`, `_ihsp._tcp` IKEA Dirigera, `_googlezone._tcp`, `_ipps._tcp`, `_octoprint._tcp`, `_moonraker._tcp`), parses TXT key/value metadata (`fn`/`md` for Cast/Nest Hub, `type`/`name` for KDE Connect, `DIRIGERA`, AirPrint `ty`), and falls back to direct unicast mDNS PTR per host.
- **Passive-Discovered Host Merging & Smarter Wake Probes:** Hosts answering mDNS, SSDP, WS-Discovery, UBNT, or MNDP that blocked/missed Phase 1 ping are now automatically merged into the scan instead of discarded; Phase 1 sends 2 quick pings and probes 19 TCP wake ports.
- **Modern Google Cast & Full Desktop Port/Signature Parity:** Added HTTPS `:8443/setup/eureka_info` Cast probing, expanded Android's curated port list to **~185 ports** (matching Desktop), expanded web app signatures to **85+**, and added TeamSpeak, RTSP, and MySQL/MariaDB banner probes.

## [0.4.2] - 2026-12-30

### Improved & Fixed
- **Dedicated `DNS Servers` Category (`dns_server`, now 17 built-in categories):** Separated dedicated DNS servers (AdGuard Home, Pi-hole, Technitium, Unbound, CoreDNS) from **Routers & Gateways**, and improved AdGuard Home detection via `/login.html` redirect + port `53` / `agh` naming.
- **KDE Connect mDNS Identification & Word-Boundary Matching:** Fixed substring bug where `"deco"` (TP-Link Deco) matched inside `_kdeconnect._udp`, misclassifying Linux/KDE PCs and laptops as Switches/APs. LANsCAN now parses `_kdeconnect._udp` TXT records (`desktop`/`laptop` → **PCs & Laptops**, `phone`/`tablet` → **Phones & Tablets**) and uses word-boundary matching for ambiguous keywords.
- **LG ThinQ HVAC / Appliances & Smart Displays:** Reclassified `LG Innotek` / `LGE_AC` air conditioners & heat pumps (varmepumper) and Google Nest Hub / Lenovo Smart Clock displays from **TVs & Streaming** into **Smart Home & Hubs**.
- **Multi-App Dashboard Classification Fix:** Prevented multi-app dashboard link hints (e.g., links to Pi-hole/UniFi/QNAP) from leaking into `Routers & Gateways` classification.

## [0.4.1] - 2026-12-30

### Added
- **Built-in Update Checker (Desktop & Android FOSS):**
  - **Desktop (Linux & Windows):** Silently checks GitHub Releases on startup (configurable) and on demand via the new **Updates** toolbar button, auto-selecting the right package for your OS/distro (`.exe`, `.pkg.tar.zst`, `.deb`, `.rpm`) with a dismissible **Update Available Banner**, release-notes dialog, direct download link, and **Skip This Version** support.
  - **Android (`foss` flavor):** Automatically checks GitHub Releases on startup (toggleable in **Settings → App Updates**) and on demand with a dismissible update banner, release notes, and direct APK download link; disabled cleanly in the `play` flavor (`ALLOW_SELF_UPDATE = false`) to stay compliant with Google Play policy.

## [0.4.0] - 2026-12-30

### Added
- **16 Granular Built-in Device Categories (Android & Desktop):** Replaced the 7 broad categories with 16 specialized types — *Routers & Gateways*, *Switches & Wi-Fi APs*, *Servers, VMs & Containers*, *NAS & Storage*, *PCs & Laptops*, *Phones & Tablets*, *TVs & Streaming*, *Audio & AV Receivers*, *Gaming Consoles*, *Cameras & Security*, *Smart Home & Hubs*, *Printers & Scanners*, *3D Printers & CNC*, *VoIP & Intercoms*, *UPS, Solar & Sensors*, and *Uncategorized* — with automatic migration of older snapshots and all 4 color palettes updated.
- **User Custom Categories & 1-Tap Category Overrides (Android & Desktop):** Create unlimited custom device categories with custom colors, override any device's category directly from its Category pill, right-click menu (Desktop), or Notes tab (persisted by MAC/IP across scans), and filter via a smart compact category chip bar with `+N More / Hide Empty`.
- **Per-Network Memory & Intruder / Change Monitoring (Android & Desktop):** LANsCAN now independently remembers each scanned subnet (`range + gateway`) and automatically highlights **`NEW`** (potential intruder), **`CHANGED`** (MAC swap, IP change, hostname change, `+ports`/`-ports`, or risk escalation), and **`OFFLINE`** hosts using crisp corner-patch triangles, colored frames, glowing status dots, and a live **Network Changes Banner** with one-click *Changes Only* filtering and *Accept Baseline*.
- **Pure-Kotlin mDNS/Bonjour Discovery & Offline OUI Vendor Database on Android:** Android now actively discovers 19 mDNS service types (`224.0.0.251:5353`) for Apple, Smart Home, Audio, TV, Printer, and Server gear, resolves MAC vendors offline via a built-in OUI database (plus Randomized/Private MAC detection), and probes Denon/Marantz AVR (`/goform/Deviceinfo.xml`), AirPlay (`:7000`), Roku (`:8060`), and NUT UPS (`:3493`) directly on both platforms.
- **Live Wi-Fi Link Inspector & Built-in Ping Diagnostics on Android:** Added a WiFiman-style Wi-Fi link card (Wi-Fi 4/5/6/6E/7 generation, RSSI dBm + signal rating, link speed Mbps, 2.4/5/6 GHz band & channel, gateway, DNS — with zero location permissions) and per-host 5-packet live Ping diagnostics (`min/avg/max RTT` & packet loss).

## [0.3.2] - 2026-12-29

### Improved
- **Plain-English Security Risk Explanations (Android & Desktop):** Every security finding now explains **What is going on**, **Why it matters**, and **What to do**, backed by a clear **Risk Level Guide** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`) in both the Host Detail Security tab and the Health & Security Dashboard, as well as Markdown report exports.
- **Device-Aware & Context-Aware Risk Scoring:**
  - Added AV receiver & media-appliance recognition (Denon, Marantz, HEOS, D&M Holdings, Yamaha, Onkyo, Pioneer, Integra, Anthem, Arcam) with improved SSDP `<manufacturer>` parsing and automatic `Smart Home & Media` classification.
  - **Port 23 (Telnet) on AV Receivers** is now flagged as **`LOW`** (`AV Receiver control port open (Telnet :23)`) explaining that Denon/Marantz and similar receivers intentionally use port 23 for local LAN remote control rather than an admin login shell. Generic/unknown hosts with Telnet remain **`HIGH`**.
  - **Expired self-signed TLS certificates** on Smart Home/IoT/AV appliances are now **`LOW`** (self-signed server certs **`MEDIUM`**, expired CA-signed certs **`HIGH`**); deprecated TLS (1.0/1.1/SSLv3) on consumer IoT/AV appliances is **`MEDIUM`** instead of **`HIGH`**.
- **Security UX Polish:** Clicking/tapping a host's Risk badge (or the new Android risk summary callout) jumps straight to that host's Security tab with full explanations; clicking a finding in the Health Dashboard shows inline guidance and opens directly to the host's Security tab.

## [0.3.1] - 2026-12-29

### Added
- **Release-Signed Android Builds (`v0.3.1`, `versionCode 301`):** Official `LANsCAN-0.3.1-android.apk` (FOSS) and `LANsCAN-0.3.1-android-play.aab` (Google Play) are now cryptographically signed with the permanent `MrLundaa (LundaaDK)` release upload keystore via GitHub Actions Secrets.
- **Google Play Store & SignPath Foundation Readiness:** Added `CODE_SIGNING_POLICY.md`, SignPath Foundation Windows EV signing hook in `.github/workflows/release.yml`, Play Store graphics (`icon-512.png`, `feature-graphic-1024x500.png`), copy-paste `store-listing.md`, `scripts/setup_android_signing.sh`, and `docs/GOOGLE_PLAY_GUIDE.md`.

## [0.3.0] - 2026-12-29

### Added
- **Native Android App for Phones & Tablets (Jetpack Compose + Material 3):**
  - Built in `android/` (`io.github.mrlundaa.lanscan`, Android 8.0+ / API 26–35) with full **Material 3** design, **Light / Dark / System** theme switching, and unmistakable desktop visual parity (matching radar app icon, 4 desktop color palettes `Vibrant / Pastel / Nord / High Contrast`, color-coded left accent bars, category pills, subtle row tinting, and adaptive **Tablet Split-View** + `NavigationRail` on screens `>= 840dp`).
  - Pure-Kotlin Coroutines multi-layer discovery engine: Android `ConnectivityManager`/`LinkProperties` auto-detection, multicast SSDP, WS-Discovery/ONVIF (`UDP 3702`), Ubiquiti (`UDP 10001`), MikroTik MNDP (`UDP 5678`), raw UDP-53 multi-resolver PTR, NetBIOS (`UDP 137` + MAC extraction), SNMP v2c, safe IPP (`:631`, excluding raw spooler ports `515`/`9100–9107`), X.509 TLS expiry/CN/SAN inspection, HTTP/HTTPS titles/redirects/signatures, Smart Home & Game server probes (Cast, Hue, Sonos, Samsung TV, Cockpit, Klipper, Valve `A2S_INFO`), unauthenticated service checks (Redis, Docker, VNC, MQTT, Elasticsearch), Wake-on-LAN, and single-host `1–65535` Deep Scan.
  - Full **Health & Security Dashboard** (Security Findings, TLS Expiry Tracker, Missing-PTR DNS Fix Generator, Markdown report export) and persistent host notes/labels.
  - **Two Distribution Flavors (`foss` & `play`):** `LANsCAN-0.3.0-android.apk` (GitHub / F-Droid, includes optional GitHub Sponsors support section) and `LANsCAN-0.3.0-android-play.aab` (Google Play Payments Policy compliant).
  - Added [`PRIVACY.md`](PRIVACY.md) (zero-data-collection privacy policy for Google Play) and automated Android CI & Release workflows.

## [0.2.1] - 2026-12-29

### Changed
- Added optional GitHub Sponsors support section (♥ Support button, Support dialog, About link, .github/FUNDING.yml, and README badge).

## [0.2.0] - 2026-12-29

### Added
- **Full Windows 10 / 11 Support & Standalone `.exe` Installer (`LANsCAN-Setup-0.2.0-x64.exe`):**
  - Cross-platform interface, subnet, gateway, and DNS auto-detection via PowerShell (`Get-NetIPConfiguration`), Windows `ping` (RTT/TTL), `arp -a`, and `netsh interface ipv6 show neighbors` (with `CREATE_NO_WINDOW`).
  - Pure-Python cross-platform fallbacks for **NetBIOS** (UDP 137 `NBSTAT`), **mDNS** (`zeroconf`), **multi-resolver reverse DNS** (`dnspython`), **X.509 TLS certificate auditing** (`cryptography`), and TCP port/firewall posture scanning.
  - Windows Terminal (`wt.exe`) / `cmd.exe` quick actions for SSH & Ping, `%APPDATA%\LANsCAN` config storage, and automatic `nmap.exe` detection when installed.
  - Automated **PyInstaller + Inno Setup 6** Windows 11 installer pipeline (`packaging/windows/`) integrated into GitHub Actions CI & Releases.

## [0.1.0] - 2026-12-29

### Added
- **Wave 1 — Universal Protocol & Service Fingerprinting:**
  - Broadcast/multicast **WS-Discovery / ONVIF** (`UDP 3702`) for IP cameras, NVRs, Windows hosts, and printers, plus **MikroTik MNDP** (`UDP 5678`).
  - Direct Smart Home / AV / Appliance probes: **Sonos** (`:1400`), **Samsung Tizen TV** (`:8001`), **Roku** (`:8060`), **Philips Hue Bridge** (`/api/config`), **NUT UPS** (`:3493`), **ESPHome** (`:6053`), **Moonraker/Klipper** (`:7125`).
  - Database, cache & infrastructure fingerprinting: **MySQL/MariaDB** handshake version, **PostgreSQL**, **Elasticsearch** cluster/unauth alert, **InfluxDB**, **Memcached** unauth alert, **etcd** unauth alert, **rsync** anonymous module listing, **RTSP** cameras, **SIP** VoIP PBX/phones, **RDP/LDAPS/Kubernetes** TLS cert inspection, **DNS `version.bind`**, and **NTP** stratum probing.
  - Live game & voice server queries: **Valve `A2S_INFO`** (exact game, server name, map & players with challenge-response support), **Minecraft Java** Server List Ping, and **TeamSpeak 3**.
  - Customizable discovery color badges for `WSD/ONVIF`, `MNDP`, `DB`, `Game`, and `LLDP`.
- **Wave 2 — Full Port Coverage & Layer-2 Security:**
  - Upgraded **Deep Scan** to cover all **1–65535** TCP ports (while preserving raw printer spooler exclusions `515, 9100–9107`).
  - **Rogue / Multiple DHCP Server Detector** (read-only `DHCPDISCOVER` inside single-auth `pkexec` Aggressive Mode, raising a `CRITICAL` security alert if >1 DHCP server responds).
  - **Passive Layer-2 LLDP / CDP Switch Listener** (sniffs switch system name, model, port ID, management IP, and VLAN directly from the wire in Aggressive Mode).

## [0.0.4] - 2026-12-29

### Changed
- Added full mail server detection: scanned SMTP/SMTPS/Submission/IMAP/IMAPS/POP3/POP3S/ManageSieve ports (25, 110, 143, 465, 587, 993, 995, 4190), TLS banner - Version bump to 0.0.4. cert grabbing, automatic FQDN hostname extraction from SMTP 220 banners, mail software fingerprinting (Stalwart, Postfix, Dovecot, Exim, Exchange, etc.), and a customizable Mail discovery badge.

## [0.0.3] - 2026-12-29

### Changed
- Added full developer attribution (MrLundaa / LundaaDK) in About dialog, CLI --version, status bar, and all Linux packages.
- Redesigned main overview table for zero horizontal scrollbars: compact typography, streamlined 7-column layout (moving MAC, full Vendor, and Discovery badges cleanly to the Details panel), and pixel-exact fixed/stretch column sizing.

## [0.0.2] - 2026-12-29

### Changed
- Improved table column sizing: fixed exact widths for IP, MAC, RTT, Risk (2nd-to-last), and Status (last), with expand-to-fit sizing for Name, Category, Vendor, Discoveries, and Ports & Services.

## [0.0.1] - 2026-12-29

### Added
- Multi-layer LAN discovery engine (ICMP RTT/TTL, TCP connect, UDP ARP-nudge, kernel ARP, IPv6 neighbors).
- Multi-protocol naming & fingerprinting: multi-resolver reverse DNS (with mismatch detection), mDNS/Avahi UTF-8 decoding, Google Cast, Ubiquiti Discovery (UDP 10001), pure-Python SNMP v2c, safe IPP printer queries (`:631`), NetBIOS, SSDP/UPnP, Cockpit (`:9090`), Klipper/Moonraker, SMB/NFS share detection, HTTP titles/Basic Auth realms/favicon hashing, and full TLS certificate expiry & cipher inspection.
- Privileged Aggressive Mode via single `pkexec` prompt (`arp-scan`, TCP SYN, OS fingerprinting, top UDP ports).
- Security Audit & Risk Scoring (`Clean` → `Critical`), firewall posture mapping (`open`/`filtered`/`closed`), unauthenticated service exposure checks (Redis, Docker API, VNC, MQTT, anonymous FTP), and Nmap NSE auditing.
- Native Qt6 (PySide6) GUI with customizable color coding, filter chips, right-hand Host Inspector, Quick Actions, persistent MAC-keyed notes, scan history & baseline diffing, and Markdown/CSV/JSON export.
- Health & Security Dashboard tab with Security Findings, TLS Expiry Tracker, Firewall & OS Posture, Duplicate MAC detection, and generic Missing-PTR DNS Fix Generator.
- Multi-distro Linux packaging (Python wheel/pyproject, Arch `PKGBUILD`, Debian/Ubuntu `.deb`, Fedora/RHEL/openSUSE `.rpm` spec, Flatpak manifest, AppImage builder, and universal `install.sh`).
- GPL-3.0-or-later license, `THIRD_PARTY_LICENSES.md`, and `SECURITY.md`.
