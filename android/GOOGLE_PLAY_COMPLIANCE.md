# Google Play Compliance Guardrails (Android Studio & CI Checklist)

> **IMPORTANT — KEEP THIS READINESS IN ALL FUTURE ANDROID DEVELOPMENT!**  
> Whether you develop in **Android Studio**, IntelliJ, or CLI/AI agents, **every change to `android/` must preserve full Google Play Store readiness** before and after launch. These rules are also automatically enforced on every commit in `.github/workflows/ci.yml` and `LanScanUnitTests.kt`.

---

## Non-Negotiable Rules (Never Regress)

1. **Target & Compile SDK (`android/app/build.gradle.kts`):**
   - Keep `compileSdk >= 36` and `targetSdk >= 36` (Android 16 — mandatory Google Play requirement from Aug 31, 2026 onward; update annually as Google raises the target API level).
   - Keep `enableEdgeToEdge()` in `MainActivity.kt` and do **not** lock screen orientation or disable resizability for large screens/tablets.

2. **`play` Product Flavor vs. `foss` Flavor (`android/app/build.gradle.kts`):**
   - `play` flavor **MUST** keep:
     - `ALLOW_EXTERNAL_DONATION = false` (no external GitHub Sponsors / donation buttons or links in Play builds — required by Google Play Payments Policy).
     - `ALLOW_SELF_UPDATE = false` (no in-app APK updater or GitHub `.apk` download links — Google Play handles all updates).
   - Keep `isMinifyEnabled = true` and `isShrinkResources = true` on `release` so R8 strips FOSS-only URLs from Play DEX bytecode.
   - Always upload **`LANsCAN-<ver>-android-play.aab`** (never the `foss` APK) to Google Play Console.

3. **No Trust-All TLS / Unsafe HostnameVerifier (`LanTlsHelper.kt`):**
   - **NEVER** add an empty `X509TrustManager.checkServerTrusted()` or unconditional `setHostnameVerifier { _, _ -> true }` anywhere in `android/` — Google Play's App Security Improvement (ASI) scanner automatically rejects builds containing them.
   - Always route local LAN HTTPS/TLS inspection through `LanTlsHelper.createLanProbeSslContext(ip)` and `LanTlsHelper.createLanHostnameVerifier(ip)`, which strictly limit self-signed certificate inspection to numeric IP literals in private/local ranges (`LanTlsHelper.isPrivateLanIp`: RFC 1918 `10/8`, `172.16/12`, `192.168/16`; link-local `169.254/16`; loopback `127/8`; RFC 6598 CGNAT/Tailscale `100.64/10`; IPv6 link-local `fe80::/10`, ULA `fc00::/7`, deprecated site-local `fec0::/10`, loopback `::1`) and delegate all other hosts, including every hostname, to Android's system default trust manager & verifier. Keep this list identical to the reviewer note in `packaging/android/play-store/store-listing.md`.

4. **Permissions & Runtime Prompts (`AndroidManifest.xml`, `SettingsScreen.kt`):**
   - Do **not** add Location (`ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION`), Camera, Microphone, Contacts, Storage, Bluetooth (`BLUETOOTH_SCAN`), `QUERY_ALL_PACKAGES`, or `FOREGROUND_SERVICE` permissions unless strictly justified and documented in `PRIVACY.md` + Play Console declarations.
   - Keep the Android 13+ runtime `POST_NOTIFICATIONS` request in `SettingsScreen.kt` when enabling Wi-Fi Watchdog.

5. **16 KB Memory Page Size Compliance (Feb 1, 2027 Rule):**
   - Stay 100% pure Kotlin / Jetpack Compose. If any native `.so` library is ever introduced via a dependency, verify every `arm64-v8a` and `x86_64` ELF `LOAD` segment has `0x4000` (16 KB) alignment via `readelf -lW`.

6. **Privacy, Data Safety & Backup Rules (`PRIVACY.md`, `res/xml/*.xml`, `SettingsScreen.kt`):**
   - Keep `android:fullBackupContent="@xml/backup_rules"` and `android:dataExtractionRules="@xml/data_extraction_rules"` excluding `lanscan_prefs.xml` so Hub tokens & webhook URLs never leak into cloud Auto Backup.
   - Keep the direct **Privacy Policy** button inside Settings → About.
   - Whenever you add **any** new permission or optional internet endpoint, immediately update `PRIVACY.md` and `packaging/android/play-store/store-listing.md` so the app, Privacy Policy, and Play Console Data Safety form always match 100%.
   - Keep the first-launch **Authorized Use Notice** modal and strictly defensive/sysadmin wording (never use "hacking" or offensive framing — Google Play Device & Network Abuse policy).

7. **Icons & Assets:**
   - Keep `<monochrome android:drawable="@drawable/ic_launcher_monochrome" />` in `res/mipmap-anydpi/ic_launcher.xml` and `ic_stat_radar.xml` for Watchdog notifications.

8. **Printer Safety Invariant:**
   - Raw printer spooler ports (`515`, `9100–9107`) must **NEVER** be actively probed.

9. **Debug-Only Demo Network & Store Screenshots (`android/app/src/debug/`, `src/release/`, `packaging/android/play-store/`):**
   - The fictional demo network (`DemoNetwork.kt`, `DemoHooks.kt`) lives **only** in `android/app/src/debug/`. `android/app/src/release/.../demo/DemoHooks.kt` must stay a no-op stub (`handleLaunchIntent` does nothing, `dataSource` is `null`), and `src/main/` may only reference the data-free `ScanDataSource` interface. Release APKs/AABs must never contain demo classes, demo data, or the `lanscan_demo` launch extra.
   - In demo mode, every action that would send packets to a demo address (ping, Deep Scan, Wake-on-LAN, Spy-Cam deep probe, manual update check) must stay blocked. Net Tools, the Wi-Fi heatmap reading, Switch Panel SNMP, and Hub sync still use the real network, so never capture those screens for the store.
   - Store screenshots are produced only by `packaging/android/play-store/capture_screenshots.py` on an **emulator** (it clears the debug app's data), never from a real device or real network, and are regenerated for every version change before tagging (`scripts/check_version_consistency.py --tag` enforces the version in `screenshots/README.md`).

---

## Quick Verification Command (Run in Android Studio Terminal Before Any Release)

```bash
cd android
./gradlew testFossDebugUnitTest testPlayDebugUnitTest :app:lintPlayRelease :app:lintFossRelease
```

CI (`verify-android` in `.github/workflows/ci.yml`) currently runs the unit tests and `:app:lintPlayRelease` only, so run `:app:lintFossRelease` locally until CI covers it.

Verify:
- All FOSS & Play unit tests pass (`googlePlayComplianceGuardrails_mustNeverRegress` included).
- `app/build/reports/lint-results-playRelease.html` (and `lint-results-fossRelease.html`) has **0** `TrustAllX509TrustManager`, **0** `BadHostnameVerifier`, **0** `MonochromeLauncherIcon`, and **0** `ObsoleteSdkInt` warnings.
- After configuring the release signing secrets listed in [CODE_SIGNING_POLICY.md](../CODE_SIGNING_POLICY.md), run `./gradlew :app:bundlePlayRelease` and verify `app/build/outputs/bundle/playRelease/app-play-release.aab`. Release bundles intentionally fail rather than use the debug key when signing secrets are absent.

## Android Watchdog Scheduling

The Android Watchdog uses `JobScheduler`, so its interval is a best-effort minimum and can be delayed by Android power management or unavailable Wi-Fi. Do not describe it as an exact-time or guaranteed 24/7 scheduler.
