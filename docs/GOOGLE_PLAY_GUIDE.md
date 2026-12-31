# Publishing & Updating LANsCAN on Google Play (and SignPath Windows Signing)

> **Developer Guardrail:** Before making any Android changes (including in Android Studio), see [`android/GOOGLE_PLAY_COMPLIANCE.md`](../android/GOOGLE_PLAY_COMPLIANCE.md) for the mandatory Google Play compliance checklist enforced automatically in CI.

This guide walks you through **every step** from initial setup to publishing **LANsCAN** (`io.github.mrlundaa.lanscan`) on the Google Play Store, pushing future updates, and activating free Windows EV signing via **SignPath Foundation**.

---

## Part 1 — One-Time Android Release Keystore Setup (Free)

Google Play **rejects** debug-signed bundles. Before uploading to Play Console, generate your permanent **Upload Keystore** once and give it to GitHub Actions via encrypted Secrets.

1. Run our interactive helper script from the repository root:
   ```bash
   chmod +x scripts/setup_android_signing.sh
   ./scripts/setup_android_signing.sh
   ```
2. The script will:
   - Create `~/.config/lanscan-signing/lanscan-upload.jks` (**outside** the git repo so it can never be leaked).
   - Print its SHA-256 fingerprint.
   - Offer to automatically upload the 4 required GitHub Actions secrets via `gh secret set`:
     - `ANDROID_KEYSTORE_BASE64`
     - `ANDROID_KEYSTORE_PASSWORD`
     - `ANDROID_KEY_ALIAS`
     - `ANDROID_KEY_PASSWORD`
3. **Back up `~/.config/lanscan-signing/lanscan-upload.jks` and its password** into your password manager or encrypted backup drive immediately.
4. Cut your first signed release (e.g. `v0.3.1` — see Part 4 below) so GitHub Actions builds a properly signed **`LANsCAN-0.3.1-android-play.aab`**!

> **Play App Signing protection:** When you upload your first `.aab`, Google Play automatically enrolls LANsCAN in **Play App Signing**. Google holds the final Play Store distribution key securely in their vault, while your `.jks` acts as your *Upload Key* (meaning even if you ever lose it, Google Support can reset your upload key without forcing users to reinstall).

---

## Part 2 — First-Time Google Play Console Setup

1. **Create a Play Console Developer Account**
   - Go to **[play.google.com/console](https://play.google.com/console)** and sign up ($25 one-time registration fee + government ID / address verification).
2. **Create the App**
   - Click **Create app** → Name: `LANsCAN - Network Scanner` → Default language: `English (United States)` → **App** → **Free**.
   - Accept the Developer Program Policies and US export laws.
3. **Complete "Set up your app" (App Content Checklist)**
   - Open every item in the Dashboard checklist using the pre-written answers in [`packaging/android/play-store/store-listing.md`](../packaging/android/play-store/store-listing.md):
     - **Privacy Policy:** `https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/PRIVACY.md`
     - **Ads:** No
     - **App Access:** All functionality available without login
     - **Content Rating (IARC):** Complete the short questionnaire (result: Everyone / PEGI 3)
     - **Target Audience:** 18 and over *(simplest for a technical LAN admin tool)*
     - **Data Safety:** *"No, my app does not collect or share any of the required user data types"*
4. **Fill Out the Main Store Listing**
   - Copy the **Short description** and **Full description** from [`packaging/android/play-store/store-listing.md`](../packaging/android/play-store/store-listing.md).
   - Upload the ready-made graphics from `packaging/android/play-store/`:
     - **App icon:** `icon-512.png` (`512×512`)
     - **Feature graphic:** `feature-graphic-1024x500.png` (`1024×500`)
   - Upload **4–6 screenshots from your Google Pixel 9 Pro**:
     1. Main Host List (Dark Mode, Vibrant palette)
     2. Main Host List (Light Mode)
     3. Host Detail Inspector (with open ports, TLS cert & Deep Scan button)
     4. Health & Security Dashboard (Security Findings & TLS Expiry)
     5. Settings screen (Theme switcher & 4 color palettes)
   - *(Optional bonus)* Take 2 landscape screenshots on an Android tablet (or Android Studio Tablet Emulator) to showcase the adaptive Split-View on the Play Store tablet tab.

---

## Part 3 — Closed Testing (12 Testers × 14 Days) → Production

For new **personal** Play Console accounts, Google requires a **Closed Test** before unlocking Production publishing:

1. **Create a Closed Testing Release**
   - In Play Console left menu: **Testing → Closed testing → Manage track → Create new release**.
   - Confirm **Google Play App Signing** when prompted.
   - Upload **`LANsCAN-X.Y.Z-android-play.aab`** (downloaded from your GitHub Release — **always upload the `-play.aab`**, never the FOSS `.apk`!).
     - Why `-play.aab`? Our `play` product flavor automatically sets `ALLOW_EXTERNAL_DONATION = false`, removing external GitHub Sponsors links so you stay 100% compliant with Google Play's Payments Policy.
   - Paste release notes, click **Next → Save → Send for review** (first review takes ~1–5 days).
2. **Add Testers (Aim for 15–20 to Keep a Safety Margin)**
   - Under **Closed testing → Testers**, add tester Gmail addresses (or link a Google Group) and share the **Join on Android / Join on Web** opt-in URL.
   - Ask testers to **opt in, install from Play Store, and open LANsCAN a few times over the 14 days**.
   - Google requires **at least 12 testers continuously opted in for 14 straight days** (Internal Testing does *not* count—it must be the Closed Testing track).
   - *Tip:* Great places to find honest testers if you don't have 12 friends on Android: homelab communities, `r/AndroidClosedTesting`, or your GitHub Discussions/Issues!
3. **Apply for Production Access (Day 14+)**
   - Once the Play Console Dashboard shows the 14-day closed test requirement completed, click **Apply for production**.
   - Answer Google's short questionnaire honestly (how you recruited testers, what feedback you got, how you tested across devices like Pixel 9 Pro, and what changed).
   - Google typically approves within 1–7 days. Once approved, click **Promote release → Production**!

---

## Part 4 — How to Commit & Publish Future Updates to Google Play

Every time you fix a bug or add a new feature to LANsCAN (desktop and/or Android), publishing an update to **all platforms including Google Play** takes **3 commands + 1 drag-and-drop**:

### Step 1: Make Your Changes & Bump the Version
Our version bumper automatically increments **both** `versionName` (e.g. `0.3.0 → 0.3.1`) **and** Android's mandatory strictly-increasing integer `versionCode` (e.g. `300 → 301`) across all 10 packaging files:

```bash
# For bug fixes / small tweaks (0.3.0 -> 0.3.1, versionCode 301):
python3 scripts/bump_version.py --patch

# For new features / protocols (0.3.0 -> 0.4.0, versionCode 400):
python3 scripts/bump_version.py --minor
```

> **Google Play rule:** Every new `.aab` uploaded to Google Play **must** have a strictly higher `versionCode` than any previous upload. `scripts/bump_version.py` guarantees this automatically (`MAJOR*10000 + MINOR*100 + PATCH`).

### Step 2: Update `CHANGELOG.md`, Commit, Tag & Push
```bash
# Edit CHANGELOG.md with what changed, then:
git add -A
git commit -m "Release v0.3.1: <short summary>"
git tag v0.3.1
git push origin main --tags
```

GitHub Actions automatically builds and signs:
- All Linux packages (`.pkg.tar.zst`, `.deb`, `.rpm`, `.whl`, `.tar.gz`)
- Windows 11 Installer (`LANsCAN-Setup-0.3.1-x64.exe`)
- Signed Android FOSS sideload APK (`LANsCAN-0.3.1-android.apk`)
- **Signed Google Play App Bundle (`LANsCAN-0.3.1-android-play.aab`)**

### Step 3: Upload the New `.aab` to Google Play Console
1. Download **`LANsCAN-0.3.1-android-play.aab`** from your GitHub Release page (`https://github.com/MrLundaa/LundaaDK-LANsCAN/releases`).
2. In **Google Play Console → Release → Production** *(or Closed testing during your 14-day test)* → click **Create new release**.
3. Drag-and-drop `LANsCAN-0.3.1-android-play.aab` into the App Bundles box.
4. Paste the changelog bullets into **Release notes**.
5. Click **Next → Save → Send for review**.
   - Subsequent Play Store update reviews are usually fast (a few hours to ~1 day), and every Play Store user updates automatically!

*(Optional future upgrade: Once your app is live in Production, you can even automate Step 3 completely in `.github/workflows/release.yml` using a Google Play API Service Account JSON secret + `r0adkll/upload-google-play` so `git push --tags` publishes to Google Play with zero clicking.)*

---

## Part 5 — Applying for Free Windows EV Signing (SignPath Foundation)

Everything required in your repository is **already in place**:
- [`CODE_SIGNING_POLICY.md`](../CODE_SIGNING_POLICY.md) (required transparency policy + exact SignPath attribution)
- [`PRIVACY.md`](../PRIVACY.md) (required zero-telemetry privacy statement)
- [`.github/workflows/release.yml`](../.github/workflows/release.yml) (already wired with `signpath/github-action-submit-signing-request@v3` on GitHub-hosted `windows-latest` runners!)

### How to Apply (5 Minutes)
1. Ensure **2FA** is enabled on your GitHub account (`MrLundaa`).
2. Apply at **[https://signpath.org/apply](https://signpath.org/apply)** (overview at **[https://signpath.org/](https://signpath.org/)**) with these details:
   - **Project Name:** `LANsCAN`
   - **Repository URL:** `https://github.com/MrLundaa/LundaaDK-LANsCAN`
   - **License:** `GPL-3.0-or-later`
   - **Code Signing Policy URL:** `https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/CODE_SIGNING_POLICY.md`
   - **Privacy Policy URL:** `https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/PRIVACY.md`
   - **Build System:** GitHub Actions (`windows-latest`, `.github/workflows/release.yml`)
   - **Artifacts to Sign:** `LANsCAN-Setup-<version>-x64.exe` (Windows installer built from source via PyInstaller + Inno Setup)
3. **Once SignPath approves your application:**
   - Create a project slug (default: `lanscan`) and signing policy slug (default: `release-signing`) in the SignPath dashboard linked to `MrLundaa/LundaaDK-LANsCAN`.
   - Add 2 secrets in **GitHub Repo → Settings → Secrets → Actions**:
     - `SIGNPATH_API_TOKEN`
     - `SIGNPATH_ORGANIZATION_ID`
   - *(Optional)* If your SignPath slugs differ from `lanscan` / `release-signing`, set GitHub Repo **Variables** `SIGNPATH_PROJECT_SLUG` and `SIGNPATH_SIGNING_POLICY_SLUG`.
   - **Done!** Every future tagged release will automatically submit `LANsCAN-Setup-X.Y.Z-x64.exe` to SignPath, wait for your 1-click approval in SignPath, and publish the **EV-signed installer** directly to GitHub Releases—no more SmartScreen panic and no manual Microsoft submissions!

---

## Part 6 — Bonus Free Android Store: F-Droid

Because LANsCAN is **100% GPL-3.0-or-later** with zero proprietary dependencies and has a dedicated `foss` flavor, you can also submit it to **[F-Droid](https://gitlab.com/fdroid/rfp/-/issues/new)** for free:
- Zero registration fee, zero 12-tester gate.
- F-Droid builds directly from your public `android/` source (`assembleFossRelease`) and signs it with F-Droid's key.
- Massive reach among Linux, self-hosting, and homelab Android users!
