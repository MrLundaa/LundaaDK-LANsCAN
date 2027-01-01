# Contributing to LANsCAN

Contributions are welcome! Whether it's a new device/service fingerprint, protocol probe, bug fix, or distro packaging improvement, thank you for helping make **LANsCAN** better.

## Development Setup

```bash
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
./netscan.sh
```

### Requirements
- **Desktop / CLI:** Python 3.10+ with `PySide6` (optional discovery tools: `nmap`, `arp-scan`, `avahi-browse`, `dig`, `nmblookup`, `smbclient`, `showmount`, `openssl`, `pkexec`)
- **Android:** JDK 21 + Android SDK (compileSdk / targetSdk 36) with `./gradlew` in `android/`

## Guidelines

1. **Printer Safety:** Never send active HTTP/TLS/banner/NSE probes to raw printer spooler ports (`515`, `9100–9107`).
2. **Graceful Fallbacks:** External CLI tools may not be installed on every user's system — always check `shutil.which(...)` or provide a pure-Python / pure-Kotlin fallback.
3. **Network-Agnostic:** Never hardcode personal IP ranges, MAC addresses, hostnames, domains, or credentials. Store screenshots use the debug-only fictional demo network (`android/app/src/debug/.../demo/`).
4. **Pull Requests & Explicit Staging:** Open a pull request for code and workflow changes so CI (`verify-linux`, `verify-windows`, `verify-android`) runs before merging to `main`. Stage files by explicit path (`git add <file>...`) rather than `git add -A`.
5. **Cross-Platform Security / CVE / EOL Parity:** Changes to CVE, EOL, or classification rules that exist on both Desktop (`netscan/`) and Android (`android/.../engine/`) must cite a primary source (vendor advisory ID/URL or upstream release note) and pass matching regression tests on both platforms.
6. **Verify Before PR:**
   ```bash
   # Desktop / CLI / packaging checks:
   python3 -m compileall -q netscan main.py scripts tests
   python3 main.py --version
   python3 scripts/check_version_consistency.py
   QT_QPA_PLATFORM=offscreen python3 -W error::ResourceWarning -m unittest discover -s tests -v

   # Android checks:
   cd android && ./gradlew testFossDebugUnitTest testPlayDebugUnitTest :app:lintPlayRelease :app:lintFossRelease --no-daemon
   ```
7. **Licensing:** All contributions must be original work compatible with **GNU GPL v3.0 or later** (`GPL-3.0-or-later`). Do not copy copyrighted databases, logos, or third-party code.
8. **Android Google Play Readiness:** All Android changes **must** keep Google Play compliance intact — see [`android/GOOGLE_PLAY_COMPLIANCE.md`](android/GOOGLE_PLAY_COMPLIANCE.md) (automatically verified on every commit by GitHub Actions CI).
9. **AI / Multi-Agent Contributors:** See [`AGENTS.md`](AGENTS.md) for repository ownership, handoff, review, and release checklists.

## Versioning & Releases (Maintainers)

LANsCAN uses Semantic Versioning (`MAJOR.MINOR.PATCH`). See [`docs/GOOGLE_PLAY_GUIDE.md`](docs/GOOGLE_PLAY_GUIDE.md) and [`AGENTS.md`](AGENTS.md) for the full pre-tag and post-build release checklist:
```bash
python3 scripts/bump_version.py --patch   # bugfixes / small updates
python3 scripts/bump_version.py --minor   # new features / probes
python3 scripts/bump_version.py --major   # major releases
python3 scripts/check_version_consistency.py --tag v<X.Y.Z>
```
