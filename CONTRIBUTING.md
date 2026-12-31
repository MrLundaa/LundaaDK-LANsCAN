# Contributing to LANsCAN

Contributions are welcome! Whether it's a new device/service fingerprint, protocol probe, bug fix, or distro packaging improvement, thank you for helping make **LANsCAN** better.

## Development Setup

```bash
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
./netscan.sh
```

### Requirements
- Python 3.10+ with `PySide6`
- Optional discovery tools: `nmap`, `arp-scan`, `avahi-browse`, `dig`, `nmblookup`, `smbclient`, `showmount`, `openssl`, `pkexec`

## Guidelines

1. **Printer Safety:** Never send active HTTP/TLS/banner/NSE probes to raw printer spooler ports (`515`, `9100–9107`).
2. **Graceful Fallbacks:** External CLI tools may not be installed on every user's distro—always check `shutil.which(...)` or provide a pure-Python fallback.
3. **Network-Agnostic:** Never hardcode personal IP ranges, domains, or credentials.
4. **Verify Before PR:**
   ```bash
   python3 -m compileall -q netscan main.py scripts
   python3 main.py --version
   ./scripts/build_deb.sh
   ```
5. **Licensing:** All contributions must be original work compatible with **GNU GPL v3.0 or later** (`GPL-3.0-or-later`). Do not copy copyrighted databases, logos, or third-party code.
6. **Android Google Play Readiness:** All Android changes (including work done in Android Studio) **must** keep Google Play compliance intact — see [`android/GOOGLE_PLAY_COMPLIANCE.md`](android/GOOGLE_PLAY_COMPLIANCE.md) (automatically verified on every commit by GitHub Actions CI).

## Versioning (Maintainers)

LANsCAN follows Semantic Versioning (`MAJOR.MINOR.PATCH`):
```bash
python3 scripts/bump_version.py --patch   # bugfixes / small updates
python3 scripts/bump_version.py --minor   # new features / probes
python3 scripts/bump_version.py --major   # major releases
```
