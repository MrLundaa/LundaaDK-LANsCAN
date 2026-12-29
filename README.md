# LANsCAN

A native Linux Qt6 (PySide6) local network scanner, service fingerprinter, and security auditor — designed to be faster, smarter, and far more thorough than traditional IP scanners.

> **Developer:** [MrLundaa (LundaaDK)](https://github.com/MrLundaa)  
> **Current Version:** `0.1.0` (Semantic Versioning: `MAJOR.MINOR.PATCH`)  
> **License:** GNU General Public License v3.0 or later ([LICENSE](LICENSE) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))  
> **Authorized Use Only:** Only scan networks and hosts you own or have explicit written authorization to test. See [SECURITY.md](SECURITY.md).

---

## Features

- **100% Portable & Network-Agnostic:** Auto-detects active interfaces, subnets, gateways, DNS servers, and search domains on any LAN. Works out of the box without `sudo`, with optional single-prompt `pkexec` elevation for deeper Layer-2 & OS scans.
- **Multi-Layer Discovery Pipeline:**
  1. **Host Sweep:** Parallel ICMP ping (**RTT latency in ms & TTL**), TCP connect probes (`open` or `ECONNREFUSED`), UDP ARP-nudges, kernel ARP inspection, and **IPv6 neighbor mapping**.
  2. **Multi-Protocol Naming & Device ID:** Multi-resolver Reverse DNS (flags PTR discrepancies), mDNS/Avahi (UTF-8 decoded), Google Cast, Ubiquiti Discovery (`UDP 10001`), **pure-Python SNMP v2c**, **safe IPP printer queries (`:631` — raw spooler ports `515`/`9100–9107` are strictly excluded)**, NetBIOS, SSDP/UPnP, Cockpit (`:9090`), and Klipper/Moonraker.
  3. **Port, Firewall & Service Fingerprinting:** Curated ~130-port scan with **firewall state counts (`open` / `filtered` / `closed`)**, HTTP/HTTPS title & Basic Auth realm extraction, 95+ app fingerprints, favicon hashing, SMB anonymous share checks, NFS export discovery, and full **TLS certificate expiry & cipher inspection**.
  4. **Privileged Aggressive Mode (`pkexec`):** Single elevation prompt for Layer-2 `arp-scan`, TCP SYN (`-sS`), OS/kernel fingerprinting (`-O`), and top LAN UDP services (`-sU`).
  5. **Security Auditing & Risk Scoring:** Per-host risk levels (`Clean` → `Critical`), unauthenticated service checks (Redis, Docker API, VNC, MQTT, anonymous FTP), expired/expiring TLS alerts, and Nmap **NSE security & vulnerability audits** (globally or right-click per host).
- **Network Health & Security Dashboard Tab:**
  - Unified Security Findings list, TLS Certificate Expiry Tracker, Firewall & OS Posture view, Duplicate/Multi-IP MAC detection, and a generic **Missing-PTR DNS Fix Generator** (AdGuard Home YAML, `/etc/hosts` / Pi-hole, and `dnsmasq`).
- **Customizable Color-Coded GUI:**
  - Customize colors for Device Categories, Discovery Protocol Badges, Security Risk Levels, and Diff Statuses, plus presets and row-tint controls.
  - Right-click quick actions (Open Web UI, SSH in terminal, Ping, Deep Scan `1–35000`, Security Audit NSE, Copy IP/MAC), persistent MAC-keyed labels/notes, scan history & diffing, and Markdown / CSV / JSON exports.

---

## Installation (All Popular Linux Distros)

Pre-built packages (`.deb`, `.rpm`, `.pkg.tar.zst`, Python `.whl`) are automatically published on the **GitHub Releases** page for every tagged version.

### Arch Linux / CachyOS / Manjaro / EndeavourOS
```bash
# Install downloaded release package:
sudo pacman -U lanscan-0.0.1-1-any.pkg.tar.zst

# Recommended optional discovery tools:
sudo pacman -S nmap arp-scan avahi bind samba nfs-utils openssl polkit

# Or build locally from source:
./scripts/build_arch.sh
```

### Debian / Ubuntu / Linux Mint / Pop!_OS
```bash
# Install downloaded release package:
sudo apt install ./lanscan_0.0.1_all.deb

# Recommended optional discovery tools:
sudo apt install nmap arp-scan avahi-utils dnsutils samba-common-bin smbclient nfs-common openssl

# Or build locally from source:
./scripts/build_deb.sh
```

### Fedora / RHEL / Rocky / AlmaLinux / openSUSE
```bash
# Fedora / RHEL:
sudo dnf install ./lanscan-0.0.1-1.*.noarch.rpm
sudo dnf install nmap arp-scan avahi-tools bind-utils samba-client nfs-utils openssl

# openSUSE:
sudo zypper install ./lanscan-0.0.1-1.*.noarch.rpm
```

### Universal Linux Installer (Any Distro)
```bash
# User install (~/.local):
./install.sh

# System-wide install (/usr/local):
sudo ./install.sh --system
```

### Python (`pip` / `pipx`), Flatpak & AppImage
```bash
# pipx / pip:
pipx install .

# Flatpak (manifest in packaging/flatpak/):
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.mrlundaa.LANsCAN.yml

# AppImage (requires appimagetool):
./packaging/appimage/build_appimage.sh
```

### Run Directly From Source
```bash
./netscan.sh
./netscan.sh --version
```

---

## Versioning & Releasing

LANsCAN uses **Semantic Versioning (`MAJOR.MINOR.PATCH`)**:
- `X.0.0` — Major releases and breaking changes
- `0.X.0` — Minor releases and new features
- `0.0.X` — Bug fixes and small updates

Bump the version across all code and distro packaging files automatically with one command:
```bash
python3 scripts/bump_version.py --patch   # 0.0.1 -> 0.0.2
python3 scripts/bump_version.py --minor   # 0.0.1 -> 0.1.0
python3 scripts/bump_version.py --major   # 0.0.1 -> 1.0.0
```
Tagging and pushing (`git tag v0.0.2 && git push origin main --tags`) automatically triggers GitHub Actions to build `.deb`, `.rpm`, `.pkg.tar.zst`, and Python wheel release assets with `SHA256SUMS.txt`.

---

## License & Legal

Copyright © 2026 **MrLundaa (LundaaDK)** ([github.com/MrLundaa](https://github.com/MrLundaa)). Licensed under the **GNU General Public License v3.0 or later** ([LICENSE](LICENSE)).  
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full dependency & external tool notices, and [SECURITY.md](SECURITY.md) for responsible use guidelines.
