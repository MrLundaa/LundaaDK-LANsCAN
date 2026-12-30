# LANsCAN

[![CI](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml/badge.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/MrLundaa/LundaaDK-LANsCAN?color=2563eb)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%99%A5%20GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/MrLundaa)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%2011%20%7C%20Android-0ea5e9.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![Qt6 / PySide6](https://img.shields.io/badge/GUI-Qt6%20%7C%20Material%203-41cd52.svg)](https://doc.qt.io/qtforpython-6/)

A native **Linux**, **Windows 11**, and **Android (Phone & Tablet)** local network scanner, multi-protocol service fingerprinter, and security auditor — built to find **everything** on your LAN where traditional IP scanners fall short.

> **Developer:** [MrLundaa (LundaaDK)](https://github.com/MrLundaa)  
> **Current Version:** `0.4.2` (Semantic Versioning: `MAJOR.MINOR.PATCH`)  
> **License:** GNU General Public License v3.0 or later ([LICENSE](LICENSE) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))  
> **Authorized Use Only:** Only scan networks and hosts you own or have explicit written authorization to test. See [SECURITY.md](SECURITY.md).

---

## Why LANsCAN?

Traditional scanners (like Angry IP Scanner) rely mostly on ICMP ping and a single reverse DNS lookup—missing ping-blocking devices, static-IP homelab containers, smart-home speakers, printers, cameras, and mail/game servers.

**LANsCAN** combines **20+ active & passive discovery layers** into one fast, color-coded native desktop app that works out of the box **without root** (plus an optional single-prompt `pkexec` Aggressive Mode for Layer-2 & OS-level visibility).

### Highlights

- **Multi-Layer Host Discovery:** Parallel ICMP ping (**RTT latency in ms & TTL**), TCP connect probes (`open` or `ECONNREFUSED`), UDP ARP-nudges, kernel ARP inspection, local OUI vendor lookup, and **IPv6 neighbor mapping**.
- **20+ Protocol & Device Resolvers:**
  - **Network & Infra:** Multi-resolver Reverse DNS (flags PTR mismatches + DNS `version.bind`), NTP stratum, **Ubiquiti Discovery (`UDP 10001`)**, **MikroTik MNDP (`UDP 5678`)**, **pure-Python SNMP v2c**, **WS-Discovery / ONVIF (`UDP 3702`)**, mDNS/Avahi (full UTF-8 decoding), NetBIOS, SSDP/UPnP.
  - **Mail, Web & Homelab:** Full Mail server detection (**SMTP/SMTPS/Submission/IMAP/IMAPS/POP3/POP3S/ManageSieve** — extracts SMTP FQDN & identifies Stalwart, Postfix, Dovecot, Exim, Exchange, etc.), HTTP/HTTPS titles, Basic Auth realms, favicon hashing, 95+ homelab app fingerprints, Cockpit (`:9090`), and Klipper/Moonraker (`:7125`).
  - **Smart Home, AV & Printers:** Google Cast, **Philips Hue**, **Sonos**, **Samsung Tizen TV**, **Roku**, **NUT UPS**, ESPHome, and **safe IPP printer queries (`:631`)** — raw printer spooler ports (`515`, `9100–9107`) are strictly excluded so printers never spew garbage pages.
  - **Enterprise, Databases & Game Servers:** MySQL/MariaDB version handshake, PostgreSQL, Elasticsearch, InfluxDB, Memcached, etcd, SMB/NFS/anonymous rsync, RTSP cameras, SIP VoIP, RDP/LDAPS/Kubernetes TLS inspection, **Valve `A2S_INFO`** (exact game, server name, live map & players), **Minecraft Java**, and TeamSpeak 3.
- **Privileged Aggressive Mode (Single `pkexec` Prompt):**
  - Layer-2 **`arp-scan`**, **TCP SYN (`-sS`)**, **OS & kernel fingerprinting (`nmap -O`)**, **top LAN UDP services**, **Rogue / Multiple DHCP Server Detector**, and **Passive Layer-2 LLDP / CDP Switch Listener**.
- **Security Auditing & Health Dashboard:**
  - Per-host **Risk Scoring (`Clean` → `Critical`)**, **Firewall Posture** (`open / filtered / closed` counts), **TLS Certificate Expiry Tracker**, unauthenticated service checks (Redis, Docker API, VNC, MQTT, Elasticsearch, Memcached, etcd, anonymous FTP/rsync, SMB guest shares), Nmap **NSE Security & Vulnerability Audits**, duplicate MAC detection, and a **Missing-PTR DNS Fix Generator** (AdGuard Home YAML, `/etc/hosts` / Pi-hole, `dnsmasq`).
- **Clean, Customizable Qt6 GUI:**
  - Compact zero-horizontal-scrollbar overview table + rich Details Inspector with Quick Actions (Open Web UI, SSH in terminal, Ping, Full `1–65535` Deep Scan, NSE Security Audit, Copy IP/MAC).
  - Fully **user-customizable colors** for Device Categories, Discovery Badges, Risk Levels, and Diff Statuses.
  - Persistent MAC-keyed labels & notes, scan history & baseline diffing (`NEW` / `CHANGED` / `OFFLINE`), and **Markdown / CSV / JSON** exports.

---

## Installation (Android, Windows 11 & All Popular Linux Distros)

Download pre-built packages from the [**GitHub Releases**](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) page (includes `SHA256SUMS.txt`):

### Android (Phones & Tablets — Material 3)
1. Download **`LANsCAN-0.3.0-android.apk`** from [Releases](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) and install on Android 8.0+ (adaptive tablet split-view + phone layout, Light/Dark Material 3 theme, matching desktop color palettes, and zero tracking).
2. *(Google Play bundle `LANsCAN-0.3.0-android-play.aab` is also built automatically for Play Console upload; see [PRIVACY.md](PRIVACY.md).)*

### Windows 10 / 11 (x64 Installer `.exe`)
1. Download **`LANsCAN-Setup-0.2.0-x64.exe`** from [Releases](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) and run the installer wizard.
   - *(Note: Because the installer is currently unsigned, Windows SmartScreen may show "Windows protected your PC" — click **More info → Run anyway**.)*
2. Works completely standalone out of the box (built-in Python TCP scanner, mDNS via `zeroconf`, multi-resolver DNS, NetBIOS, SNMP, IPP, TLS cert inspection, and IEEE OUI vendor lookup).
3. *(Optional)* Install [Nmap](https://nmap.org/download.html#windows) if you also want Nmap NSE vulnerability auditing—LANsCAN auto-detects `nmap.exe` automatically.

### Arch Linux / CachyOS / Manjaro / EndeavourOS
```bash
sudo pacman -U lanscan-0.2.0-1-any.pkg.tar.zst

# Recommended optional discovery tools:
sudo pacman -S nmap arp-scan avahi bind samba nfs-utils openssl polkit
```

### Debian / Ubuntu / Linux Mint / Pop!_OS
```bash
sudo apt install ./lanscan_0.2.0_all.deb

# Recommended optional discovery tools:
sudo apt install nmap arp-scan avahi-utils dnsutils samba-common-bin smbclient nfs-common openssl
```

### Fedora / RHEL / Rocky / AlmaLinux / openSUSE
```bash
# Fedora / RHEL:
sudo dnf install ./lanscan-0.2.0-1.*.noarch.rpm
sudo dnf install nmap arp-scan avahi-tools bind-utils samba-client nfs-utils openssl

# openSUSE:
sudo zypper install ./lanscan-0.2.0-1.*.noarch.rpm
```

### Universal Linux Installer (Any Distro)
```bash
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
./install.sh            # User install (~/.local)
# or: sudo ./install.sh --system
```

### Python (`pipx` / `pip`), Flatpak & AppImage
```bash
# pipx:
pipx install lanscan-0.1.0-py3-none-any.whl

# Flatpak:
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

## Support Development

**LANsCAN** will always remain **100% free, open-source, ad-free, and unlimited**.  
If it helps you map or secure your network, you can show your appreciation directly on GitHub:
- **♥ [Sponsor MrLundaa on GitHub Sponsors](https://github.com/sponsors/MrLundaa)**
- **★ Star this repository** to help others discover it!

## Contributing & Versioning

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).  
LANsCAN uses **Semantic Versioning (`MAJOR.MINOR.PATCH`)** managed via `scripts/bump_version.py`.

## Code Signing & Privacy

- **Code Signing Policy:** See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) (Windows signing prepared for [SignPath Foundation](https://signpath.org/) free open-source EV signing; Android release signing via GitHub Secrets / Play App Signing).
- **Privacy Policy:** Zero data collection — see [PRIVACY.md](PRIVACY.md).

## License & Legal

Copyright © 2026 **MrLundaa (LundaaDK)** ([github.com/MrLundaa](https://github.com/MrLundaa)). Licensed under the **GNU General Public License v3.0 or later** ([LICENSE](LICENSE)).  
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full dependency & external tool notices, and [SECURITY.md](SECURITY.md) for responsible use guidelines.
