<div align="center">

<img src="packaging/android/play-store/icon-512.png" alt="LANsCAN logo" width="96" height="96" />

# LANsCAN

**The 100% Local, Zero-Cloud, Open-Source Network Scanner, IPAM, SNMP Switch Viewer, Editable Topology & Security Suite**  
*Built for sysadmins, homelabbers, and field engineers across **Linux, Windows 11, macOS, Android, Headless CLI & 24/7 Docker Web Hub**.*

[![CI](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml/badge.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/MrLundaa/LundaaDK-LANsCAN?color=2563eb)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%2011%20%7C%20macOS%20%7C%20Android-0ea5e9.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![GUI](https://img.shields.io/badge/GUI-Qt6%20%7C%20Material%203-41cd52.svg)](docs/USER_MANUAL.md)
[![Discussions](https://img.shields.io/github/discussions/MrLundaa/LundaaDK-LANsCAN?color=8b5cf6)](https://github.com/MrLundaa/LundaaDK-LANsCAN/discussions)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%99%A5%20GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/MrLundaa)

[Screenshots](#-screenshots) · [Comparison](#-comparison) · [Features](#-core-capabilities) · [Install](#-installation) · [24/7 Hub & CLI](#-247-self-hosted-web-hub--headless-cli) · [User Manual](docs/USER_MANUAL.md) · [Changelog](CHANGELOG.md)

<br />

<img src="docs/screenshots/desktop-hosts-dark.png" alt="LANsCAN Desktop dark mode showing multi-layer host discovery, 19 device categories, baseline change alerts, and host inspector" width="100%" />

</div>

> **Developer:** [MrLundaa (LundaaDK)](https://github.com/MrLundaa) · **Current Version:** `2.0.16` · **License:** GNU GPL v3.0 or later ([LICENSE](LICENSE) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))  
> **Documentation:** [Complete User Manual](docs/USER_MANUAL.md) · [Google Play & Signing Guide](docs/GOOGLE_PLAY_GUIDE.md) · [Privacy Policy](PRIVACY.md) · [Security Policy](SECURITY.md)  
> **Authorized Use Only:** Only scan networks and hosts you own or have explicit written authorization to test. See [SECURITY.md](SECURITY.md).

---

## Why LANsCAN?

Traditional IP scanners rely mostly on ICMP ping and a single reverse-DNS query — missing ping-blocking hosts, static-IP containers, smart-home hubs, AV receivers, cameras, printers, UPS units, and DNS/mail/game servers. Cloud-backed apps lock core features behind subscriptions and upload your private LAN inventory to vendor servers.

**LANsCAN** gives you **everything locally, with zero cloud accounts, zero telemetry, zero ads, and zero required third-party scanners**:
- **25+ active & passive discovery layers** + **38,900+ offline IEEE OUI vendors** on both Desktop and Android.
- **19 built-in device categories + unlimited custom categories** with persistent MAC-keyed overrides.
- **Printer-safe by design:** raw printer spooler ports (`515`, `9100–9107`) are **strictly excluded** from every scan mode so LAN printers never spit out blank pages.
- **100% clean-room stdlib engines** (Python + Kotlin) — optional OS utilities (`nmap`, `arp-scan`, `iperf3`, `ssh`) enhance Aggressive/Audit modes when installed, and LANsCAN runs completely standalone without them.

---

## 📸 Screenshots

*All screenshots below use a 100% fictional home-lab demo network — zero real LAN data is ever included in repository or store assets.*

### Desktop (Linux · Windows 11 · macOS) — Light, Dark & System Themes
<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-topology-dark.png" alt="LANsCAN Interactive Editable Network Topology Map with SNMP switch links and accessible side list" />
      <br /><sub><b>Interactive Editable Topology Map</b> — SNMP switches, Wi-Fi APs, Proxmox nesting & Draw.io / Mermaid / Visio exports</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-ipam-dark.png" alt="LANsCAN Visual /24 IPAM Utilization Grid with color and symbol markers and DHCP Pool Sync" />
      <br /><sub><b>Visual <code>/24</code> IPAM Utilization Grid</b> — color + non-color markers, candidate IP helper & DHCP Pool Sync</sub>
    </td>
  </tr>
</table>

### Android (Phone & Tablet — Material 3, Zero Location Permissions)
<table>
  <tr>
    <td width="25%" align="center">
      <img src="packaging/android/play-store/screenshots/phone/08-hosts-dark.png" alt="LANsCAN Android dark hosts list with baseline diff banner" />
      <br /><sub><b>Discovery &amp; Diffs</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="packaging/android/play-store/screenshots/phone/03-health.png" alt="LANsCAN Android Security Health dashboard with grade and offline CVE/EOL checks" />
      <br /><sub><b>Security &amp; Offline CVE</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="packaging/android/play-store/screenshots/phone/05-ipam.png" alt="LANsCAN Android adaptive /24 IPAM grid" />
      <br /><sub><b>Adaptive <code>/24</code> IPAM</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="packaging/android/play-store/screenshots/phone/07-topology-dark.png" alt="LANsCAN Android dark editable topology map" />
      <br /><sub><b>Editable Topology</b></sub>
    </td>
  </tr>
</table>

<details>
<summary><b>View 10-inch Android Tablet Split-View Screenshots</b></summary>
<br />
<table>
  <tr>
    <td width="50%" align="center">
      <img src="packaging/android/play-store/screenshots/tablet-10in/01-hosts.png" alt="LANsCAN Android 10-inch tablet split-view hosts and details" />
      <br /><sub><b>Tablet Split-View (Light Theme)</b></sub>
    </td>
    <td width="50%" align="center">
      <img src="packaging/android/play-store/screenshots/tablet-10in/07-topology-dark.png" alt="LANsCAN Android 10-inch tablet dark topology map" />
      <br /><sub><b>Tablet Topology (Dark Theme)</b></sub>
    </td>
  </tr>
</table>
</details>

---

## ⚖️ Comparison

A factual overview of how **LANsCAN** compares to popular LAN discovery and monitoring tools:

| Capability | **LANsCAN** | Angry IP Scanner | Advanced IP Scanner | Fing | Zenmap / Nmap | NetAlertX |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux, Windows & macOS Desktop GUI** | ✅ | ✅ | Windows only | ✅ *(freemium)* | ✅ | Web UI only |
| **Native Android App (Zero Location Perm)** | ✅ | ❌ | ❌ | ✅ *(location/cloud)* | ❌ | ❌ |
| **100% Local / Zero Cloud Account Required** | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| **Multi-Protocol LAN Discovery (mDNS, SSDP, SNMP, UBNT, MNDP, ONVIF, IPP)** | ✅ | Basic | Basic | ✅ | Via scripts | ✅ |
| **SNMPv2c & SNMPv3 (`authPriv`) Switch Front-Panel + PoE** | ✅ | ❌ | ❌ | ❌ | ❌ | Basic |
| **Editable Topology Map + Draw.io / Mermaid / Visio Export** | ✅ | ❌ | ❌ | Basic | Static | ✅ *(web)* |
| **Visual `/24` IPAM Grid + Lease History & IP Conflicts** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ |
| **Offline CVE, CISA KEV & OS/App EOL Auditing** | ✅ | ❌ | ❌ | Paid | Via NSE | ❌ |
| **Explicit `OT-Safe` Mode & Printer Spooler Exclusion** | ✅ | ❌ | ❌ | ❌ | Manual | ❌ |
| **24/7 Self-Hosted Web Hub (RBAC + PWA) + CLI + Local MCP** | ✅ | CLI only | ❌ | Paid Box | CLI only | Web Hub |
| **Free & Open Source (No Paywalls / No Ads)** | ✅ GPLv3 | ✅ GPLv2 | ❌ Freeware | ❌ Proprietary | ✅ NPSL | ✅ GPLv3 |

---

## 🚀 Core Capabilities

### 1. Multi-Layer Discovery & Smart Classification
- **25+ Discovery Layers:** Parallel ICMP ping (RTT ms & TTL), TCP connect probes, UDP ARP nudges, kernel ARP, IPv6 neighbor discovery (`ff02::1`/`ff02::2` + Rogue-RA alerts), multi-resolver reverse DNS (flags PTR mismatches), mDNS/Bonjour (30+ service types + TXT parsing), SSDP/UPnP, Ubiquiti (`UDP 10001`), MikroTik MNDP (`UDP 5678`), Netgear NSDP, WS-Discovery/ONVIF, NetBIOS, pure-stdlib SNMPv2c/SNMPv3, safe IPP (`:631`), HTTP/HTTPS title + favicon hashing, TLS certificate inspection, and 38,900+ offline IEEE OUI vendors.
- **19 Built-In Categories + Custom Categories:** Routers & Gateways, Switches & Wi-Fi APs, DNS Servers, Web Servers & Proxies, Servers/VMs, Game Servers, NAS & Storage, PCs & Laptops, Phones & Tablets, TVs & Streaming, Audio & AV Receivers, Gaming Consoles, Cameras & Security, Smart Home & Hubs, Printers, 3D Printers, VoIP & Intercoms, UPS/Solar/Sensors, and Uncategorized — with persistent MAC-keyed overrides.

<details>
<summary><b>View Full Protocol, Appliance, Game Server &amp; Enterprise Resolver List</b></summary>

- **Network & Infrastructure:** Multi-resolver PTR + `version.bind`, NTP stratum, Ubiquiti Discovery, MikroTik MNDP, Netgear NSDP, SNMPv2c & pure-stdlib SNMPv3 (`authPriv` SHA-256 + FIPS-197 AES-128-CFB), IEEE 802.1D `BRIDGE-MIB`, `Q-BRIDGE-MIB`, `LLDP-MIB`, `POWER-ETHERNET-MIB`, cross-router SNMP ARP MAC resolution (`IP-MIB`), and safe UDP-161 `Printer-MIB` supplies/page counters.
- **Mail, Web & Homelab:** SMTP/SMTPS/Submission/IMAP/POP3/ManageSieve banner extraction (Stalwart, Postfix, Dovecot, Exim, Exchange), 95+ homelab web app signatures, Cockpit (`:9090`), Klipper/Moonraker (`:7125`), Proxmox VE (`PVEAPIToken`), TrueNAS SCALE, Kubernetes/k3s, Tailscale/Headscale, Docker/Podman, and Windows Hyper-V.
- **Smart Home, AV, Printers & UPS/Solar:** Google Cast, Denon/Marantz AVR, Philips Hue, Sonos, IKEA DIRIGERA / Thread / Matter, Samsung/LG TVs, Roku, iRobot Roomba/Braava, Xiaomi/Roborock/Dreame MiIO, smart HVAC/appliances, NUT UPS, Eaton/APC/CyberPower/Fronius/SMA/SolarEdge/Enphase/Victron/Wallbox/Easee/Tesla Powerwall, and safe IPP (`:631`) with raw spoolers (`515`, `9100–9107`) strictly excluded.
- **Databases, Shares & Universal Game Server Engine:** MySQL/MariaDB, PostgreSQL, Elasticsearch, InfluxDB, Memcached, etcd, SMB2 signing & writable-share audit, NFS/anonymous rsync, RTSP/ONVIF cameras, SIP VoIP, plus single-socket UDP/TCP discovery for Valve/Steam `A2S_INFO`, Minecraft Java/Bedrock, Quake 3/id Tech, GameSpy1, FiveM/RedM, Satisfactory, Assetto Corsa, TeamSpeak 3, and Pterodactyl/AMP/Crafty panels.

</details>

### 2. Visual Topology, SNMP Switch Panel & `/24` IPAM
- **Interactive Editable Network Topology:** Auto-link switches via SNMP (`BRIDGE-MIB`/`LLDP-MIB`), auto-link wireless clients to UniFi/MikroTik APs (`SSID · Band · RSSI`), nest Proxmox VMs/LXCs under hypervisors, drag-and-drop or edit via accessible keyboard side panel, and export to **Draw.io (`.drawio`)**, **Mermaid (`.mmd`)**, **Microsoft Visio (`.vsdx`)**, or **PNG**.
- **Visual Switch Front-Panel (SNMPv2c & SNMPv3 `authPriv`):** Live rack faceplate with port UP/DOWN LEDs, speeds (`100M`–`10G`), PoE active Watts, VLANs, switch health (CPU/Temp/Fans/PSU/SFP), OID walker, and mapped hosts per port.
- **Visual `/24` IPAM Utilization Grid:** Color + non-color state symbols, Desktop live DHCP Pool Sync (**AdGuard Home**, **Pi-hole v6**, **OPNsense**, **UniFi**), per-IP historical MAC/hostname lease history, 24h multi-MAC `IP_CONFLICT` alerts, and an unobserved no-response candidate IP copy helper *(no-response is a candidate only — always verify DHCP leases/reservations before assigning static IPs)*.

### 3. Defensive Security, Offline CVE / CISA KEV / EOL & Privacy
- **100% Offline CVE & End-of-Life (EOL) Auditing:** Plain-English findings (*What is going on · Why it matters · What to do*), `A+` to `F` Security Grade, 1-click finding suppression, X.509 TLS certificate expiry auditing, unauthenticated service checks (Docker API, Redis, VNC, MQTT, Elasticsearch, Memcached, etcd, SMBv1, anonymous FTP/rsync), Missing-PTR DNS fix generator (AdGuard Home / Pi-hole / `dnsmasq`), and backport-aware `CVE-2024-6387` (regreSSHion) checks (Debian 12 `+deb12u3+` & Ubuntu USN-6859-1).
- **Cross-Platform EOL Coverage:** Flags EOL OSes and runtimes (Windows 7/8/10, Server 2012, Ubuntu 18/20.04, Debian ≤10 & Debian 11 Bullseye, CentOS 7, Proxmox 7, ESXi 7.0, RouterOS v6, OpenSSL 1.1.1 on both Desktop & Android, plus CentOS 8, Proxmox 6, ESXi 6.5/6.7, PHP 7/8.0/8.1, and installed package CVEs on Desktop/CLI/Web). Optional user-triggered **CISA KEV** catalog updater (`--update-cve-db`) tags actively exploited matches offline.
- **Travel Hidden Camera & BLE Tracker Check (`Spy Check`):** Local-network audit summary (`NO CAMERA SIGNALS` / `REVIEW RECOMMENDED` / `CAMERA DETECTED`), covert-camera/RTSP probing, Desktop Linux BLE tracker scanning (AirTag, SmartTag, Tile, ESP32-CAM), and a physical inspection checklist for offline/cellular cameras.
- **Authorized Infrastructure Quarantine (Zero ARP Spoofing):** Opt-in isolation via SNMP switch port `ifAdminStatus`, UniFi Controller, AdGuard Home, or OPNsense firewall alias with exact-target confirmation.
- **Executive Print-Ready HTML / PDF Reports:** Self-contained zero-CDN reports with Security Grade, inline SVG Topology Map, CVE/KEV/EOL findings, UPnP WAN forwards, TLS expiry table, and full inventory.

### 4. Per-Network Memory, Watch Mode, Webhooks & Diagnostic Toolbox
- **Isolated Per-Network Baselines & Timeline:** Keyed by `(target_range + gateway_ip)` with scan-mode-aware diffing (`NEW`, `CHANGED`, `OFFLINE`), chronological Event Timeline with per-host Uptime %, safe **Undo Clear**, maintenance windows, quiet hours, and host snooze.
- **Cross-Platform Watchdog & Webhooks:** Desktop Watch Mode (`2–30 min`) and Android `JobScheduler` Wi-Fi Watchdog (`15m–3h`, best-effort on Wi-Fi) support **Discord, Slack, Microsoft Teams, Telegram, Pushover, ntfy, Gotify, and generic JSON** with redirects disabled and HTTPS enforced for remote endpoints (`AndroidKeyStore` AES-GCM on Android; `0600` on POSIX Desktop).
- **Diagnostic Toolbox & Speed Tests:** Multi-record RFC 1035 DNS + SPF/DMARC/DKIM/STARTTLS auditor, hop-by-hop Traceroute (LAN/CGNAT/Public), WHOIS, Double-NAT/CGNAT check, IPv4/IPv6 CIDR & VLAN calculator, RFC 3550 Jitter monitor, 2D Wi-Fi floorplan heatmap + Desktop 2.4/5/6 GHz Evil-Twin analyzer, opt-in WAN Speed/Bufferbloat test, and zero-cloud local LAN-to-LAN speed test (`:5209`).

### 5. Enterprise, Industrial OT-Safe, Portable USB & Plugins
- **Explicit `OT-Safe (Low-Impact)` Mode (`--mode ot_safe`):** Caps targets at `1,024` addresses, skips multicast/broadcast storms, disables `pkexec`, excludes raw printer spoolers, and runs strictly read-only Modbus TCP (`:502`), OPC UA (`:4840`), BACnet/IP (`UDP 47808`), and EtherNet/IP CIP (`UDP 44818`) on Desktop (and an even more conservative 5-port ICMP/TCP profile on Android).
- **Zero-Install Portable USB Mode (`--portable` / `LANsCAN-Portable-2.0.16-win64.zip`):** Stores all configs, baselines, plugins, and reports under `./lanscan_data/` with zero footprint on client PCs.
- **SPAN/TAP `.pcap` & Live Mirror Streaming (`--analyze-pcap` / `--span-iface`):** Pure-stdlib 802.1Q VLAN, p0f TCP SYN OS, and JA4 TLS ClientHello passive decoder + promiscuous NIC detector.
- **Deep Asset Inventory & Config Drift:** Key-only SSH / opt-in WinRM inventory (BIOS serial, packages, updates, disk/ZFS alerts), router/switch config backups with drift diff, Home Assistant MQTT 3.1.1 auto-discovery, NetFlow v5 / sFlow v5, Syslog / SNMP Traps, AD/LDAPv3, NetBox sync, Prometheus `/metrics` + Grafana dashboard, and **zero-code-execution declarative JSON discovery plugins** (`~/.config/netscan/plugins/*.json`).

---

## 📦 Installation

Download pre-built packages + `SHA256SUMS.txt` from [**GitHub Releases**](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) *(all 10 platform assets are built cleanly in GitHub Actions and checksummed)*:

| Platform | Package | Notes |
| :--- | :--- | :--- |
| **Android (8.0+ Phone & Tablet)** | `LANsCAN-2.0.16-android.apk` *(FOSS)* · `LANsCAN-2.0.16-android-play.aab` *(Play)* | Material 3, tablet split-view, zero location permissions, signed release cert ([CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)) |
| **Windows 10 / 11 (x64)** | `LANsCAN-Setup-2.0.16-x64.exe` · `LANsCAN-Portable-2.0.16-win64.zip` | Standalone installer or zero-install USB Portable mode (`./lanscan_data/`) |
| **macOS (Apple Silicon & Intel)** | `LANsCAN-2.0.16-macos.dmg` | Drag `LANsCAN.app` to Applications *(unsigned: right-click → **Open** or `xattr -cr /Applications/LANsCAN.app`)* |
| **Arch / CachyOS / Manjaro** | `lanscan-2.0.16-1-any.pkg.tar.zst` | Install with `sudo pacman -U` |
| **Debian / Ubuntu / Mint / Pop!_OS** | `lanscan_2.0.16_all.deb` | Install with `sudo apt install` |
| **Fedora / RHEL / openSUSE** | `lanscan-2.0.16-1.*.noarch.rpm` | Install with `sudo dnf install` or `sudo zypper install` |
| **Python Wheel (`pipx`)** | `lanscan-2.0.16-py3-none-any.whl` | Install with `pipx install` |

<details>
<summary><b>Platform-Specific Install Commands, Optional Tools, Source, Flatpak &amp; AppImage</b></summary>

### Verify Release Checksums
```bash
sha256sum -c SHA256SUMS.txt
```

### Windows 10 / 11
- Run **`LANsCAN-Setup-2.0.16-x64.exe`** or extract **`LANsCAN-Portable-2.0.16-win64.zip`** onto a USB stick.
- Because the installer is currently unsigned while SignPath EV signing is arranged, Windows SmartScreen may prompt — click **More info → Run anyway** after verifying `SHA256SUMS.txt`.
- Optional: install [Nmap](https://nmap.org/download.html#windows) for Nmap NSE vulnerability audits (auto-detected).

### macOS
- Open **`LANsCAN-2.0.16-macos.dmg`** and drag **`LANsCAN.app`** to **Applications**.
- Optional: `brew install nmap` for Aggressive Mode OS fingerprinting and Nmap NSE audits.

### Linux Recommended Optional Discovery Tools
```bash
# Arch / CachyOS / Manjaro:
sudo pacman -S nmap arp-scan avahi bind samba nfs-utils openssl polkit

# Debian / Ubuntu / Linux Mint:
sudo apt install nmap arp-scan avahi-utils dnsutils samba-common-bin smbclient nfs-common openssl

# Fedora / RHEL:
sudo dnf install nmap arp-scan avahi-tools bind-utils samba-client nfs-utils openssl
```

### Universal Linux Installer (From Source)
```bash
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
./install.sh            # User install (~/.local)
# or: sudo ./install.sh --system
```

### Flatpak & AppImage *(Local Build Targets)*
> Flatpak and AppImage are built locally from the repository scripts below rather than hosted on Flathub or GitHub Releases.

```bash
# Flatpak:
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.mrlundaa.LANsCAN.yml

# AppImage (requires appimagetool):
./packaging/appimage/build_appimage.sh
```

</details>

---

## 🖥️ 24/7 Self-Hosted Web Hub & Headless CLI

Run LANsCAN headless on any Raspberry Pi, Proxmox LXC, NAS, or Docker host with **Multi-User RBAC**, **Browser `/24` IPAM**, **installable iOS/Mobile PWA**, **Prometheus `/metrics`**, **Android Live Companion Sync**, and a **local AI MCP stdio server** (`--mcp`):

```bash
# 24/7 Web Hub with Bearer token (sync directly from LANsCAN Android over LAN / WireGuard / Tailscale)
lanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MY_STRONG_SECRET

# Docker (build locally from repo; --network host allows native ARP/mDNS discovery)
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git && cd LundaaDK-LANsCAN
docker compose up -d --build

# Headless CLI automation (exit 0=clean, 1=error, 2=changes/intruders, 3=risk threshold met)
lanscan --scan auto --diff --fail-on-changes --format json --out scan.json
lanscan --scan 10.50.0.0/24 --mode ot_safe --fail-on-risk high
lanscan --eol-report
lanscan --export-diagram topology.drawio
lanscan --wol AA:BB:CC:DD:EE:FF
lanscan --mcp
```

### Running Tests From Source
```bash
# Desktop unit tests:
python3 -W error::ResourceWarning -m unittest discover -s tests -v

# Android unit tests & Play/FOSS release lint:
cd android && ./gradlew testFossDebugUnitTest testPlayDebugUnitTest :app:lintPlayRelease :app:lintFossRelease
```

---

## 🤝 Community, Support & Governance

**LANsCAN** will always remain **100% free, open-source, ad-free, and unlimited**.
- ★ **Star this repository** to help other sysadmins and homelabbers discover it.
- 💬 Join [**GitHub Discussions**](https://github.com/MrLundaa/LundaaDK-LANsCAN/discussions) for Q&A, feature ideas, and homelab topology showcases.
- ♥ [**Sponsor MrLundaa on GitHub Sponsors**](https://github.com/sponsors/MrLundaa) if LANsCAN saves you time.

| Document | Purpose |
| :--- | :--- |
| [docs/USER_MANUAL.md](docs/USER_MANUAL.md) | Complete feature, setup, Hub sync, SNMP, CLI & troubleshooting manual |
| [CHANGELOG.md](CHANGELOG.md) | Full release history (Semantic Versioning `MAJOR.MINOR.PATCH`) |
| [SECURITY.md](SECURITY.md) | Authorized use, printer safety, LAN-scoped TLS ranges, release verification & vulnerability reporting |
| [PRIVACY.md](PRIVACY.md) | Zero-telemetry, zero-cloud privacy policy & permission breakdown |
| [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) | Windows, macOS & Android release signing and verification |
| [CONTRIBUTING.md](CONTRIBUTING.md) & [AGENTS.md](AGENTS.md) | Developer setup, PR/testing workflow & multi-agent working agreement |
| [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) | Dependency, open-standard & external tool license notices |

---

<div align="center">
Copyright © 2026–2027 <b>MrLundaa (LundaaDK)</b> · Licensed under <a href="LICENSE">GNU General Public License v3.0 or later</a>
</div>
