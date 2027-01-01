# LANsCAN

[![CI](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml/badge.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/MrLundaa/LundaaDK-LANsCAN?color=2563eb)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%99%A5%20GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/MrLundaa)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%2011%20%7C%20macOS%20%7C%20Android-0ea5e9.svg)](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases)
[![Qt6 / PySide6](https://img.shields.io/badge/GUI-Qt6%20%7C%20Material%203-41cd52.svg)](https://doc.qt.io/qtforpython-6/)

A native **Linux**, **Windows 11**, **macOS**, and **Android (Phone & Tablet)** local network scanner, multi-protocol service fingerprinter, IPAM visualizer, sysadmin diagnostic toolbox, change/intruder monitor, and security auditor — built to find and accurately identify **everything** on your LAN where traditional IP scanners fall short.

> **Developer:** [MrLundaa (LundaaDK)](https://github.com/MrLundaa)  
> **Current Version:** `2.0.16` (Semantic Versioning: `MAJOR.MINOR.PATCH`)  
> **Documentation:** [Complete User Manual](docs/USER_MANUAL.md) · [Google Play & Signing Guide](docs/GOOGLE_PLAY_GUIDE.md) · [Changelog](CHANGELOG.md)  
> **License:** GNU General Public License v3.0 or later ([LICENSE](LICENSE) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md))  
> **Authorized Use Only:** Only scan networks and hosts you own or have explicit written authorization to test. See [SECURITY.md](SECURITY.md).

---

## Why LANsCAN?

Traditional scanners rely mostly on ICMP ping and a single reverse DNS lookup — missing ping-blocking devices, static-IP homelab containers, smart-home hubs, AV receivers, printers, cameras, DNS servers, and mail/game servers.

**LANsCAN** combines **25+ active & passive discovery layers**, **19 granular device categories + custom categories**, **per-network intruder/change monitoring**, and **plain-English security explanations** into one fast, 100% local, zero-telemetry app across Desktop and Android.

### Highlights

- **Multi-Layer Host Discovery & Offline Vendor Identification:**
  - Parallel ICMP ping (**RTT latency in ms & TTL**), TCP connect probes (`open` or `ECONNREFUSED`), UDP ARP-nudges, kernel ARP inspection, **full 38,900+ offline IEEE OUI vendor lookup** (on both Desktop and Android), randomized MAC detection, and **IPv6 neighbor mapping**.
- **20+ Protocol & Device Resolvers:**
  - **Network & Infra:** Multi-resolver Reverse DNS (flags PTR mismatches + DNS `version.bind`), NTP stratum, **Ubiquiti Discovery (`UDP 10001`)**, **MikroTik MNDP (`UDP 5678`)**, **pure-Python / Kotlin SNMPv2c & SNMPv3 (`authPriv` SHA-256 + AES-128)**, **WS-Discovery / ONVIF (`UDP 3702`)**, full **mDNS / Bonjour** (30+ service types + TXT record parsing for KDE Connect, IKEA Dirigera, Google Cast, AirPlay, Matter/HomeKit, ESPHome), NetBIOS, SSDP/UPnP.
  - **Mail, Web & Homelab:** Full Mail server detection (**SMTP/SMTPS/Submission/IMAP/IMAPS/POP3/POP3S/ManageSieve** — extracts SMTP FQDN & identifies Stalwart, Postfix, Dovecot, Exim, Exchange, etc.), HTTP/HTTPS titles, Basic Auth realms, favicon hashing, 95+ homelab app fingerprints, Cockpit (`:9090`), and Klipper/Moonraker (`:7125`).
  - **Smart Home, Appliances, AV & Printers:** Google Cast (HTTP `:8008` + HTTPS `:8443` + `_gmultichannel._tcp` stereo pairs), **Denon/Marantz AVR**, **Philips Hue**, **Sonos**, **Samsung Tizen TV**, **Roku**, **iRobot Roomba/Braava (`UDP 5678`)**, **Xiaomi/Roborock/Dreame MiIO (`UDP 54321`)**, **Smart HVAC/appliances** (LG ThinQ, Daikin, Mitsubishi MELCloud, Bosch/Siemens Home Connect, Tado, Sensibo), **NUT UPS**, ESPHome, and **safe IPP printer queries (`:631`)** — raw printer spooler ports (`515`, `9100–9107`) are strictly excluded so printers never spew garbage pages.
  - **Enterprise, Databases & Universal Game Server Discovery:** MySQL/MariaDB version handshake, PostgreSQL, Elasticsearch, InfluxDB, Memcached, etcd, SMB/NFS/anonymous rsync, RTSP cameras, SIP VoIP, RDP/LDAPS/Kubernetes TLS inspection, plus a **universal multi-protocol Game Server Engine** (single-socket UDP sweep for **Valve/Steam `A2S_INFO`**, **Minecraft Bedrock/RakNet**, **Quake 3/id Tech/CoD/Xonotic**, **GameSpy1**, plus **Minecraft Java**, **FiveM/RedM**, **Satisfactory 1.0+ API**, **Assetto Corsa**, TeamSpeak 3, and game panels like Pterodactyl/AMP/Crafty) that detects multiple servers per host and raises a `LOW` shadow-IT policy advisory.
- **19 Granular Device Categories + Unlimited Custom Categories:**
  - Built-in smart classification for **Routers & Gateways**, **Switches & Wi-Fi APs**, **DNS Servers** (AdGuard Home, Pi-hole, Technitium, Unbound), **Web Servers & Proxies** (Apache, Nginx, Caddy, IIS, Traefik, HAProxy, Nginx Proxy Manager), **Servers/VMs**, **Game Servers**, **NAS & Storage**, **PCs & Laptops**, **Phones & Tablets**, **TVs & Streaming**, **Audio & AV Receivers**, **Gaming Consoles**, **Cameras & Security**, **Smart Home & Hubs**, **Printers**, **3D Printers**, **VoIP & Intercoms**, **UPS/Solar/Sensors**, and **Uncategorized** — plus **user-created custom categories** and 1-click persistent MAC-keyed category overrides.
- **Per-Network Memory, Watch Mode & Intruder / Change Monitoring:**
  - Automatically remembers each scanned subnet (`range + gateway`) as an isolated baseline.
  - Highlights **NEW** (possible intruder), **CHANGED** (IP/MAC/name changes, `±ports`, or risk escalations), and **OFFLINE** devices with clean corner-patch triangles, frames, halo status dots, a Changes Banner, and 1-click **Accept Baseline**.
  - **Scheduled Watch Mode (Desktop):** Auto-rescans every `2 / 5 / 15 / 30 min` with native desktop/tray notifications whenever new or changed hosts appear.
  - **Android Wi-Fi Watchdog:** Uses Android `JobScheduler` and is best-effort, not an exact-interval alarm; scans require Wi-Fi connectivity. Its first populated scan establishes the network baseline and can still alert on high/critical findings. Quiet hours defer alerts.
  - **Subnet / VLAN Profiles (Desktop):** Save and switch between multiple named VLANs/subnets in one click.
- **Sysadmin Quick Tools, Visual IPAM, Diagnostic Toolbox & Headless CLI Automation:**
  - **SNMP Physical Switch Port Mapper & Visual Switch Front-Panel (SNMPv2c + SNMPv3 USM & PoE):** Walks IEEE 802.1D `BRIDGE-MIB`, `Q-BRIDGE-MIB`, `IF-MIB`, and `POWER-ETHERNET-MIB` (with pure-stdlib SNMPv3 SHA-256/SHA-1 auth) to render a live rack-switch faceplate (port UP/DOWN LEDs, speeds, PoE Watts, connected devices) and physical switch-to-client edges in the Topology Map.
  - **Chronological Network Event Timeline & Per-Host Uptime %:** Tracks every join, departure, MAC/port change, and risk escalation over time with cumulative per-host Uptime % across scans.
  - **Wi-Fi 2.4 / 5 / 6 GHz Channel Congestion & Evil-Twin SSID Analyzer:** Bell-curve RF overlap graph, cleanest channel recommendations, and Evil-Twin AP detection on Desktop; live zero-location-permission Wi-Fi signal dBm stability monitor on Android.
  - **24/7 Self-Hosted Web Dashboard, Docker Agent & Local MCP Server (`--web`, `--mcp`):** Deploy LANsCAN on a Raspberry Pi, Proxmox LXC, or Docker container for continuous monitoring with a live Web UI, REST API (`/api/*`), and standard Model Context Protocol (MCP) stdio server for local AI/CLI tooling.
  - **Opt-In SSH Deep Host Inspector, Custom Action Scripts & IP List Import:** Uses existing SSH keys (`BatchMode=yes`, zero stored passwords) to pull OS, CPU/load, RAM, disk %, uptime, and running Docker containers; plus `.txt`/`.csv` target import and safe custom host command templates.
  - **Zero-Cloud Local LAN-to-LAN Throughput Benchmark (`--speedtest-server`):** Built-in TCP stream benchmark (:5209) + optional `iperf3` client measuring real Wi-Fi/Ethernet Download & Upload Mbps between Desktop, Server, and Android.
  - **Visual `/24` IPAM Subnet Utilization Grid:** Interactive utilization heatmap with color + non-color state markers, live utilization KPIs, and **"Suggest Next Unobserved Candidate IP"** with 1-click copy. Both Desktop and Android distinguish scanned no-response candidates from unscanned addresses — a no-response address is only a candidate, not proof of an available DHCP lease.
  - **Built-in Diagnostic Toolbox (Desktop & Android):** Multi-record RFC 1035 **DNS Inspector + SPF/DMARC Health**, hop-by-hop **Traceroute** (LAN / CGNAT / Public scope), **TCP:43 WHOIS**, opt-in **Public IP / Double-NAT (CGNAT) detector**, **IPv4/IPv6 CIDR & VLAN Subnet Calculator**, and **Latency & RFC 3550 Jitter Sparkline Monitor**.
  - **1-Click Remote Launchers & Utilities:** Wake-on-LAN, 5× Ping diagnostics, **RDP / VNC / SMB Share Browser / SFTP / SSH** launchers, and full `1–65535` Deep Scan.
  - **1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Check:** Local-network audit summary (`NO CAMERA SIGNALS` / `REVIEW RECOMMENDED` / `CAMERA DETECTED`) with covert-camera port probing (printer spoolers strictly excluded) and a physical inspection checklist for offline, cellular, or SD-card cameras.
  - **Self-Contained Executive HTML / Print-to-PDF Audit Reports:** Zero-CDN dark/print-ready executive report featuring A+ to F Security Grade, inline SVG Network Topology Map, category breakdown, Security & Offline CVE findings, UPnP WAN forwards, TLS expiry table, and full Host Inventory.
  - **Headless CLI Mode (`--scan`, `--diff`, `--fail-on-changes`, `--fail-on-risk`, `--wol`):** Run LANsCAN from cron, systemd timers, SSH sessions, or monitoring scripts with zero GUI dependencies and JSON/CSV/Markdown/Table output.
- **Context-Aware Security Auditing, Offline CVE Engine & IPv6 Rogue-RA Detection:**
  - **100% Offline CVE & EOL Banner Risk Engine:** Flags high-impact real-world exposures (OpenSSH regreSSHion `CVE-2024-6387`, Apache `2.4.49/2.4.50` `CVE-2021-41773`, SMBv1 `CVE-2017-0144`, `vsftpd 2.3.4`, outdated Dropbear/Exim/Nginx/IIS/PHP/RouterOS, deprecated SSL/TLS) completely offline with zero cloud telemetry.
  - **IPv6 Full Neighbor Discovery (`ff02::1` / `ff02::2`) & Rogue-RA Detection:** Maps link-local & global IPv6 addresses onto hosts and alerts on unauthorized IPv6 Router Advertisements.
  - Every security finding explains **What is going on**, **Why it matters**, and **What to do**, with smart device context and 1-click **Authorized Finding Suppression**.
  - Includes **Firewall Posture**, **TLS Certificate Expiry Tracker**, unauthenticated service checks (Redis, Docker API, VNC, MQTT, Elasticsearch, Memcached, etcd, anonymous FTP/rsync, SMB guest shares), Nmap **NSE Security & Vulnerability Audits** (Desktop), duplicate MAC detection, and a **Missing-PTR DNS Fix Generator** (AdGuard Home YAML, `/etc/hosts` / Pi-hole, `dnsmasq`).
- **Desktop Aggressive Mode (Single `pkexec` Prompt on Linux):**
  - Layer-2 **`arp-scan`**, **TCP SYN (`-sS`)**, **OS & kernel fingerprinting (`nmap -O`)**, **top LAN UDP services**, **Rogue / Multiple DHCP Server Detector**, and **Passive Layer-2 LLDP / CDP Switch Listener**.
- **Android Companion Features (Material 3, Zero Location Permissions):**
  - Adaptive **Tablet split-view + Phone layout**, Light/Dark/System theme, matching color palettes, **Pull-to-Refresh**, **swipeable host actions** (swipe right for Quick Ping / WoL, swipe left for Quick Category Picker), **swipeable Host Detail tabs**, proper back-gesture navigation stack, live **Wi-Fi Link Inspector** (signal dBm, band/channel, link speed, Wi-Fi 4/5/6/6E/7), **5× Ping Diagnostics**, Wake-on-LAN, Full `1–65535` Deep Scan, and Markdown Share export.
- **Scalable Large-Subnet Engine (`/16` / `255.255.0.0`, up to 65,534 Hosts):**
  - Passive-first discovery + prioritized `/24` chunked Turbo Sweep streams live results immediately on massive subnets (with a 1-click **Local `/24`** quick-scope helper on both Desktop and Android).
- **Proxmox VE Hypervisor Auto-Topology, Storage/OOM Alerts, Home Assistant MQTT, Editable Diagrams & Android Hub Sync (`v1.6.0`):**
  - Opt-in read-only **Proxmox VE REST API (`PVEAPIToken`)** & key-only SSH Docker/Podman discovery nests VMs/LXCs under their parent hypervisor in Topology and alerts at `≥ 85% / 95%` storage pool or `≥ 90%` RAM utilization (Timeline, Webhooks, Prometheus).
  - **Zero-Cloud Android ↔ `--web` Hub Live Companion Sync:** Connect Android directly to your self-hosted `--web` server over LAN, WireGuard, or Tailscale to view Desktop/Docker SNMP, Proxmox VM nesting & Event Timelines and trigger remote scans.
  - **Pure-Stdlib Home Assistant MQTT 3.1.1 Auto-Discovery:** Exposes every LAN host as a Home Assistant `device_tracker` (`home`/`not_home`) plus 5 Hub sensors, alongside Telegram, Pushover, and Microsoft Teams webhooks.
  - **Editable Topology Diagram Exports:** Export custom-arranged topologies to **Draw.io (`.drawio`)**, **Mermaid (`.mmd`)**, and **Microsoft Visio (`.vsdx`)** from Desktop, Web Hub, CLI (`--export-diagram`), and MCP.
- **CISA KEV Threat Intel, Authorized Quarantine, IP Conflict & Lease History, and BLE Tracker Check (`v1.7.1`):**
  - **1-Click Offline CISA KEV Pack Updater** (`--update-cve-db` / Desktop *Enterprise Monitor*): stays 100% offline during scans while tagging actively exploited vulnerabilities with `[CISA KEV]` across Desktop & Android.
  - **Opt-In Authorized Infrastructure Quarantine (Zero ARP Spoofing):** Isolate or release hosts cleanly via SNMPv2c Switch Port `ifAdminStatus`, UniFi Controller, AdGuard Home, or OPNsense Firewall Alias with mandatory exact-target confirmation.
  - **Live IP-Conflict Detector & Per-IP Lease History Audit:** Click any cell in the Visual `/24` IPAM Grid (or use `--ip-history` / `--ip-conflicts` / MCP `get_ip_history`) to inspect historical IP holders and 24h multi-MAC conflicts.
  - **BLE Tracker & Covert-Camera Add-on:** Flags nearby AirTags, SmartTags, Tile trackers, and V380/ESP32-CAM BLE setup beacons inside the Travel Hidden Camera Check.
- **Deep SSH/WinRM Asset Inventory, Wi-Fi AP Auto-Topology, SPAN/PCAP JA4 & p0f Passive Decoder, and OT-Safe Industrial Mode (`v1.8.0`):**
  - **Expanded Opt-In Deep SSH / WinRM Inventory (*Enterprise Monitor → Deep Asset & PCAP*):** Key-only SSH (Linux) and opt-in WinRM/PowerShell (Windows) deep audit collecting installed software packages, pending updates/hotfixes, hardware/BIOS serial (auto-saved to Mini-DCIM), and mounted disk / ZFS pool health alerts (`≥ 85%` / `≥ 95%`).
  - **UniFi & MikroTik Wi-Fi Client → Access Point Auto-Topology (*Topology → Auto-Link Wi-Fi APs*):** Read-only controller connectors map wireless clients by MAC/IP to their exact Access Point with `SSID · Band · RSSI dBm` dashed links.
  - **SPAN/TAP Passive Packet Decoder & Offline `.pcap` Analyzer (`--analyze-pcap` / *Deep Asset & PCAP*):** Pure-stdlib Ethernet + 802.1Q VLAN tag + p0f-style TCP SYN passive OS fingerprinter + JA4-format TLS ClientHello fingerprinter.
  - **Explicit `OT-Safe (Low-Impact)` Scan Mode (`--mode ot_safe`):** Desktop performs read-only Modbus TCP (`:502`) and OPC UA (`:4840`) probes. Android uses a more conservative profile limited to ICMP and a small TCP discovery allowlist, skips multicast/application-layer discovery and service fingerprinting, and caps targets at 1,024 addresses. Raw printer spooler ports are excluded.
- **Portable USB Mode, Live SPAN Streaming, Cross-Router SNMP ARP, Safe Printer-MIB, SMB2 Signing Audit & Declarative JSON Plugins (`v1.9.0`):**
  - **Zero-Install Portable USB Mode (`--portable` / `lanscan_portable.marker` / `LANsCAN-Portable-2.0.16-win64.zip`):** Carry LANsCAN on a field-tech USB stick — stores all baselines, custom labels, plugins, and reports under `./lanscan_data/` with zero footprint on client PCs.
  - **Live Continuous SPAN/TAP Mirror Streaming (`--span-iface <nic>`, `GET /api/span`) + Promiscuous Sniffer Detector:** Continuously decodes 802.1Q VLAN IDs, p0f passive OS guesses, and JA4 TLS ClientHello fingerprints live off a switch mirror port, plus detects NICs running in promiscuous packet-sniffing mode.
  - **Field Sysadmin Pro Suite (*Enterprise Monitor → Field Pro & Plugins*):** Cross-router SNMP ARP MAC resolution (`IP-MIB::ipNetToMediaPhysAddress`) across Layer-3 VLANs, 100% safe UDP-161 SNMP `Printer-MIB` toner/ink % & page counters (still zero contact with raw printer ports `515, 9100–9107`), and pure-stdlib SMB2 signing/writable-share risk auditing.
  - **Declarative Zero-Code-Execution JSON Discovery Plugin SDK (`~/.config/netscan/plugins/*.json`, `--list-plugins`, `--create-sample-plugin`):** Safely extend device classification, summary tags, and custom security advisories across Desktop, CLI, Web Hub, and Android with zero arbitrary code execution risk.
- **Offline OS/App EOL Engine, Hybrid Cloud Connectors, BACnet/EtherNet-IP OT, Web Hub 2.0 (RBAC + iOS PWA + IPAM) & Android First-Scan Naming Upgrade (`v2.0.0`):**
  - **Rock-Solid Android First-Scan Naming (`LanScanner.kt`, `ProtocolProbes.kt`):** Added post-wake batched multicast mDNS reverse-PTR, smoothed DNS/NetBIOS/mDNS retry pacing with transaction-ID verification, and a calm Post-Stage-3 Naming Rescue Pass so sleeping Wi-Fi devices resolve cleanly on **Scan #1** instead of taking 2–3 scans.
  - **100% Offline OS/App End-of-Life (EOL) & Deep-Package CVE Engine (`--eol-report`, `GET /api/eol`, Desktop & Android):** Flags End-of-Life OSes & runtimes (Windows 7/8/10, Server 2012, Ubuntu 18/20.04, Debian ≤10 & Debian 11 Bullseye, CentOS 7, Proxmox 7, ESXi 7.0, RouterOS v6, OpenSSL 1.1.1 on both Desktop & Android, plus CentOS 8, Proxmox 6, ESXi 6.5/6.7, PHP 7/8.0/8.1, and installed package CVEs on Desktop/CLI/Web) with an `A–F` Lifecycle Grade, including distro-backport-aware `CVE-2024-6387` (regreSSHion) checks (Debian 12 `+deb12u3+` & Ubuntu USN-6859-1) across both platforms.
  - **Hybrid Cloud & Infrastructure Connectors:** Read-only pure-stdlib parsers & connectors for **TrueNAS SCALE** (ZFS health + VMs), **Kubernetes / k3s** (nodes & LoadBalancer/NodePort services), **Tailscale / Headscale mesh VPN**, and **Windows Hyper-V** alongside Proxmox VE & Docker.
  - **Expanded Read-Only Industrial & Building OT Decoders:** Pure-stdlib **BACnet/IP (`UDP 47808` Who-Is/I-Am)** and **EtherNet/IP CIP (`UDP 44818` ListIdentity)** probes complementing Modbus TCP & OPC UA in `OT-Safe` mode.
  - **Web Hub 2.0 (`--web`, `--web-add-user`):** Pure-stdlib **Multi-User RBAC** (`viewer` / `operator` / `admin` with PBKDF2-HMAC-SHA256 + signed cookies + `GET /api/audit-log`), native **SMTP/STARTTLS email alerting**, live **Browser `/24` IPAM Quick Map**, and an **installable Mobile / iOS Home-Screen PWA** (`/manifest.json` + `/sw.js`).
- **Accessibility, Safe Timeline Undo & Hub/Local Separation (`v2.0.12–v2.0.15`):**
  - WCAG AA contrast across Light, Dark, and System themes, visible keyboard focus rings, responsive Desktop header overflow menu, accessible Topology side panel / Android device list, searchable grouped Enterprise Monitor sidebar, safe **Undo Clear** on Timeline, and strict Hub vs. local scan/baseline separation on Android.
- **Built-In Release Update Checker:**
  - Optional read-only GitHub Releases update check on Desktop and Android FOSS builds (zero telemetry; disabled automatically in Google Play builds for Play Policy compliance).

---

## Installation (Android, Windows 11, macOS & All Popular Linux Distros)

Download pre-built packages from the [**GitHub Releases**](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) page (includes `SHA256SUMS.txt`):

### Android (Phones & Tablets — Material 3)
1. Download **`LANsCAN-2.0.16-android.apk`** from [Releases](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) and install on Android 8.0+ (adaptive tablet split-view + phone layout, Light/Dark Material 3 theme, 38,900+ offline OUI database, built-in FOSS update notifier, and zero location/tracking permissions).
2. *(Google Play bundle `LANsCAN-2.0.16-android-play.aab` is also built automatically for Play Console upload; see [PRIVACY.md](PRIVACY.md).)*

### Windows 10 / 11 (x64 Installer `.exe` & Zero-Install Portable USB `.zip`)
1. Download **`LANsCAN-Setup-2.0.16-x64.exe`** (or zero-install **`LANsCAN-Portable-2.0.16-win64.zip`** for USB sticks — saves all data in `./lanscan_data/`) from [Releases](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases) and run it.
   - *(Note: Because the installer is currently unsigned, Windows SmartScreen may show "Windows protected your PC" — click **More info → Run anyway**.)*
2. Works completely standalone out of the box (built-in Python TCP scanner, mDNS via `zeroconf`, multi-resolver DNS, NetBIOS, SNMP, IPP, TLS cert inspection, and IEEE OUI vendor lookup).
3. *(Optional)* Install [Nmap](https://nmap.org/download.html#windows) if you also want Nmap NSE vulnerability auditing — LANsCAN detects `nmap.exe` automatically.

### macOS (Apple Silicon & Intel — `.dmg`)
1. Download **`LANsCAN-2.0.16-macos.dmg`** from [Releases](https://github.com/MrLundaa/LundaaDK-LANsCAN/releases), open the disk image, and drag **`LANsCAN.app`** into **`Applications`**.
   - *(Note: Because the `.app` bundle is currently unsigned/notarized, macOS Gatekeeper may warn on first launch — right-click **`LANsCAN.app` → Open**, or run `xattr -cr /Applications/LANsCAN.app` in Terminal.)*
2. Works standalone out of the box with all native Python discovery layers, mDNS/Bonjour, SNMP, IPP, TLS inspection, and the full 38,900+ offline IEEE OUI database.
3. *(Optional)* Install Nmap via Homebrew (`brew install nmap`) if you also want Aggressive Mode OS fingerprinting and Nmap NSE vulnerability auditing.

### Arch Linux / CachyOS / Manjaro / EndeavourOS
```bash
sudo pacman -U lanscan-2.0.16-1-any.pkg.tar.zst

# Recommended optional discovery tools:
sudo pacman -S nmap arp-scan avahi bind samba nfs-utils openssl polkit
```

### Debian / Ubuntu / Linux Mint / Pop!_OS
```bash
sudo apt install ./lanscan_2.0.16_all.deb

# Recommended optional discovery tools:
sudo apt install nmap arp-scan avahi-utils dnsutils samba-common-bin smbclient nfs-common openssl
```

### Fedora / RHEL / Rocky / AlmaLinux / openSUSE
```bash
# Fedora / RHEL:
sudo dnf install ./lanscan-2.0.16-1.*.noarch.rpm
sudo dnf install nmap arp-scan avahi-tools bind-utils samba-client nfs-utils openssl

# openSUSE:
sudo zypper install ./lanscan-2.0.16-1.*.noarch.rpm
```

### Universal Linux Installer (Any Distro)
```bash
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
./install.sh            # User install (~/.local)
# or: sudo ./install.sh --system
```

### Python (`pipx` / `pip`), Flatpak & AppImage *(local build)*
> **Note:** Flatpak and AppImage are currently built locally from the repository scripts below rather than hosted on Flathub or GitHub Releases.

```bash
# pipx (from the GitHub Release wheel):
pipx install lanscan-2.0.16-py3-none-any.whl

# Flatpak (build & install locally from a cloned repo):
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.mrlundaa.LANsCAN.yml

# AppImage (build locally from a cloned repo; requires appimagetool):
./packaging/appimage/build_appimage.sh
```

### Run Directly From Source, Headless CLI & Tests
```bash
./netscan.sh
./netscan.sh --version

# Headless CLI scan (auto-detect subnet, JSON export, exit 2 on intruders/changes):
python3 main.py --scan auto --diff --fail-on-changes --format json --out scan.json

# Fail on HIGH/CRITICAL security risks (exit 3) or send Wake-on-LAN:
python3 main.py --scan 10.10.0.0/24 --mode quick --fail-on-risk high
python3 main.py --wol AA:BB:CC:DD:EE:FF

# Run Desktop automated unit tests:
python3 -m unittest discover -s tests -v

# Run Android unit tests:
cd android && ./gradlew testFossDebugUnitTest testPlayDebugUnitTest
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

Copyright © 2026–2027 **MrLundaa (LundaaDK)** ([github.com/MrLundaa](https://github.com/MrLundaa)). Licensed under the **GNU General Public License v3.0 or later** ([LICENSE](LICENSE)).  
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full dependency & external tool notices, [SECURITY.md](SECURITY.md) for responsible use guidelines, and [docs/USER_MANUAL.md](docs/USER_MANUAL.md) for the complete manual.
