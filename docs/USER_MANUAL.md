# LANsCAN — Complete User Manual & Setup Guide

**Applies to:** Linux · Windows 11 · macOS · Android (Phone & Tablet) · Headless CLI · 24/7 Docker / Raspberry Pi Web Hub · Local MCP Server  
**License:** GNU General Public License v3.0 or later (`GPL-3.0-or-later`)  
**Privacy & Independence:** 100% Local & Self-Contained · Zero Cloud · Zero Telemetry · Zero Required Third-Party Scanners

---

## Table of Contents
1. [Quick Start & Installation](#1-quick-start--installation)
2. [Scan Modes Explained (Including OT-Safe Mode)](#2-scan-modes-explained-including-ot-safe-mode)
3. [Device Categories, Custom Labels, Appearance & Family Theme](#3-device-categories-custom-labels-appearance--family-theme)
4. [Per-Network Memory, Watch Mode, Timeline & Uptime](#4-per-network-memory-watch-mode-timeline--uptime)
5. [Interactive Editable Network Topology Map, Wi-Fi AP Auto-Link, Proxmox Nesting & Diagram Exports](#5-interactive-editable-network-topology-map-wi-fi-ap-auto-link-proxmox-nesting--diagram-exports)
6. [Visual Switch Front-Panel (SNMPv2c & SNMPv3 AES-128 + PoE + LLDP/VLAN)](#6-visual-switch-front-panel-snmpv2c--snmpv3-aes-128--poe--lldpvlan)
7. [Visual `/24` IPAM Grid, DHCP Pool Sync, IP-Conflict & Lease History](#7-visual-24-ipam-grid-dhcp-pool-sync-ip-conflict--lease-history)
8. [Wi-Fi Channel Congestion, Evil-Twin Detector & 2D Floorplan Heatmap](#8-wi-fi-channel-congestion-evil-twin-detector--2d-floorplan-heatmap)
9. [Sysadmin Diagnostic Toolbox & LAN vs. WAN Speed Tests](#9-sysadmin-diagnostic-toolbox--lan-vs-wan-speed-tests)
10. [Security Auditing, Offline CISA KEV, Authorized Quarantine & Travel Spy-Cam / BLE Check](#10-security-auditing-offline-cisa-kev-authorized-quarantine--travel-spy-cam--ble-check)
11. [Host Remote Actions, Deep SSH/WinRM Inventory & Config Drift Backups](#11-host-remote-actions-deep-sshwinrm-inventory--config-drift-backups)
12. [Enterprise Monitor: SPAN/PCAP JA4 & p0f, NetFlow/sFlow, Syslog, 30s Uptime, AD/LDAP, NetBox & MQTT](#12-enterprise-monitor-spanpcap-ja4--p0f-netflowsflow-syslog-30s-uptime-adldap-netbox--mqtt)
13. [24/7 Self-Hosted LANsCAN Web Hub & Android Live Companion Sync Guide](#13-247-self-hosted-lanscan-web-hub--android-live-companion-sync-guide)
14. [Headless CLI, Automation Exit Codes & Local AI MCP Server](#14-headless-cli-automation-exit-codes--local-ai-mcp-server)
15. [Independence, Printer Safety, Privacy & Troubleshooting FAQ](#15-independence-printer-safety-privacy--troubleshooting-faq)

---

## 1. Quick Start & Installation

### Installing LANsCAN
- **Linux:** Install the `.pkg.tar.zst` (Arch/CachyOS/Manjaro), `.deb` (Debian/Ubuntu/Mint), `.rpm` (Fedora/RHEL/openSUSE), `pipx install lanscan-*.whl`, run `./install.sh` / `./netscan.sh` from source, or build a local Flatpak (`packaging/flatpak/io.github.mrlundaa.LANsCAN.yml`) or AppImage (`packaging/appimage/build_appimage.sh`) from the repository *(Flatpak and AppImage are local-build targets and are not currently hosted on Flathub or GitHub Releases)*.
- **Windows 10 / 11:** Run `LANsCAN-Setup-<ver>-x64.exe`, or extract **`LANsCAN-Portable-<ver>-win64.zip`** straight onto a USB stick for **Zero-Install Portable USB Mode** (stores all configs, baselines, plugins & reports in `./lanscan_data/` and leaves zero files on client PCs; also works on Linux/macOS via `--portable` or placing a `lanscan_portable.marker` file beside the app).
- **macOS (Apple Silicon & Intel):** Open `LANsCAN-<ver>-macos.dmg` and drag `LANsCAN.app` to **Applications** *(if unsigned Gatekeeper warns on first launch, right-click `LANsCAN.app` → **Open**, or run `xattr -cr /Applications/LANsCAN.app`)*.
- **Android (8.0+ Phone & Tablet):** Install `LANsCAN-<ver>-android.apk` (FOSS build with built-in GitHub release checker) or Google Play build. Zero location or tracking permissions are required.

### Your First 60-Second Scan
1. Launch LANsCAN. It automatically detects your active network interface, subnet (e.g. `10.10.0.1-254` or `192.168.1.1-254`), default gateway, and DNS servers. *(On huge `/16` networks, click the 1-click **Local `/24`** button if you want to focus only on your immediate `/24`.)*
2. Click **Scan** (default **Full Smart Scan**):
   - **Stage 1 (Discovery):** Passive multicast/broadcast listeners (mDNS/Bonjour, SSDP, Ubiquiti UDP 10001, MikroTik MNDP, Netgear NSDP, WS-Discovery/ONVIF, NetBIOS, IPv6 Neighbors) + active ICMP/TCP/ARP sweep.
   - **Stage 2 (Naming & Vendor):** Multi-resolver Reverse DNS (PTR across every configured DNS server), mDNS, NetBIOS, LLMNR, SNMP `sysName`, Google Cast, and 38,900+ offline IEEE OUI vendor lookup.
   - **Stage 3 (Fingerprinting & Security):** Curated port scan (~206 ports — raw printer ports `515` and `9100–9107` are **strictly excluded**), HTTP/HTTPS title & favicon hashing, TLS certificate & expiry inspection, Shadow-AI checks, universal Game Server detection, and Offline CVE / CISA KEV security evaluation.
3. Click any host row (or swipe a card on Android) to inspect open ports, TLS certificates, switch port location, security findings, and 1-click launchers (**Web UI, SSH, RDP, VNC, SMB, SFTP, Wake-on-LAN, Ping**).

---

## 2. Scan Modes Explained (Including OT-Safe Mode)

| Mode | Platforms | Best For | Speed | What It Does |
| :--- | :--- | :--- | :--- | :--- |
| **Quick** | Desktop, CLI, Android | Fast "who is online?" check | ~5–10s | Host discovery, naming, MAC/OUI vendor lookup, and baseline diffing (skips full port scan). |
| **Full Smart** *(Default)* | Desktop, CLI, Android | Everyday homelab & office audits | ~15–35s | Discovery + naming + ~206 curated ports + HTTP/TLS/SNMP/Game/Shadow-AI/CVE fingerprinting. |
| **OT-Safe (Low-Impact)** | Desktop, CLI (`--mode ot_safe`), Android | Fragile PLCs, RTUs, medical devices, legacy IoT & sensitive printers | ~10–25s | Strictly caps targets at `1,024` addresses, skips LAN-wide multicast/broadcast storms, disables `pkexec` elevation, excludes printer spoolers (`515, 9100–9107`), and scans only 13 conservative ports (`22, 80, 102, 161, 443, 502, 1883, 2404, 4840, 8080, 8443, 20000, 44818`). Desktop runs strictly read-only **Modbus TCP (`:502` MEI 43/14)**, **OPC UA (`:4840` HEL/ACK)**, **EtherNet/IP CIP (`UDP 44818` ListIdentity)**, and **BACnet/IP (`UDP 47808` Who-Is/I-Am)** probes; Android uses an even more conservative profile limited to ICMP + 5 OT discovery ports and skips application-layer service fingerprinting. |
| **Aggressive (Privileged)** | Desktop, CLI (`--privileged`) | Deep Linux/macOS sysadmin audits | ~30–60s | Adds Layer-2 ARP sweep, TCP SYN (`-sS`), OS kernel fingerprinting, top LAN UDP services, Rogue DHCP detection, and passive LLDP/CDP switch listening (single `pkexec` elevation prompt on Linux). |
| **Security Audit** | Desktop, CLI | Hardening & compliance checks | ~45–90s | Full Smart + optional Nmap NSE vulnerability & TLS cipher audits (if `nmap` is installed). |
| **Deep (All 65,535 Ports)** | Desktop, CLI, Android | Investigating a single suspicious or unknown host | Slow | Scans every TCP port `1–65535` (still excluding `515` & `9100–9107`). Best triggered per-host via **Deep Scan** inside Host Details. |

---

## 3. Device Categories, Custom Labels, Appearance & Family Theme

- **19 Built-In Categories:** Routers & Gateways, Switches & Wi-Fi APs, DNS Servers, Web Servers & Proxies, Servers/VMs, Game Servers, NAS & Storage, PCs & Laptops, Phones & Tablets, TVs & Streaming, Audio & AV Receivers, Gaming Consoles, Cameras & Security, Smart Home & Hubs, Printers, 3D Printers, VoIP & Intercoms, UPS/Solar/Sensors, and Uncategorized.
- **Custom Categories & MAC-Keyed Overrides:** Create unlimited custom categories (e.g. *Lab Gear*, *Kids' Devices*, *Studio Audio*) with your own badge colors. Reassigning a host's category or setting a friendly **Custom Label** persists automatically by MAC/IP across all future scans.
- **Unified Desktop & Android Family Theme & Accessibility:** Both Desktop and Android share the Midnight Slate + Royal Blue + Electric Sky design system, 19 matching device-category vector icons, **Dark / Light / System** theme toggle (Desktop toolbar **Theme** button resolves OS dark/light preference automatically; Android **Settings → Appearance**), and multiple customizable color palettes (**Classic**, **Vibrant**, **High-Contrast**, **Colorblind-Safe**) with optional subtle row tinting. Desktop enforces WCAG AA contrast across Light and Dark themes, visible keyboard focus rings across controls, and a responsive header **More…** overflow menu so actions remain reachable on narrower windows without clipping.

---

## 4. Per-Network Memory, Watch Mode, Timeline & Uptime

- **Isolated Per-Network & Mode-Aware Baselines:** LANsCAN keys each saved network strictly by exact `(target_range + gateway_ip)` and remembers the scan mode used to create it, so switching between home/office VLANs never mixes baselines and switching scan modes (e.g. `Full Smart` ↔ `Quick` or `OT-Safe`) compares only overlapping discovery/port scopes instead of firing false `-ports`, `Name changed`, or `OFFLINE` alerts.
- **Intruder & Change Diffing:** Every scan compares against the saved baseline and highlights:
  - **NEW** (amber — possible unknown/intruder device)
  - **CHANGED** (blue — IP/MAC swap, hostname change, `±ports`, or risk escalation)
  - **OFFLINE** (muted — previously seen baseline device currently unreachable)
  - Click **Accept Baseline** once you've verified legitimate changes.
- **Scheduled Watch Mode (Desktop) & Wi-Fi Watchdog (Android):**
  - Desktop: Enable **Watch** (`2 / 5 / 15 / 30 min`) for automatic rescans, persistent per-network alert deduplication, quiet-hours / host-snooze filtering, and native desktop/tray or webhook notifications.
  - Android: Configure **Settings → Wi-Fi Watchdog & Alerts** (`15m / 30m / 1h / 3h`), optional **Quiet Hours**, and optional webhook alerts in the same formats as Desktop: Discord, Slack, Microsoft Teams, Telegram (`https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>`), Pushover (`https://api.pushover.net/1/messages.json?token=<app>&user=<key>`), ntfy, Gotify (`https://<server>/message?token=<app-token>`), or any other URL as generic JSON (`source`, `severity`, `title`, `message`, `alerts`). Redirects are never followed. Android uses `JobScheduler`, so intervals are best-effort minimums requiring Wi-Fi connectivity (not exact-time alarms). Its first populated scan establishes the network baseline while still alerting on high/critical findings, deduplicating repeat alerts per network, and deferring alerts during quiet hours.
  - **Transport & Secret Hygiene:** Remote Hub and webhook URLs require **HTTPS** (cleartext `HTTP` is restricted to private LAN/VPN/local addresses). Android encrypts stored Hub tokens and webhook URLs locally with `AndroidKeyStore` AES-GCM; Desktop restricts `settings.json` to owner-only permissions (`0600`) on POSIX systems.
- **Event Timeline, Undo Clear & Per-Host Uptime %:** Open **Tools → Network Event Timeline & Uptime** (Desktop) or the **Timeline** tab (Android) to inspect human-readable event labels (joins, departures, IP/MAC changes, quarantine actions, risk escalations) alongside each host's cumulative Uptime %. A load-limit notice appears whenever history is capped (`500` events on Desktop, `400` on Android). Clearing the timeline retains a safe **Undo Clear** snapshot that restores prior events without discarding newly recorded ones (and on Android, prevents silent overflow deletion if current plus Undo events exceed the cap).
- **Subnet / VLAN Profiles (Desktop):** Save named VLAN/subnet presets and switch between them in one click.

---

## 5. Interactive Editable Network Topology Map, Wi-Fi AP Auto-Link, Proxmox Nesting & Diagram Exports

Open via **Topology** (Desktop) or the **Hub** icon in the top bar (Android).

### Auto-Mapping & Manual Customization
1. **Auto-Link Managed Switches (SNMP):** Click **Auto-Link Switches (SNMP)** and enter your read-only SNMP community or SNMPv3 credentials. LANsCAN walks `BRIDGE-MIB`, `Q-BRIDGE-MIB` (VLAN IDs/names), and IEEE 802.1AB `LLDP-MIB` to link switches to each other and map wired hosts to exact physical ports.
2. **Auto-Link Wi-Fi APs (UniFi & MikroTik):** Click **Auto-Link Wi-Fi APs**, choose **UniFi Controller** or **MikroTik RouterOS REST**, and enter read-only credentials (never stored on disk). Wireless clients automatically snap under their exact Access Point with `SSID · Band · RSSI dBm` dashed purple links!
3. **Nest Proxmox VMs & LXCs:** Click **Nest Proxmox VMs** with a read-only `PVEAPIToken` (or key-only SSH for Docker/Podman) to nest virtual machines and containers cleanly under their parent hypervisor (`VM <id>` / `LXC <id>` dashed violet links).
4. **Drag-and-Drop, Accessible Side Panel & Right-Click Editing (Desktop):**
   - Drag any device card anywhere on the canvas — coordinates save per network automatically.
   - Use the accessible **Hosts & Links** side panel to navigate nodes and upstream links by keyboard (`Enter`/double-click opens Host Inspector), alongside high-contrast pill-backed edge labels and zoom controls (`-`, `100%`, `+`, `Fit`).
   - Right-click any device to **Connect Upstream To…**, toggle **Wired (LAN)** vs **Wireless (Wi-Fi)**, set a custom **Port / SSID Label**, or **Reset to Auto-Detected**.
   - Double-click any node to open its full Host Inspector.
5. **Android Editable Topology:** Open Topology on Android and **long-press any device** (or open the **Device list** sheet) to inspect it and choose its upstream Switch/AP, Wired vs. Wi-Fi link style, and custom port/AP label.
6. **Editable Diagram Exports (`.drawio`, `.mmd`, `.vsdx`, `.png`):** Click **Export Diagram** (or use CLI `--export-diagram` / Web `/api/topology.{drawio,mmd,vsdx}` / MCP `export_topology_mermaid`) to export your customized layout directly into **Draw.io**, **Mermaid**, **Microsoft Visio**, or **PNG**.

---

## 6. Visual Switch Front-Panel (SNMPv2c & SNMPv3 AES-128 + PoE + LLDP/VLAN)

Open via **Tools → Visual Switch Front-Panel** (Desktop) or **Tools → Switch Panel** (Android).

### Enabling Read-Only SNMP on Your Managed Switch (One-Time Setup)
Managed switches disable SNMP by default. Enable **read-only SNMP (UDP 161)** once:
- **Ubiquiti UniFi:** *Settings → System → Advanced → SNMP* → Enable SNMPv2c (e.g. community `public`) or SNMPv3 → Apply.
- **TP-Link Omada / JetStream:** *Settings → Services → SNMP* (or Switch UI → *SNMP → SNMP Config*) → Enable read-only.
- **Netgear Smart / Managed:** *System → SNMP → SNMP Configuration* → Enable + Read-Only community.
- **Cisco / Aruba / HP:** `snmp-server community public RO` (or configure an SNMPv3 USM SHA-256 + AES-128 user).
- **MikroTik RouterOS:** *IP → SNMP* → Enabled.
- *Note:* Unmanaged ("dumb") desktop switches have no IP/SNMP and cannot report per-port status.

### Features Included
- **Live Rack Faceplate:** Port UP/DOWN LEDs, speeds (`100M` / `1G` / `2.5G` / `10G`), `⚡` PoE active Watts (`POWER-ETHERNET-MIB`), RX/TX traffic counters, VLAN tags, and mapped scanned devices per port.
- **Pure-Stdlib SNMPv3 `authPriv`:** SHA-256 / SHA-1 authentication with strict RFC 3414/7860 response HMAC/engineID/timeliness verification + RFC 3826 FIPS-197 AES-128-CFB encryption (zero external SNMP libraries required; SNMPv3 refuses silent fallback to SNMPv2c and SNMPv2c requires an explicit community string).
- **Switch Health & OID Explorer:** Displays CPU %, Temperature °C, Fan RPM, PSU status, SFP optical power (dBm), and lets you walk any SNMP OID subtree interactively.

---

## 7. Visual `/24` IPAM Grid, DHCP Pool Sync, IP-Conflict & Lease History

Open via **Tools → Visual /24 IPAM Utilization Grid** (Desktop) or **Tools → IPAM Grid** (Android).

- **Color + Symbol Utilization Heatmap:** Displays `.0`–`.255` with both category colors and non-color state markers so status never relies on color alone, high-contrast outlines for security risks, and clear distinctions between **Responding**, **Offline / Known**, **No Reply (Scanned Candidate)**, and **Not Scanned** cells (plus active **DHCP Lease** cells when Desktop DHCP Pool Sync is enabled). On Android, the grid adapts automatically to screen width and font scale, and clearly marks coverage as unknown for Hub results, interrupted scans, and scans in progress.
- **Suggest Next Unobserved Candidate IP:** Pick a starting offset (`.10`, `.50`, `.100`, `.200`) and copy a scanned no-response candidate address. A no-response address is only a candidate, not proof of an available lease — always verify DHCP leases and reservations before assigning a static IP.
- **Live DHCP Pool Sync (Desktop):** Query local **AdGuard Home**, **Pi-hole v6**, **OPNsense**, or **UniFi** read-only APIs to visualize pool utilization (warns at high exhaustion) and DHCP lease hostnames directly on the grid.
- **Per-IP Lease History & Live IP-Conflict Audit:** Click any cell in the Desktop IPAM Grid (or use CLI `--ip-history <ip>` / `--ip-conflicts`, Web `/api/ip-history`, MCP `get_ip_history`) to view every historical MAC/hostname/vendor that held that IP and highlight 24-hour multi-MAC IP conflicts (`IP_CONFLICT`).

---

## 8. Wi-Fi Channel Congestion, Evil-Twin Detector & 2D Floorplan Heatmap

### Wi-Fi 2.4 / 5 / 6 GHz Channel Congestion & Evil-Twin Analyzer (Desktop)
Open via **Tools → Wi-Fi 2.4 / 5 / 6 GHz Channel & Evil-Twin Analyzer**. Plots neighboring APs, RF channel overlap curves, recommends the cleanest 2.4 / 5 GHz channels, and alerts on potential **Evil-Twin** duplicate SSIDs running weaker or open encryption.

### 2D Wi-Fi Floorplan Signal Heatmap (Desktop & Android)
Works with **any** router/AP brand with zero Android location permission:
1. *(Desktop Optional)* Click **Load Floorplan Image** to import a PNG/JPG floorplan, or use the built-in room grid.
2. **Pin #1 (Router Baseline):** Stand right next to your main router/AP and click/tap its location on the map (`-35` to `-50 dBm`).
3. **Walk Room-to-Room:** Move to the center of each room and far corners, **pause 3 seconds** for RSSI to settle, pick a room tag, and tap/click **5–10 pins**.
4. **Interpret & Export:**
   - **Green (`≥ -60 dBm`):** Strong / Excellent
   - **Yellow (`-65` to `-74 dBm`):** Fair
   - **Red (`≤ -75 dBm`):** Weak / Dead Zone
   - Export finished heatmaps to PNG on Desktop. *(If your Desktop PC is Ethernet-only, walk with the Android app or enter dBm readings manually.)*

---

## 9. Sysadmin Diagnostic Toolbox & LAN vs. WAN Speed Tests

Open via **Tools → Sysadmin Diagnostic Toolbox** (Desktop) or **Tools → Net Tools** (Android).

- **Multi-Record DNS & Mail Security Inspector:** Pure-stdlib RFC 1035 queries (`A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CNAME`, `PTR`) plus automated **SPF**, **DMARC**, **DKIM**, and live **SMTP STARTTLS / TLS 1.3** certificate auditing.
- **Hop-by-Hop Traceroute:** Automatically labels each hop as **LAN**, **CGNAT (`100.64.0.0/10`)**, or **Public Internet**.
- **WHOIS & Double-NAT / CGNAT Detector:** Pure TCP:43 WHOIS + opt-in Public IP & CGNAT check.
- **IPv4 / IPv6 Subnet & VLAN Calculator:** Instant CIDR mask, usable range, broadcast, and VLAN splitting.
- **Latency & RFC 3550 Jitter Monitor:** 10-sample stability monitor with visual sparkline and packet-loss %.
- **1-Tap Internet (WAN) Speed & Bufferbloat Test:** Opt-in test measuring ISP Mbps + idle vs. loaded latency (**Bufferbloat Grade `A+` to `F`**). Makes zero external traffic until clicked.
- **Zero-Cloud Local LAN-to-LAN Wi-Fi Speed Test (`:5209`):**
  1. On a Desktop PC or server on your LAN, open *Toolbox → LAN & WAN Speed* → click **Start Local SpeedTest Server (`:5209`)** (or run `lanscan --speedtest-server`).
  2. On Android or another PC, enter **that server's LAN IP** (not your router IP!) and click **Run Local LAN Speed Test** to measure real Wi-Fi/Ethernet Download & Upload Mbps locally. *(Also supports optional `iperf3` on port `5201` if installed.)*

---

## 10. Security Auditing, Offline CISA KEV, Authorized Quarantine & Travel Spy-Cam / BLE Check

- **Plain-English Security Findings & Honest Scope:** Every finding explains **What is going on**, **Why it matters**, and **What to do**, rated `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` with device-context awareness (e.g. an AV receiver's local telnet is `LOW`, while an exposed server telnet is `HIGH`; Cobalt Strike C2 / ARP spoofing / Rogue DHCP / unauth Docker/Redis / SMBv1 are `CRITICAL`). Health & Security results reflect reachable local-network evidence observed during the scan — they are not a full perimeter penetration test or endpoint malware scan.
- **1-Click Finding Suppression:** Authorize intentional lab services inside Host Details so your Executive Security Grade (`A+` to `F`) stays meaningful without silencing new threats.
- **Missing-PTR DNS Fix Generator:** In **Health & Security → DNS Fixes**, auto-generate copy-paste configs for **AdGuard Home YAML**, **`/etc/hosts` / Pi-hole**, and **`dnsmasq`**.
- **100% Offline CVE & End-of-Life (EOL) Engine + 1-Click CISA KEV Pack Updater:**
  - Scans run 100% offline using built-in CVE & OS/Software End-of-Life (EOL) signatures (flagging Windows 7/8/10, Server 2012, Ubuntu 18/20.04, Debian ≤10 & Debian 11 Bullseye, CentOS 7, Proxmox 7, ESXi 7.0, RouterOS v6, and OpenSSL 1.1.1 across Desktop, Android, CLI `--eol-report`, Web `/api/eol`, and MCP `get_eol_report`, plus CentOS 8, Proxmox 6, ESXi 6.5/6.7, PHP 7/8.0/8.1, and upcoming-EOL rules on Desktop/CLI/Web/MCP).
  - OpenSSH checks never confuse Debian SSH package revisions (`Debian-N`) with Debian OS releases, and `CVE-2024-6387` (regreSSHion, OpenSSH `8.5p1–9.7p1`) recognises verified Debian 12 (`+deb12u3+`, DSA-5724-1) and Ubuntu (USN-6859-1) backports — including prefix-less banners like `-2+deb12u10` — downgrading other in-range distro builds to `MEDIUM` ("verify patch level") while keeping `HIGH` for non-distro builds.
  - Optionally click **Update Offline CISA KEV Pack** (*Enterprise Monitor → Threat Intel & Quarantine*, CLI `--update-cve-db`, or Web `POST /api/cve-pack/update`) to download and SHA-256-verify the public-domain U.S. CISA Known Exploited Vulnerabilities catalog into `~/.config/netscan/cve_pack.json`, tagging actively exploited matches with `[CISA KEV]`.
- **Opt-In Authorized Host Quarantine (Zero ARP Spoofing):**
  - Open *Enterprise Monitor → Threat Intel & Quarantine* to isolate or release unauthorized hosts cleanly via real infrastructure APIs: **SNMPv2c Switch Port `ifAdminStatus=down/up`**, **UniFi Controller (`block-sta`/`unblock-sta`)**, **AdGuard Home (`disallowed_clients`)**, or **OPNsense Firewall Alias**.
  - Requires typing the exact target IP/MAC to confirm, stores zero credentials on disk, and logs `HOST_QUARANTINED` / `HOST_RELEASED` to the Event Timeline.
- **Travel / Hotel / Airbnb Hidden Camera & BLE Tracker Check:**
  - Open *Tools → Hidden Camera & Spy-Device Check* (Desktop) or *Tools → Spy Check* (Android) for a local-network audit summary (`NO CAMERA SIGNALS` / `REVIEW RECOMMENDED` / `CAMERA DETECTED`), covert-camera/RTSP probing, physical room checklist, and **Nearby BLE Tracker & Covert-Camera Scanning** on Desktop Linux (detecting AirTag, Find My, SmartTag, Tile, Chipolo, Pebblebee, V380, Tuya, and ESP32-CAM BLE beacons with RSSI proximity estimates). Network and BLE checks only detect devices reachable on the current Wi-Fi network or actively advertising over Bluetooth — they cannot find cellular, offline SD-card, or non-broadcasting cameras, so always pair them with the built-in physical inspection checklist. On Android, Spy-Cam deep probing is disabled while viewing remote Hub results so probes only run against your current local Wi-Fi.
- **Executive Print-Ready HTML / PDF Audit Reports:** Click **Export → Executive HTML Report** for a zero-CDN, print-to-PDF-ready management report with Security Grade, inline SVG Topology Map, category breakdown, Security & CISA KEV findings, UPnP WAN forwards, TLS expiry table, and full Host Inventory.

---

## 11. Host Remote Actions, Deep SSH/WinRM Inventory & Config Drift Backups

- **1-Click Launchers:** Web UI (`http://`/`https://`), SSH, RDP, VNC, SMB Share Browser, SFTP, Wake-on-LAN, 5× Ping, and Deep `1–65535` Port Scan.
- **Quick SSH / WinRM Host Inspect:** Uses existing SSH keys (`BatchMode=yes`, zero stored passwords) or Windows WinRM/PowerShell to pull OS, kernel, CPU, RAM, disk, BitLocker, uptime, and running Docker containers.
- **Expanded Deep SSH / WinRM Asset Inventory (*Enterprise Monitor → Deep Asset & PCAP*):**
  - Pulls hardware model/vendor/BIOS serial (automatically populates your Mini-DCIM serial field!), installed package count & sample packages (`dpkg` / `rpm` / `pacman` / Windows Uninstall Registry), pending OS updates / Windows KBs, and mounted disk + ZFS pool utilization alerts (`≥ 85%` WARNING, `≥ 95%` CRITICAL / DEGRADED).
- **Network Device Config Backup & Drift Diff:** Pulls running configs via SSH keys from MikroTik, Cisco IOS, EdgeOS/UniFi, OPNsense/pfSense, or Linux hosts, saves local timestamped snapshots, and renders a unified drift diff whenever a config changes.
- **Double-Confirmed Remote Reboot / Shutdown:** Requires typing the exact target IP before executing authorized remote power commands.
- **Custom Action Scripts & IP List Import:** Define reusable safe host command templates (with `{ip}`, `{mac}`, `{name}`) and import custom `.txt`/`.csv` target IP lists.

---

## 12. Enterprise Monitor: SPAN/PCAP JA4 & p0f, NetFlow/sFlow, Syslog, 30s Uptime, AD/LDAP, NetBox & MQTT

Open via **Tools → Enterprise Monitor** (Desktop). Modules are organized into a searchable, grouped navigation sidebar so every section stays readable and keyboard-accessible:

1. **Passive Traffic Sensor:** Watches ARP, mDNS, and SSDP silently with zero packets sent — logs only real join, MAC-change, or `IP_CONFLICT` events.
2. **SPAN/TAP Offline `.pcap` Analyzer & Live Mirror Streaming (*Deep Asset & PCAP* / CLI `--analyze-pcap` / `--web --span-iface eth1`):** Pure-stdlib decoder for mirrored switch `.pcap` files or live continuous SPAN/TAP interfaces extracting **802.1Q VLAN IDs** (with new-VLAN timeline alerts), **p0f-style TCP SYN passive OS guesses**, and **JA4-format TLS ClientHello fingerprints + SNI hostnames** (`GET /api/span`), plus an opt-in **Promiscuous NIC / Packet Sniffer Detector**.
3. **Field Sysadmin Pro & Declarative JSON Discovery Plugins (*Field Pro & Plugins*):**
   - **Cross-Router SNMP ARP MAC Resolution (`--router-arp-snmp <router-ip>`):** Walks `IP-MIB::ipNetToMediaPhysAddress` on your L3 router/switch to fill missing MACs and OUI vendors across routed VLANs.
   - **Safe SNMP `Printer-MIB` Supplies & Page Counters (`--printer-supplies <printer-ip>`):** Reads toner/ink %, low-supply alerts (`≤ 15%`), serial numbers, and lifetime page counts strictly over UDP 161 (zero contact with raw printer ports `515, 9100–9107`).
   - **SMB2 Signing & Writable Share Audit:** Checks SMB2/3 dialect & whether message signing is required, flagging unsigned SMB and anonymous writable shares as ransomware/lateral-movement risks.
   - **Declarative Zero-Code-Execution JSON Plugins (`~/.config/netscan/plugins/*.json`, `--list-plugins`, `--create-sample-plugin`):** Drop safe JSON match/apply rule files to customize device classification, summary tags, and security advisories with zero arbitrary code execution risk.
4. **30-Second Critical Service Uptime Monitor:** Watches `http://`, `https://`, `tcp://host:port`, and `dns://host` endpoints every 30s (also runs inside `--web` via `/api/services` and exports to Prometheus!).
5. **Hypervisor & Hybrid Infrastructure Health (*Hypervisor & Storage*):** Read-only **Proxmox VE (`PVEAPIToken`)** & **TrueNAS SCALE** REST connectors (plus key-only SSH **Docker/Podman**, **Kubernetes/k3s**, **Tailscale/Headscale**, and **Hyper-V** parsers) with automatic storage (`≥ 85% / 95%`) and RAM (`≥ 90%`) alerts across Timeline, Webhooks, and Prometheus.
6. **Home Assistant MQTT 3.1.1 Auto-Discovery:** Pure-stdlib MQTT publisher (`--mqtt-host`) exposing every LAN host as a Home Assistant `device_tracker` (`home`/`not_home` + rich JSON attributes) plus 5 Hub sensors (`Online Hosts`, `Offline Hosts`, `Security Grade`, `Security Findings`, `Down Services`).
7. **NetFlow v5 & sFlow v5 Top-Talkers Collector:** Ingests flow exports from routers/switches (`--netflow-port 2055`, `--sflow-port 6343`) to identify top bandwidth consumers.
8. **Syslog & SNMPv2c Trap Receiver:** Collects router/switch/firewall Syslog (`--syslog-port 5514`) and SNMP Traps (`--trap-port 1162`) right inside LANsCAN.
9. **Active Directory / LDAPv3 Enrichment:** Pure-stdlib LDAPv3 BER client enriching scanned hosts with AD computer descriptions, OS versions, and Organizational Units.
10. **NetBox Sync & Mini-DCIM Printable Rack/QR Labels:** Track physical Location, Rack-U, Serial #, and Warranty dates; export NetBox-ready CSV or push directly to NetBox REST API; print a clean HTML Rack & QR Asset Sticker Sheet (`Ctrl+P`).
11. **Maintenance Windows, Quiet Hours & Host Snooze:** Silence alerts during scheduled nightly reboots (e.g. `02:00–04:00`) or snooze individual hosts for `1h / 4h / 24h`.
12. **Prometheus & Grafana:** Scrape `http://<hub-ip>:8765/metrics` and import `packaging/grafana/lanscan_grafana_dashboard.json`.

---

## 13. 24/7 Self-Hosted LANsCAN Web Hub & Android Live Companion Sync Guide

### What Is the 24/7 LANsCAN Hub?
Instead of paying a monthly subscription to send your private home or office LAN inventory to a third-party cloud, LANsCAN lets you run **your own always-on 24/7 Hub** on any Linux PC, Raspberry Pi, Proxmox LXC, NAS, or Docker container — and connect your **Android app** or any web browser directly to it over your LAN, WireGuard, or Tailscale VPN.

### Step 1 — Start the 24/7 Hub on Your Server / Raspberry Pi / Docker

**Option A: Linux / Raspberry Pi / Proxmox LXC (zero GUI needed):**
```bash
# Basic 24/7 Hub on port 8765 with a secret Bearer token
lanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MY_STRONG_SECRET

# Full Enterprise Hub (Passive Sensor + Proxmox + Home Assistant MQTT + ISP Monitor + Syslog + NetFlow)
lanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MY_STRONG_SECRET \
  --passive-sniffer --isp-monitor \
  --proxmox-url https://10.10.0.200:8006 --proxmox-token "lanscan@pve!ro=YOUR-UUID" \
  --mqtt-host 10.10.0.218 \
  --syslog-port 5514 --trap-port 1162 \
  --netflow-port 2055 --sflow-port 6343 \
  --report-schedule weekly
```

**Option B: Docker Container (build locally from the repository; `host` network mode so ARP/mDNS discovery sees your real LAN):**
```bash
# Clone the repository and build the local image:
git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git
cd LundaaDK-LANsCAN
docker build -t lanscan .

# Run the 24/7 Hub container:
docker run -d --name lanscan-hub --restart unless-stopped \
  --network host \
  -e LANSCAN_PORT=8765 \
  -e LANSCAN_INTERVAL=300 \
  -e LANSCAN_TOKEN=MY_STRONG_SECRET \
  -v lanscan_data:/root/.config/netscan \
  lanscan
```
*(Or run `docker compose up -d --build` using the repository's `docker-compose.yml`.)*

**Option C: Multi-Site Branch / Remote VLAN Sync Node:**
Push a secondary VLAN or remote office into one central Hub:
```bash
lanscan --web --target 10.20.0.0/24 \
  --sync-to http://10.10.0.5:8765 \
  --site-name "Office-VLAN20" \
  --sync-token MY_STRONG_SECRET
```

### Step 2 — Connect Your Android App to the 24/7 Hub
1. Open the **LANsCAN Android app** and go to the **Settings** tab (gear icon).
2. Scroll to **24/7 LANsCAN Hub Companion Sync**.
3. Enter your Hub's URL — for example:
   - On your home/office Wi-Fi: `http://10.10.0.5:8765`
   - Over WireGuard / Tailscale from anywhere: `http://100.x.y.z:8765` (or your local HTTPS reverse-proxy URL)
   - Or paste a single pairing URI: `lanscan://hub?url=http%3A%2F%2F10.10.0.5%3A8765&token=MY_STRONG_SECRET`
4. If you started the Hub with `--token`, enter the exact same value in **Optional Bearer Token**.
5. Tap **Sync from Hub**.

### Step 3 — What You Can Do Once Connected
- **View Server-Grade Discovery on Your Phone (Isolated From Local Scans):** Instantly loads the Hub's latest inventory including Desktop/Server SNMP Switch Port mappings, Proxmox VM/LXC parent nesting, 24/7 Event Timeline, and Security/CISA KEV findings. Hub results stay strictly separate from your phone's local scan target, local baselines, phone-measured ping/uptime, and Spy-Cam deep probing — disconnecting stops Hub sync and keeps showing the last Hub results (with a notice) until starting a local scan clears Hub-derived state and replaces them, so Hub and local networks never mix.
- **Trigger Remote Scans (`Remote Scan`):** Tell your always-on Hub to run a fresh scan of your home or office LAN even while you are away over VPN.
- **Use Your Browser or Install on iOS/iPadOS (PWA):** Open `http://<hub-ip>:8765` in Safari/Chrome to view the live dashboard, **Browser `/24` IPAM Quick Map**, interactive Topology exports (`/api/topology.drawio`, `.mmd`, `.vsdx`), `/api/eol`, `/api/ip-conflicts`, `/api/audit-log`, and Prometheus `/metrics` — or tap **Share → Add to Home Screen** on iPhone/iPad to install the **Web Hub 2.0 PWA**!
- **Multi-User RBAC & Audit Log (Optional):** Create role-scoped users (`viewer`, `operator`, `admin`) with `lanscan --web-add-user alice:viewer:STRONG_PASS` (PBKDF2-HMAC-SHA256 + Audit Log at `/api/audit-log`), while single-user token mode remains the effortless default.

### Security & Firewall Tips for the 24/7 Hub
- **Never expose port `8765` directly to the public internet without HTTPS + a strong `--token`.** For remote access from outside your home, use **WireGuard**, **Tailscale**, or a TLS reverse proxy (Caddy / Nginx / Traefik).
- If Android says connection refused or timed out, verify TCP port `8765` is allowed on the Hub host's firewall (`ufw allow 8765/tcp` or `firewall-cmd --add-port=8765/tcp`).

---

## 14. Headless CLI, Automation Exit Codes & Local AI MCP Server

Run LANsCAN completely headless (zero Qt6 / GUI needed) in cron jobs, systemd timers, SSH sessions, or CI pipelines:

```bash
# Auto-detect subnet, JSON export, exit 2 if any NEW/CHANGED/OFFLINE devices appear
lanscan --scan auto --diff --fail-on-changes --format json --out scan.json

# OT-Safe low-impact scan for fragile industrial/IoT VLANs
lanscan --scan 10.50.0.0/24 --mode ot_safe --format table

# Fail with exit code 3 if any HIGH or CRITICAL security findings exist
lanscan --scan 10.10.0.0/24 --fail-on-risk high

# Offline PCAP SPAN/TAP analysis (802.1Q VLAN + p0f OS + JA4 TLS) & Field Pro Tools
lanscan --analyze-pcap mirror_capture.pcap --format json
lanscan --router-arp-snmp 10.10.0.1 --snmp-community public
lanscan --printer-supplies 10.10.0.45 --snmp-community public
lanscan --list-plugins
lanscan --create-sample-plugin
lanscan --eol-report

# Zero-Install Portable USB Mode (stores all data in ./lanscan_data/)
lanscan --portable

# Web Hub 2.0 RBAC user management & Live SPAN streaming
lanscan --web-add-user alice:viewer:STRONG_PASS
lanscan --web --host 0.0.0.0 --port 8765 --span-iface eth1 --token MY_SECRET

# Update offline CISA KEV catalog, check IP lease history & conflicts, export Draw.io/Mermaid/Visio
lanscan --update-cve-db
lanscan --ip-history 10.10.0.42
lanscan --ip-conflicts
lanscan --export-diagram topology.drawio

# Wake-on-LAN & Local SpeedTest Server
lanscan --wol AA:BB:CC:DD:EE:FF
lanscan --speedtest-server --port 5209

# Local Model Context Protocol (MCP) stdio server for local AI assistants
lanscan --mcp
```

**Automation Exit Codes:** `0` = Clean · `1` = Error · `2` = Changes/Intruders detected (`--fail-on-changes`) · `3` = Risk threshold met (`--fail-on-risk`).

---

## 15. Independence, Printer Safety, Privacy & Troubleshooting FAQ

### Is LANsCAN Independent of Third-Party Scanners?
**Yes — 100%.** LANsCAN's discovery, TCP/UDP port scanning, OT-Safe mode, RFC 1035 DNS, NetBIOS, SSDP, SNMPv2c/v3 (with FIPS-197 AES-128), Switch Port Mapper, IPAM, Security & CISA KEV engine, Proxmox/UniFi/MikroTik connectors, MQTT 3.1.1, PCAP/JA4/p0f decoder, Web Hub, Android app, and MCP server are all **100% original clean-room Python/Kotlin standard-library implementations** using open public standards. Optional OS utilities (`nmap`, `arp-scan`, `avahi`, `dig`, `smbclient`, `openssl`, `iperf3`, `ssh`) are never required and never bundled — if absent, LANsCAN falls back cleanly to its own native engine.

### Printer Safety Guarantee
Raw printer spooler ports (`515`, `9100–9107`) are **strictly excluded** from every scan mode (Quick, Full, OT-Safe, Aggressive, Audit, and Deep `1–65535`) on both Desktop and Android, so LAN printers never spit out garbage paper. Printers are identified safely via IPP (`:631`), mDNS, HTTP, and SNMP.

### Frequently Asked Questions
- **Why are a few devices unnamed?** Phones with Private/Randomized MACs and firewalled IoT devices often disable mDNS, NetBIOS, SNMP, and reverse DNS. Tap/click the device to assign a permanent **Custom Label & Category**, or use **Health & Security → DNS Fixes** to generate local PTR entries for AdGuard Home / Pi-hole / dnsmasq.
- **Why did Switch Front-Panel say "No SNMP response"?** Enable read-only SNMPv2c or SNMPv3 on your managed switch (Section 6) and ensure UDP port `161` is reachable from your scanning subnet.
- **Why did Local LAN Speed Test fail?** Start the SpeedTest Server (`:5209`) on a LANsCAN Desktop PC or server first, then enter **that server's IP** (not your router IP). For instant internet speed with zero setup, use the **1-Tap WAN Speed & Bufferbloat Test**.
- **Why is the Passive Traffic Sensor quiet?** It intentionally logs only **new unseen devices**, **MAC address swaps**, and **live IP conflicts** — silence means your LAN is stable!
- **Why did Windows SmartScreen or macOS Gatekeeper show a warning?** Open-source releases are currently unsigned while code signing is being arranged (see `CODE_SIGNING_POLICY.md`). Always verify `SHA256SUMS.txt` from the official GitHub Releases page.
