# LANsCAN — Complete User Manual & Setup Guide

**Applies to:** Linux · Windows 11 · macOS · Android · CLI / Docker / Raspberry Pi (`--web` & `--mcp`)  
**License:** GPL-3.0-or-later · 100% Local & Private (Zero Cloud, Zero Telemetry)

---

## 1. Quick Start (First 60 Seconds)

1. **Launch LANsCAN** on Linux, Windows 11, macOS, or Android.
2. LANsCAN automatically detects your active network interface, subnet (e.g. `10.10.0.1-254` or `192.168.1.1-254`), gateway, and DNS servers.
3. Click **Scan** (default **Full Smart Scan**).
   - **Stage 1:** Passive multicast/broadcast discovery (mDNS/Bonjour, SSDP, Ubiquiti, NetBIOS, WS-Discovery, NSDP, MNDP) + active ICMP/TCP reachability sweep.
   - **Stage 2:** Multi-resolver Reverse DNS (PTR), NetBIOS, mDNS PTR, LLMNR, SNMP `sysName`, and Google Cast naming.
   - **Stage 3:** Port scanning (~206 curated ports — raw printer spooler ports `515` and `9100–9107` are **strictly blocked** so network printers never print garbage pages), HTTP/TLS/Banner fingerprinting, Shadow-AI checks, and Offline CVE / Security evaluation.
4. Click any device to inspect its ports, TLS certificates, security findings, switch port, and one-click actions (Web UI, SSH, RDP, VNC, SMB, Wake-on-LAN, Ping).

---

## 2. Scan Modes Explained

| Mode | Best For | Speed | What It Does |
| :--- | :--- | :--- | :--- |
| **Quick** | Fast "who is online?" check | ~5–10s | Discovery + naming + vendor/MAC lookup (no full port scan). |
| **Full Smart** *(Default)* | Everyday homelab & office audits | ~15–35s | Discovery + naming + ~206 ports + HTTP/TLS/CVE/Shadow-AI fingerprinting. |
| **Aggressive (Privileged)** | Deep Linux/macOS sysadmin audits | ~30–60s | Adds raw ARP sweep, SYN scan, OS fingerprinting, and UDP service discovery (prompts for elevation). |
| **Security Audit** | Hardening & compliance checks | ~45–90s | Full Smart + optional Nmap NSE vulnerability & TLS cipher checks. |
| **Deep (All 65,535 Ports)** | Single-host investigation | Slow | Scans every TCP port (`1–65535`, excluding printer ports `515, 9100–9107`). Best used on one host via **Deep Scan**. |

---

## 3. Interactive Editable Network Topology Map

Open via **Topology** button (Desktop) or the **Hub** icon in the top bar (Android).

### How to Edit & Customize the Map (Desktop — Linux, Windows 11, macOS)
1. **Auto-Link Managed Switches (SNMP):** Click **Auto-Link Switches (SNMP)** and enter your switch's read-only community string (default `public`). LANsCAN reads the switch's Bridge MAC table and draws physical switch-port lines automatically.
2. **Drag-and-Drop Devices:** Drag any device card anywhere on the canvas to arrange your rooms, racks, or floors. Connected lines follow live, and custom positions are saved per network!
3. **Right-Click Any Device to Rewire:**
   - **Connect Upstream To…** → Pick which Gateway, Managed Switch, or Access Point the device connects to.
   - **Connection: Wired (LAN)** → Solid green/blue line.
   - **Connection: Wireless (Wi-Fi)** → Dashed purple line with `WiFi` badge.
   - **Set Port / SSID Label…** → Add a custom label such as `Port 4`, `SFP+ 1`, or `Living Room AP`.
   - **Reset This Device to Auto-Detected** → Reverts your manual override for that device.
4. **Double-Click Any Device** to jump straight to its full Host Inspector.
5. **Zoom / Pan / Export:** Scroll mouse wheel to zoom, drag empty canvas to pan, click **Fit to View**, or **Export PNG**.

---

## 4. Visual Switch Front-Panel (SNMPv2c & SNMPv3 AES-128 + PoE + OID Explorer)

Open via **Tools → Visual Switch Front-Panel** (Desktop) or **Tools → Switch Panel** (Android).

### First-Time Setup: Enabling Read-Only SNMP on Your Managed Switch
Managed switches ship with SNMP turned off by default. Turn on **read-only SNMP (UDP port 161)** once:

- **Ubiquiti UniFi:** UniFi Network → *Settings → System → Advanced → SNMP* → Enable SNMPv1/v2c (set community e.g. `public`) or SNMPv3, then Apply.
- **TP-Link Omada / JetStream:** *Settings → Services → SNMP* (or Switch Web UI → *SNMP → SNMP Config*) → Enable SNMPv2c/v3 read-only.
- **Netgear Smart / Managed:** Switch Web UI → *System → SNMP → SNMP Configuration* → Enable and add a Read-Only community.
- **Cisco / Aruba / HP:** CLI: `snmp-server community public RO` (or configure an SNMPv3 USM SHA-256 + AES-128 user).
- **MikroTik RouterOS:** WinBox / WebFig → *IP → SNMP* → check **Enabled**.
- *Note:* Unmanaged ("dumb") desktop switches do not have an IP address or SNMP and cannot report individual ports.

### What You Get
- **Live Rack Faceplate:** Port UP/DOWN LEDs, negotiated speed (`100M` / `1G` / `2.5G` / `10G`), `⚡` PoE active status & Watts, RX/TX counters, and which scanned device is plugged into each port.
- **SNMPv3 `authPriv`:** Supports SHA-256/SHA-1 authentication AND RFC 3826 AES-128-CFB encryption out of the box.
- **Hardware Health & OID Explorer:** Shows switch CPU %, Temperature °C, Fan RPM, PSU status, SFP optical power (dBm), and lets you walk any SNMP OID subtree.

---

## 5. Visual `/24` IPAM Subnet Grid & Live DHCP Pool Sync

Open via **Tools → Visual /24 IPAM Utilization Grid** (Desktop) or **Tools → IPAM Grid** (Android).

- Shows every IP from `.0` to `.255` color-coded by device category, with red/amber borders on hosts with security risks and dark cells for free IPs.
- **Next Free Static IP:** Pick a starting offset (e.g. `.10`, `.50`, `.100`, `.200`) and click **Copy Free IP** to grab an unused static address immediately.
- **Live DHCP Pool Sync (Desktop):** Enter your local **AdGuard Home**, **Pi-hole v6**, **OPNsense**, or **UniFi** URL & read-only credentials to see live DHCP pool utilization (`"90% full — only 10 IPs left!"`) and lease hostnames right on the grid.
- **Android Grid Size Toggle:** Defaults to finger-friendly **Large (`8×32`)** cells with host labels, or switch to **Compact (`16×16`)** with one tap.

---

## 6. Wi-Fi Analyzer & 2D Wi-Fi Floorplan Signal Heatmap

### Wi-Fi Channel & Evil-Twin Analyzer (Desktop)
Open via **Tools → Wi-Fi 2.4 / 5 / 6 GHz Channel & Evil-Twin Analyzer**. Shows neighboring APs, channel congestion, recommended clearest 2.4/5 GHz channels, and flags potential **Evil-Twin** duplicate SSIDs with weaker/open security.

### How to Map Your Wi-Fi Properly (2D Floorplan Heatmap — Desktop & Android)
Works with **any** router or AP brand (vendor-neutral, zero location permission needed on Android):

1. **Optional Floorplan (Desktop):** Click **Load Floorplan Image** to import any house/office PNG or JPG (or use the built-in room grid).
2. **Pin #1 — Stand Next to Your Router/AP:** Stand right beside your main Wi-Fi router and click/tap its location on the map to capture your strong baseline (`-35` to `-50 dBm`).
3. **Walk Room-to-Room:** Walk to the center of each room and far corners. **Pause 3 seconds** so your Wi-Fi radio updates its RSSI reading, then click/tap your position on the map. Aim for **5–10 pins**.
4. **Read & Export:**
   - **Green (`≥ -60 dBm`):** Excellent / Strong
   - **Yellow (`-65` to `-74 dBm`):** Fair
   - **Red (`≤ -75 dBm`):** Weak / Dead Zone (consider adding a wired AP or mesh node nearby)
   - On Desktop, click **Export PNG** to save the finished coverage map.
   - *Desktop Ethernet Tip:* If your Desktop PC is wired over Ethernet (no Wi-Fi radio), either use a laptop / the LANsCAN Android app to walk rooms, or enter readings with the Manual dBm spinner.

---

## 7. Sysadmin Diagnostic Toolbox (LAN vs. WAN Speed, Mail, DNS, Traceroute)

Open via **Tools → Sysadmin Diagnostic Toolbox** (Desktop) or **Tools → Net Tools** (Android).

- **DNS + Mail Inspector:** Queries A, AAAA, MX, TXT, NS, SOA, CNAME, and reverse PTR records; automatically audits **SPF**, **DMARC**, **DKIM selectors**, and live **SMTP STARTTLS / TLS 1.3** certificates.
- **Traceroute:** Hop-by-hop path with automatic **LAN / CGNAT / Public Internet** scope labels.
- **WHOIS & CGNAT Detector:** Pure TCP:43 WHOIS lookup + opt-in Public IP & Double-NAT/CGNAT check.
- **IPv4/IPv6 Subnet & VLAN Calculator:** Instant network, broadcast, mask, usable host range, and VLAN splits.
- **Latency & RFC 3550 Jitter:** 10-sample stability monitor with visual sparkline and packet-loss % indicator.
- **Internet (WAN) Speed & Bufferbloat Test (Zero Setup!):** Opt-in 1-tap test measuring ISP download Mbps plus idle vs. loaded latency (**Bufferbloat Grade `A+` to `F`**). Makes zero external connections until you click it.
- **Local LAN-to-LAN Wi-Fi Speed Test (2-Step Setup):**
  1. On a Windows/Linux/macOS PC on your LAN, open LANsCAN → *Tools → Toolbox → LAN & WAN Speed* → click **Start Local SpeedTest Server (`:5209`)** (or run `lanscan --speedtest-server` in a terminal).
  2. On your Android phone or second PC, enter **that PC's LAN IP** (not your router IP!) and click **Run Local LAN Speed Test** to measure pure Wi-Fi/LAN throughput with zero internet involvement.

---

## 8. Security Auditing, Offline CVEs, Shadow-AI & Hidden Camera Check

- **Risk Levels:** `CRITICAL` (act immediately: rogue DHCP, ARP spoofing, unauth Docker/Redis, SMBv1/EternalBlue), `HIGH` (exposed Telnet/FTP/VNC/EOL services), `MEDIUM` (unauthenticated Shadow-AI LLM APIs like Ollama/LM Studio/ComfyUI, weak/expired certs, UPnP WAN forwards), `LOW` (advisory/informational).
- **Authorized Finding Suppression:** If a finding is intentional on your network (e.g. an internal lab service), click **Suppress / Authorize** on that finding so your Security Grade stays clean without hiding new issues.
- **100% Offline CVE & EOL Engine:** Matches service banners (OpenSSH, Apache, nginx, Samba, Proxmox, Dropbear, routers) against known critical CVEs & End-of-Life versions locally with zero cloud lookups.
- **Travel / Hidden Camera Check:** Useful when staying at hotels or rentals — scans for covert IP camera signatures, RTSP video streams (`:554/:8554`), and common spy-camera ports/OUIs alongside physical inspection tips.

---

## 9. Host Remote Actions (Desktop)

Select any device in the main host table to access its action buttons:
- **SSH Inspect (Linux/macOS):** Opt-in read-only hardware, OS, kernel, memory, disk, Docker container, and reboot-needed check using your existing SSH keys (`BatchMode=yes`, zero stored passwords).
- **WinRM / PS Inspect (Windows):** Opt-in read-only Windows build, logged-on user, CPU/RAM/disk, BitLocker, and uptime check via WinRM or OpenSSH-for-Windows.
- **Backup Config / Drift Diff:** Pulls running configs via SSH keys from MikroTik, Cisco IOS, EdgeOS/UniFi, OPNsense/pfSense, or Linux hosts, saves timestamped local backups, and highlights line-by-line configuration drift.
- **Remote Reboot / Shutdown:** Double-confirmed authorized power action (requires typing the exact target IP to execute).

---

## 10. 24/7 Self-Hosted Web Dashboard, Passive Sensor, Multi-Site, Grafana & MCP

Run LANsCAN headless on a Raspberry Pi, Linux server, or Docker container:

```bash
# Basic 24/7 Web Dashboard on port 8765
lanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MYSECRET

# Full Enterprise Agent: Passive Sensor + ISP Monitor + Syslog/Traps + NetFlow + Weekly Reports
lanscan --web --host 0.0.0.0 --port 8765 --interval 300 \
  --passive-sniffer --isp-monitor \
  --syslog-port 5514 --trap-port 1162 \
  --netflow-port 2055 --sflow-port 6343 \
  --report-schedule weekly

# Remote VLAN / Branch Sync Node pushing into a central Hub
lanscan --web --target 10.20.0.0/24 --sync-to http://10.10.0.5:8765 \
  --site-name "Office-VLAN20" --sync-token MYSECRET

# Local Model Context Protocol (MCP) server for AI assistants
lanscan --mcp
```

- **Passive Traffic Sensor (`--passive-sniffer` or Desktop `Tools → Start Real-Time Passive Traffic Sensor`):** Watches ARP, mDNS, and SSDP silently with zero packets sent. *Note:* It only logs events when a **brand-new unseen device** joins or an existing IP **changes its MAC address** — if nothing changes on your LAN, it stays quietly silent!
- **Prometheus & Grafana:** Point Prometheus to `http://<agent-ip>:8765/metrics` and import `packaging/grafana/lanscan_grafana_dashboard.json` into Grafana.
- **Maintenance Windows & Quiet Hours:** Configure in Desktop *Tools → Enterprise Monitor → Maintenance & Quiet Hours* (or Android Watchdog settings) to silence alerts during scheduled nightly reboots (e.g. `02:00–04:00`) or snooze individual hosts for 1h / 4h / 24h.

---

## 11. Troubleshooting & FAQ

- **Why are a few devices unnamed?** Some IoT devices, phones with Private/Randomized Wi-Fi MACs, and firewalled PCs disable mDNS, NetBIOS, SNMP, and reverse DNS. You can assign a permanent friendly **Custom Label & Category** in Host Details (saved by MAC/IP across all future scans) or add PTR records to your local DNS (use **Security → DNS Fixes** to auto-generate AdGuard/dnsmasq/hosts entries!).
- **Why did Switch Front-Panel say "No SNMP response"?** Enable read-only SNMPv2c or SNMPv3 on your managed switch (Section 4) and ensure UDP port 161 is allowed from your scanning subnet.
- **Why did Local LAN Speed Test fail?** Make sure you started the SpeedTest Server on a LANsCAN Desktop PC (`:5209`) and entered **that PC's IP** (not your router IP). For quick internet speed with zero setup, use the **1-Tap Internet (WAN) Speed Test** above it.

---

## 12. Advanced v1.5.0 Tools: LLDP/VLAN Uplinks, 30s Service Monitor, NetBox & Rack/QR Labels

- **Automatic Switch-to-Switch Uplinks & VLAN Tags:** Clicking **Auto-Link Switches (SNMP)** inside the Topology Map queries `BRIDGE-MIB`, `Q-BRIDGE-MIB` (VLAN IDs & names), and IEEE 802.1AB `LLDP-MIB` neighbors to automatically link switches/APs together and label VLAN tags on each port.
- **Android Editable Topology:** Open the Topology Map (Hub icon) and **long-press any device** to choose its upstream Switch/AP, Wired (LAN) vs. Wireless (Wi-Fi), and custom port/AP label.
- **30-Second Critical Service Uptime Monitor:** Open Desktop *Tools → Enterprise Monitor → Service Uptime (30s)* to watch critical `http://`, `https://`, `tcp://host:port`, or `dns://host` endpoints every 30s (also auto-monitored in `--web` via `/api/services` and exported to Prometheus `/metrics`!).
- **NetBox 1-Click CSV & REST Sync + Printable Rack/QR Asset Labels:** Open *Tools → Enterprise Monitor → NetBox & Rack/QR DCIM* to assign physical Location, Rack-U, Serial #, and Warranty dates, export NetBox-ready IPAM CSV, sync directly to NetBox's REST API, or generate a printable HTML Rack & QR Asset Sticker Sheet (`Ctrl+P`).
- **Proxmox VE Hypervisor Auto-Topology & Storage/OOM Alerts (v1.6.0):** Connect read-only via `PVEAPIToken` (Desktop *Tools → Enterprise Monitor → Hypervisor & Storage*, Topology *Nest Proxmox VMs*, or `--web --proxmox-url https://10.10.0.200:8006 --proxmox-token user@pam!id=uuid`) to auto-nest QEMU VMs & LXC containers under their parent Proxmox host and fire Timeline / Webhook / Prometheus alerts whenever any storage pool crosses 85% / 95% or node RAM crosses 90%.
- **Home Assistant MQTT Auto-Discovery (v1.6.0):** Pure-stdlib OASIS MQTT 3.1.1 publisher (*Enterprise Monitor → Home Assistant MQTT* or `--web --mqtt-host 10.10.0.218`) exposing every LAN device as a Home Assistant `device_tracker` (`home`/`not_home`) plus 5 Hub sensors (Online Hosts, Offline Hosts, Security Grade, Security Findings, Down Services), alongside Telegram, Pushover, and Microsoft Teams webhook support.
- **Editable Topology Diagram Exports (v1.6.0):** Export your customized Topology Map (preserving drag-and-drop positions, wired/wireless links, SNMP ports, and nested VMs) to **Draw.io (`.drawio`)**, **Mermaid (`.mmd`)**, or **Microsoft Visio (`.vsdx`)** from Topology *Export Diagram*, CLI `--export-diagram`, Web Hub `/api/topology.*`, or MCP.
- **Zero-Cloud Android ↔ `--web` Hub Live Companion Sync (v1.6.0):** Open Android *Settings → 24/7 LANsCAN Hub Companion Sync*, enter your self-hosted LANsCAN `--web` URL (or `lanscan://hub?url=...&token=...`) + optional Bearer token over LAN, WireGuard, or Tailscale to view Desktop/Docker SNMP, Proxmox VM nesting, and Event Timelines remotely and trigger scans with zero third-party cloud.
- **Offline CISA KEV & Vulnerability Pack Updater (v1.7.0):** LANsCAN scans 100% offline by default, with an opt-in 1-click **Update Offline CISA KEV Pack** button (*Enterprise Monitor → Threat Intel & Quarantine*, CLI `--update-cve-db`, Web `POST /api/cve-pack/update`) that caches the public CISA Known Exploited Vulnerabilities catalog locally and tags actively exploited CVEs with `[CISA KEV]` across Desktop & Android.
- **Opt-In Authorized Host Quarantine (Zero ARP Spoofing — v1.7.0):** Isolate or release unauthorized hosts cleanly through real infrastructure APIs (*Enterprise Monitor → Threat Intel & Quarantine*): SNMPv2c Switch Port `ifAdminStatus=down/up`, UniFi Controller `block-sta`/`unblock-sta`, AdGuard Home client pause, or OPNsense firewall alias — every action requires exact target IP/MAC confirmation and logs to the Event Timeline.
- **Live IP-Conflict Detection & Per-IP Lease History Audit (v1.7.0):** Tracks historical MAC/hostname holders for every IP address across scans and detects real-time MAC flapping (`IP_CONFLICT`). Click any cell in the **Visual `/24` IPAM Grid** (or call CLI `--ip-history` / `--ip-conflicts`, Web `/api/ip-history`, MCP `get_ip_history`) to inspect past lease holders and active conflicts.
- **Nearby BLE Tracker & Covert-Camera Scanner (v1.7.0):** Inside *Tools → Hidden Camera & Spy-Device Check*, click **Scan Nearby BLE Trackers & Cams** (Linux BlueZ + Android classifier) to flag nearby AirTag, Find My, Samsung SmartTag, Tile, Chipolo, Pebblebee, V380, Tuya, and ESP32-CAM BLE beacons with RSSI proximity estimates.
- **Expanded Opt-In Deep SSH / WinRM Inventory (v1.8.0):** Open *Tools → Enterprise Monitor → Deep Asset & PCAP* to pull installed software packages, pending updates/hotfixes, hardware/BIOS serial numbers (auto-saved directly into Mini-DCIM), and mounted disk / ZFS pool health alerts (`≥ 85%` warning, `≥ 95%` critical) via key-only SSH (Linux) or opt-in WinRM/PowerShell (Windows) with zero stored credentials.
- **UniFi / MikroTik Wi-Fi Client → Access Point Auto-Topology (v1.8.0):** Inside the Topology Map, click **Auto-Link Wi-Fi APs** and enter your read-only UniFi Controller or MikroTik REST API credentials (never persisted) to map wireless clients to their exact Access Point IP with `SSID · Band · RSSI dBm` dashed links.
- **SPAN/TAP Passive Packet Decoder & Offline `.pcap` Analyzer (v1.8.0):** Analyze mirrored switch SPAN/TAP captures offline via *Enterprise Monitor → Deep Asset & PCAP* or CLI (`lanscan --analyze-pcap capture.pcap --format json`) with pure-stdlib 802.1Q VLAN tag decoding, p0f-style TCP SYN passive OS fingerprinting, and JA4-format TLS ClientHello fingerprinting.
- **Explicit `OT-Safe (Low-Impact)` Scan Mode + Read-Only Industrial Probes (v1.8.0):** Select **OT-Safe (Low-Impact)** on Desktop, Android, or CLI (`--mode ot_safe`) when scanning fragile PLCs, RTUs, medical devices, or legacy IoT. Concurrency and packet rate are strictly capped, raw printer spooler ports (`515, 9100–9107`) are excluded, and read-only **Modbus TCP (`:502` MEI 43/14)** Device Identification and **OPC UA (`:4840` HEL/ACK)** probing identify industrial controllers safely.
