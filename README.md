# LANsCAN

A native Linux Qt6 (PySide6) local network scanner and security auditor — designed to be faster, smarter, and far more thorough than traditional IP scanners.

## Highlights

- **100% Portable & Network-Agnostic:** Auto-detects active interfaces, subnets, gateways, DNS servers, and local search domains on any LAN. Works out of the box without root (`sudo`), with optional one-click `pkexec` elevation for deeper Layer-2 & OS scans.
- **Multi-Layer Discovery Pipeline:**
  1. **Host Sweep:** Parallel ICMP ping (with **RTT latency in ms & TTL**), TCP connect probes (`open` or `ECONNREFUSED`), UDP ARP-nudges, kernel ARP inspection, and **IPv6 neighbor mapping**.
  2. **Multi-Protocol Naming & Device ID:** Multi-resolver Reverse DNS (flags PTR discrepancies), mDNS/Avahi (UTF-8 decoded), Google Cast, Ubiquiti Discovery (`UDP 10001`), **pure-Python SNMP v2c**, **safe IPP printer queries (`:631`, never touches raw print spooler ports `515`/`9100–9107`)**, NetBIOS, SSDP/UPnP, Cockpit (`:9090`), and Klipper/Moonraker.
  3. **Port, Firewall & Service Fingerprinting:** Curated ~130-port scan with **firewall state counts (`open` / `filtered` / `closed`)**, HTTP/HTTPS title & Basic Auth realm extraction, 95+ app fingerprints, favicon hashing, SMB anonymous share checks, NFS export discovery, and full **TLS certificate expiry & cipher inspection**.
  4. **Privileged Aggressive Mode (`pkexec`):** Single elevation prompt for Layer-2 `arp-scan`, TCP SYN (`-sS`), OS/kernel fingerprinting (`-O`), and top LAN UDP services (`-sU`).
  5. **Security Auditing & Risk Scoring:** Per-host risk levels (`Clean` → `Critical`), unauthenticated service checks (Redis, Docker API, VNC, MQTT, anonymous FTP), expired/expiring TLS alerts, and Nmap **NSE security & vulnerability audits** (globally or right-click per host).
- **Network Health & Security Dashboard Tab:**
  - Unified Security Findings list, TLS Certificate Expiry Tracker, Firewall & OS Posture view, Duplicate/Multi-IP MAC detection, and a generic **Missing-PTR DNS Fix Generator** (AdGuard Home YAML, `/etc/hosts` / Pi-hole, and `dnsmasq`).
- **Customizable Color-Coded GUI:**
  - Customize colors for Device Categories, Discovery Protocol Badges, Security Risk Levels, and Diff Statuses, plus presets and row-tint controls.
  - Right-click quick actions (Open Web UI, SSH in terminal, Ping, Deep Scan `1–35000`, Security Audit NSE, Copy IP/MAC), persistent MAC-keyed labels/notes, scan history & diffing, and Markdown / CSV / JSON exports.

## Requirements

- Python 3.10+ with `PySide6`
- Recommended (auto-detected with graceful fallbacks): `nmap`, `arp-scan`, `avahi-browse`, `avahi-resolve`, `dig`, `nmblookup`, `openssl`, `smbclient`, `showmount`, `pkexec`, `konsole`

## Running

```bash
./netscan.sh
```
