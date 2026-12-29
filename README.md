# LundaaDK-LANsCAN

A native Linux/KDE Qt6 (PySide6) local network scanner that combines multi-layer host discovery, protocol resolution, and homelab service fingerprinting — without requiring root (`sudo`).

## Why LundaaDK-LANsCAN?

Traditional scanners like Angry IP Scanner rely mostly on ICMP ping and a single reverse DNS (PTR) lookup. On modern homelabs and smart-home networks, many devices block pings or have no PTR records.

**LundaaDK-LANsCAN** runs a 3-phase multi-protocol discovery pipeline:

1. **Multi-Method Host Discovery**
   - Parallel ICMP ping + TCP connect probes (open *or* `ECONNREFUSED` confirms a live host) + UDP nudge to populate the kernel ARP cache.
   - Kernel ARP table (`ip neigh`) inspection to catch ICMP-blocking devices.
   - Local IEEE/Nmap OUI vendor lookup + randomized/locally-administered MAC detection.
2. **Multi-Protocol Name & Device Identification**
   - Reverse DNS (PTR) queried against system resolver, gateway, and all configured local DNS servers (automatically flags rDNS mismatches between resolvers).
   - mDNS / Avahi (`avahi-browse` & `avahi-resolve`) with full UTF-8 escape decoding.
   - Google Cast API (`:8008`) & Cast mDNS TXT extraction.
   - Ubiquiti Discovery Protocol (`UDP 10001` v1/v2 TLV parser).
   - NetBIOS (`nmblookup`) and SSDP/UPnP XML device description parsing.
3. **Port Scanning & Deep Service Fingerprinting**
   - Fast curated homelab/common port scan (~130 ports via `nmap`, with pure-Python TCP fallback).
   - HTTP/HTTPS title, redirect-following, `Server` header, and 90+ homelab app fingerprints (Proxmox, AdGuard Home, Vaultwarden, Navidrome, Nginx Proxy Manager, WatchYourLAN, iVentoy, Klipper/Fluidd, etc.).
   - TLS certificate Subject CN & SAN inspection (`openssl`).
   - Cockpit (`:9090`) hostname extraction and Klipper/Moonraker (`/printer/info`) probing.
   - On-demand **Deep Scan (ports 1–35000 + `nmap -sV`)** on any selected host.

## GUI Features

- **Native KDE/Qt6 look** (follows Breeze Dark / Light automatically).
- **User-customizable color coding** for Device Categories, Discovery Protocol Badges, and Diff Statuses, plus presets and row-tint opacity controls.
- **Smart filter bar**: instant search across IPs/names/vendors/MACs/ports/notes, clickable category filter chips, and toggles for Web UI / SSH / DNS Mismatch / New & Changed / Offline.
- **Right-hand Host Inspector & Quick Actions**: one-click Open Web UI (dropdown for multiple ports), SSH in Konsole, Ping in Konsole, Deep Scan Host, Copy IP/MAC, and persistent custom labels/notes (keyed by MAC).
- **Scan History & Diff**: saves snapshots in `~/.config/netscan/history/` and highlights newly appeared, changed, or offline hosts against any baseline.
- **Export**: grouped Markdown report (`.md`), CSV (`.csv`), or full JSON (`.json`).

## Requirements

- Python 3.10+ with `PySide6`
- Optional (recommended, auto-detected): `nmap`, `avahi-browse`, `avahi-resolve`, `dig`, `nmblookup`, `openssl`, `konsole`

## Running

```bash
./netscan.sh
```

Or launch **LundaaDK-LANsCAN** directly from your KDE Application Menu / KRunner.
