# Google Play Store Listing — LANsCAN (Copy-Paste Ready)

Use these exact fields when filling out **Main store listing** and **App content** in the Google Play Console.

---

## Main Store Listing

- **App name (max 30 chars):**
  `LANsCAN - Network Scanner` *(25 chars)*

- **Short description (max 80 chars):**
  `Multi-layer LAN scanner, IPAM, SNMP switch viewer & TLS auditor. No ads.` *(72 chars)*

- **Full description (max 4,000 chars):**

```text
LANsCAN is a fast, modern, 100% free and open-source (GPLv3) multi-layer network discovery, inventory, and defensive security auditing suite for Android phones and tablets — built by MrLundaa (LundaaDK) alongside the Linux, Windows, and macOS desktop app.

Discover every device, open service, web interface, managed switch port, smart-home appliance, printer, and TLS certificate on your own local Wi-Fi network — with zero ads, zero paywalls, zero accounts, and zero telemetry.

MULTI-LAYER LOCAL NETWORK DISCOVERY
• Automatic Wi-Fi subnet, gateway, and DNS server detection (no Location permission required).
• Concurrent discovery engine combining ICMP/TCP reachability with local multicast & broadcast protocols:
  - Full 2-stage mDNS / Bonjour (AirPrint, Google Cast, HomeKit, Matter, Thread Border Routers, KDE Connect)
  - SSDP / UPnP & UPnP IGD WAN port-forward auditing
  - WS-Discovery / ONVIF (IP cameras, NVRs, Windows hosts, printers)
  - Ubiquiti Discovery (UDP 10001) & MikroTik MNDP (UDP 5678)
  - Multi-resolver reverse DNS (UDP 53 PTR) with mismatch detection
  - NetBIOS (UDP 137), SNMP v2c / pure-Kotlin SNMPv3 (SHA-256 + AES-128), and safe IPP printer inspection (port 631 only — raw printer spooler ports 515 and 9100–9107 are strictly excluded so printers never print blank pages)
• Smart Home, Infrastructure, OT & Game Server Fingerprinting:
  - Proxmox, TrueNAS, Synology, QNAP, Cockpit, Home Assistant, Pi-hole, AdGuard Home, Docker, Kubernetes, Grafana, Klipper/Moonraker, Google Cast, Philips Hue, Sonos, IKEA DIRIGERA, Samsung/LG TVs, Redfish/IPMI BMCs, Ollama/Local AI, and 50+ HTTP/HTTPS service signatures.
• OT-Safe (Low-Impact) scan mode for fragile industrial PLCs and legacy IoT devices, plus Single-Host Deep Scan (TCP 1–65535).

DEFENSIVE SECURITY, OFFLINE CVE/EOL & PRIVACY AUDIT
• X.509 TLS Certificate Expiry & Cipher Auditor (flags expired, expiring-soon, self-signed, and deprecated TLS on local LAN devices).
• 100% Offline CVE, CISA KEV & End-of-Life (EOL) OS/software lifecycle checks with plain-English explanations and remediation tips.
• Unauthenticated Service Exposure Checks (Redis, Docker API, VNC, MQTT, Elasticsearch, MongoDB, Telnet, FTP, unencrypted HTTP logins).
• Travel / Rental Covert IP Camera Audit (Spy Check) with physical privacy checklist.
• Periodic background Wi-Fi Watchdog alerts for newly joined devices (with optional Discord, Slack, Teams, Telegram, Pushover, ntfy, Gotify, or generic JSON webhooks).

VISUAL SYSADMIN TOOLS & 24/7 HUB COMPANION
• Interactive Editable Network Topology Map (assign switches/APs, Wired vs. Wi-Fi links, and port labels).
• Visual /24 IPAM Utilization Grid with unobserved-IP candidate copy helper (verify DHCP leases before assigning static IPs).
• Visual Switch Front-Panel (SNMPv2c & SNMPv3) showing port link LEDs, speeds, PoE watts, and connected hosts.
• 2D Wi-Fi Floorplan Signal Heatmap painter, Internet (WAN) Speed & Bufferbloat grade, Local LAN Speed Test, Ping/Traceroute, DNS/WHOIS, Subnet Calculator, and Wake-on-LAN.
• Optional Zero-Cloud 24/7 Hub Companion Sync: connect directly over LAN, WireGuard, or Tailscale to your self-hosted LANsCAN server.

MATERIAL 3 DESIGN FOR PHONES & TABLETS
• Full Material 3 UI with System, Light, and Dark modes, 4 customizable color palettes, 19 built-in device categories + custom categories, and adaptive Tablet Split-View.
• Export grouped Executive HTML/PDF or Markdown reports via the Android Share Sheet.

PRIVACY FIRST — 100% LOCAL & OPEN SOURCE
• Zero analytics, zero tracking, zero ads, zero cloud accounts.
• Authorized networks only — intended strictly for inventorying and securing networks you own or administer.
• Licensed under GPL-3.0-or-later: https://github.com/MrLundaa/LundaaDK-LANsCAN
```

---

## Graphics Assets (Already Generated in This Folder!)

| Play Console Slot | File in Repository | Dimensions |
|---|---|---|
| **App icon** | `packaging/android/play-store/icon-512.png` | `512 × 512` PNG |
| **Feature graphic** | `packaging/android/play-store/feature-graphic-1024x500.png` | `1024 × 500` PNG |
| **Phone screenshots** | `packaging/android/play-store/screenshots/phone/` (8 files) | `1080 × 1920` PNG (9:16) |
| **7-inch tablet screenshots** | `packaging/android/play-store/screenshots/tablet-7in/` (8 files) | `1920 × 1080` PNG (16:9) |
| **10-inch tablet screenshots** | `packaging/android/play-store/screenshots/tablet-10in/` (8 files) | `2560 × 1440` PNG (16:9) |

Screenshots use a fictional demo network that exists only in debug builds, and are regenerated for every app version with `capture_screenshots.py`. See `screenshots/README.md` for the app version they show and the alt text to paste into Play Console.

---

## Store Settings & Categorization

- **App or game:** App
- **Free or paid:** Free
- **Category:** Tools
- **Tags (choose up to 5):** `Networking`, `Utilities`, `Security`
- **Website:** `https://github.com/MrLundaa/LundaaDK-LANsCAN`
- **Privacy Policy URL:** `https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/PRIVACY.md`

---

## App Content & Data Safety Exact Answers

- **Privacy Policy:** `https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/PRIVACY.md`
- **Ads:** *No, my app does not contain ads*
- **App Access:** *All functionality in my app is available without any access restrictions*
- **Content Rating (IARC):** Utility / Productivity → select *No* for violence, sexual content, profanity, controlled substances, gambling, user-to-user sharing, location sharing, and digital purchases → Rating: **Everyone / PEGI 3**
- **Target Audience:** `18 and over` *(avoids Designed for Families policy overhead for a technical LAN administration tool)*
- **News / COVID-19 / Government / Financial features / Health:** *No* for all
- **Data Safety:**
  - *Does your app collect or share any of the required user data types?* → **No**
  - *(Zero analytics, crashlytics, ads, or developer backend servers; all scans and preferences stay strictly on-device and are excluded from cloud backup.)*

---

## Play Console App Review Notes (Paste into "Notes for reviewer")

```text
LANsCAN is a defensive local-area network (LAN) discovery and sysadmin auditing utility for Wi-Fi networks owned or administered by the user.

Testing instructions:
1. Launch the app and accept the first-launch Authorized Use Notice.
2. Connect the test device to any standard local Wi-Fi network (no login or account is required).
3. Tap "Scan" to discover devices on the local Wi-Fi subnet, or open the Health, Tools (IPAM, Switch Front-Panel, Wi-Fi Heatmap, Net Tools, Spy Check), and Settings tabs.

Security / TLS note:
LANsCAN audits TLS certificates on local private RFC1918 LAN devices (e.g. routers, printers, NAS boxes, smart-home hubs) that use factory self-signed certificates. Custom certificate inspection in LanTlsHelper.kt is strictly limited to numeric private/local IP literals (IPv4 10/8, 172.16/12, 192.168/16, link-local 169.254/16, loopback 127/8, CGNAT/Tailscale 100.64/10; IPv6 link-local fe80::/10, ULA fc00::/7, deprecated site-local fec0::/10, loopback ::1); every other host, including all hostnames, strictly delegates to Android's default system TrustManager and HostnameVerifier.
```

---

## Release Notes Template (for Play Console Uploads)

```text
<en-US>
• LANsCAN v<VERSION> (targeting Android 16 / API 36).
• Multi-layer local Wi-Fi discovery (mDNS, SSDP, WS-Discovery/ONVIF, Ubiquiti, MikroTik MNDP, NetBIOS, SNMPv2c/v3, safe IPP, multi-resolver DNS, Smart Home & BMC probes).
• Defensive Security Dashboard with X.509 TLS certificate expiry auditing, offline CISA KEV & OS EOL checks, and DNS fix generator.
• Interactive Editable Topology Map, adaptive Visual /24 IPAM Grid, Switch Front-Panel, 2D Wi-Fi Heatmap, WAN Speed/Bufferbloat test, and optional 24/7 self-hosted Hub sync.
• 100% free, open-source (GPLv3), ad-free, and zero-telemetry.
</en-US>
```
