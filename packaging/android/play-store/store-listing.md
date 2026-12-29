# Google Play Store Listing — LANsCAN (Copy-Paste Ready)

Use these exact fields when filling out **Main store listing** and **App content** in the Google Play Console.

---

## Main Store Listing

- **App name (max 30 chars):**
  `LANsCAN - Network Scanner` *(25 chars)*

- **Short description (max 80 chars):**
  `Multi-layer LAN scanner, service fingerprinter & TLS security auditor. No ads.` *(78 chars)*

- **Full description (max 4,000 chars):**

```text
LANsCAN is a fast, modern, 100% free and open-source (GPLv3) multi-layer network discovery and security scanner for Android phones and tablets—brought to mobile directly from the Linux and Windows desktop app by MrLundaa (LundaaDK).

Discover every device, open port, web interface, smart-home appliance, printer, and TLS certificate on your local Wi-Fi network with zero ads, zero paywalls, and zero telemetry.

MULTI-LAYER NETWORK DISCOVERY
• Automatic Wi-Fi subnet, gateway, and DNS server detection (no Location permission required).
• Concurrent discovery engine combining ICMP/TCP reachability with multicast & broadcast protocols:
  - SSDP / UPnP
  - WS-Discovery / ONVIF (IP cameras, NVRs, Windows hosts, printers)
  - Ubiquiti Discovery (UDP 10001) & MikroTik MNDP (UDP 5678)
  - Multi-resolver reverse DNS (UDP 53 PTR) with mismatch detection
  - NetBIOS (UDP 137) with hostname and MAC extraction
  - SNMP v2c & safe IPP printer inspection (port 631 only — never probes raw spooler ports 515 or 9100–9107, so printers never spit out garbage pages)
• Smart Home, Infrastructure & Game Server Fingerprinting:
  - Mail servers (SMTP/IMAP/POP3/STARTTLS), Proxmox, TrueNAS, Synology, Cockpit, Home Assistant, Pi-hole, AdGuard, Docker, Kubernetes, Grafana, Klipper/Moonraker, Google Cast, Philips Hue, Sonos, Samsung TV, Valve game servers (A2S_INFO), and 50+ HTTP/HTTPS service signatures.
• Single-Host Full Deep Scan across all TCP ports (1–65535).

HEALTH & SECURITY DASHBOARD
• X.509 TLS Certificate Expiry & Cipher Auditor (flags expired, expiring-soon, self-signed, and deprecated TLS endpoints).
• Unauthenticated Service Exposure Checks (Redis, Docker API, VNC, MQTT, Elasticsearch, Telnet, FTP, unencrypted HTTP logins).
• Risk Scoring (Clean → Critical) and Firewall Posture summary per host.
• Missing-PTR DNS Fix Generator (ready-to-paste Pi-hole, AdGuard, and /etc/hosts entries).
• Wake-on-LAN (WoL), custom device notes/labels, and one-tap Markdown report sharing.

MATERIAL 3 DESIGN FOR PHONES & TABLETS
• Full Material 3 UI with System, Light, and Dark modes.
• Desktop-matched visual identity with 4 customizable color palettes (Vibrant, Pastel, Nord, High Contrast), color-coded left accent bars, category filter pills, and optional subtle row tinting.
• Adaptive Tablet Split-View: automatically switches to a desktop-style Navigation Rail + side-by-side Host List & Live Inspector on tablets.

PRIVACY FIRST — 100% LOCAL & OPEN SOURCE
• Zero analytics, zero tracking, zero ads, zero accounts.
• All scans and custom notes stay strictly on your device.
• Licensed under GPL-3.0-or-later: https://github.com/MrLundaa/LundaaDK-LANsCAN
```

---

## Graphics Assets (Already Generated in This Folder!)

| Play Console Slot | File in Repository | Dimensions |
|---|---|---|
| **App icon** | `packaging/android/play-store/icon-512.png` | `512 × 512` PNG |
| **Feature graphic** | `packaging/android/play-store/feature-graphic-1024x500.png` | `1024 × 500` PNG |
| **Phone screenshots** | Capture 4–6 screenshots on your Google Pixel 9 Pro (Light & Dark mode, Host List, Host Inspector, Security Dashboard, Settings/Palettes) | Min 2 required |
| **7" / 10" Tablet screenshots** | Optional (recommended — showcases the adaptive Split-View!) | 16:9 or 16:10 |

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
- **Target Audience:** `18 and over` *(or `13+` — avoids Google's Designed for Families policy overhead for a network admin utility)*
- **News / COVID-19 / Government / Financial features / Health:** *No* for all
- **Data Safety:**
  - *Does your app collect or share any of the required user data types?* → **No**
  - *(Everything stays locally on-device; zero analytics, crashlytics, or external servers.)*

---

## Release Notes Template (for Play Console Uploads)

```text
<en-US>
• Initial release of LANsCAN for Android phones and tablets (Material 3).
• Multi-layer LAN discovery (SSDP, WS-Discovery/ONVIF, Ubiquiti, MikroTik MNDP, NetBIOS, SNMP, safe IPP, multi-resolver DNS, HTTP/HTTPS, Smart Home & Game probes).
• Health & Security Dashboard with X.509 TLS expiry checks, unauth service checks, and DNS fix generator.
• System/Light/Dark mode, 4 desktop-matched color palettes, and adaptive Tablet Split-View.
</en-US>
```
