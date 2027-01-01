# Privacy Policy — LANsCAN

**Effective Date:** 2027-01-01  
**Developer:** MrLundaa (LundaaDK)

## Zero Data Collection

**LANsCAN** (Linux, Windows, macOS, and Android) operates **100% locally** on your device and local area network. **The developer never collects, receives, stores, sells, or shares any personal or device data.**

- **No personal data is collected, stored externally, sold, or shared.**
- **No analytics, crash reporting, ads, or third-party tracking SDKs** are included.
- **No account or sign-in** is required.
- All scan results, baselines, custom device labels, notes, Hub tokens, webhook URLs, and theme/color preferences are stored **exclusively on your own device** (and excluded from Android cloud Auto Backup) and can be deleted at any time by clearing app data or uninstalling the application.

## Optional User-Initiated Network Connections

By default, LANsCAN sends packets **only** to the local network range or host explicitly scanned by the user. In addition, the app provides optional tools that connect to external endpoints **only when explicitly triggered or configured by the user**:

- **WAN / Public IP & CGNAT Check (Tools → Net Tools):** When tapped by the user, sends a direct HTTPS GET request to `api.ipify.org` (or fallback `ifconfig.me/ip`) solely to display your external IP address.
- **Internet Speed & Bufferbloat Test (Tools → Net Tools):** When tapped by the user, downloads a temporary test payload over HTTPS from `speed.cloudflare.com` to measure throughput and latency.
- **DNS / WHOIS / Traceroute Diagnostics (Tools → Net Tools):** Queries the domain, IP, or DNS resolver explicitly entered by the user.
- **Optional Self-Hosted 24/7 LANsCAN Hub Sync (Settings):** Connects only to the user's own self-hosted LANsCAN server URL (e.g., over local LAN, WireGuard, or Tailscale) when manually configured.
- **Optional Wi-Fi Watchdog Webhooks (Settings):** Sends local alert summaries only to a webhook URL manually entered by the user (e.g., Discord, Slack, ntfy, Gotify, Telegram, Pushover, or Teams).
- **Optional Offline CISA KEV Pack Updater (Desktop & CLI):** When explicitly triggered by the user (*Update Offline CISA KEV Pack* or `--update-cve-db`), downloads the public-domain U.S. CISA Known Exploited Vulnerabilities JSON catalog over HTTPS from `www.cisa.gov` into local cache (`~/.config/netscan/cve_pack.json`).
- **Optional Self-Hosted Infrastructure Integrations (Desktop & CLI):** Opt-in read-only connectors (Proxmox VE, TrueNAS SCALE, UniFi, MikroTik, AdGuard Home, Pi-hole, OPNsense, NetBox, Active Directory/LDAP, Home Assistant MQTT, SMTP alerting) connect strictly to host addresses explicitly configured by the user.
- **Optional Update Checks (Desktop & Android FOSS GitHub builds only; disabled in Google Play builds):** Performs a read-only HTTPS GET request to GitHub's public Releases API to check whether a newer version is available.

## Permissions (Android)

LANsCAN requests **zero** Location, Camera, Microphone, Contacts, Storage, or Bluetooth permissions. It declares only:

- `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE` — used to detect your active local Wi-Fi subnet and perform local network discovery probes on your LAN.
- `POST_NOTIFICATIONS` *(optional runtime permission on Android 13+)* — used only if you enable background **Wi-Fi Watchdog** alerts for newly discovered devices or high-risk security findings.
- `RECEIVE_BOOT_COMPLETED` — used by Android's `JobScheduler` solely to persist your optional **Wi-Fi Watchdog** schedule across device reboots (does nothing if Watchdog is Off).

## External Links

Optional user-initiated links (such as opening a discovered device's Web UI, reading this Privacy Policy, or viewing the open-source repository on GitHub) open in your device's external web browser.

## Contact

Questions or privacy inquiries can be opened on the project repository:  
`https://github.com/MrLundaa/LundaaDK-LANsCAN/issues`
