# Third-Party Licenses, Independence & Legal Notices

**LANsCAN** (all Python source code, Kotlin/Android source code, packaging scripts, procedural Desktop vector icons in `netscan/ui/icons.py`, and original SVG artwork in `netscan/assets/netscan.svg` & Android launcher resources) is 100% original clean-room work by **MrLundaa (LundaaDK)** (`https://github.com/MrLundaa`), licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE).

---

## Core Independence Guarantee

LANsCAN is engineered to operate **completely independently** without requiring any third-party network scanner or proprietary SDK:

- **Headless CLI, 24/7 Web Hub (`--web`), Passive Sensor, SNMPv2c/v3, MQTT 3.1.1, Proxmox/UniFi/MikroTik Connectors, PCAP/JA4/p0f Decoder, OT-Safe Modbus/OPC UA Probes & Local MCP Server (`--mcp`):** Require **only the Python 3.10+ Standard Library** — zero third-party networking libraries (`scapy`, `python-nmap`, `paramiko`, `pysnmp`, `requests`, `flask`, etc. are not used).
- **Android App (FOSS & Google Play):** 100% original clean-room Kotlin stdlib networking engine using only standard Google AndroidX / Jetpack Compose / Kotlin Coroutines libraries (Apache-2.0). Zero third-party scanning SDKs, zero analytics, zero ads.
- **Open Standards Only:** Every wire protocol and export format implemented in LANsCAN (TCP/UDP/ICMP/ARP, RFC 1035 DNS, RFC 6762 mDNS, RFC 1001/1002 NetBIOS, SSDP/UPnP, OASIS WS-Discovery, RFC 1157/1905/3414/3826 SNMPv1/v2c/v3 + FIPS-197 AES-128, IEEE 802.1D/Q/AB MIBs, RFC 8011 IPP, RFC 3954 NetFlow v5, sFlow v5, RFC 3164/5424 Syslog, RFC 4511 LDAPv3, OASIS MQTT 3.1.1, TLS ClientHello, Modbus TCP MEI 43/14, OPC UA HEL/ACK, BACnet/IP UDP 47808, EtherNet/IP CIP UDP 44818, libpcap, mxGraph XML, Mermaid, OOXML `.vsdx`) is an open, public specification implemented from scratch.

---

## Runtime Library Dependencies

### Desktop & CLI (Python)

| Library | License | Required? | Usage |
|---|---|---|---|
| **Python Standard Library** | PSF-2.0 | Required | Core runtime & all networking/protocol engines |
| **PySide6 (Qt for Python)** | LGPL-3.0-only (The Qt Company Ltd.) | Desktop GUI only | Dynamically imported Qt6 UI toolkit (not needed for CLI / `--web` / `--mcp`) |
| **zeroconf** | LGPL-2.1-only | Optional | Optional mDNS helper on Windows/macOS builds |
| **dnspython** | ISC | Optional | Optional DNS helper (falls back to built-in pure-stdlib RFC 1035 resolver) |
| **cryptography** | Apache-2.0 / BSD-3-Clause | Optional | Optional X.509 certificate parser |

If LANsCAN is packaged into a standalone bundle (Windows `.exe`, macOS `.dmg`, AppImage, or Flatpak) that redistributes unmodified PySide6/Qt shared libraries, those libraries remain governed by **LGPL-3.0-only**, and users retain the right to relink/replace them as required by LGPLv3.

### Android (Kotlin / Jetpack Compose)

| Library | License | Usage |
|---|---|---|
| **AndroidX Core, Lifecycle, Activity, Compose & Material 3** | Apache-2.0 | Standard Android UI framework & Material 3 vector icons |
| **Kotlinx Coroutines** | Apache-2.0 | Structured asynchronous concurrency |
| **Material Components for Android** | Apache-2.0 | Android base theme compatibility |
| **JUnit 4** *(test-only)* | EPL-1.0 | Unit test runner (not shipped in APK/AAB) |

### Build, Packaging & Screenshot Tooling (Not Runtime Dependencies)

| Tool / Library | License | Usage |
|---|---|---|
| **setuptools / build** | MIT | Python wheel and source tarball packaging (`pyproject.toml`) |
| **Pillow** | MIT-CMU | Build-time `.ico`/`.icns` icon generation and Play Store screenshot PNG conversion |
| **PyInstaller** | GPL-2.0-or-later (with bootloader exception) | Standalone Windows and macOS release bundle packaging in CI |
| **Inno Setup 6** | Inno Setup License | Windows `.exe` installer compilation in CI |

---

## Optional External System Utilities (Never Required, Never Bundled)

LANsCAN does **not** link against, copy, or redistribute any of the following system utilities. If the user already has them installed on their OS, LANsCAN can optionally invoke them as separate OS processes (`subprocess`) for extra enrichment; if absent, LANsCAN falls back cleanly to its built-in pure-Python engine:

| Tool | Typical License | Optional Role | Built-In LANsCAN Fallback When Absent |
|---|---|---|---|
| `nmap` | NPSL | Optional privileged OS/UDP/NSE audit | Built-in pure-Python TCP/UDP/OT-Safe scanner & security engine |
| `arp-scan` | GPL-3.0-or-later | Optional privileged Layer-2 ARP sweep | Built-in ICMP/TCP/UDP sweep + OS ARP table reader |
| `avahi-browse` / `avahi-resolve` | LGPL-2.1-or-later | Optional Linux mDNS browse | Optional `zeroconf` / built-in NetBIOS, SSDP, DNS, SNMP |
| `dig` (BIND utils) | MPL-2.0 | Optional multi-resolver PTR | Built-in pure-stdlib RFC 1035 UDP:53 DNS client |
| `nmblookup` / `smbclient` (Samba) | GPL-3.0-or-later | Optional SMB share listing | Built-in pure-stdlib NetBIOS UDP:137 & SMB port checks |
| `showmount` (nfs-utils) | GPL-2.0-or-later | Optional NFS export listing | Built-in TCP:2049 detection |
| `openssl` | Apache-2.0 | Optional Linux TLS DER parser | Python `ssl` + optional `cryptography` |
| `ssh` / `pwsh` / `iperf3` / `bluetoothctl` / `nmcli` | BSD / MIT / GPL / LGPL | Opt-in user-triggered remote inspect, iperf3, BlueZ BLE, Wi-Fi scan | Built-in `:5209` LAN SpeedTest server; graceful UI message if absent |
| `pkexec` (Polkit) | LGPL-2.0-or-later | Optional Linux elevation prompt (Aggressive mode only) | Standard unprivileged scan works without elevation |

---

## Public Data Catalogs (Not Committed to Git)

- **IEEE Standards Association MA-L OUI Registry** (`https://standards-oui.ieee.org/oui/oui.csv`): LANsCAN does not commit third-party OUI files into Git. On Linux, it reads standard OS-installed OUI tables if present; during automated Windows/macOS/Android release builds, CI fetches the official public IEEE MA-L OUI Registry for offline MAC-to-vendor lookup.
- **CISA Known Exploited Vulnerabilities (KEV) Catalog** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`): Public-domain U.S. Government (CISA) catalog, downloaded strictly on user request (`--update-cve-db` / *Update Offline CISA KEV Pack*) into local cache.

## Trademarks & Nominative Identification

Product, protocol, and vendor names appearing in service-detection patterns (e.g., Ubiquiti, MikroTik, Proxmox, QNAP, Synology, Google Cast, Klipper, Home Assistant, NetBox, Schneider Electric, etc.) are used solely for nominative, descriptive identification of devices found on the user's own network. All trademarks remain the property of their respective owners. No third-party logos, proprietary icons, or copied code are included in this repository.
