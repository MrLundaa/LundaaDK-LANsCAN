# Third-Party Licenses & Legal Notices

**LANsCAN** itself (all Python source code, packaging files, and original SVG artwork in `assets/netscan.svg`) is original work by **MrLundaa (LundaaDK)** (`https://github.com/MrLundaa`), licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE).

## Runtime Library Dependencies (Dynamically Imported)

| Library | License | Usage |
|---|---|---|
| **Python Standard Library** | PSF-2.0 | Core runtime |
| **PySide6 (Qt for Python)** | LGPL-3.0-only (The Qt Company Ltd.) | Dynamically imported GUI toolkit; bundled unmodified in Windows `.exe` installer |
| **zeroconf** *(Windows build / optional)* | LGPL-2.1-only | Pure-Python mDNS / DNS-SD discovery |
| **dnspython** *(Windows build / optional)* | ISC | Pure-Python multi-resolver reverse DNS queries |
| **cryptography** *(Windows build / optional)* | Apache-2.0 / BSD-3-Clause | Pure-Python X.509 TLS certificate parsing |

If LANsCAN is packaged into a standalone bundle (such as the Windows `.exe` installer, AppImage, or Flatpak) that redistributes PySide6/Qt shared libraries, those libraries remain governed by **LGPL-3.0-only**, and users retain the right to relink/replace them as required by the LGPLv3.

## Optional External System Utilities (Executed as Separate Processes)

LANsCAN does **not** link against, bundle, or redistribute any of the following system utilities. When installed on the user's system, they are invoked as separate external OS processes (`subprocess`) to enrich discovery:

| Tool | Typical License | Role |
|---|---|---|
| `nmap` | NPSL (Nmap Public Source License) | Optional TCP/UDP/OS/NSE scanning |
| `arp-scan` | GPL-3.0-or-later | Optional Layer-2 ARP discovery (privileged mode) |
| `avahi-browse` / `avahi-resolve` | LGPL-2.1-or-later | Optional mDNS / Bonjour discovery |
| `dig` (BIND utils) | MPL-2.0 | Optional multi-resolver reverse DNS queries |
| `nmblookup` / `smbclient` (Samba) | GPL-3.0-or-later | Optional NetBIOS & SMB share discovery |
| `showmount` (nfs-utils) | GPL-2.0-or-later | Optional NFS export listing |
| `openssl` | Apache-2.0 | Optional X.509 TLS certificate parsing |
| `pkexec` (Polkit) | LGPL-2.0-or-later | Optional desktop elevation prompt |

## OUI Vendor Databases

LANsCAN **does not commit or vendor** IEEE OUI or Nmap MAC-prefix databases in its Git repository. On Linux, it reads standard system-installed OUI files at runtime (`/usr/share/arp-scan/ieee-oui.txt`, `/usr/share/nmap/nmap-mac-prefixes`, `/usr/share/ieee-data/oui.txt`). During automated Windows release builds, the builder downloads the public **IEEE Standards Association MA-L OUI Registry** (`https://standards-oui.ieee.org/oui/oui.csv`) for offline vendor lookup.

## Trademarks & Service Signatures

Product, protocol, and vendor names appearing in HTTP/port detection patterns (e.g., Ubiquiti, Proxmox, QNAP, Synology, Google Cast, Klipper, etc.) are used solely for nominative, descriptive identification of services found on the user's own network. All trademarks remain the property of their respective owners. No third-party logos, icons, or proprietary code are included in this repository.
