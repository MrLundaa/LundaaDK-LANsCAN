"""Security auditing, firewall posture evaluation, risk scoring, NSE scanning, and Network Health analysis."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any, Callable

from .cve_engine import evaluate_offline_cves
from .eol_engine import evaluate_host_lifecycle
from .models import HostRecord, RISK_ORDER


def _find_nmap() -> str:
    found = shutil.which("nmap")
    if found:
        return found
    if sys.platform == "win32":
        for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if os.path.exists(p):
                return p
    return ""


RISK_LEVEL_GUIDE: dict[str, str] = {
    "critical": "Immediate attention recommended — unauthenticated admin/control access, passwordless remote desktop, or confirmed vulnerability.",
    "high": "Serious security weakness — plaintext admin protocols, weak/expired CA encryption, or exposed sensitive services that should be secured.",
    "medium": "Worth reviewing — legacy protocols, expiring certificates, or open shares that may be unsafe on shared networks.",
    "low": "Informational / low LAN risk — often expected on home or local devices (such as AV receiver control ports, local RDP, or factory certs), as long as it is NOT exposed to the internet.",
    "info": "General network hygiene note — not a direct security vulnerability.",
    "clean": "No known security issues were detected on the scanned ports.",
}

_AVR_KEYWORDS = (
    "denon",
    "marantz",
    "d&m holdings",
    "d&m ",
    "sound united",
    "heos",
    "avr-",
    "avc-",
    "onkyo",
    "pioneer",
    "integra",
    "yamaha",
    "rx-v",
    "rx-a",
    "anthem",
    "arcam",
    "nad electronics",
    "harman kardon",
    "av receiver",
    "surround receiver",
)


def _detect_device_context(host: HostRecord) -> dict[str, Any]:
    """Inspect host metadata to identify consumer AV receivers and IoT/Smart Home appliances."""
    parts: list[str] = [
        host.best_name or "",
        host.custom_label or "",
        host.vendor or "",
        host.summary or "",
        host.avahi or "",
        host.os_guess or "",
    ]
    for vals in (host.ptr or {}).values():
        parts.extend(vals)
    parts.extend(host.netbios or [])
    if host.ssdp:
        parts.extend(host.ssdp.get("friendly", []) or [])
        parts.extend(host.ssdp.get("servers", []) or [])
    if host.mdns:
        parts.extend(host.mdns.get("hostnames", []) or [])
        for svc in host.mdns.get("services", []) or []:
            parts.append(str(svc.get("name", "")))
            parts.append(str(svc.get("type", "")))
            parts.append(str(svc.get("txt", "")))
    if host.smart_device:
        parts.extend(str(v) for v in host.smart_device.values() if v)
    for s in host.services:
        if s.http:
            parts.append(s.http.get("title", "") or "")
            parts.append(s.http.get("server", "") or "")
            parts.extend(s.http.get("hints", []) or [])
        if s.tls:
            parts.append(s.tls.get("cn", "") or "")
            parts.append(s.tls.get("issuer", "") or "")
        if s.banner:
            parts.append(s.banner)

    blob = " ".join(parts).lower()
    is_avr = any(k in blob for k in _AVR_KEYWORDS)
    avr_brand = ""
    if "denon" in blob or "heos" in blob or "d&m" in blob:
        avr_brand = "Denon / Marantz"
    elif "marantz" in blob:
        avr_brand = "Marantz"
    elif "yamaha" in blob:
        avr_brand = "Yamaha"
    elif "onkyo" in blob or "integra" in blob:
        avr_brand = "Onkyo / Integra"
    elif "pioneer" in blob:
        avr_brand = "Pioneer"
    elif is_avr:
        avr_brand = "AV Receiver"

    is_consumer_iot = is_avr or host.category in (
        "audio_av",
        "tv_streaming",
        "gaming",
        "smarthome",
        "printer",
        "printer_3d",
        "camera_sec",
        "power_iot",
        "voip_comm",
        "iot_printer",
    )
    return {
        "is_avr": is_avr,
        "avr_brand": avr_brand,
        "is_consumer_iot": is_consumer_iot,
    }


def evaluate_host_security(
    host: HostRecord,
    extra_findings: list[dict[str, Any]] | None = None,
    gateway_ip: str = "",
    known_dns_servers: set[str] | None = None,
    suppressed_keys: set[tuple[str, str]] | None = None,
) -> None:
    """Evaluate all security findings, firewall posture, risk score & risk level for a host."""
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int | None]] = set()

    def add(
        severity: str,
        category: str,
        title: str,
        detail: str,
        port: int | None = None,
        explanation: str = "",
        impact: str = "",
        recommendation: str = "",
    ) -> None:
        key = (title, port)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append({
                "severity": severity,
                "category": category,
                "title": title,
                "detail": detail,
                "port": port,
                "explanation": explanation or detail,
                "impact": impact,
                "recommendation": recommendation,
            })

    for ef in (extra_findings or []):
        add(
            ef.get("severity", "info"),
            ef.get("category", "Security"),
            ef.get("title", "Security finding"),
            ef.get("detail", ""),
            ef.get("port"),
            explanation=ef.get("explanation", ""),
            impact=ef.get("impact", ""),
            recommendation=ef.get("recommendation", ""),
        )

    open_ports = {s.port for s in host.services}
    ctx = _detect_device_context(host)
    blob_l = " ".join([
        host.best_name or "", host.vendor or "", host.summary or "", host.avahi or "",
        " ".join(host.netbios or []),
        " ".join(v for vals in (host.ptr or {}).values() for v in vals),
        " ".join(s.banner or "" for s in host.services),
        " ".join((s.http or {}).get("title", "") + " " + (s.http or {}).get("server", "") for s in host.services),
    ]).lower()

    # Rogue / Offensive / Hardware Implant / Backdoor / MITM Detection
    implant_hit = None
    for kw, label in (
        ("wifipineapple", "WiFi Pineapple"),
        ("wifi pineapple", "WiFi Pineapple"),
        ("hak5", "Hak5 Hardware Tool"),
        ("lan turtle", "Hak5 LAN Turtle"),
        ("packet squirrel", "Hak5 Packet Squirrel"),
        ("shark jack", "Hak5 Shark Jack"),
        ("pwnagotchi", "Pwnagotchi"),
        ("flipper zero", "Flipper Zero"),
        ("deauther", "Wi-Fi Deauther"),
        ("evilportal", "Evil Portal Implant"),
        ("parrotsec", "Parrot Security OS"),
    ):
        if kw in blob_l:
            implant_hit = label
            break
    if not implant_hit and re.search(r"(?<![a-z0-9])kali(?![a-z0-9])", blob_l):
        implant_hit = "Kali Linux Host"
    if implant_hit:
        add(
            "high",
            "Suspicious / Rogue Device",
            f"Security / pentest tool or hardware implant detected ({implant_hit})",
            f"Host metadata matches known security/pentest signature: {implant_hit}.",
            explanation=(
                f"This host advertises a hostname, service, or vendor matching '{implant_hit}', "
                "commonly used for penetration testing or unauthorized network interception."
            ),
            impact=(
                "If not authorized on your network, this device could be sniffing traffic, capturing credentials, or performing reconnaissance."
            ),
            recommendation=(
                "Confirm whether this device belongs to an authorized administrator. If unrecognized, locate and disconnect it immediately."
            ),
        )

    if 2323 in open_ports:
        add(
            "high",
            "Suspicious / Backdoor",
            "Alternate Telnet / IoT botnet port open (:2323)",
            "TCP 2323 is open (commonly bound by Mirai & IoT backdoors).",
            2323,
            explanation="Port 2323 is an alternate unencrypted Telnet port heavily targeted and bound by IoT botnets (such as Mirai) and embedded backdoors.",
            impact="Unencrypted shell access or an active IoT compromise could allow attackers to take over this device.",
            recommendation="Inspect this device immediately, update firmware, disable Telnet, or isolate/replace it if unexpected.",
        )

    if 7547 in open_ports:
        add(
            "high",
            "Router / ISP Exposure",
            "TR-069 / CWMP remote management port open (:7547)",
            "TCP 7547 (TR-069 CWMP) is reachable on the LAN.",
            7547,
            explanation="TR-069 (CWMP) is an ISP remote-management protocol on routers and modems with a history of critical remote code execution flaws.",
            impact="Vulnerable TR-069 endpoints are frequently exploited by router worms to hijack DNS or enroll devices into botnets.",
            recommendation="Disable TR-069 / CWMP in router settings if your ISP does not require it, and ensure firmware is updated.",
        )

    if 50050 in open_ports:
        add(
            "medium",
            "Suspicious / C2 Threat",
            "Unverified listener on TCP :50050",
            "TCP 50050 is open; this is also a default Cobalt Strike Team Server port, but the service was not confirmed.",
            50050,
            explanation="TCP port 50050 is associated with Cobalt Strike Team Server, but unrelated software can use the same port.",
            impact="An unknown service may be misconfigured or unauthorized; the port number alone does not establish compromise.",
            recommendation="Identify the owning service and verify its purpose before treating this as a C2 indicator.",
        )

    if 4444 in open_ports:
        s4444 = next((s for s in host.services if s.port == 4444), None)
        h4444 = (s4444.http or {}) if s4444 else {}
        if not any(k in f"{h4444.get('title', '')} {h4444.get('server', '')}".lower() for k in ("selenium", "webdriver", "i2p")):
            add(
                "medium",
                "Suspicious / Backdoor",
                "Unverified listener on TCP :4444",
                "TCP 4444 is open without a recognized Selenium/I2P web signature; the service is not confirmed.",
                4444,
                explanation="TCP port 4444 is used by some security tools and reverse-shell handlers, but is also used by unrelated applications.",
                impact="An unknown service may be misconfigured or unauthorized; the port number alone does not establish compromise.",
                recommendation="Identify the owning service ('ss -tulpn' / netstat) and verify its purpose before treating this as a backdoor indicator.",
            )

    if 53 in open_ports and known_dns_servers and host.ip != gateway_ip and host.ip not in known_dns_servers:
        add(
            "medium",
            "Rogue Service",
            "Unconfigured DNS server detected on LAN (:53)",
            f"{host.ip} listens on port 53 but is not listed in your active DHCP DNS servers ({', '.join(sorted(known_dns_servers))}).",
            53,
            explanation="This host is running a DNS server on port 53 that is NOT listed among the DNS servers handed out by your router/DHCP.",
            impact="While it may be an intentional secondary resolver, unauthorized DNS servers on a LAN can be used for DNS spoofing or phishing redirection.",
            recommendation=f"Verify that you intentionally operate DNS on {host.ip}. If unexpected, inspect the host and block unauthorized DNS services.",
        )

    if "randomized" in (host.vendor or "").lower() and not host.best_name and host.category == "unknown":
        add(
            "low",
            "Unidentified Guest",
            "Stealth / unidentified device with randomized MAC",
            "Uses a locally administered (private/randomized) MAC with no hostname or advertised LAN services.",
            explanation="This host uses a randomized MAC address (hiding its hardware manufacturer) and reveals no hostname, mDNS, or open ports.",
            impact="Usually a smartphone or laptop using Private Wi-Fi Address, but also how unauthorized guests blend in on Wi-Fi.",
            recommendation="Check your router/AP client list to confirm this is a known device, or label it once identified.",
        )

    # Secondary / Downstream Router (WAN-side NAT / Shadow Network) & Stealth Drop-All Host detection
    ps = host.port_states or {}
    is_stealth_drop_all = (
        not host.alive_probe
        and not open_ports
        and ps.get("open", 0) == 0
        and ps.get("closed", 0) == 0
        and ps.get("filtered", 0) >= 20
    )
    is_secondary_router = bool(gateway_ip and host.ip != gateway_ip and host.category == "router_gw")
    if is_secondary_router and not host.dhcp_server_info:
        if is_stealth_drop_all:
            add(
                "medium",
                "Shadow Network / NAT",
                "Secondary router / WAN-facing firewall detected (possible hidden NAT subnet)",
                f"{host.ip} ({host.vendor or 'Network appliance'}) silently drops ICMP and all {ps.get('filtered', 0)} scanned TCP ports while answering Layer-2 ARP.",
                explanation=(
                    "This non-gateway host matches a WAN-facing router or stateful firewall (e.g., EdgeRouter, pfSense, MikroTik, OpenWrt, or travel router) "
                    "plugged into your LAN on its WAN interface. Because NAT and its WAN firewall conceal everything behind it, an entire separate subnet may sit behind this single IP."
                ),
                impact=(
                    "Any devices behind this router share its single WAN IP via NAT and cannot be scanned from this network — creating a monitoring blind spot "
                    "if unauthorized (such as a personal travel router or shadow-IT lab)."
                ),
                recommendation=(
                    "Confirm whether this is an intentional sandbox/lab router or authorized network segment. If unexpected, trace its MAC address to a switch port and disconnect it."
                ),
            )
        else:
            add(
                "medium",
                "Shadow Network / NAT",
                "Secondary / downstream router detected on LAN",
                f"{host.ip} is classified as a router/gateway distinct from your primary gateway ({gateway_ip}).",
                explanation=(
                    "A second router or gateway appliance is active on this subnet. Secondary routers often NAT a downstream subnet, run a secondary Wi-Fi network, or bridge into another VLAN."
                ),
                impact=(
                    "Unauthorized downstream routers can hide unknown devices behind NAT, bypass network segmentation, or cause double-NAT / routing conflicts."
                ),
                recommendation=(
                    "Verify that this secondary router is intentionally deployed and properly firewalled. If unrecognized, locate and remove it from the LAN."
                ),
            )
    elif is_stealth_drop_all and (not gateway_ip or host.ip != gateway_ip) and not any(k in (host.vendor or "").lower() for k in ("nest labs", "nintendo")):
        add(
            "low",
            "Stealth / Filtered Host",
            "Stealth drop-all host (ICMP & all TCP ports silently dropped)",
            f"{host.ip} answered Layer-2 ARP only — 0 open, 0 closed, {ps.get('filtered', 0)} filtered ports.",
            explanation=(
                "This host silently drops ICMP ping and every TCP probe without returning TCP RSTs. That posture is typical of a strict drop-all host firewall, "
                "a WAN-side NAT router/firewall, or a silent stealth device."
            ),
            impact=(
                "Because the host reveals no services or banners, verify it is a known device rather than an unauthorized stealth appliance or downstream router."
            ),
            recommendation=(
                "Check your DHCP leases or switch MAC table for this IP/MAC and label it once confirmed."
            ),
        )

    # Game Server Shadow-IT / Policy Advisory (useful on corporate / shared LANs)
    gs = host.game_server or {}
    gs_type_l = str(gs.get("type", "")).lower()
    game_ports_found = sorted(open_ports & {7777, 25565, 27015, 27016, 27017, 27018, 27019, 27020, 28016, 28082})
    if (gs and "teamspeak" not in gs_type_l) or game_ports_found:
        srv_list = gs.get("servers") or []
        if srv_list:
            games_label = ", ".join(str(x.get("game") or "Game") for x in srv_list[:4])
            ports_list = sorted({int(x["port"]) for x in srv_list if x.get("port")})
        else:
            games_label = str(gs.get("game") or "Dedicated Game Server")
            ports_list = list(gs.get("ports") or ([gs["port"]] if gs.get("port") else game_ports_found))
        first_port = ports_list[0] if ports_list else None
        ports_str = ", ".join(str(p) for p in ports_list) if ports_list else "UDP/TCP"
        add(
            "low",
            "Game Server / Policy",
            f"Dedicated game server detected ({games_label})",
            f"Active multiplayer game server(s) listening on port(s) {ports_str}.",
            first_port,
            explanation=(
                f"This host is running a dedicated multiplayer game server ({games_label}) on port(s) {ports_str}. "
                "While normal in a homelab, unauthorized game servers on corporate or shared networks are a common form of shadow IT."
            ),
            impact=(
                "Dedicated game servers consume continuous bandwidth, expose additional UDP/TCP attack surface (RCON/query amplification/unpatched mods), "
                "and often violate organizational network policies if hosted without approval."
            ),
            recommendation=(
                "Verify this game server is authorized on your network. If hosted intentionally, keep the server & mods patched, "
                "disable unused RCON ports or bind them to localhost, and isolate game hosts on a dedicated VLAN/DMZ."
            ),
        )

    # 1) Plaintext / legacy risky ports
    if 23 in open_ports:
        if ctx["is_avr"]:
            brand = ctx["avr_brand"] or "AV Receiver"
            add(
                "low",
                "Local Control Protocol",
                "AV Receiver control port open (Telnet :23)",
                f"TCP port 23 is open on this {brand} receiver for LAN remote control.",
                23,
                explanation=(
                    f"{brand} and many home-theater receivers intentionally keep TCP port 23 open for their "
                    "built-in AVR Control Protocol (used by mobile remote apps, Home Assistant, Harmony Hub, and home automation). "
                    "This is normal factory behavior — it is NOT an exposed Linux admin login shell."
                ),
                impact=(
                    "Commands on port 23 are unencrypted and unauthenticated. On a trusted private home LAN this is low risk "
                    "(someone on your Wi-Fi could change volume or inputs), but it must NEVER be exposed to the internet."
                ),
                recommendation=(
                    "No urgent action needed on a private home network. Verify your router has NO port forwarding to this device. "
                    "If you don't use network remote apps, you can disable 'Network Control' in the receiver's settings, or place AV/IoT gear on a separate IoT VLAN."
                ),
            )
        else:
            add(
                "high",
                "Plaintext Protocol",
                "Telnet open (unencrypted)",
                "TCP port 23 (Telnet) is reachable on this host.",
                23,
                explanation=(
                    "Telnet is an unencrypted legacy remote-terminal protocol. Unlike SSH, Telnet sends usernames, "
                    "passwords, and commands in plain readable text across the network. Note: some consumer appliances "
                    "(such as Denon/Marantz AV receivers or older printers) also reuse port 23 for local remote-control APIs."
                ),
                impact=(
                    "Anyone on the same network segment could sniff login credentials or hijack an active Telnet session. "
                    "Many compromised IoT devices and routers are targeted via default Telnet logins."
                ),
                recommendation=(
                    "Disable Telnet in this device's management settings and use SSH (port 22) instead. "
                    "If this is a consumer appliance whose control protocol requires port 23, ensure it is never port-forwarded to the internet and consider isolating it on an IoT VLAN."
                ),
            )

    if 21 in open_ports:
        add(
            "medium",
            "Plaintext Protocol",
            "FTP service open (unencrypted)",
            "TCP port 21 (FTP) is accepting connections.",
            21,
            explanation=(
                "Standard FTP transfers usernames, passwords, and file contents without encryption. "
                "It is commonly enabled by default on older NAS boxes, routers, or IP cameras."
            ),
            impact=(
                "Credentials and transferred files can be intercepted by other devices on the local network."
            ),
            recommendation=(
                "Disable plain FTP if unused, or switch to SFTP (over SSH port 22) or FTPS (FTP over TLS)."
            ),
        )

    if 3389 in open_ports:
        add(
            "low",
            "Remote Access",
            "RDP (Remote Desktop) exposed on LAN",
            "TCP port 3389 (Microsoft Remote Desktop) is open.",
            3389,
            explanation=(
                "Remote Desktop Protocol (RDP) allows graphical remote login to this Windows/Linux workstation over your local network."
            ),
            impact=(
                "Normal on a private LAN if you use Remote Desktop, but RDP is a top target for brute-force attacks if weak passwords are used or if port 3389 is forwarded from the internet."
            ),
            recommendation=(
                "Keep Network Level Authentication (NLA) enabled, use strong account passwords, never port-forward TCP 3389 to the internet (use a VPN like WireGuard instead), or disable Remote Desktop if you don't use it."
            ),
        )

    if 5900 in open_ports and not any(f.get("port") == 5900 for f in findings):
        add(
            "low",
            "Remote Access",
            "VNC remote desktop exposed on LAN",
            "TCP port 5900 (VNC) is open.",
            5900,
            explanation=(
                "VNC provides remote screen sharing over your local network. Many VNC servers use weak password limits or unencrypted screen streams by default."
            ),
            impact=(
                "Other devices on the LAN could attempt to connect or sniff unencrypted VNC sessions if TLS/SSH tunneling is not enabled."
            ),
            recommendation=(
                "Verify VNC requires a strong password and encryption (or tunnel VNC over SSH), and never expose port 5900 to the internet."
            ),
        )

    # 2) HTTP / TLS checks on every service
    for s in host.services:
        # TLS cert audit
        if s.tls:
            cert_blob = f"{s.tls.get('cn', '')} {s.tls.get('issuer', '')}".lower()
            c2_cert = next((k for k in ("major cobalt strike", "metasploitselfsignedca", "sliver", "covenant") if k in cert_blob), None)
            mitm_cert = next((k for k in ("mitmproxy", "portswigger", "burp", "fiddlerroot", "charles proxy") if k in cert_blob), None)
            if c2_cert:
                add(
                    "critical",
                    "Suspicious / C2 Threat",
                    f"Known offensive/C2 TLS certificate ({c2_cert})",
                    f"Port {s.port} serves a TLS certificate matching '{c2_cert}' (CN={s.tls.get('cn', '')}, Issuer={s.tls.get('issuer', '')}).",
                    s.port,
                    explanation=f"The TLS certificate on port {s.port} matches a default certificate signature from an offensive C2 framework ({c2_cert}).",
                    impact="Strong indicator of an active C2 server or unauthorized red-team tool on the LAN.",
                    recommendation="Verify immediately if this is an authorized security lab. Otherwise isolate the host and investigate.",
                )
            elif mitm_cert:
                add(
                    "high",
                    "MITM Proxy / Interception",
                    f"TLS interception / MITM proxy certificate ({mitm_cert})",
                    f"Port {s.port} serves a certificate from '{mitm_cert}' (CN={s.tls.get('cn', '')}, Issuer={s.tls.get('issuer', '')}).",
                    s.port,
                    explanation=f"This host is serving HTTPS certificates signed by a TLS interception proxy ({mitm_cert}).",
                    impact="If unauthorized, a MITM proxy on the LAN can inspect decrypted HTTPS traffic from configured or intercepted clients.",
                    recommendation=f"Confirm whether a developer/admin intentionally runs {mitm_cert} here and ensure it is bound to 127.0.0.1.",
                )
            days = s.tls.get("days_left")
            cn = s.tls.get("cn", "")
            ver = s.tls.get("tls_version", "")
            self_signed = bool(s.tls.get("self_signed", False))
            if isinstance(days, int):
                if days < 0:
                    if self_signed and ctx["is_consumer_iot"]:
                        add(
                            "low",
                            "TLS Certificate",
                            f"Expired self-signed device certificate ({abs(days)}d ago)",
                            f"Self-signed cert CN={cn or '(none)'} expired {s.tls.get('not_after', '')} on port {s.port}.",
                            s.port,
                            explanation=(
                                "This consumer/IoT device uses a factory self-signed HTTPS certificate whose validity date has passed. "
                                "Manufacturers often bake fixed-date certificates into appliance firmware and rarely renew them."
                            ),
                            impact=(
                                "Traffic is still encrypted on your LAN, but browsers and strict apps cannot verify the device's identity "
                                "and will show a certificate warning if you open its web interface."
                            ),
                            recommendation=(
                                "Usually benign on a private home network. Check if a newer firmware update is available from the manufacturer, "
                                "and keep the device off the public internet."
                            ),
                        )
                    elif self_signed:
                        add(
                            "medium",
                            "TLS Certificate",
                            f"Expired self-signed TLS certificate ({abs(days)}d ago)",
                            f"Self-signed cert CN={cn or '(none)'} expired {s.tls.get('not_after', '')} on port {s.port}.",
                            s.port,
                            explanation=(
                                "The self-signed TLS certificate served on this port has passed its expiration date. "
                                "Self-signed certs are common on local servers and admin UIs, but expired certs prevent proper trust validation."
                            ),
                            impact=(
                                "Clients will display security warnings and automated tools/APIs may refuse to connect."
                            ),
                            recommendation=(
                                "Regenerate the self-signed certificate on this host, or replace it with an auto-renewing certificate (e.g., Let's Encrypt / internal CA)."
                            ),
                        )
                    else:
                        add(
                            "high",
                            "TLS Certificate",
                            f"Expired TLS certificate ({abs(days)}d ago)",
                            f"CN={cn or '(none)'}, expired {s.tls.get('not_after', '')} on port {s.port}.",
                            s.port,
                            explanation=(
                                "The CA-signed TLS certificate on this service has expired, which usually means automatic certificate renewal (such as Certbot/ACME) failed."
                            ),
                            impact=(
                                "Browsers, apps, and API clients will block or warn on connections, and users trained to click past warnings are exposed to man-in-the-middle attacks."
                            ),
                            recommendation=(
                                "Renew the certificate immediately and check your ACME / Let's Encrypt renewal timer or reverse proxy logs."
                            ),
                        )
                elif days <= 30:
                    add(
                        "medium",
                        "TLS Certificate",
                        f"TLS certificate expiring soon ({days}d left)",
                        f"CN={cn or '(none)'}, expires {s.tls.get('not_after', '')} on port {s.port}.",
                        s.port,
                        explanation=(
                            f"The HTTPS/TLS certificate on port {s.port} will expire in {days} day(s)."
                        ),
                        impact=(
                            "Once expired, browsers and clients will show security errors or refuse to connect."
                        ),
                        recommendation=(
                            "Verify automatic certificate renewal is working (e.g., Let's Encrypt / reverse proxy), or schedule a manual renewal before expiry."
                        ),
                    )
            if ver in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"):
                if ctx["is_consumer_iot"]:
                    add(
                        "medium",
                        "Weak Crypto",
                        f"Deprecated TLS version on appliance ({ver})",
                        f"Port {s.port} negotiated legacy {ver}.",
                        s.port,
                        explanation=(
                            f"This device negotiated {ver}, an older encryption protocol retired in 2021 due to cryptographic weaknesses. "
                            "Many older smart-home appliances, printers, and AV receivers still ship with legacy TLS in firmware."
                        ),
                        impact=(
                            "On a trusted private LAN the practical risk is moderate, but legacy TLS is vulnerable to downgrade attacks and is rejected by modern browsers."
                        ),
                        recommendation=(
                            "Check for a firmware update from the manufacturer. Do NOT expose this device to the internet; consider placing older IoT/AV gear on a segmented IoT VLAN."
                        ),
                    )
                else:
                    add(
                        "high",
                        "Weak Crypto",
                        f"Deprecated TLS version ({ver})",
                        f"Port {s.port} negotiated insecure {ver}.",
                        s.port,
                        explanation=(
                            f"This service still supports {ver}, an outdated cryptographic protocol with known vulnerabilities (such as POODLE/BEAST) that was formally deprecated."
                        ),
                        impact=(
                            "An attacker on the network could downgrade or weaken encrypted traffic to intercept sensitive data or session cookies."
                        ),
                        recommendation=(
                            "Update the server/proxy TLS configuration to require TLS 1.2 and TLS 1.3 only, and disable SSLv3, TLS 1.0, and TLS 1.1."
                        ),
                    )

        # Unencrypted HTTP admin / login portals
        if s.http and s.http.get("scheme") == "http":
            title_l = (s.http.get("title", "") + " " + s.http.get("location", "")).lower()
            auth_h = s.http.get("auth", "")
            if (auth_h and "basic" in auth_h.lower()) or any(k in title_l for k in ("login", "signin", "sign in", "admin")):
                # Only warn if it doesn't immediately redirect to HTTPS
                loc = (s.http.get("location") or "").lower()
                if not loc.startswith("https://"):
                    add(
                        "low",
                        "Web Security",
                        "Unencrypted HTTP login / auth endpoint",
                        f"HTTP on port {s.port} serves a login page or Basic Auth without redirecting to HTTPS.",
                        s.port,
                        explanation=(
                            f"The web interface on port {s.port} asks for a login over plain HTTP instead of HTTPS. "
                            "This is common on local homelab tools, routers, and embedded devices."
                        ),
                        impact=(
                            "When you sign in over plain HTTP, your username and password travel unencrypted across the LAN."
                        ),
                        recommendation=(
                            "Use the device's HTTPS port if available, enable HTTPS redirect in settings, or place a reverse proxy with TLS in front of it."
                        ),
                    )

    # 3) SMB / NFS exposure
    if host.smb:
        if host.smb.get("guest_disk_shares"):
            shares_s = ", ".join(host.smb["guest_disk_shares"][:5])
            add(
                "medium",
                "File Sharing",
                "SMB guest / anonymous disk shares",
                f"Accessible without password: {shares_s}",
                445,
                explanation=(
                    "One or more Windows/Samba shared folders on this host allow guest (passwordless) access over SMB."
                ),
                impact=(
                    "Any device or guest connected to your network can browse — and potentially modify or infect — files in these shares without authenticating."
                ),
                recommendation=(
                    "Require a username and password on sensitive SMB shares, or restrict guest shares to read-only if intentionally public on your LAN."
                ),
            )
        if host.smb.get("smbv1"):
            add(
                "high",
                "Legacy Protocol",
                "SMBv1 file sharing enabled",
                "Legacy SMBv1 is enabled on port 445.",
                445,
                explanation=(
                    "SMBv1 is a 30-year-old file-sharing protocol that lacks modern encryption and integrity checks and is notoriously vulnerable to worms like WannaCry / EternalBlue."
                ),
                impact=(
                    "If any malware enters your network, SMBv1 makes lateral movement and ransomware spread dramatically easier."
                ),
                recommendation=(
                    "Disable SMBv1 in your NAS/Windows/Samba configuration and set minimum SMB protocol to SMBv2 or SMBv3."
                ),
            )

    if host.nfs_exports:
        world = [e for e in host.nfs_exports if re.search(r"(\s\*|\s0\.0\.0\.0/0|\(everyone\))", e)]
        if world:
            add(
                "high",
                "File Sharing",
                "World-mountable NFS export",
                f"Exports open to all hosts: {'; '.join(world[:3])}",
                2049,
                explanation=(
                    "This NFS server exports shared directories with a wildcard (* or 0.0.0.0/0), allowing any IP address on the network to mount them without credentials."
                ),
                impact=(
                    "Any machine on the LAN can mount these shares and read (or modify, if rw is set) files using spoofed UIDs."
                ),
                recommendation=(
                    "Restrict /etc/exports (or NAS NFS permissions) to specific trusted client IP addresses or subnets instead of '*'."
                ),
            )
        else:
            add(
                "info",
                "File Sharing",
                f"NFS exports present ({len(host.nfs_exports)})",
                "; ".join(host.nfs_exports[:3]),
                2049,
                explanation="This host advertises NFS file shares restricted to specific clients/subnets.",
                impact="Informational — verify the allowed client list only includes trusted machines.",
                recommendation="Periodically review your NFS export list and keep root_squash enabled where possible.",
            )

    # 3b) Shadow-AI / Unauthenticated Local LLM Inference Endpoint Exposure
    if host.smart_device and host.smart_device.get("ai_unauth"):
        ai_type = str(host.smart_device.get("type") or "Local AI Server")
        ai_model = str(host.smart_device.get("model") or ai_type)
        ai_port = int(host.smart_device.get("ai_port") or 11434)
        add(
            "medium",
            "Shadow AI",
            f"Unauthenticated AI/LLM API exposed ({ai_type})",
            f"{ai_model} accepts unauthenticated LAN requests on TCP/{ai_port}.",
            ai_port,
            explanation=(
                f"This host exposes a local AI inference API ({ai_type}) directly on the LAN without authentication."
            ),
            impact=(
                "Any device on the network can run prompts, abuse GPU resources, inspect loaded models, or exfiltrate AI workflows without credentials."
            ),
            recommendation=(
                f"Bind {ai_type} to 127.0.0.1 if only used locally, or place it behind an authenticated reverse proxy / VPN."
            ),
        )

    # 4) SNMP default community string
    if host.snmp:
        comm = host.snmp.get("community", "public")
        sev = "high" if comm == "private" else "low"
        add(
            sev,
            "SNMP Exposure",
            f"SNMP responds to default community '{comm}'",
            host.snmp.get("sysDescr", "")[:100] or f"UDP 161 answered SNMPv2c '{comm}'.",
            161,
            explanation=(
                f"This device answered an SNMP query using the well-known factory default community string '{comm}'. "
                "SNMPv1/v2c sends community strings in plaintext."
            ),
            impact=(
                "The 'private' community string often grants read/write access to change device configuration. "
                "Even read-only 'public' reveals system details, network interfaces, and uptime to anyone on the LAN."
            ),
            recommendation=(
                "Disable SNMP if you do not use network monitoring, or upgrade to SNMPv3 with authentication and encryption (or at minimum replace default community strings and restrict allowed manager IPs)."
            ),
        )

    # 4b) Unauthenticated DBs / Caches / rsync / Kubelet / Rogue DHCP
    for db in host.db_info:
        if db.get("unauth"):
            eng = db.get("engine", "Database")
            sev = "critical" if eng == "etcd" else "high"
            add(
                sev,
                "Unauthenticated Service",
                f"Unauthenticated {eng} exposed",
                f"{eng} {db.get('version','')} responded without authentication on port {db.get('port')}.",
                db.get("port"),
                explanation=(
                    f"The {eng} service on port {db.get('port')} is listening on the LAN and accepted a query without requiring a password or token."
                ),
                impact=(
                    f"Any device on the network can read, modify, or wipe data stored in {eng}"
                    + (" (including cluster secrets and configuration)." if eng == "etcd" else ".")
                ),
                recommendation=(
                    f"Bind {eng} to 127.0.0.1 if only local apps need it, enable authentication/TLS, and firewall port {db.get('port')} to authorized hosts only."
                ),
            )
    if host.rsync_modules:
        add(
            "medium",
            "File Sharing",
            f"Anonymous rsync modules ({len(host.rsync_modules)})",
            ", ".join(host.rsync_modules[:5]),
            873,
            explanation=(
                "The rsync daemon on port 873 lists shared modules without requiring authentication."
            ),
            impact=(
                "Other hosts on the LAN may be able to download (or upload, if writeable) files from exposed rsync modules."
            ),
            recommendation=(
                "Configure 'auth users' and 'secrets file' in rsyncd.conf, set 'hosts allow' to trusted IPs, or use rsync over SSH instead."
            ),
        )
    if 10250 in open_ports:
        add(
            "medium",
            "Container Security",
            "Kubernetes Kubelet API exposed",
            "TCP port 10250 (Kubelet API) is reachable on the LAN.",
            10250,
            explanation=(
                "Port 10250 is the Kubernetes node agent (Kubelet) HTTPS API used by the cluster control plane to manage pods and containers."
            ),
            impact=(
                "If anonymous authentication is misconfigured, anyone able to reach port 10250 could execute commands inside containers on this node."
            ),
            recommendation=(
                "Verify Kubelet has '--anonymous-auth=false' and '--authorization-mode=Webhook', and restrict port 10250 with firewall rules to control-plane nodes only."
            ),
        )
    if host.dhcp_server_info and int(host.dhcp_server_info.get("total_dhcp_servers", 1)) > 1:
        add(
            "critical",
            "Rogue DHCP Alert",
            f"Multiple DHCP servers detected ({host.dhcp_server_info['total_dhcp_servers']})",
            f"Server {host.ip} offered IP {host.dhcp_server_info.get('offered_ip','')} (router {host.dhcp_server_info.get('router','')}).",
            67,
            explanation=(
                "More than one device on your LAN answered a DHCP Discover broadcast. A home or office subnet should normally have only one authoritative DHCP server (or an intentional failover pair)."
            ),
            impact=(
                "A misconfigured router/repeater or a rogue DHCP server can hand out wrong IP addresses, break internet access, or redirect all your traffic through a malicious gateway/DNS server."
            ),
            recommendation=(
                "Identify every DHCP server listed in the Health dashboard and disable DHCP on any secondary router, AP, or unexpected device."
            ),
        )

    # 5) NSE script findings (SSH password auth, SMBv1, weak ciphers, CVEs)
    for script_id, out in host.nse_scripts.items():
        low_out = out.lower()
        if script_id == "ssh-auth-methods" and "password" in low_out:
            add(
                "low",
                "SSH Hardening",
                "SSH password authentication enabled",
                "SSH server on port 22 accepts password logins.",
                22,
                explanation=(
                    "The SSH server allows signing in with a password instead of requiring SSH cryptographic keys only."
                ),
                impact=(
                    "Passwords are more susceptible to guessing/brute-force attacks than public-key authentication, especially if SSH is ever exposed outside the LAN."
                ),
                recommendation=(
                    "Set up SSH key login and set 'PasswordAuthentication no' in /etc/ssh/sshd_config on servers you manage."
                ),
            )
        elif script_id == "smb-protocols" and "nt lm 0.12" in low_out:
            add(
                "high",
                "Legacy Protocol",
                "SMBv1 protocol enabled (NSE)",
                "Nmap NSE detected SMBv1 (NT LM 0.12) on port 445.",
                445,
                explanation=(
                    "Nmap confirmed this host still negotiates the obsolete SMBv1 (NT LM 0.12) file-sharing protocol."
                ),
                impact=(
                    "SMBv1 lacks modern security protections and is associated with critical remote code execution flaws such as EternalBlue."
                ),
                recommendation=(
                    "Disable SMBv1 and enforce SMBv2/SMBv3 in the device's file-sharing settings."
                ),
            )
        elif script_id == "smb-security-mode" and "message_signing: disabled" in low_out:
            add(
                "low",
                "SMB Hardening",
                "SMB message signing disabled",
                "SMB packet signing is not required on port 445.",
                445,
                explanation=(
                    "SMB message signing verifies that file-sharing packets haven't been tampered with in transit; it is currently disabled or optional."
                ),
                impact=(
                    "On untrusted networks, unsigned SMB allows NTLM relay attacks. On a small home network it is low risk."
                ),
                recommendation=(
                    "Enable SMB signing ('server signing = mandatory' in Samba or Group Policy on Windows servers) in security-sensitive environments."
                ),
            )
        elif script_id == "ssl-enum-ciphers" and any(k in low_out for k in ("tlsv1.0:", "tlsv1.1:", "sslv3:")):
            sev = "medium" if ctx["is_consumer_iot"] else "high"
            add(
                sev,
                "Weak Crypto",
                "Weak SSL/TLS protocol supported (NSE)",
                "Nmap cipher audit found support for deprecated SSLv3 / TLS 1.0 / TLS 1.1.",
                443,
                explanation=(
                    "The TLS cipher scan confirmed that this service still accepts deprecated SSLv3, TLS 1.0, or TLS 1.1 connections."
                ),
                impact=(
                    "Deprecated TLS versions have known cryptographic weaknesses and are no longer considered safe for sensitive logins."
                ),
                recommendation=(
                    "Disable SSLv3, TLS 1.0, and TLS 1.1 on the server/proxy and allow only TLS 1.2 and TLS 1.3 (or update appliance firmware)."
                ),
            )
        elif "vulnerable" in low_out and "not vulnerable" not in low_out:
            add(
                "critical",
                "Vulnerability (NSE)",
                f"NSE script flagged: {script_id}",
                out.strip()[:220],
                None,
                explanation=(
                    f"Nmap's vulnerability check script '{script_id}' reported that this host appears affected by a known security vulnerability."
                ),
                impact=(
                    "Known vulnerabilities may allow unauthorized access, data exposure, or denial of service depending on the CVE reported."
                ),
                recommendation=(
                    "Inspect the full NSE output in the Protocols tab, verify the affected software version, and apply vendor security patches immediately."
                ),
            )

    # 6) UPnP IGD Active Internet Port-Forwarding Audit
    dangerous_wan_ports = {21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 9200, 27017}
    for fwd in (host.upnp_forwards or []):
        if not fwd.get("enabled", True):
            continue
        ext_p = int(fwd.get("external_port") or 0)
        int_p = int(fwd.get("internal_port") or ext_p)
        proto = str(fwd.get("protocol") or "TCP").upper()
        desc = str(fwd.get("description") or "UPnP mapping").strip()
        is_danger = (int_p in dangerous_wan_ports or ext_p in dangerous_wan_ports)
        add(
            "high" if is_danger else "medium",
            "WAN Exposure (UPnP IGD)",
            f"Active internet port forward via UPnP ({proto} :{ext_p} → :{int_p})",
            f"Router UPnP IGD forwards external {proto} port {ext_p} to {host.ip}:{int_p} ({desc}).",
            int_p,
            explanation=(
                f"Your router's UPnP IGD table has an active port forward exposing {host.ip}:{int_p} directly to the public internet on external {proto} port {ext_p} ('{desc}')."
            ),
            impact=(
                "Any device on the internet can connect directly to this internal port. Malware, games, or P2P apps often open UPnP forwards without the sysadmin knowing."
            ),
            recommendation=(
                f"Confirm whether '{desc}' requires direct internet access. If not, disable UPnP IGD on your router or remove the forwarding rule."
            ),
        )

    # 6b) 100% Offline CVE & Outdated/EOL Service Banner Checks (deduplicated against port-level TLS/SMB checks)
    tls_weak_ports = {
        f.get("port")
        for f in findings
        if f.get("category") == "Weak Crypto" and "deprecated tls" in str(f.get("title", "")).lower()
    }
    for cf in evaluate_offline_cves(host):
        cf_title_l = str(cf.get("title") or "").lower()
        cf_port = cf.get("port")
        # Avoid double-penalizing deprecated TLS already evaluated with IoT/server context above
        if "deprecated / insecure tls protocol" in cf_title_l and cf_port in tls_weak_ports:
            continue
        # Upgrade generic SMBv1 finding to the richer CISA-KEV / CVE-2017-0144 finding without double-counting
        if "smbv1" in cf_title_l and cf_port == 445:
            findings[:] = [
                f for f in findings
                if not (f.get("port") == 445 and str(f.get("title", "")).lower() == "smbv1 file sharing enabled")
            ]
            seen_keys.discard(("SMBv1 file sharing enabled", 445))
        add(
            cf.get("severity", "medium"),
            cf.get("category", "CVE / Outdated Software"),
            cf.get("title", "Outdated service"),
            cf.get("detail", ""),
            cf_port,
            explanation=cf.get("explanation", ""),
            impact=cf.get("impact", ""),
            recommendation=cf.get("recommendation", ""),
        )

    # 6c) 100% Offline OS / Software End-of-Life (EOL) Lifecycle Checks (deduplicated against CveEngine)
    has_php_cve = any("end-of-life php" in str(f.get("title", "")).lower() for f in findings)
    has_routeros_cve = any("mikrotik routeros" in str(f.get("title", "")).lower() for f in findings)
    eol_linux_added = False
    for ef in (evaluate_host_lifecycle(host).get("findings") or []):
        ef_title = str(ef.get("title") or "End-of-Life software detected")
        ef_title_l = ef_title.lower()
        if has_php_cve and "php " in ef_title_l:
            continue
        if has_routeros_cve and "mikrotik routeros" in ef_title_l:
            continue
        if any(d in ef_title_l for d in ("ubuntu ", "debian ")):
            eol_linux_added = True
        add(
            ef.get("severity", "high"),
            ef.get("category", "OS / Software Lifecycle (EOL)"),
            ef_title,
            ef.get("detail", ""),
            None,
            explanation=ef.get("explanation", ""),
            impact=ef.get("impact", ""),
            recommendation=ef.get("recommendation", ""),
        )
    if eol_linux_added:
        findings[:] = [
            f for f in findings
            if str(f.get("title", "")).lower() != "end-of-life linux distribution banner detected via ssh"
        ]

    # 7) Reverse DNS mismatch warning (informational)
    if host.dns_mismatch:
        add(
            "info",
            "DNS Health",
            "Reverse DNS mismatch across resolvers",
            "Different local DNS servers returned conflicting PTR records.",
            53,
            explanation=(
                "Your router and local DNS server (e.g., AdGuard Home or Pi-hole) returned different hostnames for this IP address."
            ),
            impact=(
                "Not a security breach, but can cause confusing hostnames in logs, dashboards, or local service discovery."
            ),
            recommendation=(
                "Align static DHCP leases and local DNS rewrites so all resolvers agree. See the 'DNS Health & Fixes' tab for ready-to-paste entries."
            ),
        )

    # Sort findings by severity (critical -> high -> medium -> low -> info)
    sev_weight = {"critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 5), f.get("port") or 0))

    # Apply Authorized Finding Whitelist / Suppression (keyed by (host_id, title))
    active_findings: list[dict[str, Any]] = []
    suppressed_list: list[dict[str, Any]] = []
    host_ids = {x for x in ((host.mac or "").lower(), host.ip) if x}
    if suppressed_keys:
        for f in findings:
            t_l = str(f.get("title") or "").strip().lower()
            if any((hid, t_l) in suppressed_keys for hid in host_ids):
                suppressed_list.append(f)
            else:
                active_findings.append(f)
    else:
        active_findings = findings

    score = sum(sev_weight.get(f["severity"], 0) for f in active_findings)
    score = min(100, score)

    highest = "clean"
    for f in active_findings:
        s = f["severity"]
        if s in RISK_ORDER and RISK_ORDER[s] > RISK_ORDER[highest]:
            highest = s

    host.security_findings = active_findings
    host.suppressed_findings = suppressed_list
    host.risk_score = score
    host.risk_level = highest


def classify_firewall_posture(host: HostRecord) -> str:
    """Derive human-readable firewall posture from nmap open/closed/filtered counts."""
    ps = host.port_states or {}
    op = ps.get("open", len(host.services))
    cl = ps.get("closed", 0)
    fl = ps.get("filtered", 0)
    total = op + cl + fl
    if total == 0:
        if not host.alive_probe and host.mac:
            return "Stealth / ICMP Blocked"
        return ""
    if fl > 0 and cl == 0:
        if op == 0:
            return f"Strict Drop ({fl} filtered)"
        return f"Active Firewall ({op} open, {fl} filtered)"
    if fl > 0 and fl > cl:
        return f"Filtering ({fl} filtered, {cl} closed)"
    if fl > 0:
        return f"Partial Filter ({fl} filtered)"
    if cl > 0 and op > 0:
        return f"Unfiltered / RST ({op} open, {cl} closed)"
    if cl > 0 and op == 0:
        return f"No Open Ports ({cl} closed)"
    return ""


def run_nse_scripts(
    ips: list[str],
    ports_by_ip: dict[str, list[int]],
    include_vulns: bool,
    run_subprocess_fn: Callable[[list[str], float], tuple[int, str, str]],
) -> dict[str, dict[str, str]]:
    """Run targeted Nmap NSE security scripts safely (excluding raw printer ports)."""
    nmap_bin = _find_nmap()
    if not ips or not nmap_bin:
        return {}

    # Collect union of relevant ports across target IPs
    all_ports: set[int] = set()
    for ip in ips:
        for p in ports_by_ip.get(ip, []):
            if p not in {515, 631, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107}:
                all_ports.add(p)
    if not all_ports:
        return {}

    scripts = "ssh-auth-methods,smb-security-mode,smb-protocols,ssl-enum-ciphers,http-security-headers"
    if include_vulns:
        scripts += ",vuln"

    port_str = ",".join(str(p) for p in sorted(all_ports)[:80])
    fd, xml_path = tempfile.mkstemp(prefix="lanscan_nse_", suffix=".xml")
    os.close(fd)
    results: dict[str, dict[str, str]] = {}
    try:
        cmd = [
            nmap_bin, "-sT", "-Pn", "-n", "-T4",
            "--exclude-ports", "515,9100-9107",
            "--script", scripts,
            "--script-timeout", "12s",
            "-p", port_str,
            "-oX", xml_path,
        ] + ips
        run_subprocess_fn(cmd, 180.0)
        if not os.path.exists(xml_path) or os.path.getsize(xml_path) == 0:
            return {}
        tree = ET.parse(xml_path)
        for host_el in tree.getroot().findall("host"):
            addr = host_el.find("address[@addrtype='ipv4']")
            if addr is None:
                continue
            ip = addr.attrib["addr"]
            h_scripts: dict[str, str] = {}
            for sc in host_el.findall(".//script"):
                sid = sc.attrib.get("id", "")
                out = sc.attrib.get("output", "").strip()
                if sid and out:
                    if sid in h_scripts:
                        if out not in h_scripts[sid]:
                            h_scripts[sid] += "\n" + out
                    else:
                        h_scripts[sid] = out
            if h_scripts:
                results[ip] = h_scripts
    except Exception:
        pass
    finally:
        try:
            os.remove(xml_path)
        except Exception:
            pass
    return results


# ------------------------------------------------------------------
# Network Health & Security Summary Aggregation
# ------------------------------------------------------------------
def analyze_network_health(hosts: list[HostRecord], dns_domain: str = "") -> dict[str, Any]:
    """Compute unified security, TLS cert, firewall, DNS health, and duplicate-MAC data."""
    online = [h for h in hosts if h.diff_status != "offline"]
    domain = (dns_domain or "lan").strip(".")

    # 1) All security findings
    all_findings: list[dict[str, Any]] = []
    for h in online:
        for f in h.security_findings:
            if f.get("severity") == "info" and f.get("category") == "DNS Health":
                continue
            all_findings.append({
                "ip": h.ip,
                "name": h.display_name(),
                "severity": f["severity"],
                "category": f["category"],
                "title": f["title"],
                "detail": f["detail"],
                "port": f.get("port"),
                "explanation": f.get("explanation", "") or f.get("detail", ""),
                "impact": f.get("impact", ""),
                "recommendation": f.get("recommendation", ""),
            })
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    all_findings.sort(key=lambda x: (sev_rank.get(x["severity"], 5), int(ipaddress.IPv4Address(x["ip"]))))

    # 2) All TLS certificates
    certs: list[dict[str, Any]] = []
    for h in online:
        for s in h.services:
            if s.tls:
                certs.append({
                    "ip": h.ip,
                    "name": h.display_name(),
                    "port": s.port,
                    "cn": s.tls.get("cn", ""),
                    "issuer": s.tls.get("issuer", ""),
                    "not_after": s.tls.get("not_after", ""),
                    "days_left": s.tls.get("days_left"),
                    "self_signed": bool(s.tls.get("self_signed", False)),
                    "tls_version": s.tls.get("tls_version", ""),
                })
    certs.sort(key=lambda c: (c["days_left"] if isinstance(c["days_left"], int) else 99999, c["ip"]))

    # 3) DNS Health & Generic PTR / Rewrite Generator
    resolver_counts: dict[str, int] = {}
    mismatches: list[dict[str, Any]] = []
    missing_ptr: list[HostRecord] = []
    for h in online:
        if not h.ptr:
            missing_ptr.append(h)
        for k, vals in h.ptr.items():
            if vals:
                resolver_counts[k] = resolver_counts.get(k, 0) + 1
        if h.dns_mismatch:
            mismatches.append({"ip": h.ip, "name": h.display_name(), "ptr": h.ptr})

    # Generate clean, generic DNS rewrite suggestions for hosts missing PTR
    hosts_lines: list[str] = []
    dnsmasq_lines: list[str] = []
    adguard_lines: list[str] = []
    for h in missing_ptr:
        raw_name = h.custom_label or h.best_name or ""
        slug = re.sub(r"[^a-zA-Z0-9\-]+", "-", raw_name.lower()).strip("-")
        if not slug or slug in ("unnamed", "proxmox-vm-lxc", "unifi-device", "nest-device", "nintendo-device"):
            continue
        fqdn = f"{slug}.{domain}"
        hosts_lines.append(f"{h.ip:<15} {fqdn} {slug}")
        dnsmasq_lines.append(f"host-record={fqdn},{h.ip}")
        adguard_lines.append(f"  - domain: {fqdn}\n    answer: {h.ip}")

    # 4) Duplicate MACs / Multi-IP interfaces + DHCP Servers + LLDP/CDP Switches + UPnP WAN Port Forwards
    by_mac: dict[str, list[HostRecord]] = {}
    dhcp_servers: list[dict[str, Any]] = []
    lldp_switches: list[dict[str, Any]] = []
    upnp_forwards: list[dict[str, Any]] = []
    for h in online:
        if h.mac:
            by_mac.setdefault(h.mac.lower(), []).append(h)
        if h.dhcp_server_info:
            dhcp_servers.append(h.dhcp_server_info)
        for l_it in h.lldp_info:
            lldp_switches.append({"host_ip": h.ip, "host_name": h.display_name(), **l_it})
        for fwd in h.upnp_forwards:
            upnp_forwards.append({"host_ip": h.ip, "host_name": h.display_name(), **fwd})
    dup_macs = [
        {"mac": mac, "vendor": hs[0].vendor, "ips": [x.ip for x in hs], "names": [x.display_name() for x in hs]}
        for mac, hs in by_mac.items()
        if len(hs) > 1
    ]

    return {
        "total_online": len(online),
        "findings": all_findings,
        "certs": certs,
        "resolver_counts": resolver_counts,
        "mismatches": mismatches,
        "missing_ptr_count": len(missing_ptr),
        "dup_macs": dup_macs,
        "dhcp_servers": dhcp_servers,
        "lldp_switches": lldp_switches,
        "upnp_forwards": upnp_forwards,
        "dns_domain": domain,
        "dns_fix_hosts": "\n".join(hosts_lines),
        "dns_fix_dnsmasq": "\n".join(dnsmasq_lines),
        "dns_fix_adguard": "rewrites:\n" + "\n".join(adguard_lines) if adguard_lines else "",
    }
