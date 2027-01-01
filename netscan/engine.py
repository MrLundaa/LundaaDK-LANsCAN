"""Multi-layer local network discovery, protocol probing, security auditing, and classification engine."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable

from .classifier import enrich_host_classification
from .ipv6_discovery import detect_rogue_ipv6_routers, discover_ipv6_neighbors
from .models import HostRecord, ScanConfig, ServiceInfo
from .network_env import LARGE_SUBNET_THRESHOLD, parse_target_ips
from .snmp_portmap import map_hosts_to_switch_ports
from .probes import (
    check_unauth_services,
    discover_mdns_zeroconf,
    get_ipv6_neighbors,
    probe_favicon_hash,
    probe_ipp_printer,
    probe_netbios_udp,
    probe_nfs,
    probe_ptr_dnspython,
    probe_smb,
    probe_snmp,
    probe_tls_detailed,
)

IS_WINDOWS = sys.platform == "win32"


def _subproc_kwargs() -> dict[str, Any]:
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def find_nmap_bin() -> str:
    found = shutil.which("nmap")
    if found:
        return found
    if IS_WINDOWS:
        for candidate in (
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ):
            if os.path.exists(candidate):
                return candidate
    return ""
from .passive_ot import (
    OT_SAFE_PORTS,
    probe_bacnet_whois,
    probe_enip_list_identity,
    probe_modbus_device_id,
    probe_opcua_endpoint,
)
from .probes_extra import (
    describe_irobot_sku,
    discover_gaming_consoles,
    discover_lldp_unprivileged,
    discover_managed_switches,
    discover_miio,
    discover_mndp,
    discover_roomba,
    discover_wsdd,
    merge_game_server_entries,
    probe_airplay,
    probe_assetto_corsa,
    probe_denon_avr,
    probe_dns_version,
    probe_elasticsearch,
    probe_etcd,
    probe_fivem,
    probe_game_servers_udp,
    probe_hue_bridge,
    probe_influxdb,
    probe_memcached,
    probe_minecraft,
    probe_mysql,
    probe_ntp,
    probe_nut_ups,
    probe_roku,
    probe_rsync,
    probe_rtsp,
    probe_samsung_tv,
    probe_satisfactory,
    probe_sip,
    probe_sonos,
    probe_teamspeak,
)
from .probes_wave2 import (
    audit_upnp_port_forwards,
    check_wave2_security_probes,
    discover_iot_wave2,
    discover_ot_proav,
    probe_iot_and_ai_http,
    probe_ipmi,
    probe_redfish,
)
from .security import classify_firewall_posture, evaluate_host_security, run_nse_scripts

# Raw printer spooler ports (LPD + JetDirect/AppSocket) — NEVER send HTTP/TLS/banner
# probes to these ports or network printers will print pages of raw protocol garbage!
RAW_PRINTER_PORTS = {515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107}

# Comprehensive curated homelab + enterprise + OT/ICS + medical + smart-home + game ports (~206 ports)
# Note: 515 and 9100-9107 are intentionally omitted to keep network printers safe.
HOMELAB_PORTS = sorted(set([
    21, 22, 23, 25, 53, 80, 81, 88, 102, 104, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445, 465,
    502, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080, 1234, 1255, 1400, 1433, 1521, 1880, 1883, 1900,
    2022, 2049, 2222, 2283, 2323, 2342, 2375, 2376, 2379, 3000, 3001, 3002, 3128, 3260, 3306, 3333, 3389,
    3478, 3493, 3689, 4000, 4190, 4222, 4443, 4444, 4533, 4786, 5000, 5001, 5055, 5060, 51820, 51821, 5353, 5357,
    5432, 5540, 5555, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6053, 6080, 6379, 6443, 6466, 6467, 6667, 6680, 6697, 6767,
    6789, 7000, 7080, 7100, 7125, 7443, 7447, 7474, 7547, 7575, 7687, 7777, 7860, 7878, 8000, 8001, 8002,
    8006, 8007, 8008, 8009, 8010, 8060, 8080, 8081, 8082, 8083, 8086, 8088, 8090, 8095, 8096,
    8112, 8118, 8123, 8181, 8188, 8200, 8212, 8291, 8384, 8443, 8529, 8554, 8686, 8728, 8840, 8880, 8883,
    8888, 8920, 8989, 9000, 9001, 9002, 9042, 9050, 9051, 9080, 9090, 9091, 9092, 9117, 9200, 9443, 9696,
    9999, 10000, 10001, 10011, 10022, 10080, 10250, 11112, 11211, 11434, 14444, 15672, 16000, 16509, 19999,
    21115, 21116, 25565, 25566, 25575, 26000, 27015, 27016, 27017, 27018, 27019, 27020, 28016, 28082, 30033,
    30120, 30814, 32400, 32469, 34197, 37777, 44818, 49152, 50000, 50050, 60128, 62078, 64738,
]))

TLS_LIKELY_PORTS = {443, 636, 4443, 5001, 5986, 6443, 7443, 8006, 8007, 8443, 8883, 8920, 9090, 9443, 10250}
TLS_BANNER_PORTS = {465, 993, 995}
BANNER_PORTS = {21, 22, 25, 110, 143, 587, 2022, 2222, 3306, 4190, 5900, 6379}

APP_SIGNATURES: list[tuple[str, str]] = [
    (r"Proxmox Virtual Environment|pve-manager", "Proxmox VE"),
    (r"Proxmox Backup Server|\bpbs\b", "Proxmox Backup Server"),
    (r"AdGuard Home", "AdGuard Home"),
    (r"Pi-hole", "Pi-hole"),
    (r"Home Assistant", "Home Assistant"),
    (r"\bDenon\b|AVR-[XS]\d+|AVC-[XS]\d+", "Denon AVR"),
    (r"\bMarantz\b", "Marantz AVR"),
    (r"\bHEOS\b", "HEOS Audio"),
    (r"Navidrome", "Navidrome"),
    (r"Immich", "Immich"),
    (r"Jellyfin", "Jellyfin"),
    (r"Plex Media Server|\bPlex\b", "Plex"),
    (r"Sonarr", "Sonarr"),
    (r"Radarr", "Radarr"),
    (r"Prowlarr", "Prowlarr"),
    (r"Lidarr", "Lidarr"),
    (r"Readarr", "Readarr"),
    (r"Bazarr", "Bazarr"),
    (r"Overseerr|Jellyseerr", "Overseerr/Jellyseerr"),
    (r"Tautulli", "Tautulli"),
    (r"qBittorrent", "qBittorrent"),
    (r"Transmission", "Transmission"),
    (r"SABnzbd", "SABnzbd"),
    (r"NZBGet", "NZBGet"),
    (r"Portainer", "Portainer"),
    (r"Nginx Proxy Manager", "Nginx Proxy Manager"),
    (r"Traefik", "Traefik"),
    (r"Grafana", "Grafana"),
    (r"Prometheus", "Prometheus"),
    (r"Uptime Kuma", "Uptime Kuma"),
    (r"Vaultwarden|Bitwarden", "Vaultwarden"),
    (r"Nextcloud", "Nextcloud"),
    (r"Paperless", "Paperless-ngx"),
    (r"Frigate", "Frigate"),
    (r"Zigbee2MQTT", "Zigbee2MQTT"),
    (r"Mealie", "Mealie"),
    (r"Audiobookshelf", "Audiobookshelf"),
    (r"Calibre", "Calibre"),
    (r"gethomepage|Homepage", "Homepage"),
    (r"Homarr", "Homarr"),
    (r"Heimdall", "Heimdall"),
    (r"Dashy", "Dashy"),
    (r"Authentik", "Authentik"),
    (r"Authelia", "Authelia"),
    (r"InfluxDB", "InfluxDB"),
    (r"Syncthing", "Syncthing"),
    (r"Stirling-PDF|Stirling PDF", "Stirling-PDF"),
    (r"Open WebUI", "Open WebUI"),
    (r"Ollama", "Ollama"),
    (r"ComfyUI", "ComfyUI"),
    (r"AUTOMATIC1111|Stable Diffusion", "Stable Diffusion"),
    (r"UniFi OS|UniFi Network|\bUniFi\b", "UniFi"),
    (r"QNAP|QTS|QuTS", "QNAP NAS"),
    (r"Synology|DiskStation", "Synology NAS"),
    (r"TrueNAS", "TrueNAS"),
    (r"WatchYourLAN", "WatchYourLAN"),
    (r"iVentoy", "iVentoy"),
    (r"The Lounge", "The Lounge IRC"),
    (r"Stalwart", "Stalwart Mail"),
    (r"fluidd|Klipper", "Fluidd / Klipper"),
    (r"Mainsail", "Mainsail / Klipper"),
    (r"OctoPrint", "OctoPrint"),
    (r"Speedtest Tracker", "Speedtest Tracker"),
    (r"Gitea|Forgejo", "Gitea/Forgejo"),
    (r"GitLab", "GitLab"),
    (r"Docker Registry", "Docker Registry"),
    (r"Kasm", "Kasm"),
    (r"Guacamole", "Guacamole"),
    (r"NetBox", "NetBox"),
    (r"phpIPAM", "phpIPAM"),
    (r"Cockpit", "Cockpit"),
    (r"Webmin", "Webmin"),
    (r"Netdata", "Netdata"),
    (r"\bn8n\b", "n8n"),
    (r"Node-RED", "Node-RED"),
    (r"code-server", "code-server"),
    (r"Linkwarden|Karakeep|Hoarder|Wallabag", "Bookmark/ReadLater"),
    (r"FreshRSS|Miniflux", "RSS Reader"),
    (r"Vikunja|Planka|Focalboard", "Task/Kanban"),
    (r"BookStack|Wiki\.js|Outline", "Wiki/Docs"),
    (r"Gotify|\bntfy\b", "Notifications"),
    (r"ChangeDetection", "changedetection.io"),
    (r"FlareSolverr", "FlareSolverr"),
    (r"Scrypted", "Scrypted"),
    (r"Homebridge", "Homebridge"),
    (r"ESPHome", "ESPHome"),
    (r"Music Assistant", "Music Assistant"),
    (r"Tandoor", "Tandoor"),
    (r"Kavita|Komga", "Kavita/Komga"),
    (r"Jackett", "Jackett"),
    (r"Deluge", "Deluge"),
    (r"WireGuard|wg-easy", "WireGuard"),
    (r"Technitium", "Technitium DNS"),
    (r"Caddy", "Caddy"),
    (r"Headscale", "Headscale"),
    (r"WordPress", "WordPress"),
    (r"Ghost", "Ghost"),
    (r"Pterodactyl", "Pterodactyl Game Panel"),
    (r"Pelican Panel", "Pelican Game Panel"),
    (r"CubeCoders|AMP Instance Manager", "CubeCoders AMP"),
    (r"Crafty Controller", "Crafty Controller"),
    (r"MCSManager", "MCSManager"),
    (r"PufferPanel", "PufferPanel"),
    (r"FiveM|FXServer|Cfx\.re", "FiveM / FXServer"),
    (r"Foundry Virtual Tabletop|Foundry VTT", "Foundry VTT"),
    (r"Dynmap|BlueMap", "Minecraft Map Server"),
    (r"CUPS", "CUPS Print Server"),
    (r"Embedded Web Server|HP LaserJet|Brother|Epson|Canon", "Printer Web UI"),
]


def decode_avahi_escapes(text: str) -> str:
    """Decode Avahi decimal byte escapes like \\195\\166 -> 'æ' and \\032 -> ' '."""
    if "\\" not in text:
        return text
    raw = bytearray()
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 3 < n and text[i + 1:i + 4].isdigit():
            val = int(text[i + 1:i + 4])
            if 0 <= val <= 255:
                raw.append(val)
                i += 4
                continue
        raw.extend(text[i].encode("utf-8"))
        i += 1
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return text


def load_oui_db() -> dict[str, str]:
    oui: dict[str, str] = {}
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    meipass = getattr(sys, "_MEIPASS", "")
    paths = [
        os.path.join(meipass, "netscan", "assets", "oui.txt") if meipass else "",
        os.path.join(pkg_dir, "assets", "oui.txt"),
        "/usr/share/arp-scan/ieee-oui.txt",
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/ieee-data/oui.txt",
    ]
    for path in paths:
        if not path or not os.path.exists(path):
            continue
        try:
            with open(path, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        k = parts[0].upper()
                        if k not in oui:
                            oui[k] = parts[1].strip()
        except Exception:
            pass
    return oui


def lookup_vendor(mac: str, oui: dict[str, str]) -> str:
    if not mac:
        return ""
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    v = oui.get(prefix, "")
    if not v and len(prefix) >= 2:
        try:
            first_byte = int(prefix[:2], 16)
            if first_byte & 0x02:
                return "Locally Administered / Randomized MAC"
        except ValueError:
            pass
    return v


def _parse_mdns_txt(txt: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r'"([^"]+)"', txt):
        pair = decode_avahi_escapes(m.group(1))
        if "=" in pair:
            k, v = pair.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class NetworkScanner:
    """Thread-safe, cancellable multi-layer network discovery & security audit scanner."""

    def __init__(self) -> None:
        self.oui = load_oui_db()
        self._cancel_event = threading.Event()
        self._proc_lock = threading.Lock()
        self._active_procs: list[subprocess.Popen] = []

    def cancel(self) -> None:
        self._cancel_event.set()
        with self._proc_lock:
            for p in list(self._active_procs):
                try:
                    p.terminate()
                except Exception:
                    pass

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def _run_subprocess(self, cmd: list[str], timeout: float = 180.0) -> tuple[int, str, str]:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="ignore",
            **_subproc_kwargs(),
        )
        with self._proc_lock:
            self._active_procs.append(proc)
        try:
            out, err = proc.communicate(timeout=timeout)
            return proc.returncode, out, err
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return -1, "", "timeout"
        finally:
            with self._proc_lock:
                if proc in self._active_procs:
                    self._active_procs.remove(proc)

    # ------------------------------------------------------------------
    # Privileged Helper (Single pkexec Auth for ARP + SYN + OS + UDP)
    # ------------------------------------------------------------------
    def _run_privileged_bundle(
        self,
        action: str,
        iface: str,
        targets: list[str],
        port_spec: str = "",
        os_fp: bool = True,
        udp: bool = True,
        min_rate: int = 1200,
    ) -> dict[str, Any] | None:
        if not shutil.which("pkexec") or self.cancelled:
            return None
        helper_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "priv_helper.py")
        fd, out_json = tempfile.mkstemp(prefix="lanscan_priv_", suffix=".json")
        os.close(fd)
        # Ensure pkexec root process can write and our user can read
        os.chmod(out_json, 0o644)
        try:
            cmd = [
                "pkexec", sys.executable, helper_path,
                "--action", action,
                "--iface", iface or "",
                "--ports", port_spec,
                "--min-rate", str(min_rate),
                "--out", out_json,
            ]
            if os_fp:
                cmd.append("--os-fp")
            if udp:
                cmd.append("--udp")
            if action == "full" and iface:
                cmd.append("--dhcp-lldp")
            cmd.extend(targets)
            rc, _, _ = self._run_subprocess(cmd, timeout=300.0)
            if rc != 0 or not os.path.exists(out_json) or os.path.getsize(out_json) == 0:
                return None
            with open(out_json, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
        finally:
            try:
                os.remove(out_json)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Phase 1: Host Discovery (Ping + RTT/TTL + TCP connect + UDP + ARP)
    # ------------------------------------------------------------------
    def _probe_ip_ot_safe(self, ip: str, local_ip: str, ping_timeout: int) -> tuple[str, bool, str, float | None, int | None]:
        """Conservative OT-Safe host reachability check: ICMP + small OT TCP allowlist only (no UDP nudges)."""
        if self.cancelled:
            return (ip, False, "", None, None)
        if ip == local_ip:
            return (ip, True, "local", 0.0, 64)

        try:
            if IS_WINDOWS:
                ping_cmd = ["ping", "-n", "1", "-w", str(ping_timeout * 1000), ip]
            else:
                ping_cmd = ["ping", "-c", "1", "-W", str(ping_timeout), ip]
            p = subprocess.run(
                ping_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="ignore",
                timeout=ping_timeout + 2.0,
                **_subproc_kwargs(),
            )
            if p.returncode == 0 and ("ttl=" in p.stdout.lower()):
                rtt = None
                ttl = None
                m_rtt = re.search(r"[=<]\s*([\d.]+)\s*ms", p.stdout, re.I)
                if m_rtt:
                    rtt = round(float(m_rtt.group(1)), 2)
                m_ttl = re.search(r"ttl[=]\s*(\d+)", p.stdout, re.I)
                if m_ttl:
                    ttl = int(m_ttl.group(1))
                return (ip, True, "ping", rtt, ttl)
        except Exception:
            pass

        refused_codes = {111, 10061}
        for port in (102, 502, 1883, 4840, 44818):
            if self.cancelled:
                return (ip, False, "", None, None)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.22)
            t0 = time.monotonic()
            try:
                err = s.connect_ex((ip, port))
                if err == 0 or err in refused_codes:
                    rtt = round((time.monotonic() - t0) * 1000.0, 2)
                    return (ip, True, f"tcp:{port}:{'open' if err == 0 else 'refused'}", rtt, None)
            except Exception:
                pass
            finally:
                s.close()
        return (ip, False, "", None, None)

    def _probe_ip(self, ip: str, local_ip: str, ping_timeout: int) -> tuple[str, bool, str, float | None, int | None]:
        if self.cancelled:
            return (ip, False, "", None, None)
        if ip == local_ip:
            return (ip, True, "local", 0.0, 64)

        # 1) ICMP ping (cross-platform Linux & Windows, parses RTT in ms & TTL!)
        try:
            if IS_WINDOWS:
                ping_cmd = ["ping", "-n", "1", "-w", str(ping_timeout * 1000), ip]
            else:
                ping_cmd = ["ping", "-c", "1", "-W", str(ping_timeout), ip]
            p = subprocess.run(
                ping_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="ignore",
                timeout=ping_timeout + 2.0,
                **_subproc_kwargs(),
            )
            if p.returncode == 0 and ("ttl=" in p.stdout.lower()):
                rtt = None
                ttl = None
                m_rtt = re.search(r"[=<]\s*([\d.]+)\s*ms", p.stdout, re.I)
                if m_rtt:
                    rtt = round(float(m_rtt.group(1)), 2)
                m_ttl = re.search(r"ttl[=]\s*(\d+)", p.stdout, re.I)
                if m_ttl:
                    ttl = int(m_ttl.group(1))
                return (ip, True, "ping", rtt, ttl)
        except Exception:
            pass

        if self.cancelled:
            return (ip, False, "", None, None)

        # 2) Fast TCP connect probes (0=open or ECONNREFUSED => host is alive!)
        refused_codes = {111, 10061}  # Linux ECONNREFUSED=111, Windows WSAECONNREFUSED=10061
        for port in (80, 443, 22, 8008, 8006, 445, 53, 8080, 5000, 62078):
            if self.cancelled:
                return (ip, False, "", None, None)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.22)
            t0 = time.monotonic()
            try:
                err = s.connect_ex((ip, port))
                if err == 0 or err in refused_codes:
                    rtt = round((time.monotonic() - t0) * 1000.0, 2)
                    return (ip, True, f"tcp:{port}:{'open' if err == 0 else 'refused'}", rtt, None)
            except Exception:
                pass
            finally:
                s.close()

        # 3) UDP nudge to trigger kernel ARP resolution even if ICMP/TCP filtered
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(b"\x00", (ip, 5353))
            u.close()
        except Exception:
            pass
        return (ip, False, "", None, None)

    def _get_arp_table(self, target_set: set[str], iface: str = "") -> dict[str, dict[str, str]]:
        if IS_WINDOWS:
            arp: dict[str, dict[str, str]] = {}
            try:
                out = subprocess.check_output(
                    ["arp", "-a"], text=True, stderr=subprocess.DEVNULL, errors="ignore", timeout=4, **_subproc_kwargs()
                )
                for line in out.splitlines():
                    m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
                    if m:
                        ip, mac_dash, st = m.groups()
                        if ip in target_set:
                            mac = mac_dash.replace("-", ":").lower()
                            if mac != "ff:ff:ff:ff:ff:ff":
                                arp[ip] = {"mac": mac, "state": st.upper()}
            except Exception:
                pass
            return arp

        cmd = ["ip", "-4", "neigh", "show"]
        if iface:
            cmd.extend(["dev", iface])
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=4)
        except Exception:
            return {}
        arp = {}
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip = parts[0]
            if ip not in target_set:
                continue
            state = parts[-1]
            mac = ""
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = parts[idx + 1].lower()
            arp[ip] = {"mac": mac, "state": state}
        return arp

    # ------------------------------------------------------------------
    # Phase 2: Multi-Protocol Name & Device Discovery
    # ------------------------------------------------------------------
    def _discover_mdns(self, target_set: set[str]) -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        if self.cancelled:
            return results
        if not shutil.which("avahi-browse"):
            return discover_mdns_zeroconf(target_set)
        try:
            _, out, _ = self._run_subprocess(["avahi-browse", "-a", "-r", "-t", "-p"], timeout=12)
            for line in out.splitlines():
                if not line.startswith("="):
                    continue
                fields = line.split(";")
                if len(fields) >= 9:
                    svc_name = decode_avahi_escapes(fields[3])
                    svc_type = fields[4]
                    host = decode_avahi_escapes(fields[6])
                    addr = fields[7]
                    port = fields[8]
                    txt_raw = fields[9] if len(fields) > 9 else ""
                    if addr in target_set:
                        entry = results.setdefault(addr, {"hostnames": set(), "services": []})
                        if host:
                            entry["hostnames"].add(host)
                        parsed_txt = _parse_mdns_txt(txt_raw)
                        svc_obj = {
                            "name": svc_name,
                            "type": svc_type,
                            "port": port,
                            "txt": decode_avahi_escapes(txt_raw)[:240],
                            "kv": parsed_txt,
                        }
                        key = (svc_name, svc_type, port)
                        if not any((s["name"], s["type"], s["port"]) == key for s in entry["services"]):
                            entry["services"].append(svc_obj)
        except Exception:
            pass
        for ip in results:
            results[ip]["hostnames"] = sorted(results[ip]["hostnames"])
        return results

    def _discover_ssdp(self, target_set: set[str]) -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        if self.cancelled:
            return results
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.settimeout(2.5)
        try:
            sock.sendto(msg, ("239.255.255.250", 1900))
            end = time.time() + 2.8
            locations: dict[str, str] = {}
            while time.time() < end and not self.cancelled:
                try:
                    data, addr = sock.recvfrom(4096)
                    ip = addr[0]
                    if ip not in target_set:
                        continue
                    text = data.decode("utf-8", errors="ignore")
                    entry = results.setdefault(ip, {"servers": set(), "locations": set(), "friendly": set()})
                    for line in text.splitlines():
                        low = line.lower()
                        if low.startswith("server:"):
                            entry["servers"].add(line.split(":", 1)[1].strip())
                        elif low.startswith("location:"):
                            loc = line.split(":", 1)[1].strip()
                            entry["locations"].add(loc)
                            locations[loc] = ip
                except socket.timeout:
                    break
            for loc, ip in locations.items():
                if self.cancelled:
                    break
                try:
                    req = urllib.request.Request(loc, headers={"User-Agent": "LANsCAN/2.0"})
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        xml_bytes = resp.read(65536)
                    root = ET.fromstring(xml_bytes)
                    fn = mfg = model = ""
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if tag == "friendlyName" and elem.text and not fn:
                            fn = elem.text.strip()
                        elif tag == "manufacturer" and elem.text and not mfg:
                            mfg = elem.text.strip()
                        elif tag == "modelName" and elem.text and not model:
                            model = elem.text.strip()
                    desc = " / ".join(x for x in [fn, mfg, model] if x)
                    if desc:
                        results[ip]["friendly"].add(desc)
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            sock.close()
        for ip in results:
            results[ip] = {k: sorted(v) for k, v in results[ip].items()}
        return results

    def _discover_ubnt(self, ips: list[str], subnet_broadcast: str = "") -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        if self.cancelled:
            return results
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.4)
        packets = [b"\x01\x00\x00\x00", b"\x02\x06\x00\x00", b"\x02\x08\x00\x00"]
        try:
            bcasts = ["255.255.255.255", "233.89.188.1"]
            if subnet_broadcast and subnet_broadcast not in bcasts:
                bcasts.append(subnet_broadcast)
            for pkt in packets:
                for bcast in bcasts:
                    try:
                        sock.sendto(pkt, (bcast, 10001))
                    except Exception:
                        pass
                for ip in ips[:512]:
                    try:
                        sock.sendto(pkt, (ip, 10001))
                    except Exception:
                        pass
            end = time.time() + 2.2
            while time.time() < end and not self.cancelled:
                try:
                    data, addr = sock.recvfrom(4096)
                    ip = addr[0]
                    if len(data) < 4:
                        continue
                    pos = 4
                    info = results.get(ip, {})
                    while pos + 3 <= len(data):
                        t = data[pos]
                        l = struct.unpack("!H", data[pos + 1:pos + 3])[0]
                        val = data[pos + 3:pos + 3 + l]
                        pos += 3 + l
                        if t == 0x01 and l == 6 and not info.get("mac"):
                            info["mac"] = ":".join(f"{b:02x}" for b in val)
                        elif t == 0x02 and l == 10 and not info.get("mac"):
                            info["mac"] = ":".join(f"{b:02x}" for b in val[:6])
                        elif t == 0x03:
                            info["firmware"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x0b:
                            info["hostname"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x0c:
                            info["model_short"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x14:
                            info["model_full"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x15:
                            info["model_id"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x16:
                            info["software_ver"] = val.decode("utf-8", errors="ignore").strip("\x00")
                        elif t == 0x0a and len(val) == 4:
                            info["uptime_sec"] = struct.unpack("!I", val)[0]
                    if info:
                        results[ip] = info
                except socket.timeout:
                    continue
        except Exception:
            pass
        finally:
            sock.close()
        return results

    def _resolve_host_names(self, ip: str, resolvers: list[tuple[str, str | None]]) -> tuple[str, dict[str, Any]]:
        info: dict[str, Any] = {"ptr": {}, "avahi": "", "netbios": [], "cast": None, "snmp": None}
        if self.cancelled:
            return ip, info

        has_dig = bool(shutil.which("dig"))
        if has_dig:
            for label, srv in resolvers:
                if self.cancelled:
                    break
                cmd = ["dig", "+short", "+time=1", "+tries=1"]
                if srv:
                    cmd.append(f"@{srv}")
                cmd.extend(["-x", ip])
                try:
                    out = subprocess.check_output(
                        cmd, text=True, stderr=subprocess.DEVNULL, timeout=2.5, **_subproc_kwargs()
                    ).strip()
                    vals = [l.rstrip(".") for l in out.splitlines() if l.strip() and not l.startswith(";")]
                    if vals:
                        info["ptr"][label] = vals
                except Exception:
                    pass
        else:
            # Cross-platform pure-Python PTR (dnspython per-resolver, or socket fallback)
            any_dns = False
            for label, srv in resolvers:
                if self.cancelled:
                    break
                vals = probe_ptr_dnspython(ip, srv)
                if vals:
                    info["ptr"][label] = vals
                    any_dns = True
            if not any_dns:
                try:
                    name, _, _ = socket.gethostbyaddr(ip)
                    if name and name != ip:
                        info["ptr"]["sys"] = [name]
                except Exception:
                    pass

        if shutil.which("avahi-resolve") and not self.cancelled:
            try:
                out = subprocess.check_output(
                    ["avahi-resolve", "-a", ip], text=True, stderr=subprocess.DEVNULL, timeout=2.0
                ).strip()
                if out:
                    parts = out.split()
                    if len(parts) >= 2:
                        info["avahi"] = decode_avahi_escapes(parts[1])
            except Exception:
                pass

        if shutil.which("nmblookup") and not self.cancelled:
            try:
                out = subprocess.check_output(
                    ["nmblookup", "-A", ip], text=True, stderr=subprocess.DEVNULL, timeout=2.0
                )
                names: list[str] = []
                for line in out.splitlines():
                    m = re.match(r"^\s+(\S+)\s+<([0-9a-fA-F]{2})>\s+-\s+(<GROUP>\s+)?([A-Z])", line)
                    if m:
                        n, code, grp, _ = m.groups()
                        if not grp and code in ("00", "20") and n not in names:
                            names.append(n)
                info["netbios"] = names
            except Exception:
                pass
        elif not self.cancelled:
            info["netbios"] = probe_netbios_udp(ip)

        # Google Cast / Chromecast on :8008 / :8443 (merges eureka_info?options=detail + SSDP fallback)
        if not self.cancelled:
            cast_name = cast_model = cast_mfg = ""
            has_8008 = False
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            try:
                has_8008 = (s.connect_ex((ip, 8008)) == 0)
            except Exception:
                pass
            finally:
                s.close()
            if has_8008:
                for url in (f"http://{ip}:8008/setup/eureka_info?options=detail", f"http://{ip}:8008/setup/eureka_info"):
                    if cast_name and cast_model:
                        break
                    try:
                        with urllib.request.urlopen(url, timeout=1.5) as r:
                            data = json.loads(r.read().decode("utf-8", errors="ignore"))
                            cast_name = cast_name or data.get("name") or ""
                            det = data.get("detail") if isinstance(data.get("detail"), dict) else {}
                            dinf = data.get("device_info") if isinstance(data.get("device_info"), dict) else {}
                            cast_model = cast_model or det.get("model_name") or dinf.get("model_name") or data.get("model_name") or ""
                            cast_mfg = cast_mfg or det.get("manufacturer") or dinf.get("manufacturer") or ""
                    except Exception:
                        pass
                if not cast_model:
                    try:
                        with urllib.request.urlopen(f"http://{ip}:8008/ssdp/device-desc.xml", timeout=1.2) as r:
                            xml_t = r.read(16384).decode("utf-8", errors="ignore")
                            m_fn = re.search(r"<friendlyName>([^<]+)</friendlyName>", xml_t, re.I)
                            m_md = re.search(r"<modelName>([^<]+)</modelName>", xml_t, re.I)
                            m_mf = re.search(r"<manufacturer>([^<]+)</manufacturer>", xml_t, re.I)
                            if m_fn and not cast_name:
                                cast_name = m_fn.group(1).strip()
                            if m_md:
                                cast_model = m_md.group(1).strip()
                            if m_mf and not cast_mfg:
                                cast_mfg = m_mf.group(1).strip()
                    except Exception:
                        pass
                if cast_name or cast_model:
                    info["cast"] = {"name": cast_name, "model": cast_model, "manufacturer": cast_mfg}

        # Pure-Python SNMP v2c quick check (UDP 161)
        if not self.cancelled:
            info["snmp"] = probe_snmp(ip)

        return ip, info

    # ------------------------------------------------------------------
    # Phase 3: Port Scanning (returns open ports + firewall state counts!)
    # ------------------------------------------------------------------
    def _run_nmap_ports(
        self, ips: list[str], port_spec: str, min_rate: int = 700
    ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, int]]]:
        if not ips or self.cancelled:
            return {}, {}

        nmap_bin = find_nmap_bin()
        if not nmap_bin:
            ports_list: list[int] = []
            for part in (port_spec or "").split(","):
                part = part.strip()
                if not part:
                    continue
                if "-" in part:
                    a, b = part.split("-", 1)
                    try:
                        ports_list.extend(p for p in range(max(1, int(a)), min(65535, int(b)) + 1) if p not in RAW_PRINTER_PORTS)
                    except ValueError:
                        pass
                else:
                    try:
                        p_i = int(part)
                        if 1 <= p_i <= 65535 and p_i not in RAW_PRINTER_PORTS:
                            ports_list.append(p_i)
                    except ValueError:
                        pass
            if not ports_list:
                ports_list = list(HOMELAB_PORTS)
            max_w = 16 if min_rate <= 100 else 128
            return self._python_port_scan(ips, ports_list, max_workers=max_w)

        fd, xml_path = tempfile.mkstemp(prefix="lanscan_", suffix=".xml")
        os.close(fd)
        try:
            # Note: omitting --open lets us collect extraports (closed vs filtered) for Firewall Posture!
            if min_rate <= 100:
                timing_args = ["-T2", "--max-rate", str(min_rate), "--max-retries", "1"]
            else:
                timing_args = ["-T4", "--min-rate", str(min_rate), "--max-retries", "1"]
            cmd = [
                nmap_bin, "-sT", "-Pn", "-n",
                *timing_args,
                "--exclude-ports", "515,9100-9107",
                "-p", port_spec,
                "-oX", xml_path,
            ] + ips
            self._run_subprocess(cmd, timeout=240.0)
            if self.cancelled or not os.path.exists(xml_path) or os.path.getsize(xml_path) == 0:
                return {}, {}
            tree = ET.parse(xml_path)
            root = tree.getroot()
            open_ports: dict[str, list[dict[str, Any]]] = {}
            port_states: dict[str, dict[str, int]] = {}
            for host in root.findall("host"):
                addr_el = host.find("address[@addrtype='ipv4']")
                if addr_el is None:
                    continue
                ip = addr_el.attrib["addr"]
                ports: list[dict[str, Any]] = []
                states = {"open": 0, "closed": 0, "filtered": 0}
                ports_el = host.find("ports")
                if ports_el is not None:
                    for extra in ports_el.findall("extraports"):
                        est = extra.attrib.get("state", "")
                        cnt = int(extra.attrib.get("count", "0") or 0)
                        if "filtered" in est:
                            states["filtered"] += cnt
                        elif est == "closed":
                            states["closed"] += cnt
                    for p in ports_el.findall("port"):
                        st_el = p.find("state")
                        st = st_el.attrib.get("state", "") if st_el is not None else ""
                        if st == "open":
                            pid = int(p.attrib["portid"])
                            svc = p.find("service")
                            sname = svc.attrib.get("name", "") if svc is not None else ""
                            ports.append({"port": pid, "service": sname})
                            states["open"] += 1
                        elif "filtered" in st:
                            states["filtered"] += 1
                        elif st == "closed":
                            states["closed"] += 1
                open_ports[ip] = sorted(ports, key=lambda x: x["port"])
                port_states[ip] = states
            return open_ports, port_states
        except Exception:
            return {}, {}
        finally:
            try:
                os.remove(xml_path)
            except Exception:
                pass

    def _python_port_scan(
        self, ips: list[str], ports: list[int], max_workers: int = 128
    ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, int]]]:
        res: dict[str, list[dict[str, Any]]] = {ip: [] for ip in ips}
        states: dict[str, dict[str, int]] = {ip: {"open": 0, "closed": 0, "filtered": 0} for ip in ips}
        refused_codes = {111, 10061}

        def check_one(pair: tuple[str, int]) -> tuple[str, int, str]:
            ip, port = pair
            if self.cancelled or port in RAW_PRINTER_PORTS:
                return (ip, port, "skip")
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.25)
            try:
                err = s.connect_ex((ip, port))
                if err == 0:
                    return (ip, port, "open")
                if err in refused_codes:
                    return (ip, port, "closed")
                return (ip, port, "filtered")
            except Exception:
                return (ip, port, "filtered")
            finally:
                s.close()

        pairs = [(ip, p) for ip in ips for p in ports if p not in RAW_PRINTER_PORTS]
        batch_size = 256
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(max_workers, 128))) as ex:
            for offset in range(0, len(pairs), batch_size):
                if self.cancelled:
                    break
                chunk = pairs[offset : offset + batch_size]
                for ip, port, st in ex.map(check_one, chunk):
                    if st == "skip":
                        continue
                    states[ip][st] += 1
                    if st == "open":
                        res[ip].append({"port": port, "service": ""})
        for ip in res:
            res[ip].sort(key=lambda x: x["port"])
        return res, states

    def _probe_http(self, ip: str, port: int, use_https: bool = False) -> dict[str, Any] | None:
        scheme = "https" if use_https else "http"
        url = f"{scheme}://{ip}:{port}/"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 LANsCAN/2.0"})
        status: int | None = None
        headers: dict[str, str] = {}
        body = ""
        try:
            with opener.open(req, timeout=2.0) as resp:
                status = resp.status
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(32768).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            try:
                status = e.code
                headers = {k.lower(): v for k, v in e.headers.items()}
                body = e.read(16384).decode("utf-8", errors="ignore")
            except Exception:
                pass
            finally:
                try:
                    e.close()
                except Exception:
                    pass
        except Exception:
            return None

        loc = headers.get("location", "")
        auth_h = headers.get("www-authenticate", "")
        powered = headers.get("x-powered-by", "")
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]

        if (not title or "redirect" in title.lower()) and status in (301, 302, 303, 307, 308) and loc:
            try:
                next_url = (
                    loc if loc.startswith("http")
                    else f"{scheme}://{ip}:{port}{loc if loc.startswith('/') else '/' + loc}"
                )
                opener2 = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
                req2 = urllib.request.Request(next_url, headers={"User-Agent": "Mozilla/5.0 LANsCAN/2.0"})
                with opener2.open(req2, timeout=2.0) as r2:
                    b2 = r2.read(32768).decode("utf-8", errors="ignore")
                    m2 = re.search(r"<title[^>]*>(.*?)</title>", b2, re.IGNORECASE | re.DOTALL)
                    if m2:
                        title = re.sub(r"\s+", " ", m2.group(1)).strip()[:120]
                    body = body + "\n" + b2
            except urllib.error.HTTPError as e2:
                try:
                    if not auth_h and e2.headers.get("WWW-Authenticate"):
                        auth_h = e2.headers.get("WWW-Authenticate", "")
                    b2 = e2.read(16384).decode("utf-8", errors="ignore")
                    m2 = re.search(r"<title[^>]*>(.*?)</title>", b2, re.IGNORECASE | re.DOTALL)
                    if m2:
                        title = re.sub(r"\s+", " ", m2.group(1)).strip()[:120]
                    body = body + "\n" + b2
                except Exception:
                    pass
                finally:
                    try:
                        e2.close()
                    except Exception:
                        pass
            except Exception:
                pass

        # Extract Basic Auth realm if title is empty/generic (identifies Transmission, routers, etc.!)
        realm = ""
        if auth_h:
            mr = re.search(r'realm="([^"]+)"', auth_h, re.I)
            if mr:
                realm = mr.group(1).strip()

        meta_desc = ""
        mm = re.search(r'<meta[^>]+name=["\'](?:application-name|description)["\'][^>]+content=["\']([^"\']+)', body, re.I)
        if mm:
            meta_desc = re.sub(r"\s+", " ", mm.group(1)).strip()[:120]

        hints: list[str] = []
        haystack = f"{body}\n{title}\n{loc}\n{meta_desc}\n{realm}\n{powered}"
        for pat, label in APP_SIGNATURES:
            if re.search(pat, haystack, re.IGNORECASE) and label not in hints:
                hints.append(label)

        res: dict[str, Any] = {"scheme": scheme, "status": status}
        if title:
            res["title"] = title
        elif realm:
            res["title"] = f"Auth: {realm}"
        if meta_desc:
            res["meta"] = meta_desc
        if headers.get("server"):
            res["server"] = headers["server"]
        if powered:
            res["powered_by"] = powered[:60]
        if loc:
            res["location"] = loc[:120]
        if auth_h:
            res["auth"] = auth_h[:80]
        if hints:
            res["hints"] = hints
        # Grab favicon hash for unidentified web apps (helps differentiate mystery consoles)
        if not hints and status in (200, 301, 302, 401, 403):
            fh = probe_favicon_hash(ip, port, scheme)
            if fh:
                res["favicon_hash"] = fh
        return res

    def _grab_banner(self, ip: str, port: int) -> str:
        try:
            with socket.create_connection((ip, port), timeout=1.2) as s:
                s.settimeout(1.2)
                data = s.recv(512)
                if data:
                    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\xff]+", " ", data.decode("utf-8", errors="ignore")).strip()[:120]
        except Exception:
            pass
        return ""

    def _probe_cockpit(self, ip: str) -> dict[str, Any] | None:
        res: dict[str, Any] = {}
        tls = probe_tls_detailed(ip, 9090)
        if tls:
            res["cert_cn"] = tls.get("cn", "")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        for path in ("/cockpit/login", "/"):
            try:
                req = urllib.request.Request(f"https://{ip}:9090{path}", headers={"User-Agent": "Mozilla/5.0"})
                with opener.open(req, timeout=2.0) as r:
                    body = r.read(16384).decode("utf-8", errors="ignore")
                    m = re.search(r'"hostname"\s*:\s*"([^"]+)"', body)
                    if m:
                        res["hostname"] = m.group(1)
                        break
            except urllib.error.HTTPError as e:
                try:
                    body = e.read(8192).decode("utf-8", errors="ignore")
                    m = re.search(r'"hostname"\s*:\s*"([^"]+)"', body)
                    if m:
                        res["hostname"] = m.group(1)
                        break
                except Exception:
                    pass
                finally:
                    try:
                        e.close()
                    except Exception:
                        pass
            except Exception:
                pass
        return res if (res.get("hostname") or res.get("cert_cn")) else None

    def _probe_klipper(self, ip: str, port: int = 80) -> dict[str, Any] | None:
        try:
            url = f"http://{ip}:{port}/printer/info"
            req = urllib.request.Request(url, headers={"User-Agent": "LANsCAN/2.0"})
            with urllib.request.urlopen(req, timeout=2.0) as r:
                data = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
                res = data.get("result", {})
                if isinstance(res, dict) and (res.get("hostname") or res.get("app") or res.get("state")):
                    return {
                        "hostname": res.get("hostname", ""),
                        "app": res.get("app", "Klipper"),
                        "state": res.get("state_message") or res.get("state", ""),
                    }
        except Exception:
            pass
        return None

    def _grab_tls_banner(self, ip: str, port: int) -> str:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=1.5) as raw:
                with ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                    ssock.settimeout(1.5)
                    data = ssock.recv(512)
                    if data:
                        return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\xff]+", " ", data.decode("utf-8", errors="ignore")).strip()[:160]
        except Exception:
            pass
        return ""

    def _fingerprint_port(self, ip: str, port: int, nmap_svc: str) -> ServiceInfo:
        svc = ServiceInfo(port=port, nmap_svc=nmap_svc)
        if self.cancelled:
            return svc
        if port in RAW_PRINTER_PORTS:
            svc.nmap_svc = nmap_svc or ("jetdirect" if port >= 9100 else "lpd")
            svc.banner = "Raw printer spooler (unprobed for safety)"
            return svc
        if port in TLS_BANNER_PORTS:
            svc.tls = probe_tls_detailed(ip, port)
            svc.banner = self._grab_tls_banner(ip, port)
            return svc
        if port in BANNER_PORTS:
            svc.banner = self._grab_banner(ip, port)
            return svc

        if port in TLS_LIKELY_PORTS:
            svc.tls = probe_tls_detailed(ip, port)
            h = self._probe_http(ip, port, use_https=True)
            if h:
                svc.http = h
            else:
                h2 = self._probe_http(ip, port, use_https=False)
                if h2:
                    svc.http = h2
        else:
            h = self._probe_http(ip, port, use_https=False)
            if h:
                if h.get("status") == 400 and "https" in (h.get("title", "") + "").lower():
                    svc.tls = probe_tls_detailed(ip, port)
                    h2 = self._probe_http(ip, port, use_https=True)
                    if h2:
                        svc.http = h2
                else:
                    svc.http = h
            else:
                tls = probe_tls_detailed(ip, port)
                if tls:
                    svc.tls = tls
                    h2 = self._probe_http(ip, port, use_https=True)
                    if h2:
                        svc.http = h2
                else:
                    svc.banner = self._grab_banner(ip, port)
        return svc

    def _fingerprint_host_services(
        self,
        host: HostRecord,
        ports: list[dict[str, Any]],
        gateway_ip: str = "",
        known_dns_servers: set[str] | None = None,
        mode: str = "full",
    ) -> None:
        services: list[ServiceInfo] = []
        has_cockpit_port = False
        klipper_port: int | None = None
        open_set = {p["port"] for p in ports if p["port"] not in RAW_PRINTER_PORTS}

        if mode == "ot_safe":
            host.services = [
                ServiceInfo(port=p["port"], nmap_svc=p.get("service", ""))
                for p in ports
                if p["port"] not in RAW_PRINTER_PORTS
            ]
            # Strictly read-only industrial & building OT identity probes only (skip HTTP/TLS/Game/AI/unauth checks)
            if not self.cancelled and not host.smart_device:
                if 502 in open_set:
                    mb = probe_modbus_device_id(host.ip, 502)
                    if mb:
                        host.smart_device = mb
                if not host.smart_device and 4840 in open_set:
                    opc = probe_opcua_endpoint(host.ip, 4840)
                    if opc:
                        host.smart_device = opc
                if not host.smart_device and 44818 in open_set:
                    enip = probe_enip_list_identity(host.ip, 44818, timeout=0.8)
                    if enip:
                        host.smart_device = enip
                if not host.smart_device:
                    bac = probe_bacnet_whois(host.ip, 47808, timeout=0.8)
                    if bac:
                        host.smart_device = bac
            host.firewall_status = "OT-Safe TCP connections checked" if host.services else "No OT-Safe ports responded"
            self.enrich_host_classification(host, gateway_ip=gateway_ip)
            evaluate_host_security(
                host,
                extra_findings=[],
                gateway_ip=gateway_ip,
                known_dns_servers=known_dns_servers,
            )
            return

        for pinfo in ports:
            if self.cancelled:
                break
            port = pinfo["port"]
            svc = self._fingerprint_port(host.ip, port, pinfo.get("service", ""))
            services.append(svc)
            if port == 9090:
                has_cockpit_port = True
            if svc.http:
                hints = svc.http.get("hints", [])
                title_l = (svc.http.get("title", "") + " " + svc.http.get("meta", "")).lower()
                if "Fluidd / Klipper" in hints or "Mainsail / Klipper" in hints or "klipper" in title_l:
                    klipper_port = port

        host.services = services

        if has_cockpit_port and not self.cancelled:
            cp = self._probe_cockpit(host.ip)
            if cp:
                host.cockpit = cp

        if klipper_port is not None and not self.cancelled:
            kl = self._probe_klipper(host.ip, klipper_port)
            if kl:
                host.klipper = kl
        elif 7125 in open_set and not self.cancelled:
            kl = self._probe_klipper(host.ip, 7125)
            if kl:
                host.klipper = kl

        # Safe IPP Printer attribute query on :631 (NEVER touches 9100!)
        if 631 in open_set and not self.cancelled:
            ipp = probe_ipp_printer(host.ip, 631)
            if ipp:
                host.ipp = ipp

        # SMB anonymous share check on :445
        if 445 in open_set and not self.cancelled:
            smb = probe_smb(host.ip)
            if smb:
                host.smb = smb

        # NFS export check on :2049 / :111
        if (2049 in open_set or 111 in open_set) and not self.cancelled:
            nfs = probe_nfs(host.ip)
            if nfs:
                host.nfs_exports = nfs

        # rsync anonymous module listing on :873
        if 873 in open_set and not self.cancelled:
            host.rsync_modules = probe_rsync(host.ip, 873)

        # Smart Home / AV / UPS direct APIs
        if not self.cancelled:
            if 1400 in open_set:
                host.smart_device = probe_sonos(host.ip)
            elif 8001 in open_set:
                host.smart_device = probe_samsung_tv(host.ip)
            elif 8060 in open_set:
                host.smart_device = probe_roku(host.ip)
            elif 3493 in open_set:
                host.smart_device = probe_nut_ups(host.ip, 3493)
            elif 1255 in open_set or (23 in open_set and (80 in open_set or 8080 in open_set)):
                denon = probe_denon_avr(host.ip, tuple(p for p in (80, 8080) if p in open_set) or (80, 8080))
                if denon:
                    host.smart_device = denon
            if not host.smart_device and 80 in open_set and ("philips" in host.vendor.lower() or "signify" in host.vendor.lower()):
                host.smart_device = probe_hue_bridge(host.ip)
            if not host.smart_device and 7000 in open_set:
                host.smart_device = probe_airplay(host.ip, 7000)

        # Database & Cache probes (MySQL/MariaDB, Elasticsearch, InfluxDB, Memcached, etcd)
        dbs: list[dict[str, Any]] = []
        if not self.cancelled:
            if 3306 in open_set:
                db = probe_mysql(host.ip, 3306)
                if db:
                    dbs.append(db)
            if 5432 in open_set:
                dbs.append({"engine": "PostgreSQL", "port": 5432, "version": "", "unauth": False})
            if 9200 in open_set:
                db = probe_elasticsearch(host.ip, 9200)
                if db:
                    dbs.append(db)
            if 8086 in open_set:
                db = probe_influxdb(host.ip, 8086)
                if db:
                    dbs.append(db)
            if 11211 in open_set:
                db = probe_memcached(host.ip, 11211)
                if db:
                    dbs.append(db)
            if 2379 in open_set:
                db = probe_etcd(host.ip, 2379)
                if db:
                    dbs.append(db)
        host.db_info = dbs

        # RTSP cameras (554/8554) & VoIP SIP (5060)
        rtsp_sip: dict[str, Any] = {}
        if not self.cancelled:
            for rp in (554, 8554):
                if rp in open_set:
                    rs = probe_rtsp(host.ip, rp)
                    if rs:
                        rtsp_sip["rtsp"] = f"{rs} (:{rp})"
                        break
            if 5060 in open_set:
                sp = probe_sip(host.ip, 5060)
                if sp:
                    rtsp_sip["sip"] = sp
        if rtsp_sip:
            host.rtsp_sip = rtsp_sip

        # DNS software version (CHAOS TXT version.bind) & NTP stratum check
        if 53 in open_set and not self.cancelled:
            host.dns_version = probe_dns_version(host.ip)
            ntp = probe_ntp(host.ip)
            if ntp:
                host.ntp_info = ntp

        # RDP TLS cert hostname check (:3389)
        if 3389 in open_set and not self.cancelled:
            for s in host.services:
                if s.port == 3389 and not s.tls:
                    s.tls = probe_tls_detailed(host.ip, 3389)

        # Universal Multi-Protocol Game & Voice Server Discovery (zero root required):
        # 1) Single-socket UDP sweep: Valve/Steam A2S (hundreds of games + dynamic open_port ± 1),
        #    Minecraft Bedrock/RakNet (:19132/:19133), Quake 3/id Tech/CoD/Xonotic (:26000/:27960/:28960), GameSpy1
        # 2) Protocol-verified TCP/HTTP probes: Minecraft Java (:25565–:25570), FiveM/RedM (:30120),
        #    Satisfactory 1.0+ API (:7777), Assetto Corsa (:8081), Rust RCON (:28016/:28082), TeamSpeak 3 (:10011)
        if not self.cancelled:
            skip_game_cats = {"router_gw", "switch_ap", "smarthome", "audio_av", "tv_streaming", "printer", "printer_3d", "camera_sec", "voip_comm", "power_iot", "mobile"}
            if host.category not in skip_game_cats:
                game_entries: list[dict[str, Any]] = []
                # Dynamically include any open TCP ports in common game ranges (+ port±1 for query offset!)
                dyn_udp_ports: list[int] = []
                for p in sorted(open_set):
                    if 2300 <= p <= 35000 and p not in (3000, 3128, 3260, 3306, 3389, 5432, 5900, 6379, 8000, 8006, 8008, 8009, 8080, 8090, 8123, 8443, 9000, 9090, 9091, 9200, 10001, 11434, 19999, 32400):
                        dyn_udp_ports.extend([p, p + 1])
                udp_gs = probe_game_servers_udp(host.ip, extra_ports=dyn_udp_ports[:16])
                if udp_gs:
                    game_entries.extend(udp_gs.get("servers") or [udp_gs])

                for mc_port in sorted(open_set & {25565, 25566, 25567, 25568, 25569, 25570}):
                    mc = probe_minecraft(host.ip, mc_port)
                    if mc:
                        game_entries.append(mc)

                if 30120 in open_set:
                    fm = probe_fivem(host.ip, 30120)
                    if fm:
                        game_entries.append(fm)

                if 7777 in open_set and not any(e.get("port") == 7777 for e in game_entries):
                    stf = probe_satisfactory(host.ip, 7777)
                    if stf:
                        game_entries.append(stf)
                    else:
                        game_entries.append({"type": "Dedicated Game Server", "port": 7777, "game": "Unreal / Game Server (:7777)", "name": "Game Server (:7777)"})

                if 8081 in open_set:
                    ac = probe_assetto_corsa(host.ip, 8081)
                    if ac:
                        game_entries.append(ac)

                if (28016 in open_set or 28082 in open_set) and not any("rust" in str(e.get("game", "")).lower() for e in game_entries):
                    rport = 28016 if 28016 in open_set else 28082
                    game_entries.append({"type": "Rust Server", "port": rport, "game": "Rust Dedicated Server", "name": "Rust Server"})

                if game_entries:
                    host.game_server = merge_game_server_entries(game_entries)
                elif 10011 in open_set:
                    host.game_server = probe_teamspeak(host.ip, 10011)

        # Wave 2 per-host probes: Shadow-AI (Ollama/LM Studio/vLLM/Open WebUI/ComfyUI/SD), Shelly/WLED/Hue HTTP, BMC Redfish & IPMI
        if not self.cancelled:
            if not host.smart_device and (open_set & {80, 1234, 3000, 7860, 8000, 8080, 8188, 11434}):
                iot_ai = probe_iot_and_ai_http(host.ip, open_set)
                if iot_ai:
                    host.smart_device = iot_ai
                    if not host.vendor and iot_ai.get("vendor"):
                        host.vendor = iot_ai["vendor"]
                    if not host.mac and iot_ai.get("mac"):
                        host.mac = iot_ai["mac"]
            bmc_vendor_hint = any(k in (host.vendor or "").lower() for k in ("dell", "super micro", "supermicro", "hewlett", "hpe", "lenovo", "ibm", "aspeed", "american megatrends", "raritan", "aten", "avocent"))
            if not host.smart_device and (443 in open_set and (bmc_vendor_hint or host.category in ("server", "unknown"))):
                rf = probe_redfish(host.ip, 443)
                if rf:
                    host.smart_device = rf
                    if not host.vendor and rf.get("vendor"):
                        host.vendor = rf["vendor"]
            if not host.smart_device and bmc_vendor_hint:
                ipmi_res = probe_ipmi(host.ip)
                if ipmi_res:
                    host.smart_device = ipmi_res

        # Industrial & Building OT read-only identity probes (Modbus :502, OPC UA :4840, EtherNet/IP :44818, BACnet :47808)
        if not self.cancelled and not host.smart_device:
            if 502 in open_set:
                mb = probe_modbus_device_id(host.ip, 502)
                if mb:
                    host.smart_device = mb
            if not host.smart_device and 4840 in open_set:
                opc = probe_opcua_endpoint(host.ip, 4840)
                if opc:
                    host.smart_device = opc
            if not host.smart_device and (44818 in open_set or mode == "ot_safe"):
                enip = probe_enip_list_identity(host.ip, 44818, timeout=0.8)
                if enip:
                    host.smart_device = enip
            if not host.smart_device and mode == "ot_safe":
                bac = probe_bacnet_whois(host.ip, 47808, timeout=0.8)
                if bac:
                    host.smart_device = bac

        # Unauthenticated high-risk & threat service checks (Redis, Docker, VNC, MQTT, FTP, ADB, SOCKS5, Tor, Stratum, MongoDB, Smart Install)
        extra_findings = check_unauth_services(host.ip, open_set) if not self.cancelled else []
        if not self.cancelled:
            extra_findings.extend(check_wave2_security_probes(host.ip, open_set))
        host.firewall_status = classify_firewall_posture(host)
        self.enrich_host_classification(host, gateway_ip=gateway_ip)
        evaluate_host_security(
            host,
            extra_findings=extra_findings,
            gateway_ip=gateway_ip,
            known_dns_servers=known_dns_servers,
        )

    # ------------------------------------------------------------------
    # Smart Synthesis: Best Name, Discovery Tags, OS Hint & Category
    # ------------------------------------------------------------------
    @staticmethod
    def enrich_host_classification(host: HostRecord, gateway_ip: str = "") -> None:
        enrich_host_classification(host, gateway_ip=gateway_ip)

    @staticmethod
    def _should_allow_lan_discovery(config: ScanConfig, target_set: set[str]) -> bool:
        """Return True only when mode is not OT-Safe and targets cover the local subnet (or enclosing /24 on larger nets)."""
        if config.mode == "ot_safe" or not config.local_ip:
            return False
        pref = max(16, min(32, int(getattr(config, "prefixlen", 24) or 24)))
        candidates = [f"{config.local_ip}/{pref}"]
        if pref < 24:
            candidates.append(f"{config.local_ip}/24")
        for cidr in candidates:
            try:
                net = ipaddress.IPv4Network(cidr, strict=False)
                if net.num_addresses <= 2:
                    first_ip = str(net.network_address)
                    last_ip = str(net.broadcast_address)
                else:
                    first_ip = str(net.network_address + 1)
                    last_ip = str(net.broadcast_address - 1)
                if first_ip in target_set and last_ip in target_set:
                    return True
            except ValueError:
                continue
        return False

    def _run_large_subnet_sweep(
        self,
        ips: list[str],
        local_ip: str,
        gateway_ip: str,
        on_chunk_hits: Callable[[dict[str, tuple[bool, str, float | None, int | None]], int, int], None],
    ) -> dict[str, tuple[bool, str, float | None, int | None]]:
        """High-speed chunked streaming host discovery for massive subnets (/16–/21, >1,024 hosts).
        Prioritizes local /24 and gateway /24 first, uses fast nmap -sn when installed (or high-concurrency
        adaptive TCP/ICMP sweep otherwise), and streams live hosts chunk-by-chunk."""
        local_prefix = ".".join(local_ip.split(".")[:3]) if local_ip else ""
        gw_prefix = ".".join(gateway_ip.split(".")[:3]) if gateway_ip else ""

        # Group into /22-sized chunks (1024 IPs) or /24 blocks for priority ordering
        by_24: dict[str, list[str]] = {}
        for ip in ips:
            p24 = ".".join(ip.split(".")[:3])
            by_24.setdefault(p24, []).append(ip)

        priority_24s: list[list[str]] = []
        other_ips: list[str] = []
        for p24, grp in by_24.items():
            if p24 in (local_prefix, gw_prefix) and p24:
                priority_24s.append(grp)
            else:
                other_ips.extend(grp)

        chunks: list[list[str]] = list(priority_24s)
        chunk_size = 1024
        for i in range(0, len(other_ips), chunk_size):
            chunks.append(other_ips[i:i + chunk_size])

        probe_res: dict[str, tuple[bool, str, float | None, int | None]] = {}
        nmap_bin = find_nmap_bin()
        total_chunks = len(chunks)

        def fast_probe_one(ip: str) -> tuple[str, bool, str, float | None, int | None]:
            if self.cancelled:
                return (ip, False, "", None, None)
            if ip == local_ip:
                return (ip, True, "local", 0.0, 64)
            refused = {111, 10061}
            for port in (80, 443, 22, 445):
                if self.cancelled:
                    return (ip, False, "", None, None)
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.12)
                t0 = time.monotonic()
                try:
                    err = s.connect_ex((ip, port))
                    if err == 0 or err in refused:
                        return (ip, True, f"tcp:{port}:{'open' if err == 0 else 'refused'}", round((time.monotonic() - t0) * 1000.0, 2), None)
                except Exception:
                    pass
                finally:
                    s.close()
            return (ip, False, "", None, None)

        for idx, chunk in enumerate(chunks, start=1):
            if self.cancelled:
                break
            chunk_hits: dict[str, tuple[bool, str, float | None, int | None]] = {}
            if local_ip in chunk:
                chunk_hits[local_ip] = (True, "local", 0.0, 64)

            if nmap_bin:
                fd, xml_path = tempfile.mkstemp(prefix="lanscan_sn_", suffix=".xml")
                os.close(fd)
                try:
                    # Group contiguous chunk as start-end range if possible to keep CLI args compact
                    target_arg = f"{chunk[0]}-{chunk[-1]}" if len(chunk) > 16 else " ".join(chunk)
                    cmd = [
                        nmap_bin, "-sn", "-n", "-T4",
                        "--min-rate", "2500", "--max-retries", "1", "--host-timeout", "1500ms",
                        "-PS80,443,22,445,3389,8080,8008", "-PA80,443",
                        "-oX", xml_path,
                    ] + ([target_arg] if len(chunk) > 16 else chunk)
                    self._run_subprocess(cmd, timeout=45.0)
                    if os.path.exists(xml_path) and os.path.getsize(xml_path) > 0:
                        tree = ET.parse(xml_path)
                        for h_el in tree.getroot().findall("host"):
                            st_el = h_el.find("status")
                            if st_el is None or st_el.attrib.get("state") != "up":
                                continue
                            addr_el = h_el.find("address[@addrtype='ipv4']")
                            if addr_el is None:
                                continue
                            ip = addr_el.attrib["addr"]
                            times_el = h_el.find("times")
                            rtt = None
                            if times_el is not None and times_el.attrib.get("srtt"):
                                try:
                                    rtt = round(int(times_el.attrib["srtt"]) / 1000.0, 2)
                                except ValueError:
                                    pass
                            reason = st_el.attrib.get("reason", "nmap-sn")
                            chunk_hits[ip] = (True, reason, rtt, None)
                except Exception:
                    pass
                finally:
                    try:
                        os.remove(xml_path)
                    except OSError:
                        pass
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=192) as ex:
                    for ip, alive, how, rtt, ttl in ex.map(fast_probe_one, chunk):
                        if alive:
                            chunk_hits[ip] = (alive, how, rtt, ttl)

            probe_res.update(chunk_hits)
            on_chunk_hits(chunk_hits, idx, total_chunks)

        return probe_res

    # ------------------------------------------------------------------
    # Full Scan Pipeline
    # ------------------------------------------------------------------
    def run_scan(
        self,
        config: ScanConfig,
        on_progress: Callable[[int, str], None] | None = None,
        on_hosts_update: Callable[[list[HostRecord]], None] | None = None,
    ) -> list[HostRecord]:
        self._cancel_event.clear()

        def emit_progress(pct: int, msg: str) -> None:
            if on_progress:
                on_progress(pct, msg)

        def emit_hosts(host_map: dict[str, HostRecord]) -> None:
            if on_hosts_update:
                ordered = sorted(host_map.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))
                on_hosts_update(ordered)

        ips = parse_target_ips(config.target_range)
        if not ips:
            raise ValueError("No valid IP addresses in target range.")
        if config.mode == "ot_safe" and len(ips) > LARGE_SUBNET_THRESHOLD:
            raise ValueError("OT-Safe mode is limited to 1,024 target addresses; narrow the target range.")
        target_set = set(ips)
        is_large_subnet = len(ips) > LARGE_SUBNET_THRESHOLD
        use_priv = bool(config.privileged or config.mode == "aggressive") and config.mode != "ot_safe"
        priv_data: dict[str, Any] | None = None

        allow_lan_discovery = self._should_allow_lan_discovery(config, target_set)

        # ---- Optional Single-Auth Privileged Bundle (ARP + SYN + OS + UDP) ----
        if use_priv and not self.cancelled and not is_large_subnet:
            port_spec = config.deep_port_range if config.mode == "deep" else ",".join(str(p) for p in HOMELAB_PORTS)
            emit_progress(5, "Privileged mode: requesting elevation (pkexec) for ARP sweep, SYN, OS FP & UDP...")
            priv_data = self._run_privileged_bundle(
                action="full",
                iface=config.interface,
                targets=[config.target_range] if ("/" in config.target_range or "-" in config.target_range) else ips,
                port_spec=port_spec,
                os_fp=True,
                udp=(config.mode in ("aggressive", "audit")),
                min_rate=1200,
            )
            if priv_data is None and not self.cancelled:
                emit_progress(8, "Elevation skipped/cancelled — falling back to standard rootless scan...")

        # ---- Phase 1: Ping (RTT/TTL) + TCP + ARP + IPv6 (Adaptive Turbo Sweep for >1,024 IPs / /16!) ----
        probe_res: dict[str, tuple[bool, str, float | None, int | None]] = {}
        hosts: dict[str, HostRecord] = {}

        if is_large_subnet:
            emit_progress(8, f"Phase 1/4: Large subnet ({len(ips):,} IPs) — starting instant passive + prioritized chunked sweep...")
            arp_pre = self._get_arp_table(target_set, config.interface)
            for aip, ainfo in arp_pre.items():
                if ainfo.get("mac") and ainfo.get("state") not in ("FAILED", "INCOMPLETE"):
                    rec = HostRecord(
                        ip=aip, alive_probe=False, probe_method="arp", arp_state=ainfo.get("state", ""),
                        mac=ainfo["mac"], vendor=lookup_vendor(ainfo["mac"], self.oui),
                    )
                    self.enrich_host_classification(rec, gateway_ip=config.gateway_ip)
                    hosts[aip] = rec
            if hosts:
                emit_hosts(hosts)

            def _on_chunk(chunk_hits: dict[str, tuple[bool, str, float | None, int | None]], idx: int, total: int) -> None:
                changed = False
                for hip, (alive, how, rtt, ttl) in chunk_hits.items():
                    if hip not in hosts:
                        rec = HostRecord(
                            ip=hip, alive_probe=alive, probe_method=how,
                            local_hostname=config.local_hostname if hip == config.local_ip else "",
                            mac=config.local_mac if hip == config.local_ip else "",
                            rtt_ms=rtt, ttl=ttl,
                        )
                        hosts[hip] = rec
                        changed = True
                pct = 10 + int((idx / max(total, 1)) * 24)
                emit_progress(pct, f"Phase 1/4: Large-subnet sweep — chunk {idx}/{total} ({len(hosts)} active hosts found)...")
                if changed:
                    emit_hosts(hosts)

            probe_res = self._run_large_subnet_sweep(ips, config.local_ip, config.gateway_ip, _on_chunk)
        else:
            probe_fn = self._probe_ip_ot_safe if config.mode == "ot_safe" else self._probe_ip
            p_workers = min(16, config.max_workers) if config.mode == "ot_safe" else config.max_workers
            emit_progress(
                12,
                f"Phase 1/4: {'OT-Safe low-impact sweep' if config.mode == 'ot_safe' else 'Sweeping'} {len(ips)} IPs...",
            )
            completed = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=p_workers) as ex:
                futs = {ex.submit(probe_fn, ip, config.local_ip, config.ping_timeout_sec): ip for ip in ips}
                for fut in concurrent.futures.as_completed(futs):
                    if self.cancelled:
                        break
                    ip, alive, how, rtt, ttl = fut.result()
                    probe_res[ip] = (alive, how, rtt, ttl)
                    completed += 1
                    if completed % 30 == 0 or completed == len(ips):
                        pct = 12 + int((completed / len(ips)) * 20)
                        emit_progress(pct, f"Phase 1/4: Probed {completed}/{len(ips)} IPs...")

        if self.cancelled:
            return []

        time.sleep(0.3 if config.mode == "ot_safe" else 0.7)
        arp = self._get_arp_table(target_set, config.interface)
        ipv6_by_mac = get_ipv6_neighbors(config.interface)
        priv_arp = (priv_data or {}).get("arp", {})

        stale_ips = [ip for ip, a in arp.items() if a.get("mac") and not probe_res.get(ip, (False, "", None, None))[0]]
        if stale_ips and not self.cancelled and config.mode != "ot_safe":
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                for ip, alive, how, rtt, ttl in ex.map(lambda x: self._probe_ip(x, config.local_ip, 1), stale_ips):
                    if alive:
                        probe_res[ip] = (alive, how, rtt, ttl)
            time.sleep(0.4)
            arp = self._get_arp_table(target_set, config.interface)

        hosts = {}
        active_candidates = (
            set(probe_res.keys()) | set(arp.keys()) | set(priv_arp.keys()) | ({config.local_ip} if config.local_ip in target_set else set())
        ) if is_large_subnet else ips
        for ip in active_candidates:
            if ip not in target_set:
                continue
            alive, how, rtt, ttl = probe_res.get(ip, (False, "", None, None))
            a = arp.get(ip, {})
            mac = config.local_mac if ip == config.local_ip else (priv_arp.get(ip) or a.get("mac", ""))
            state = "LOCAL" if ip == config.local_ip else (a.get("state", "") or ("ARP-SCAN" if ip in priv_arp else ""))
            if alive or ip in priv_arp or (mac and state not in ("FAILED", "INCOMPLETE")):
                rec = HostRecord(
                    ip=ip,
                    alive_probe=alive,
                    probe_method=how or ("arp-scan" if ip in priv_arp else ""),
                    arp_state=state,
                    mac=mac,
                    vendor=lookup_vendor(mac, self.oui),
                    local_hostname=config.local_hostname if ip == config.local_ip else "",
                    rtt_ms=rtt,
                    ttl=ttl,
                    ipv6_addrs=ipv6_by_mac.get(mac.lower(), []) if mac else [],
                )
                self.enrich_host_classification(rec, gateway_ip=config.gateway_ip)
                hosts[ip] = rec

        emit_hosts(hosts)
        if not hosts or self.cancelled:
            emit_progress(100, f"Done — {len(hosts)} hosts found.")
            return sorted(hosts.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))

        # ---- Phase 2: Multi-Protocol Name & Device Discovery ----
        host_ips = list(hosts.keys())
        mdns: dict[str, Any] = {}
        ssdp: dict[str, Any] = {}
        ubnt: dict[str, Any] = {}
        wsdd: dict[str, Any] = {}
        mndp: dict[str, Any] = {}
        roomba: dict[str, Any] = {}
        miio: dict[str, Any] = {}
        consoles: dict[str, Any] = {}
        switches: dict[str, Any] = {}
        iot2: dict[str, Any] = {}
        ot_proav: dict[str, Any] = {}
        upnp_forwards: list[dict[str, Any]] = []
        lldp_unpriv: list[dict[str, Any]] = []

        if config.mode == "ot_safe":
            emit_progress(38, f"Phase 2/4: OT-Safe skips multicast/broadcast and application-layer discovery ({len(hosts)} hosts).")
        else:
            emit_progress(
                38,
                f"Phase 2/4: Found {len(hosts)} hosts. Running {'full LAN' if allow_lan_discovery else 'targeted per-host'} discovery...",
            )
            resolvers: list[tuple[str, str | None]] = [("sys", None)]
            seen_srv: set[str] = set()
            if config.gateway_ip and config.gateway_ip not in seen_srv:
                resolvers.append((f"gw_{config.gateway_ip}", config.gateway_ip))
                seen_srv.add(config.gateway_ip)
            for srv in config.dns_servers:
                if srv and srv not in seen_srv:
                    resolvers.append((f"dns_{srv}", srv))
                    seen_srv.add(srv)

            subnet_bcast = ""
            try:
                if "/" in config.target_range:
                    subnet_bcast = str(ipaddress.IPv4Network(config.target_range.strip(), strict=False).broadcast_address)
                elif config.local_ip:
                    subnet_bcast = str(ipaddress.IPv4Network(f"{config.local_ip}/24", strict=False).broadcast_address)
            except Exception:
                pass
            with concurrent.futures.ThreadPoolExecutor(max_workers=13) as ex:
                if allow_lan_discovery:
                    f_mdns = ex.submit(self._discover_mdns, target_set)
                    f_ssdp = ex.submit(self._discover_ssdp, target_set)
                    f_ubnt = ex.submit(self._discover_ubnt, host_ips, subnet_bcast)
                    f_wsdd = ex.submit(discover_wsdd, target_set)
                    f_mndp = ex.submit(discover_mndp, target_set, 2.0, subnet_bcast)
                    f_roomba = ex.submit(discover_roomba, target_set, 1.6, subnet_bcast, host_ips)
                    f_miio = ex.submit(discover_miio, target_set, 1.2, subnet_bcast)
                    f_consoles = ex.submit(discover_gaming_consoles, target_set, 1.4, subnet_bcast, host_ips)
                    f_switches = ex.submit(discover_managed_switches, target_set, 1.2, subnet_bcast)
                    f_iot2 = ex.submit(discover_iot_wave2, target_set, 1.3, subnet_bcast)
                    f_ot = ex.submit(discover_ot_proav, target_set, 1.1, subnet_bcast)
                    f_upnp_fwd = ex.submit(audit_upnp_port_forwards, config.gateway_ip, 1.6)
                    f_lldp_unpriv = ex.submit(discover_lldp_unprivileged)

                with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex2:
                    for ip, info in ex2.map(lambda x: self._resolve_host_names(x, resolvers), host_ips):
                        if self.cancelled:
                            break
                        h = hosts[ip]
                        h.ptr = info["ptr"]
                        h.avahi = info["avahi"]
                        h.netbios = info["netbios"]
                        h.cast = info["cast"]
                        if info.get("snmp"):
                            h.snmp = info["snmp"]

                if allow_lan_discovery:
                    mdns = f_mdns.result()
                    ssdp = f_ssdp.result()
                    ubnt = f_ubnt.result()
                    wsdd = f_wsdd.result()
                    mndp = f_mndp.result()
                    roomba = f_roomba.result()
                    miio = f_miio.result()
                    consoles = f_consoles.result()
                    switches = f_switches.result()
                    iot2 = f_iot2.result()
                    ot_proav = f_ot.result()
                    upnp_forwards = f_upnp_fwd.result()
                    lldp_unpriv = f_lldp_unpriv.result()

        # Attach active UPnP IGD WAN -> LAN port forwards to their target internal hosts!
        for fwd in (upnp_forwards or []):
            cip = str(fwd.get("internal_client") or "")
            if cip in hosts:
                hosts[cip].upnp_forwards.append(fwd)

        # Attach privileged DHCP server & LLDP/CDP findings (plus zero-root Linux LLDP!) if available
        dhcp_list = (priv_data or {}).get("dhcp_servers", [])
        lldp_list = list((priv_data or {}).get("lldp_cdp", [])) + list(lldp_unpriv or [])
        # Attach passive DHCP OS/device fingerprints if captured in privileged mode
        for dfp in (priv_data or {}).get("dhcp_fingerprints", []):
            dip = dfp.get("ip", "")
            dmac = (dfp.get("mac") or "").lower()
            target_h = hosts.get(dip) or next((x for x in hosts.values() if dmac and (x.mac or "").lower() == dmac), None)
            if target_h:
                if dfp.get("fingerprint") and not target_h.dhcp_fingerprint:
                    target_h.dhcp_fingerprint = dfp["fingerprint"]
                if dfp.get("hostname") and not target_h.local_hostname:
                    target_h.local_hostname = dfp["hostname"]
        mac_to_ip = {h.mac.lower(): ip for ip, h in hosts.items() if h.mac}

        for d_srv in dhcp_list:
            sip = d_srv.get("server_ip", "")
            if sip in hosts:
                d_copy = dict(d_srv)
                d_copy["total_dhcp_servers"] = len(dhcp_list)
                hosts[sip].dhcp_server_info = d_copy

        for l_item in lldp_list:
            target_ip = l_item.get("mgmt_ip", "")
            if target_ip not in hosts:
                cmac = (l_item.get("chassis_mac") or l_item.get("src_mac") or "").lower()
                target_ip = mac_to_ip.get(cmac, "")
            if target_ip and target_ip in hosts:
                hosts[target_ip].lldp_info.append(l_item)

        for ip, h in hosts.items():
            if ip in mdns:
                h.mdns = mdns[ip]
            if ip in ssdp:
                h.ssdp = ssdp[ip]
            if ip in ubnt:
                h.ubnt = ubnt[ip]
            if ip in wsdd:
                h.wsdd = wsdd[ip]
            if ip in mndp:
                h.mndp = mndp[ip]
            if ip in switches and not h.smart_device:
                h.smart_device = switches[ip]
                if not h.mac and switches[ip].get("mac"):
                    h.mac = switches[ip]["mac"]
                if not h.vendor and switches[ip].get("vendor"):
                    h.vendor = switches[ip]["vendor"]
            elif ip in consoles and not h.smart_device:
                h.smart_device = consoles[ip]
                if not h.vendor and consoles[ip].get("vendor"):
                    h.vendor = consoles[ip]["vendor"]
            elif ip in iot2 and not h.smart_device:
                h.smart_device = iot2[ip]
                if not h.mac and iot2[ip].get("mac"):
                    h.mac = iot2[ip]["mac"]
                if not h.vendor and iot2[ip].get("vendor"):
                    h.vendor = iot2[ip]["vendor"]
            elif ip in ot_proav and not h.smart_device:
                h.smart_device = ot_proav[ip]
                if not h.mac and ot_proav[ip].get("mac"):
                    h.mac = ot_proav[ip]["mac"]
            elif ip in roomba and not h.smart_device:
                h.smart_device = roomba[ip]
                if not h.mac and roomba[ip].get("mac"):
                    h.mac = roomba[ip]["mac"]
                    h.vendor = h.vendor or lookup_vendor(h.mac, self.oui) or "iRobot Corporation"
            elif ip in miio and not h.smart_device:
                h.smart_device = miio[ip]
            # Also parse embedded irobotmcs JSON from _mqtt._tcp mDNS TXT if UDP 5678 missed it
            if not h.smart_device and h.mdns:
                for svc in h.mdns.get("services", []):
                    raw_mcs = (svc.get("kv") or {}).get("irobotmcs", "")
                    if raw_mcs and raw_mcs.startswith("{"):
                        try:
                            rj = json.loads(raw_mcs)
                            rname = str(rj.get("robotname") or "").strip()
                            rsku = str(rj.get("sku") or "").strip()
                            rsw = str(rj.get("sw") or "").strip()
                            md = describe_irobot_sku(rsku)
                            h.smart_device = {
                                "type": "iRobot Vacuum",
                                "name": rname if (rname and rname.lower() != "irobot") else md,
                                "model": f"{md} · fw {rsw}" if rsw else md,
                            }
                            break
                        except Exception:
                            pass
            self.enrich_host_classification(h, gateway_ip=config.gateway_ip)

        emit_hosts(hosts)

        if config.mode == "quick" or self.cancelled:
            for h in hosts.values():
                evaluate_host_security(h)
            emit_progress(100, f"Quick scan complete — {len(hosts)} active hosts.")
            return sorted(hosts.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))

        # ---- Phase 3: Port Scan, Firewall Mapping & Deep Service Fingerprinting ----
        open_ports: dict[str, list[dict[str, Any]]] = {}
        port_states: dict[str, dict[str, int]] = {}

        if priv_data and priv_data.get("tcp"):
            emit_progress(58, "Phase 3/4: Importing privileged SYN + OS Fingerprint + UDP results...")
            for ip, entry in priv_data.get("tcp", {}).items():
                open_ports[ip] = entry.get("ports", [])
                port_states[ip] = entry.get("port_states", {})
                if ip in hosts:
                    if entry.get("os_guess"):
                        hosts[ip].os_guess = entry["os_guess"]
                        hosts[ip].os_accuracy = int(entry.get("os_accuracy", 0))
            for ip, uentry in priv_data.get("udp", {}).items():
                if ip in hosts:
                    hosts[ip].udp_services = [
                        ServiceInfo(port=p["port"], proto="udp", nmap_svc=p.get("service", ""))
                        for p in uentry.get("ports", [])
                    ]
        else:
            if config.mode == "deep":
                port_spec = config.deep_port_range or "1-65535"
                min_rate = 2000
                emit_progress(58, f"Phase 3/4: Deep port scanning {len(hosts)} hosts ({port_spec})...")
            elif config.mode == "ot_safe":
                port_spec = ",".join(str(p) for p in OT_SAFE_PORTS)
                min_rate = 40
                emit_progress(58, f"Phase 3/4: OT-Safe low-impact scan ({len(OT_SAFE_PORTS)} safe ports, rate-capped) on {len(hosts)} hosts...")
            else:
                port_spec = ",".join(str(p) for p in HOMELAB_PORTS)
                min_rate = 850
                emit_progress(58, f"Phase 3/4: Scanning {len(HOMELAB_PORTS)} ports & firewall states on {len(hosts)} hosts...")
            open_ports, port_states = self._run_nmap_ports(host_ips, port_spec, min_rate=min_rate)

        if self.cancelled:
            return sorted(hosts.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))

        for ip, ps in port_states.items():
            if ip in hosts:
                hosts[ip].port_states = ps

        emit_progress(72, "Phase 3/4: Fingerprinting HTTP, TLS expiry, IPP, SMB/NFS, Cockpit & exposure checks...")
        done_fp = 0

        known_dns_set = set(config.dns_servers or [])
        if config.gateway_ip:
            known_dns_set.add(config.gateway_ip)

        def fp_worker(ip: str) -> str:
            self._fingerprint_host_services(
                hosts[ip],
                open_ports.get(ip, []),
                gateway_ip=config.gateway_ip,
                known_dns_servers=known_dns_set,
                mode=config.mode,
            )
            if config.mode == "deep":
                hosts[ip].deep_scanned = True
            self.enrich_host_classification(hosts[ip], gateway_ip=config.gateway_ip)
            return ip

        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            futs = [ex.submit(fp_worker, ip) for ip in host_ips]
            for fut in concurrent.futures.as_completed(futs):
                if self.cancelled:
                    break
                fut.result()
                done_fp += 1
                if done_fp % 8 == 0 or done_fp == len(host_ips):
                    pct = 72 + int((done_fp / len(host_ips)) * 18)
                    emit_progress(pct, f"Phase 3/4: Fingerprinted {done_fp}/{len(host_ips)} hosts...")
                    emit_hosts(hosts)

        # ---- Phase 4: Nmap NSE Security Audit (in Audit mode) ----
        if config.mode == "audit" and not self.cancelled:
            audit_ips = [ip for ip in host_ips if hosts[ip].services]
            if audit_ips:
                emit_progress(92, f"Phase 4/4: Running NSE security checks on {len(audit_ips)} hosts (SSH, SMB, TLS, HTTP)...")
                ports_map = {ip: hosts[ip].open_ports_list() for ip in audit_ips}
                nse_res = run_nse_scripts(audit_ips, ports_map, include_vulns=False, run_subprocess_fn=self._run_subprocess)
                for ip, scripts in nse_res.items():
                    if ip in hosts:
                        hosts[ip].nse_scripts.update(scripts)
                        hosts[ip].audited = True
                        evaluate_host_security(hosts[ip], extra_findings=hosts[ip].security_findings)

        # Network-wide ARP Spoofing / Gateway MAC Impersonation check
        gw_host = hosts.get(config.gateway_ip) if config.gateway_ip else None
        gw_mac = (gw_host.mac or "").lower() if gw_host else ""
        if gw_mac:
            for ip, h in hosts.items():
                if ip != config.gateway_ip and (h.mac or "").lower() == gw_mac:
                    spoof_f = {
                        "severity": "critical",
                        "category": "MITM / ARP Spoofing",
                        "title": "Gateway MAC impersonation detected (possible ARP spoofing)",
                        "detail": f"{ip} shares MAC {h.mac} with your gateway ({config.gateway_ip}).",
                        "port": None,
                        "explanation": (
                            f"This non-gateway host is advertising the exact same hardware MAC address as your default gateway ({config.gateway_ip}). "
                            "Unless your router intentionally owns multiple LAN IPs, this is a classic sign of ARP spoofing / MITM interception."
                        ),
                        "impact": "An attacker spoofing the gateway MAC can intercept, inspect, or alter traffic for other devices on the LAN.",
                        "recommendation": "Verify whether your gateway intentionally holds multiple LAN IPs. Otherwise inspect switch MAC tables and isolate this host immediately.",
                    }
                    evaluate_host_security(
                        h,
                        extra_findings=list(h.security_findings) + [spoof_f],
                        gateway_ip=config.gateway_ip,
                        known_dns_servers=known_dns_set,
                    )

        # ---- Phase 4b: SNMP Physical Switch Port Mapping & IPv6 ff02::1/ff02::2 Rogue-RA Audit ----
        if not self.cancelled and config.mode != "ot_safe":
            emit_progress(95, "Mapping physical switch ports (SNMP Bridge MIB) & IPv6 neighbors (ff02::1 / ff02::2)...")
            if allow_lan_discovery:
                try:
                    map_hosts_to_switch_ports(list(hosts.values()), community="public", timeout=0.55)
                except Exception:
                    pass
            try:
                v6_info = discover_ipv6_neighbors(config.interface)
                v6_by_mac = v6_info.get("by_mac") or {}
                for h in hosts.values():
                    if h.mac and h.mac.lower() in v6_by_mac:
                        for addr6 in v6_by_mac[h.mac.lower()]:
                            if addr6 not in h.ipv6_addrs:
                                h.ipv6_addrs.append(addr6)
                        if "ipv6" not in h.discovery_tags:
                            h.discovery_tags.append("ipv6")
                rogue_ra_macs = set(detect_rogue_ipv6_routers(v6_info.get("router_macs") or [], gateway_mac=gw_mac))
                if rogue_ra_macs:
                    for h in hosts.values():
                        if h.mac and h.mac.lower() in rogue_ra_macs and h.ip != config.gateway_ip:
                            ra_f = {
                                "severity": "high",
                                "category": "MITM / IPv6 Rogue RA",
                                "title": "Unexpected IPv6 Router Advertisement (possible Rogue RA)",
                                "detail": f"{h.ip} ({h.mac}) is flagged as an IPv6 router in the neighbor table.",
                                "port": None,
                                "explanation": (
                                    "This non-gateway device is advertising IPv6 Router Advertisements (RA) on the local link. "
                                    "Rogue IPv6 RAs can hijack DNS and intercept dual-stack traffic even on IPv4-only networks."
                                ),
                                "impact": "Clients with IPv6 enabled may route traffic or DNS queries through an unauthorized device.",
                                "recommendation": "Verify if this is an intentional IPv6 router or Thread Border Router; otherwise enable RA Guard on managed switches and isolate the host.",
                            }
                            evaluate_host_security(
                                h,
                                extra_findings=list(h.security_findings) + [ra_f],
                                gateway_ip=config.gateway_ip,
                                known_dns_servers=known_dns_set,
                            )
            except Exception:
                pass

        ordered = sorted(hosts.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))
        emit_progress(100, f"Scan complete — {len(ordered)} active hosts identified.")
        return ordered

    # ------------------------------------------------------------------
    # On-Demand Single-Host Deep Scan
    # ------------------------------------------------------------------
    def deep_scan_host(
        self,
        host: HostRecord,
        port_range: str = "1-65535",
        privileged: bool = False,
        on_progress: Callable[[int, str], None] | None = None,
    ) -> HostRecord:
        self._cancel_event.clear()

        def emit(pct: int, msg: str) -> None:
            if on_progress:
                on_progress(pct, msg)

        emit(10, f"Deep scanning {host.ip} (ports {port_range})...")
        open_ports, port_states = self._run_nmap_ports([host.ip], port_range, min_rate=2000)
        if self.cancelled:
            return host

        if host.ip in port_states:
            host.port_states = port_states[host.ip]

        ports = open_ports.get(host.ip, [])
        known = {p["port"]: p for p in ports}
        for s in host.services:
            if s.port not in known:
                known[s.port] = {"port": s.port, "service": s.nmap_svc}
        merged_ports = [known[p] for p in sorted(known.keys())]

        emit(55, f"Fingerprinting {len(merged_ports)} open ports on {host.ip}...")
        self._fingerprint_host_services(host, merged_ports)

        safe_skip = {53, 111, 135, 139, 445, 631, 2049} | RAW_PRINTER_PORTS
        mystery_ports = [
            s.port for s in host.services
            if not s.http and not s.tls and not s.banner and s.port not in safe_skip
        ]
        nmap_bin = find_nmap_bin()
        if mystery_ports and nmap_bin and not self.cancelled:
            emit(80, f"Running nmap service probe on {len(mystery_ports)} mystery port(s)...")
            pstr = ",".join(str(p) for p in mystery_ports[:15])
            fd, xml_path = tempfile.mkstemp(prefix="lanscan_sv_", suffix=".xml")
            os.close(fd)
            try:
                cmd = [
                    nmap_bin, "-sT", "-Pn", "-n", "-sV", "--version-light",
                    "--exclude-ports", "515,9100-9107",
                    "-p", pstr, "-oX", xml_path, host.ip,
                ]
                self._run_subprocess(cmd, timeout=45.0)
                if os.path.exists(xml_path) and os.path.getsize(xml_path) > 0:
                    tree = ET.parse(xml_path)
                    for p in tree.getroot().findall(".//port"):
                        pid = int(p.attrib["portid"])
                        svc_el = p.find("service")
                        if svc_el is not None:
                            prod = svc_el.attrib.get("product", "")
                            ver = svc_el.attrib.get("version", "")
                            name = svc_el.attrib.get("name", "")
                            desc = " ".join(x for x in [prod, ver] if x).strip()
                            for s in host.services:
                                if s.port == pid:
                                    if name:
                                        s.nmap_svc = name
                                    if desc and not s.banner:
                                        s.banner = desc
            except Exception:
                pass
            finally:
                try:
                    os.remove(xml_path)
                except Exception:
                    pass

        host.deep_scanned = True
        self.enrich_host_classification(host)
        emit(100, f"Deep scan of {host.ip} finished ({len(host.services)} open ports).")
        return host

    # ------------------------------------------------------------------
    # On-Demand Single-Host Security & Vulnerability Audit (NSE + Vuln)
    # ------------------------------------------------------------------
    def security_audit_host(
        self,
        host: HostRecord,
        on_progress: Callable[[int, str], None] | None = None,
    ) -> HostRecord:
        self._cancel_event.clear()

        def emit(pct: int, msg: str) -> None:
            if on_progress:
                on_progress(pct, msg)

        emit(15, f"Running Security & NSE Vulnerability Audit on {host.ip}...")
        ports = host.open_ports_list()
        if not ports:
            open_ports, port_states = self._run_nmap_ports([host.ip], ",".join(str(p) for p in HOMELAB_PORTS), min_rate=1000)
            if host.ip in port_states:
                host.port_states = port_states[host.ip]
            self._fingerprint_host_services(host, open_ports.get(host.ip, []))
            ports = host.open_ports_list()

        emit(45, f"Running NSE scripts (SSH, SMB, TLS ciphers, HTTP headers, vuln) on {host.ip}...")
        nse_res = run_nse_scripts(
            [host.ip],
            {host.ip: ports},
            include_vulns=True,
            run_subprocess_fn=self._run_subprocess,
        )
        if host.ip in nse_res:
            host.nse_scripts.update(nse_res[host.ip])

        host.audited = True
        host.firewall_status = classify_firewall_posture(host)
        self.enrich_host_classification(host)
        extra = check_unauth_services(host.ip, set(ports))
        evaluate_host_security(host, extra_findings=extra)
        emit(100, f"Security audit of {host.ip} complete — Risk: {host.risk_level.upper()} ({len(host.security_findings)} finding(s)).")
        return host
