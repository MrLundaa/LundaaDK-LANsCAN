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

from .models import HostRecord, ScanConfig, ServiceInfo
from .network_env import parse_target_ips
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
from .probes_extra import (
    discover_mndp,
    discover_wsdd,
    probe_airplay,
    probe_denon_avr,
    probe_dns_version,
    probe_elasticsearch,
    probe_etcd,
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
    probe_sip,
    probe_sonos,
    probe_teamspeak,
    probe_valve_a2s,
)
from .security import classify_firewall_posture, evaluate_host_security, run_nse_scripts

# Raw printer spooler ports (LPD + JetDirect/AppSocket) — NEVER send HTTP/TLS/banner
# probes to these ports or network printers will print pages of raw protocol garbage!
RAW_PRINTER_PORTS = {515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107}

# Comprehensive curated homelab + enterprise + smart-home + game ports (~182 ports)
# Note: 515 and 9100-9107 are intentionally omitted to keep network printers safe.
HOMELAB_PORTS = sorted(set([
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445, 465,
    502, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1255, 1400, 1433, 1521, 1880, 1883, 1900,
    2022, 2049, 2222, 2283, 2342, 2375, 2376, 2379, 3000, 3001, 3002, 3128, 3260, 3306, 3389,
    3478, 3493, 3689, 4000, 4190, 4222, 4443, 4533, 5000, 5001, 5055, 5060, 51820, 51821, 5353, 5357,
    5432, 5540, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6053, 6080, 6379, 6443, 6466, 6467, 6680, 6767,
    6789, 7000, 7080, 7100, 7125, 7443, 7447, 7474, 7575, 7687, 7777, 7878, 8000, 8001, 8002,
    8006, 8007, 8008, 8009, 8010, 8060, 8080, 8081, 8082, 8083, 8086, 8088, 8090, 8095, 8096,
    8112, 8123, 8181, 8188, 8200, 8291, 8384, 8443, 8529, 8554, 8686, 8728, 8840, 8880, 8883,
    8888, 8920, 8989, 9000, 9001, 9002, 9042, 9080, 9090, 9091, 9092, 9117, 9200, 9443, 9696,
    9999, 10000, 10001, 10011, 10022, 10080, 10250, 11211, 11434, 15672, 16000, 16509, 19999,
    21115, 21116, 25565, 26000, 27015, 27016, 27017, 27018, 27019, 27020, 28016, 28082, 30033,
    32400, 32469, 37777, 49152, 50000, 60128, 62078, 64738,
]))

TLS_LIKELY_PORTS = {443, 636, 4443, 5001, 5986, 6443, 7443, 8006, 8007, 8443, 8883, 8920, 9090, 9443, 10250}
TLS_BANNER_PORTS = {465, 993, 995}
BANNER_PORTS = {21, 22, 25, 110, 143, 587, 2022, 2222, 3306, 4190, 5900, 6379}
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995, 4190}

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

    def _discover_ubnt(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        if self.cancelled:
            return results
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(1.8)
        packets = [b"\x01\x00\x00\x00", b"\x02\x06\x00\x00"]
        try:
            for pkt in packets:
                try:
                    sock.sendto(pkt, ("255.255.255.255", 10001))
                except Exception:
                    pass
                for ip in ips:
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
                        if t == 0x03:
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
                    break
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

        # Google Cast / Chromecast on :8008
        if not self.cancelled:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.35)
            try:
                if s.connect_ex((ip, 8008)) == 0:
                    s.close()
                    with urllib.request.urlopen(f"http://{ip}:8008/setup/eureka_info", timeout=1.8) as r:
                        data = json.loads(r.read().decode("utf-8", errors="ignore"))
                        info["cast"] = {
                            "name": data.get("name"),
                            "model": data.get("detail", {}).get("model_name") or data.get("model_name"),
                            "manufacturer": data.get("detail", {}).get("manufacturer"),
                        }
                else:
                    s.close()
            except Exception:
                try:
                    s.close()
                except Exception:
                    pass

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
            return self._python_port_scan(ips, HOMELAB_PORTS)

        fd, xml_path = tempfile.mkstemp(prefix="lanscan_", suffix=".xml")
        os.close(fd)
        try:
            # Note: omitting --open lets us collect extraports (closed vs filtered) for Firewall Posture!
            cmd = [
                nmap_bin, "-sT", "-Pn", "-n", "-T4",
                "--min-rate", str(min_rate), "--max-retries", "1",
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

    def _python_port_scan(self, ips: list[str], ports: list[int]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, int]]]:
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

        pairs = [(ip, p) for ip in ips for p in ports]
        with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
            for ip, port, st in ex.map(check_one, pairs):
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
            status = e.code
            headers = {k.lower(): v for k, v in e.headers.items()}
            try:
                body = e.read(16384).decode("utf-8", errors="ignore")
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

    def _fingerprint_host_services(self, host: HostRecord, ports: list[dict[str, Any]], gateway_ip: str = "") -> None:
        services: list[ServiceInfo] = []
        has_cockpit_port = False
        klipper_port: int | None = None
        open_set = {p["port"] for p in ports}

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

        # Live Game & Voice Server queries (Valve A2S_INFO, Minecraft, TeamSpeak)
        if not self.cancelled:
            a2s_ports = [p for p in (27015, 27016, 27017, 27018, 27019, 27020, 28015, 28016) if p in open_set]
            if a2s_ports and host.category not in ("router_gw", "switch_ap"):
                gs = probe_valve_a2s(host.ip, a2s_ports)
                if gs:
                    host.game_server = gs
            if not host.game_server and 25565 in open_set:
                host.game_server = probe_minecraft(host.ip, 25565)
            if not host.game_server and 10011 in open_set and host.category not in ("smarthome", "audio_av", "tv_streaming"):
                host.game_server = probe_teamspeak(host.ip, 10011)

        # Unauthenticated high-risk service checks (Redis, Docker, VNC, MQTT, FTP)
        extra_findings = check_unauth_services(host.ip, open_set) if not self.cancelled else []
        host.firewall_status = classify_firewall_posture(host)
        self.enrich_host_classification(host, gateway_ip=gateway_ip)
        evaluate_host_security(host, extra_findings=extra_findings)

    # ------------------------------------------------------------------
    # Smart Synthesis: Best Name, Discovery Tags, OS Hint & Category
    # ------------------------------------------------------------------
    @staticmethod
    def enrich_host_classification(host: HostRecord, gateway_ip: str = "") -> None:
        tags: list[str] = []

        # 1) DNS / PTR + mismatch check
        ptr_all: list[str] = []
        non_sys_ptrs: dict[str, list[str]] = {}
        for k, vals in host.ptr.items():
            for v in vals:
                if v not in ptr_all:
                    ptr_all.append(v)
            if k != "sys":
                non_sys_ptrs[k] = vals

        if ptr_all:
            tags.append("dns")

        host.dns_mismatch = False
        if len(non_sys_ptrs) >= 2:
            vals_list = [sorted(v) for v in non_sys_ptrs.values()]
            if any(v != vals_list[0] for v in vals_list[1:]):
                host.dns_mismatch = True
                tags.append("dns_mismatch")

        # 2) mDNS / Avahi + Cast info from mDNS TXT
        mdns_cast_name = ""
        mdns_cast_model = ""
        mdns_hosts: list[str] = list(host.mdns.get("hostnames", [])) if host.mdns else []
        if host.avahi and host.avahi not in mdns_hosts:
            mdns_hosts.insert(0, host.avahi)
        if mdns_hosts or (host.mdns and host.mdns.get("services")):
            tags.append("mdns")
        if host.mdns:
            for svc in host.mdns.get("services", []):
                kv = svc.get("kv", {})
                stype = svc.get("type", "")
                if stype in ("_googlecast._tcp", "_gmultichannel._tcp"):
                    if not mdns_cast_name:
                        mdns_cast_name = kv.get("fn") or kv.get("n") or ""
                    if not mdns_cast_model:
                        mdns_cast_model = kv.get("md") or kv.get("m") or ""

        # 3) Google Cast
        cast_name = ""
        cast_model = ""
        if host.cast and (host.cast.get("name") or host.cast.get("model")):
            cast_name = host.cast.get("name") or mdns_cast_name
            cast_model = host.cast.get("model") or mdns_cast_model
            tags.append("cast")
        elif mdns_cast_name or mdns_cast_model:
            cast_name = mdns_cast_name
            cast_model = mdns_cast_model
            tags.append("cast")

        # 4) Ubiquiti
        ubnt_name = ""
        ubnt_model = ""
        if host.ubnt:
            ubnt_name = host.ubnt.get("hostname", "")
            ubnt_model = host.ubnt.get("model_full") or host.ubnt.get("model_short") or ""
            tags.append("ubnt")

        # 5) SSDP / WSDD / MNDP / NetBIOS / SNMP / IPP / SMB-NFS-rsync / Cockpit / LLDP
        ssdp_friendly = host.ssdp.get("friendly", []) if host.ssdp else []
        if ssdp_friendly or (host.ssdp and host.ssdp.get("servers")):
            tags.append("ssdp")
        if host.wsdd:
            tags.append("wsdd")
        if host.mndp:
            tags.append("mndp")
        if host.netbios:
            tags.append("netbios")
        if host.snmp:
            tags.append("snmp")
        if host.ipp:
            tags.append("ipp")
        if host.smb or host.nfs_exports or host.rsync_modules:
            tags.append("smb_nfs")
        if host.db_info:
            tags.append("db")
        if host.game_server:
            tags.append("game")
        if host.lldp_info:
            tags.append("lldp")

        cockpit_name = ""
        if host.cockpit:
            cockpit_name = host.cockpit.get("hostname") or host.cockpit.get("cert_cn") or ""
            if cockpit_name:
                tags.append("cockpit")

        # 6) HTTP / TLS / Mail / UDP / IPv6 / OS FP
        http_titles: list[str] = []
        http_hints: list[str] = []
        tls_cns: list[str] = []
        mail_hostname = ""
        mail_software = ""
        has_http = False
        has_tls = False
        has_mail = False
        for s in host.services:
            if s.port in MAIL_PORTS:
                has_mail = True
                if s.banner:
                    b = s.banner
                    # Parse SMTP 220 <hostname> <software...>
                    if s.port in (25, 465, 587) and not mail_hostname:
                        m_smtp = re.match(r"^220[\-\s]+([a-zA-Z0-9][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b", b)
                        if m_smtp:
                            cand = m_smtp.group(1).strip(".")
                            if cand.lower() not in ("localhost", "localhost.localdomain"):
                                mail_hostname = cand
                    # Detect mail server software from SMTP/IMAP/POP3/Sieve banners
                    if not mail_software:
                        for pat, label in (
                            (r"stalwart", "Stalwart Mail"),
                            (r"postfix", "Postfix Mail"),
                            (r"dovecot", "Dovecot Mail"),
                            (r"exim", "Exim Mail"),
                            (r"opensmtpd", "OpenSMTPD"),
                            (r"microsoft esmtp|exchange", "Exchange Mail"),
                            (r"sendmail", "Sendmail"),
                            (r"cyrus", "Cyrus Mail"),
                            (r"courier", "Courier Mail"),
                            (r"haraka", "Haraka Mail"),
                            (r"hmailserver", "hMailServer"),
                            (r"mailcow", "Mailcow"),
                        ):
                            if re.search(pat, b, re.IGNORECASE):
                                mail_software = label
                                break
            if s.http:
                has_http = True
                t = s.http.get("title", "")
                if (
                    t
                    and t.lower() not in ("login", "loading...", "301 moved permanently", "302 found", "400 bad request")
                    and not t.lower().startswith("redirecting")
                ):
                    if t not in http_titles:
                        http_titles.append(t)
                for h in s.http.get("hints", []):
                    if h not in http_hints:
                        http_hints.append(h)
            if s.tls:
                has_tls = True
                cn = s.tls.get("cn", "")
                if cn and cn.lower() not in ("localhost", "127.0.0.1") and not cn.startswith("*"):
                    if cn not in tls_cns:
                        tls_cns.append(cn)
                for san in s.tls.get("sans", []):
                    if san.lower() not in ("localhost",) and not san.startswith("*") and san not in tls_cns:
                        tls_cns.append(san)

        if has_tls:
            tags.append("tls")
        if has_http:
            tags.append("http")
        if has_mail:
            tags.append("mail")
        if host.udp_services:
            tags.append("udp")
        if host.ipv6_addrs:
            tags.append("ipv6")
        if host.os_guess and host.os_accuracy > 0:
            tags.append("os_fp")
        if not host.alive_probe and host.mac:
            tags.append("arp_only")

        host.discovery_tags = tags

        # Passive OS hint from SSH banner / TTL if nmap -O wasn't run
        if not host.os_guess:
            for s in host.services:
                if s.port == 22 and s.banner:
                    bl = s.banner.lower()
                    if "ubuntu" in bl:
                        host.os_guess = "Ubuntu Linux (SSH)"
                    elif "debian" in bl:
                        host.os_guess = "Debian Linux (SSH)"
                    elif "dropbear" in bl:
                        host.os_guess = "Embedded Linux (Dropbear)"
                    break
            if not host.os_guess and host.ttl is not None:
                if host.ttl <= 64:
                    host.os_guess = "Linux / Unix / Mobile (TTL≤64)"
                elif host.ttl <= 128:
                    host.os_guess = "Windows (TTL≤128)"
                else:
                    host.os_guess = "Network Device / Appliance (TTL≤255)"

        # --- Synthesize Best Human-Readable Name ---
        candidates: list[str] = []
        if host.local_hostname:
            candidates.append(host.local_hostname)
        if ubnt_name:
            candidates.append(ubnt_name)
        if host.mndp and host.mndp.get("identity"):
            candidates.append(host.mndp["identity"])
        if host.lldp_info and host.lldp_info[0].get("system_name"):
            candidates.append(host.lldp_info[0]["system_name"])
        if host.snmp and host.snmp.get("sysName"):
            candidates.append(host.snmp["sysName"])
        if host.smart_device and host.smart_device.get("name"):
            candidates.append(host.smart_device["name"])
        if host.wsdd and (host.wsdd.get("name") or host.wsdd.get("model")):
            candidates.append(host.wsdd.get("name") or host.wsdd.get("model"))
        if cast_name:
            candidates.append(cast_name)
        if cockpit_name and cockpit_name.lower() not in ("localhost",):
            candidates.append(cockpit_name)
        if host.klipper and host.klipper.get("hostname"):
            candidates.append(f"{host.klipper['hostname']} (Klipper 3D Printer)")
        if host.ipp and (host.ipp.get("make_model") or host.ipp.get("info")):
            candidates.append(host.ipp.get("make_model") or host.ipp.get("info"))
        if mail_hostname:
            candidates.append(mail_hostname)
        if ptr_all:
            candidates.append(ptr_all[0])
        if host.netbios:
            candidates.append(host.netbios[0])
        for mh in mdns_hosts:
            short = mh.removesuffix(".local")
            if not re.fullmatch(r"[0-9a-fA-F\-]{12,}", short) and not re.fullmatch(r"[0-9A-Fa-f]{12}", short):
                candidates.append(mh)
                break
        if ssdp_friendly:
            candidates.append(ssdp_friendly[0].split(" / ")[0])

        is_multi_app_dashboard = len(http_hints) >= 3
        if tls_cns:
            candidates.append(tls_cns[0])
        if is_multi_app_dashboard and http_titles:
            candidates.append(http_titles[0])
        elif http_hints and not is_multi_app_dashboard:
            candidates.append(http_hints[0])
        if http_titles:
            candidates.append(http_titles[0])
        if http_hints and not is_multi_app_dashboard:
            candidates.append(http_hints[0])
        if host.vendor:
            vl = host.vendor.lower()
            if "ubiquiti" in vl:
                candidates.append("UniFi Device")
            elif "proxmox" in vl:
                candidates.append("Proxmox VM / LXC")
            elif "qnap" in vl:
                candidates.append("QNAP NAS")
            elif "synology" in vl:
                candidates.append("Synology NAS")
            elif "nest labs" in vl:
                candidates.append("Nest Device")
            elif "nintendo" in vl:
                candidates.append("Nintendo Device")
            elif "philips" in vl or "signify" in vl:
                candidates.append("Philips Hue Bridge")

        host.best_name = candidates[0] if candidates else ""

        # Detect printer advertisements via mDNS / IPP
        mdns_types_l = " ".join(s.get("type", "") for s in (host.mdns.get("services", []) if host.mdns else [])).lower()
        is_mdns_printer = bool(host.ipp) or any(
            k in mdns_types_l for k in ("printer", "_ipp.", "_ipps.", "_pdl-datastream", "_print-caps")
        )

        # --- Granular 17-Category Smart Classification ---
        vendor_l = host.vendor.lower()
        effective_hints = [] if is_multi_app_dashboard else http_hints
        ssdp_l = " ".join((host.ssdp.get("friendly", []) if host.ssdp else []) + (host.ssdp.get("servers", []) if host.ssdp else [])).lower()
        mdns_svcs = host.mdns.get("services", []) if host.mdns else []
        mdns_txt_l = " ".join(
            f"{s.get('name', '')} {s.get('type', '')} {s.get('txt', '')}"
            for s in mdns_svcs
        ).lower()
        smart_type_l = (host.smart_device.get("type", "") if host.smart_device else "").lower()
        name_l = " ".join(candidates + ptr_all + effective_hints + http_titles + tls_cns + [ssdp_l, mdns_txt_l, smart_type_l]).lower()
        open_ports = {s.port for s in host.services}
        ubnt_model_l = (ubnt_model or "").lower()
        is_gateway = bool(gateway_ip and host.ip == gateway_ip)

        def has_word(text: str, *words: str) -> bool:
            return any(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text) for w in words)

        # Parse KDE Connect mDNS TXT ("type=desktop|laptop|phone|tablet|tv", "name=...")
        kde_type = ""
        kde_name = ""
        for svc in mdns_svcs:
            if "_kdeconnect" in str(svc.get("type", "")).lower():
                kv = svc.get("kv") or {}
                kde_type = str(kv.get("type", "")).strip().lower()
                kde_name = str(kv.get("name", "")).strip()
                break

        # Detect dedicated DNS servers (AdGuard Home, Pi-hole, Technitium, Unbound, Bind, CoreDNS)
        has_adguard_login = (
            53 in open_ports
            and any(
                s.http and str(s.http.get("location", "")).lower().endswith("/login.html")
                for s in host.services
            )
        )
        is_adguard = (
            "adguard" in name_l
            or has_adguard_login
            or (53 in open_ports and bool(re.search(r"(?<![a-z0-9])agh\d*(?![a-z0-9])", name_l)))
        )
        is_dedicated_dns = (
            not is_gateway
            and (
                is_adguard
                or any(k in name_l for k in ("pi-hole", "pihole", "technitium", "unbound", "coredns"))
                or (53 in open_ports and 8006 not in open_ports and not host.mndp and not host.ubnt)
            )
        )

        # Smart HVAC / LG ThinQ appliance check (LG Innotek Wi-Fi modules are AC/Heat Pumps/Appliances, not TVs)
        is_lg_appliance = (
            bool(re.search(r"lge_ac|lg_ac|lg_smart_ac|thinq|varmepumpe|heatpump|aircon|\bhvac\b|daikin|sensibo|tado", name_l))
            or ("lg innotek" in vendor_l and not any(k in name_l for k in ("webos", "smart tv", "smarttv", "oled", "qned")))
        )
        # Smart displays (Google Nest Hub, Lenovo Smart Clock) belong in Smart Home, not TVs
        is_smart_display = any(k in name_l for k in ("nest hub", "smart clock", "smart display"))

        if (
            (host.wsdd and host.wsdd.get("onvif"))
            or (host.rtsp_sip and host.rtsp_sip.get("rtsp"))
            or any(k in vendor_l for k in ("hikvision", "dahua", "reolink", "axis ", "amcrest", "ubiquiti protect", "wyze", "eufy", "ring ", "arlo", "foscam", "vivotek"))
            or any(k in name_l for k in ("onvif", "frigate", "unifi protect", "ipcam", "ip camera", "doorbell", "hikvision", "dahua", "reolink"))
            or has_word(name_l, "camera", "nvr", "uvc")
            or 554 in open_ports
            or 8554 in open_ports
            or 37777 in open_ports
        ):
            detected_cat = "camera_sec"
        elif (
            host.klipper
            or 7125 in open_ports
            or any(k in vendor_l for k in ("bambu", "prusa", "creality", "flashforge", "ultimaker", "anycubic", "elegoo", "voron"))
            or any(k in name_l for k in ("klipper", "fluidd", "mainsail", "octoprint", "moonraker", "bambu", "prusa", "creality", "flashforge", "3d printer"))
            or "_octoprint" in mdns_types_l
            or "_moonraker" in mdns_types_l
        ):
            detected_cat = "printer_3d"
        elif (
            is_mdns_printer
            or 631 in open_ports
            or any(k in vendor_l for k in ("brother", "epson", "seiko epson", "canon", "xerox", "kyocera", "lexmark", "ricoh", "konica", "pantum"))
            or any(k in name_l for k in ("laserjet", "officejet", "deskjet", "printer", "cups print", "airprint"))
        ):
            detected_cat = "printer"
        elif (
            (host.rtsp_sip and host.rtsp_sip.get("sip"))
            or 5060 in open_ports
            or any(k in vendor_l for k in ("yealink", "polycom", "grandstream", "snom", "fanvil", "gigaset", "obihai"))
            or any(k in name_l for k in ("freepbx", "asterisk", "3cx", "yealink", "polycom", "grandstream", "sip phone", "voip", "intercom"))
        ):
            detected_cat = "voip_comm"
        elif (
            (host.smart_device and host.smart_device.get("type") == "NUT UPS")
            or 3493 in open_ports
            or 502 in open_ports
            or any(k in vendor_l for k in ("american power conversion", "apc ", "cyberpower", "eaton", "fronius", "sma solar", "solaredge", "enphase", "victron", "wallbox", "easee"))
            or any(k in name_l for k in ("nut ups", "modbus", "inverter", "solar", "ev charger", "wallbox", "powerwall", "enphase", "victron"))
        ):
            detected_cat = "power_iot"
        elif kde_type in ("desktop", "laptop"):
            detected_cat = "workstation"
        elif kde_type in ("phone", "tablet"):
            detected_cat = "mobile"
        elif (
            is_gateway
            or host.dhcp_server_info is not None
            or host.mndp
            or any(k in name_l for k in ("pfsense", "opnsense", "openwrt", "fritz!box", "fritzbox", "dream machine", "edgerouter", "mikrotik"))
            or has_word(name_l, "router", "gateway", "udm", "ucg", "usg", "uxg", "udr")
            or any(k in ubnt_model_l for k in ("udm", "ucg", "usg", "uxg", "udr", "er-"))
            or 8291 in open_ports
        ):
            detected_cat = "router_gw"
        elif is_dedicated_dns:
            detected_cat = "dns_server"
        elif (
            host.ubnt
            or host.lldp_info
            or any(k in vendor_l for k in ("ubiquiti", "mikrotik", "cisco", "aruba", "juniper", "ruckus", "zyxel", "tp-link", "netgear", "d-link", "linksys", "cambium", "meraki"))
            or has_word(name_l, "switch", "unifi", "access point", "omada", "deco", "eero", "orbi")
            or bool(re.search(r"(?<![a-z0-9])(u6-|u7-|uap-|usw-)", name_l))
        ):
            detected_cat = "switch_ap"
        elif (
            any(k in vendor_l for k in ("qnap", "synology", "asustor", "terramaster", "buffalo", "western digital", "drobo"))
            or any(k in name_l for k in ("qnap", "synology", "diskstation", "truenas", "freenas", "unraid", "proxmox backup", "openmediavault"))
            or has_word(name_l, "nas")
            or (3260 in open_ports and 26000 not in open_ports)
        ):
            detected_cat = "storage"
        elif (
            any(k in smart_type_l for k in ("denon", "marantz", "sonos"))
            or 1400 in open_ports
            or 1255 in open_ports
            or 60128 in open_ports
            or "_sonos" in mdns_types_l
            or "_heos" in mdns_types_l
            or "_spotify-connect" in mdns_types_l
            or any(k in vendor_l for k in ("denon", "marantz", "d&m holdings", "sound united", "sonos", "bose", "yamaha", "onkyo", "pioneer", "integra", "harman", "bang & olufsen", "bluesound", "lenbrook", "wiim", "kef", "bowers"))
            or any(k in name_l for k in ("denon", "marantz", "heos", "avr-", "avc-", "sonos", "homepod", "bose", "yamaha", "onkyo", "pioneer", "soundbar", "receiver", "nest mini", "nest audio", "google home", "echo dot", "wiim", "bluesound"))
        ):
            detected_cat = "audio_av"
        elif (
            any(k in vendor_l for k in ("nintendo", "sony interactive", "valve"))
            or any(k in name_l for k in ("playstation", "xbox", "nintendo", "steamdeck", "steam deck", "meta quest", "oculus"))
            or has_word(name_l, "ps4", "ps5")
        ):
            detected_cat = "gaming"
        elif (
            is_lg_appliance
            or is_smart_display
            or (host.smart_device and "hue" in smart_type_l)
            or 6053 in open_ports
            or 8123 in open_ports
            or any(k in mdns_types_l for k in ("_hap.", "_matter.", "_esphomelib.", "_home-assistant.", "_hue.", "_ihsp."))
            or any(k in vendor_l for k in ("philips", "signify", "ikea", "espressif", "tuya", "shelly", "allterco", "irobot", "roborock", "aqara", "lumi", "lutron", "ecobee", "nest", "netatmo", "switchbot", "sonoff", "itead", "meross", "kasa", "nanoleaf", "govee", "lifx", "wemo"))
            or any(k in name_l for k in ("home assistant", "dirigera", "zigbee2mqtt", "esphome", "shelly", "tasmota", "roomba", "roborock", "thermostat", "smartthings", "homebridge", "wled", "tuya"))
            or has_word(name_l, "hue", "matter")
        ):
            detected_cat = "smarthome"
        elif (
            cast_name
            or any(k in smart_type_l for k in ("samsung tv", "roku", "airplay"))
            or 8001 in open_ports
            or 8060 in open_ports
            or 6466 in open_ports
            or 6467 in open_ports
            or "_androidtvremote2" in mdns_types_l
            or kde_type == "tv"
            or any(k in name_l for k in ("chromecast", "apple tv", "appletv", "roku", "fire tv", "firetv", "nvidia shield", "shield tv", "samsung tv", "lg webos", "webos", "bravia", "android tv", "google tv", "kodi", "smart tv", "smarttv"))
            or ("samsung" in vendor_l and (8001 in open_ports or 8002 in open_ports or has_word(name_l, "tv")))
            or any(k in vendor_l for k in ("roku", "lg electronics", "tcl ", "hisense", "vizio", "sony visual"))
        ):
            detected_cat = "tv_streaming"
        elif (
            62078 in open_ports
            or "_apple-mobdev2" in mdns_types_l
            or any(k in name_l for k in ("iphone", "ipad", "pixel-", "pixel ", "galaxy-", "galaxy ", "oneplus", "xiaomi", "redmi", "android-"))
            or has_word(name_l, "phone", "tablet")
            or any(k in vendor_l for k in ("oneplus", "xiaomi", "oppo", "vivo ", "huawei", "motorola", "nothing technology", "fairphone"))
        ):
            detected_cat = "mobile"
        elif (
            any(k in vendor_l for k in ("proxmox", "vmware", "qemu", "xen", "supermicro", "raspberry pi", "dell emc", "hewlett packard enterprise"))
            or host.cockpit is not None
            or host.game_server is not None
            or bool(host.db_info)
            or 8006 in open_ports
            or 8007 in open_ports
            or bool(effective_hints)
            or is_multi_app_dashboard
            or (22 in open_ports and len(open_ports) >= 2)
            or any(
                p in open_ports
                for p in (25, 3306, 5432, 6379, 8000, 8080, 8090, 8840, 9000, 9090, 9091, 11434, 26000, 27015, 27016, 27017, 27019, 28016)
            )
        ):
            detected_cat = "server"
        elif (
            host.local_hostname
            or any(k in vendor_l for k in ("apple", "intel", "realtek", "giga-byte", "gigabyte", "micro-star", "asustek", "asus", "dell", "lenovo", "hp ", "hewlett-packard", "microsoft", "acer", "framework", "razer", "system76", "randomized mac"))
            or 3389 in open_ports
            or 548 in open_ports
            or 5357 in open_ports
            or any(k in name_l for k in ("macbook", "imac", "desktop-", "laptop-", "workstation"))
            or has_word(name_l, "pc", "laptop", "desktop")
        ):
            detected_cat = "workstation"
        else:
            detected_cat = "unknown"

        host.auto_category = detected_cat
        if not host.category_override:
            host.category = detected_cat

        # --- Concise Services / Notes summary ---
        parts: list[str] = []
        if is_adguard and not any("adguard" in h.lower() for h in effective_hints):
            parts.append("AdGuard Home (DNS)")
        if is_lg_appliance and re.search(r"lge_ac|lg_ac", name_l):
            parts.append("LG ThinQ Air Conditioner / Heat Pump")
        if kde_type:
            kde_lbl = f"KDE Connect ({kde_type.title()}" + (f": {kde_name}" if kde_name and kde_name.lower() not in host.best_name.lower() else "") + ")"
            parts.append(kde_lbl)
        if ubnt_model:
            parts.append(f"UniFi {ubnt_model}")
        if host.mndp:
            m_desc = " ".join(x for x in [host.mndp.get("board"), host.mndp.get("version")] if x)
            if m_desc:
                parts.append(f"MikroTik {m_desc}")
        if host.smart_device:
            sd = host.smart_device
            sd_txt = f"{sd.get('type', '')} {sd.get('model', '')}".strip()
            if sd_txt:
                parts.append(sd_txt)
        if host.wsdd and host.wsdd.get("onvif"):
            parts.append(f"ONVIF {host.wsdd.get('model') or 'Camera'}")
        if host.game_server:
            gs = host.game_server
            gs_str = gs.get("game") or gs.get("type", "Game Server")
            if gs.get("map"):
                gs_str += f" ({gs['map']}" + (f", {gs['players']})" if gs.get("players") else ")")
            elif gs.get("players"):
                gs_str += f" ({gs['players']})"
            parts.append(gs_str)
        if host.db_info:
            db_str = ", ".join(f"{d['engine']} {d.get('version','')}".strip() for d in host.db_info[:2])
            parts.append(db_str)
        if host.rtsp_sip:
            if host.rtsp_sip.get("rtsp"):
                parts.append(f"RTSP: {host.rtsp_sip['rtsp']}")
            if host.rtsp_sip.get("sip"):
                parts.append(f"SIP: {host.rtsp_sip['sip']}")
        if 6443 in open_ports:
            parts.append("Kubernetes API")
        if 88 in open_ports and (389 in open_ports or 636 in open_ports):
            parts.append("Active Directory / LDAP")
        elif 389 in open_ports or 636 in open_ports:
            parts.append("LDAP Directory")
        if host.dns_version:
            parts.append(f"DNS: {host.dns_version}")
        if host.ipp and host.ipp.get("make_model"):
            parts.append(host.ipp["make_model"])
        if cast_model:
            parts.append(cast_model)
        if host.klipper:
            parts.append(f"{host.klipper.get('app', 'Klipper')} ({host.klipper.get('state', 'ready')})")
        if mail_software:
            mail_protos: list[str] = []
            if 25 in open_ports or 465 in open_ports or 587 in open_ports:
                mail_protos.append("SMTP")
            if 143 in open_ports or 993 in open_ports:
                mail_protos.append("IMAP")
            if 110 in open_ports or 995 in open_ports:
                mail_protos.append("POP3")
            if 4190 in open_ports:
                mail_protos.append("Sieve")
            parts.append(f"{mail_software} ({'/'.join(mail_protos)})" if mail_protos else mail_software)
        elif has_mail:
            parts.append("Mail Server (SMTP/IMAP)")
        if is_multi_app_dashboard and http_titles:
            parts.append(http_titles[0][:45])
        elif http_hints:
            parts.append(", ".join(http_hints[:3]))
        elif http_titles:
            parts.append(http_titles[0][:45])
        if host.cockpit and "Cockpit" not in " ".join(parts):
            parts.append("Cockpit")
        if host.snmp and host.snmp.get("sysDescr") and not parts:
            parts.append(host.snmp["sysDescr"][:45])
        if host.category != "network" and not host.game_server:
            if 27015 in open_ports or 27016 in open_ports or 27017 in open_ports or 27019 in open_ports:
                parts.append("Valve/Source Game Server")
            if 28016 in open_ports or 28082 in open_ports:
                parts.append("Rust Server")
            if 7777 in open_ports:
                parts.append("Game Server (:7777)")
            if host.category == "server" and (10011 in open_ports or 30033 in open_ports):
                parts.append("TeamSpeak")
        if 64738 in open_ports:
            parts.append("Mumble")
        if 6053 in open_ports:
            parts.append("ESPHome")
        if 502 in open_ports:
            parts.append("Modbus TCP")
        for s in host.services:
            if s.port == 22 and s.banner:
                bl = s.banner.lower()
                if "dropbear" in bl:
                    parts.append("Dropbear SSH")
                elif "debian" in bl:
                    parts.append("Debian")
                elif "ubuntu" in bl:
                    parts.append("Ubuntu")
                break
        if ssdp_friendly and not parts:
            parts.append(ssdp_friendly[0][:50])
        if not host.alive_probe and host.mac:
            parts.append("ICMP blocked (ARP only)")

        dedup: list[str] = []
        for p in parts:
            if p and p not in dedup:
                dedup.append(p)
        host.summary = " • ".join(dedup[:4])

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
        target_set = set(ips)
        use_priv = bool(config.privileged or config.mode == "aggressive")
        priv_data: dict[str, Any] | None = None

        # ---- Optional Single-Auth Privileged Bundle (ARP + SYN + OS + UDP) ----
        if use_priv and not self.cancelled:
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

        # ---- Phase 1: Ping (RTT/TTL) + TCP + ARP + IPv6 ----
        emit_progress(12, f"Phase 1/4: Sweeping {len(ips)} IPs (ICMP RTT/TTL + TCP + ARP + IPv6)...")
        probe_res: dict[str, tuple[bool, str, float | None, int | None]] = {}
        completed = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=config.max_workers) as ex:
            futs = {ex.submit(self._probe_ip, ip, config.local_ip, config.ping_timeout_sec): ip for ip in ips}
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

        time.sleep(0.7)
        arp = self._get_arp_table(target_set, config.interface)
        ipv6_by_mac = get_ipv6_neighbors(config.interface)
        priv_arp = (priv_data or {}).get("arp", {})

        stale_ips = [ip for ip, a in arp.items() if a.get("mac") and not probe_res.get(ip, (False, "", None, None))[0]]
        if stale_ips and not self.cancelled:
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                for ip, alive, how, rtt, ttl in ex.map(lambda x: self._probe_ip(x, config.local_ip, 1), stale_ips):
                    if alive:
                        probe_res[ip] = (alive, how, rtt, ttl)
            time.sleep(0.4)
            arp = self._get_arp_table(target_set, config.interface)

        hosts: dict[str, HostRecord] = {}
        for ip in ips:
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
                self.enrich_host_classification(rec)
                hosts[ip] = rec

        emit_hosts(hosts)
        if not hosts or self.cancelled:
            emit_progress(100, f"Done — {len(hosts)} hosts found.")
            return sorted(hosts.values(), key=lambda h: int(ipaddress.IPv4Address(h.ip)))

        # ---- Phase 2: Multi-Protocol Name & Device Discovery ----
        emit_progress(38, f"Phase 2/4: Found {len(hosts)} hosts. Running DNS, mDNS, WSDD/ONVIF, SSDP, NetBIOS, Cast, UBNT, MNDP, SNMP...")

        resolvers: list[tuple[str, str | None]] = [("sys", None)]
        seen_srv: set[str] = set()
        if config.gateway_ip and config.gateway_ip not in seen_srv:
            resolvers.append((f"gw_{config.gateway_ip}", config.gateway_ip))
            seen_srv.add(config.gateway_ip)
        for srv in config.dns_servers:
            if srv and srv not in seen_srv:
                resolvers.append((f"dns_{srv}", srv))
                seen_srv.add(srv)

        host_ips = list(hosts.keys())
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            f_mdns = ex.submit(self._discover_mdns, target_set)
            f_ssdp = ex.submit(self._discover_ssdp, target_set)
            f_ubnt = ex.submit(self._discover_ubnt, host_ips)
            f_wsdd = ex.submit(discover_wsdd, target_set)
            f_mndp = ex.submit(discover_mndp, target_set)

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

            mdns = f_mdns.result()
            ssdp = f_ssdp.result()
            ubnt = f_ubnt.result()
            wsdd = f_wsdd.result()
            mndp = f_mndp.result()

        # Attach privileged DHCP server & LLDP/CDP findings if available
        dhcp_list = (priv_data or {}).get("dhcp_servers", [])
        lldp_list = (priv_data or {}).get("lldp_cdp", [])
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

        def fp_worker(ip: str) -> str:
            self._fingerprint_host_services(hosts[ip], open_ports.get(ip, []), gateway_ip=config.gateway_ip)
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
