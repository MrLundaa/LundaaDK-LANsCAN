"""Continuous Passive Real-Time LAN Traffic Sensor (Pure Python Stdlib, Zero Packets Sent).

Watches live local network announcements without transmitting active probes:
1. OS ARP / Neighbor Table observer (Linux `/proc/net/arp` & `ip neigh`, Windows/macOS `arp -a`)
2. Multicast mDNS listener (`224.0.0.251:5353`) for zero-delay Bonjour/Avahi host arrivals
3. Multicast SSDP listener (`239.255.255.250:1900`) for instant UPnP/IoT/TV/Camera arrivals

Detects unseen MACs, new IPs, or IP->MAC swaps within ~1–2 seconds between scheduled scans,
records them immediately to the chronological Event Timeline, and triggers optional webhooks.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable


_MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
_IP4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _norm_mac(mac: str) -> str:
    m = _MAC_RE.search(mac or "")
    if not m:
        return ""
    norm = m.group(1).replace("-", ":").upper()
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return norm


def _is_valid_lan_ip(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return not (addr.is_loopback or addr.is_multicast or addr.is_unspecified) and ip != "255.255.255.255"
    except ValueError:
        return False


def parse_arp_table_output(text: str) -> list[tuple[str, str]]:
    """Parse `/proc/net/arp`, `ip neigh`, or Windows/macOS `arp -a` output into [(ip, MAC), ...]."""
    seen: dict[str, str] = {}
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or "FAILED" in s.upper() or "INCOMPLETE" in s.upper():
            continue
        ip_m = _IP4_RE.search(s)
        mac = _norm_mac(s)
        if not ip_m or not mac:
            continue
        ip = ip_m.group(1)
        if _is_valid_lan_ip(ip):
            seen[ip] = mac
    return list(seen.items())


def read_arp_neighbor_table() -> list[tuple[str, str]]:
    """Read the local OS ARP / neighbor cache without sending any packets."""
    # Fast zero-subprocess Linux path
    if sys.platform.startswith("linux") and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            rows = parse_arp_table_output(raw)
            if rows:
                return rows
        except Exception:
            pass

    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        cmd = ["arp", "-a"]
    elif sys.platform.startswith("linux"):
        cmd = ["ip", "-4", "neigh", "show"]
    else:
        cmd = ["arp", "-a"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5, **kwargs)
        return parse_arp_table_output(proc.stdout)
    except Exception:
        return []


def parse_passive_mdns_hint(data: bytes) -> str:
    """Extract a readable `.local` hostname hint from a raw mDNS UDP 5353 packet without crashing."""
    if not data or len(data) < 12:
        return ""
    try:
        # Walk DNS labels to find readable ASCII `.local` names
        found: list[str] = []
        i = 12
        n = len(data)
        while i < n:
            ln = data[i]
            if 1 <= ln <= 63 and i + 1 + ln <= n:
                seg = data[i + 1 : i + 1 + ln]
                if all(32 <= b < 127 for b in seg):
                    txt = seg.decode("ascii", errors="ignore")
                    if txt.lower() == "local" and found:
                        cand = found[-1]
                        if not cand.startswith("_") and len(cand) >= 2:
                            return f"{cand}.local"
                    found.append(txt)
                    i += 1 + ln
                    continue
            i += 1
    except Exception:
        pass
    return ""


def parse_passive_ssdp_hint(data: bytes) -> str:
    """Extract SERVER / USR / NT device hint from an SSDP NOTIFY / M-SEARCH multicast packet."""
    try:
        txt = data.decode("utf-8", errors="ignore")
        server = ""
        nt = ""
        for line in txt.splitlines():
            low = line.lower()
            if low.startswith("server:"):
                server = line.split(":", 1)[1].strip()[:80]
            elif low.startswith("nt:") and not nt:
                nt = line.split(":", 1)[1].strip()[:60]
        return server or nt
    except Exception:
        return ""


class PassiveTrafficSensor:
    """Zero-transmit real-time passive LAN observer (ARP cache + mDNS + SSDP multicast)."""

    def __init__(
        self,
        network_label: str = "LAN",
        known_hosts: list[Any] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        poll_interval_sec: float = 2.0,
    ) -> None:
        self.network_label = network_label
        self.on_event = on_event
        self.poll_interval_sec = max(0.5, float(poll_interval_sec))
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.running = False
        self.started_at = ""
        self.packets_observed = 0
        self.known_ip_to_mac: dict[str, str] = {}
        self.known_macs: set[str] = set()
        self.known_ips: set[str] = set()
        self.ip_mac_recent: dict[str, list[tuple[float, str]]] = {}
        self.ip_conflicts: dict[str, dict[str, Any]] = {}
        self.recent_events: list[dict[str, Any]] = []

        if known_hosts:
            self.seed_known_hosts(known_hosts)

    def seed_known_hosts(self, hosts: list[Any]) -> None:
        """Seed baseline hosts so only genuinely new/changed arrivals fire real-time alerts."""
        with self._lock:
            for h in hosts:
                ip = getattr(h, "ip", "") if not isinstance(h, dict) else str(h.get("ip", ""))
                mac_raw = getattr(h, "mac", "") if not isinstance(h, dict) else str(h.get("mac", ""))
                mac = _norm_mac(mac_raw)
                if ip and _is_valid_lan_ip(ip):
                    self.known_ips.add(ip)
                    if mac:
                        self.known_ip_to_mac[ip] = mac
                        self.known_macs.add(mac)

    def process_observation(
        self,
        ip: str,
        mac: str = "",
        source: str = "ARP",
        hint: str = "",
    ) -> dict[str, Any] | None:
        """Evaluate a passive observation and emit an event dict if a new host or MAC swap occurred."""
        if not _is_valid_lan_ip(ip):
            return None
        nmac = _norm_mac(mac)
        now = datetime.datetime.now().isoformat(timespec="seconds")
        ev: dict[str, Any] | None = None

        with self._lock:
            self.packets_observed += 1
            prev_mac = self.known_ip_to_mac.get(ip, "")

            if nmac and prev_mac and prev_mac != nmac:
                # Track recent MACs seen on this IP to distinguish a live IP conflict (flapping MACs) from a single swap
                now_ts = time.time()
                hist = [(t, m) for t, m in self.ip_mac_recent.get(ip, []) if now_ts - t <= 300.0]
                if not any(m == prev_mac for _, m in hist):
                    hist.append((now_ts, prev_mac))
                hist.append((now_ts, nmac))
                self.ip_mac_recent[ip] = hist[-12:]
                distinct_recent = sorted({m for _, m in hist})
                is_flap = len(hist) >= 3 and len(distinct_recent) >= 2

                self.known_ip_to_mac[ip] = nmac
                self.known_macs.add(nmac)
                if is_flap:
                    self.ip_conflicts[ip] = {
                        "ip": ip,
                        "macs": distinct_recent,
                        "last_seen": now,
                        "flaps": len(hist) - 1,
                    }
                    ev = {
                        "timestamp": now,
                        "network": self.network_label,
                        "event_type": "IP_CONFLICT",
                        "severity": "critical",
                        "ip": ip,
                        "mac": nmac,
                        "name": hint or ip,
                        "source": f"passive-{source.lower()}",
                        "detail": f"Live IP Conflict on {ip}: multiple MACs fighting ({' vs '.join(distinct_recent)})",
                    }
                else:
                    ev = {
                        "timestamp": now,
                        "network": self.network_label,
                        "event_type": "MAC_CHANGED",
                        "severity": "critical",
                        "ip": ip,
                        "mac": nmac,
                        "name": hint or ip,
                        "source": f"passive-{source.lower()}",
                        "detail": f"Passive sensor ({source}): MAC changed {prev_mac} -> {nmac}",
                    }
            elif ip not in self.known_ips and (not nmac or nmac not in self.known_macs):
                self.known_ips.add(ip)
                if nmac:
                    self.known_ip_to_mac[ip] = nmac
                    self.known_macs.add(nmac)
                extra = f" · {hint}" if hint else ""
                ev = {
                    "timestamp": now,
                    "network": self.network_label,
                    "event_type": "HOST_JOINED",
                    "severity": "medium",
                    "ip": ip,
                    "mac": nmac,
                    "name": hint or ip,
                    "source": f"passive-{source.lower()}",
                    "detail": f"Passive sensor ({source}): unseen device appeared on LAN{extra}",
                }
            else:
                # Update mapping silently if MAC was learned for an already-known IP
                self.known_ips.add(ip)
                if nmac:
                    self.known_ip_to_mac.setdefault(ip, nmac)
                    self.known_macs.add(nmac)

            if ev:
                self.recent_events.insert(0, ev)
                del self.recent_events[200:]

        if ev and self.on_event:
            try:
                self.on_event(ev)
            except Exception:
                pass
        return ev

    def _arp_poll_loop(self) -> None:
        # Initial silent seed from current OS ARP cache if no baseline was seeded
        if not self.known_ips:
            for ip, mac in read_arp_neighbor_table():
                with self._lock:
                    self.known_ips.add(ip)
                    self.known_ip_to_mac[ip] = mac
                    self.known_macs.add(mac)
        while not self._stop.wait(self.poll_interval_sec):
            for ip, mac in read_arp_neighbor_table():
                if self._stop.is_set():
                    break
                self.process_observation(ip, mac=mac, source="ARP")

    def _multicast_loop(self, mcast_group: str, port: int, source: str) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", port))
            mreq = struct.pack("4s4s", socket.inet_aton(mcast_group), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.settimeout(1.0)
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                src_ip = addr[0]
                hint = parse_passive_mdns_hint(data) if source == "mDNS" else parse_passive_ssdp_hint(data)
                self.process_observation(src_ip, mac="", source=source, hint=hint)
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.running = True
        self.started_at = datetime.datetime.now().isoformat(timespec="seconds")
        targets = [
            (self._arp_poll_loop, ()),
            (self._multicast_loop, ("224.0.0.251", 5353, "mDNS")),
            (self._multicast_loop, ("239.255.255.250", 1900, "SSDP")),
        ]
        self._threads = []
        for fn, args in targets:
            t = threading.Thread(target=fn, args=args, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "started_at": self.started_at,
                "known_hosts": len(self.known_ips),
                "known_macs": len(self.known_macs),
                "packets_observed": self.packets_observed,
                "recent_events": list(self.recent_events[:50]),
            }
