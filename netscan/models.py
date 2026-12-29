"""Data models, categories, and default customizable color palettes."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


# Device categories (ordered for display & reports)
CATEGORIES = [
    ("network", "Network Infrastructure"),
    ("server", "Servers & VMs"),
    ("storage", "Storage & NAS"),
    ("smarthome", "Smart Home & Media"),
    ("iot_printer", "IoT & Printers"),
    ("workstation", "Workstations & Clients"),
    ("unknown", "Unknown"),
]

CATEGORY_LABELS = dict(CATEGORIES)

# Discovery protocol / evidence types (also user-customizable!)
DISCOVERY_TYPES = [
    ("dns", "DNS / PTR"),
    ("mdns", "mDNS / Avahi"),
    ("cast", "Google Cast"),
    ("ubnt", "Ubiquiti"),
    ("ssdp", "SSDP / UPnP"),
    ("netbios", "NetBIOS / SMB"),
    ("cockpit", "Cockpit"),
    ("tls", "TLS Cert"),
    ("http", "HTTP / Web"),
    ("arp_only", "ARP Only (No Ping)"),
    ("dns_mismatch", "DNS Mismatch"),
]

DISCOVERY_LABELS = dict(DISCOVERY_TYPES)

# Change / diff statuses
DIFF_STATUSES = [
    ("new", "New Host"),
    ("changed", "Changed"),
    ("offline", "Offline"),
]

DIFF_LABELS = dict(DIFF_STATUSES)

DEFAULT_COLORS: dict[str, dict[str, str]] = {
    "categories": {
        "network": "#3b82f6",      # Blue
        "server": "#8b5cf6",       # Purple
        "storage": "#f59e0b",      # Amber
        "smarthome": "#10b981",    # Emerald
        "iot_printer": "#06b6d4",  # Cyan
        "workstation": "#ec4899",  # Pink
        "unknown": "#6b7280",      # Slate gray
    },
    "discoveries": {
        "dns": "#22c55e",          # Green
        "mdns": "#14b8a6",         # Teal
        "cast": "#f97316",         # Orange
        "ubnt": "#0ea5e9",         # Sky blue
        "ssdp": "#a855f7",         # Violet
        "netbios": "#eab308",      # Yellow
        "cockpit": "#ef4444",      # Red
        "tls": "#6366f1",          # Indigo
        "http": "#38bdf8",         # Light blue
        "arp_only": "#f43f5e",     # Rose
        "dns_mismatch": "#fb923c", # Warning orange
    },
    "status": {
        "new": "#22c55e",          # Bright green
        "changed": "#f59e0b",      # Amber
        "offline": "#ef4444",      # Red
    },
}


@dataclass
class NetworkInterfaceInfo:
    name: str
    ip: str
    prefixlen: int
    network_cidr: str
    range_str: str
    mac: str = ""
    gateway: str = ""
    dns_servers: list[str] = field(default_factory=list)
    dns_domain: str = ""
    local_hostname: str = ""


@dataclass
class ScanConfig:
    target_range: str                     # e.g. "10.10.0.1-10.10.0.254" or "10.10.0.0/24"
    interface: str = ""                   # e.g. "enp5s0"
    local_ip: str = ""
    local_mac: str = ""
    local_hostname: str = ""
    gateway_ip: str = ""
    dns_servers: list[str] = field(default_factory=list)
    mode: str = "full"                    # "quick" | "full" | "deep"
    deep_port_range: str = "1-35000"
    ping_timeout_sec: int = 1
    max_workers: int = 64


@dataclass
class ServiceInfo:
    port: int
    nmap_svc: str = ""
    banner: str = ""
    tls: dict[str, Any] | None = None
    http: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ServiceInfo":
        return cls(
            port=int(d.get("port", 0)),
            nmap_svc=d.get("nmap_svc", ""),
            banner=d.get("banner", ""),
            tls=d.get("tls"),
            http=d.get("http"),
        )


@dataclass
class HostRecord:
    ip: str
    alive_probe: bool = False
    probe_method: str = ""
    arp_state: str = ""
    mac: str = ""
    vendor: str = ""
    local_hostname: str = ""
    ptr: dict[str, list[str]] = field(default_factory=dict)
    avahi: str = ""
    mdns: dict[str, Any] = field(default_factory=dict)
    netbios: list[str] = field(default_factory=list)
    ssdp: dict[str, Any] = field(default_factory=dict)
    cast: dict[str, Any] | None = None
    ubnt: dict[str, Any] | None = None
    cockpit: dict[str, Any] | None = None
    klipper: dict[str, Any] | None = None
    services: list[ServiceInfo] = field(default_factory=list)
    deep_scanned: bool = False

    # Derived / UI fields
    best_name: str = ""
    summary: str = ""
    category: str = "unknown"
    discovery_tags: list[str] = field(default_factory=list)
    dns_mismatch: bool = False

    # User annotations & diff state (populated by storage/UI)
    custom_label: str = ""
    notes: str = ""
    diff_status: str = "online"   # "online" | "new" | "changed" | "offline"
    diff_details: str = ""

    def display_name(self) -> str:
        if self.custom_label.strip():
            return self.custom_label.strip()
        return self.best_name or "(Unnamed)"

    def web_urls(self) -> list[tuple[str, str]]:
        """Return list of (label, url) for detected HTTP/HTTPS services."""
        urls: list[tuple[str, str]] = []
        seen: set[str] = set()
        for s in self.services:
            if s.http:
                scheme = s.http.get("scheme", "http")
                port = s.port
                default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
                url = f"{scheme}://{self.ip}" if default_port else f"{scheme}://{self.ip}:{port}"
                if url not in seen:
                    seen.add(url)
                    title = s.http.get("title") or (", ".join(s.http.get("hints", [])[:2])) or scheme.upper()
                    urls.append((f":{port} — {title[:40]}", url))
            elif s.port == 9090 and self.cockpit:
                url = f"https://{self.ip}:9090"
                if url not in seen:
                    seen.add(url)
                    urls.append((":9090 — Cockpit", url))
        return urls

    def has_ssh(self) -> bool:
        return any(s.port in (22, 2222) for s in self.services)

    def ssh_port(self) -> int:
        for s in self.services:
            if s.port == 22:
                return 22
        for s in self.services:
            if s.port == 2222:
                return 2222
        return 22

    def open_ports_list(self) -> list[int]:
        return sorted({s.port for s in self.services})

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["services"] = [s.to_dict() for s in self.services]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HostRecord":
        svcs = [ServiceInfo.from_dict(s) for s in d.get("services", [])]
        return cls(
            ip=d.get("ip", ""),
            alive_probe=bool(d.get("alive_probe", False)),
            probe_method=d.get("probe_method", ""),
            arp_state=d.get("arp_state", ""),
            mac=d.get("mac", ""),
            vendor=d.get("vendor", ""),
            local_hostname=d.get("local_hostname", ""),
            ptr=d.get("ptr", {}) or {},
            avahi=d.get("avahi", ""),
            mdns=d.get("mdns", {}) or {},
            netbios=d.get("netbios", []) or [],
            ssdp=d.get("ssdp", {}) or {},
            cast=d.get("cast"),
            ubnt=d.get("ubnt"),
            cockpit=d.get("cockpit"),
            klipper=d.get("klipper"),
            services=svcs,
            deep_scanned=bool(d.get("deep_scanned", False)),
            best_name=d.get("best_name", ""),
            summary=d.get("summary", ""),
            category=d.get("category", "unknown"),
            discovery_tags=d.get("discovery_tags", []) or [],
            dns_mismatch=bool(d.get("dns_mismatch", False)),
            custom_label=d.get("custom_label", ""),
            notes=d.get("notes", ""),
            diff_status=d.get("diff_status", "online"),
            diff_details=d.get("diff_details", ""),
        )
