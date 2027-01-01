"""Data models, categories, risk levels, and customizable color palettes."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


# Device categories (19 granular built-in categories, ordered for display & reports)
CATEGORIES = [
    ("router_gw", "Routers & Gateways"),
    ("switch_ap", "Switches & Wi-Fi APs"),
    ("dns_server", "DNS Servers"),
    ("web_server", "Web Servers & Proxies"),
    ("server", "Servers, VMs & Containers"),
    ("game_server", "Game Servers"),
    ("storage", "NAS & Storage"),
    ("workstation", "PCs & Laptops"),
    ("mobile", "Phones & Tablets"),
    ("tv_streaming", "TVs & Streaming"),
    ("audio_av", "Audio & AV Receivers"),
    ("gaming", "Gaming Consoles"),
    ("camera_sec", "Cameras & Security"),
    ("smarthome", "Smart Home & Hubs"),
    ("printer", "Printers & Scanners"),
    ("printer_3d", "3D Printers & CNC"),
    ("voip_comm", "VoIP & Intercoms"),
    ("power_iot", "UPS, Solar & Sensors"),
    ("unknown", "Uncategorized"),
]

CATEGORY_LABELS = dict(CATEGORIES)

CATEGORY_SHORT_LABELS: dict[str, str] = {
    "router_gw": "Routers",
    "switch_ap": "Switches/APs",
    "dns_server": "DNS Servers",
    "web_server": "Web Servers",
    "server": "Servers/VMs",
    "game_server": "Game Servers",
    "storage": "NAS/Storage",
    "workstation": "PCs/Laptops",
    "mobile": "Phones/Tablets",
    "tv_streaming": "TV & Stream",
    "audio_av": "Audio & AV",
    "gaming": "Gaming",
    "camera_sec": "Cameras/NVR",
    "smarthome": "Smart Home",
    "printer": "Printers",
    "printer_3d": "3D Printers",
    "voip_comm": "VoIP/Phones",
    "power_iot": "Power/IoT",
    "unknown": "Unknown",
}

# Backwards-compatibility migration for pre-v0.4.0 saved snapshots & overrides
LEGACY_CATEGORY_MAP: dict[str, str] = {
    "network": "router_gw",
    "iot_printer": "printer",
}


def normalize_category_key(key: str | None) -> str:
    if not key:
        return "unknown"
    return LEGACY_CATEGORY_MAP.get(key, key)

# Discovery protocol / evidence types (user-customizable!)
DISCOVERY_TYPES = [
    ("dns", "DNS / PTR"),
    ("mdns", "mDNS / Avahi"),
    ("wsdd", "WS-Discovery / ONVIF"),
    ("cast", "Google Cast"),
    ("ubnt", "Ubiquiti"),
    ("mndp", "MikroTik MNDP"),
    ("ssdp", "SSDP / UPnP"),
    ("netbios", "NetBIOS / SMB"),
    ("snmp", "SNMP"),
    ("ipp", "IPP Printer"),
    ("smb_nfs", "SMB / NFS / rsync"),
    ("cockpit", "Cockpit"),
    ("tls", "TLS Cert"),
    ("http", "HTTP / Web"),
    ("mail", "Mail (SMTP/IMAP)"),
    ("db", "Database / Cache"),
    ("game", "Game / Voice Server"),
    ("udp", "UDP Service"),
    ("ipv6", "IPv6"),
    ("os_fp", "OS Fingerprint"),
    ("lldp", "LLDP / CDP"),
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

# Security risk levels
RISK_LEVELS = [
    ("clean", "Clean"),
    ("low", "Low"),
    ("medium", "Medium"),
    ("high", "High"),
    ("critical", "Critical"),
]

RISK_LABELS = dict(RISK_LEVELS)
RISK_ORDER = {"clean": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_COLORS: dict[str, dict[str, str]] = {
    "categories": {
        "router_gw": "#2563eb",    # Royal blue
        "switch_ap": "#0ea5e9",    # Sky blue
        "dns_server": "#0284c7",   # Deep cyan-blue
        "web_server": "#22c55e",   # Web green
        "server": "#8b5cf6",       # Purple
        "game_server": "#d946ef",  # Vivid Fuchsia
        "storage": "#f59e0b",      # Amber
        "workstation": "#ec4899",  # Pink
        "mobile": "#f43f5e",       # Rose
        "tv_streaming": "#a855f7", # Violet
        "audio_av": "#14b8a6",     # Teal
        "gaming": "#6366f1",       # Indigo
        "camera_sec": "#ef4444",   # Red
        "smarthome": "#10b981",    # Emerald
        "printer": "#06b6d4",      # Cyan
        "printer_3d": "#f97316",   # Orange
        "voip_comm": "#84cc16",    # Lime
        "power_iot": "#eab308",    # Yellow
        "unknown": "#6b7280",      # Slate gray
    },
    "discoveries": {
        "dns": "#22c55e",          # Green
        "mdns": "#14b8a6",         # Teal
        "wsdd": "#0284c7",         # Deep sky
        "cast": "#f97316",         # Orange
        "ubnt": "#0ea5e9",         # Sky blue
        "mndp": "#0369a1",         # Steel blue
        "ssdp": "#a855f7",         # Violet
        "netbios": "#eab308",      # Yellow
        "snmp": "#84cc16",         # Lime
        "ipp": "#06b6d4",          # Cyan
        "smb_nfs": "#d97706",      # Amber-brown
        "cockpit": "#ef4444",      # Red
        "tls": "#6366f1",          # Indigo
        "http": "#38bdf8",         # Light blue
        "mail": "#ec4899",         # Pink/magenta
        "db": "#7c3aed",           # Deep violet
        "game": "#10b981",         # Emerald
        "udp": "#a3e635",          # Bright lime
        "ipv6": "#c084fc",         # Lavender
        "os_fp": "#f472b6",        # Rose pink
        "lldp": "#2563eb",         # Royal blue
        "arp_only": "#f43f5e",     # Rose
        "dns_mismatch": "#fb923c", # Warning orange
    },
    "status": {
        "new": "#22c55e",          # Bright green
        "changed": "#f59e0b",      # Amber
        "offline": "#ef4444",      # Red
    },
    "risk": {
        "clean": "#22c55e",        # Green
        "low": "#38bdf8",          # Sky blue
        "medium": "#f59e0b",       # Amber
        "high": "#f97316",         # Orange
        "critical": "#ef4444",     # Red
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
    target_range: str                     # e.g. "192.168.1.1-192.168.1.254" or "192.168.1.0/24"
    interface: str = ""
    local_ip: str = ""
    local_mac: str = ""
    local_hostname: str = ""
    gateway_ip: str = ""
    prefixlen: int = 24
    dns_servers: list[str] = field(default_factory=list)
    dns_domain: str = ""
    mode: str = "full"                    # "quick" | "full" | "aggressive" | "audit" | "deep"
    privileged: bool = False              # Use pkexec for ARP sweep, SYN, OS FP, UDP, DHCP & LLDP/CDP
    deep_port_range: str = "1-65535"      # Full 65,535 TCP port support!
    ping_timeout_sec: int = 1
    max_workers: int = 64


@dataclass
class ServiceInfo:
    port: int
    proto: str = "tcp"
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
            proto=d.get("proto", "tcp"),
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
    rtt_ms: float | None = None
    ttl: int | None = None
    ipv6_addrs: list[str] = field(default_factory=list)
    os_guess: str = ""
    os_accuracy: int = 0
    firewall_status: str = ""
    port_states: dict[str, int] = field(default_factory=dict)

    ptr: dict[str, list[str]] = field(default_factory=dict)
    avahi: str = ""
    mdns: dict[str, Any] = field(default_factory=dict)
    netbios: list[str] = field(default_factory=list)
    ssdp: dict[str, Any] = field(default_factory=dict)
    wsdd: dict[str, Any] | None = None
    cast: dict[str, Any] | None = None
    ubnt: dict[str, Any] | None = None
    mndp: dict[str, Any] | None = None
    snmp: dict[str, Any] | None = None
    ipp: dict[str, Any] | None = None
    smb: dict[str, Any] | None = None
    nfs_exports: list[str] = field(default_factory=list)
    rsync_modules: list[str] = field(default_factory=list)
    smart_device: dict[str, Any] | None = None
    game_server: dict[str, Any] | None = None
    db_info: list[dict[str, Any]] = field(default_factory=list)
    rtsp_sip: dict[str, Any] | None = None
    dns_version: str = ""
    ntp_info: dict[str, Any] | None = None
    lldp_info: list[dict[str, Any]] = field(default_factory=list)
    dhcp_server_info: dict[str, Any] | None = None
    dhcp_fingerprint: str = ""
    upnp_forwards: list[dict[str, Any]] = field(default_factory=list)
    switch_port: str = ""
    upstream_switch_ip: str = ""
    upstream_port_name: str = ""
    cockpit: dict[str, Any] | None = None
    klipper: dict[str, Any] | None = None
    hypervisor: dict[str, Any] | None = None
    services: list[ServiceInfo] = field(default_factory=list)
    udp_services: list[ServiceInfo] = field(default_factory=list)
    nse_scripts: dict[str, str] = field(default_factory=dict)
    deep_scanned: bool = False
    audited: bool = False

    # Derived / UI fields
    best_name: str = ""
    summary: str = ""
    category: str = "unknown"
    auto_category: str = ""
    category_override: str = ""
    discovery_tags: list[str] = field(default_factory=list)
    dns_mismatch: bool = False
    security_findings: list[dict[str, Any]] = field(default_factory=list)
    suppressed_findings: list[dict[str, Any]] = field(default_factory=list)
    risk_level: str = "clean"
    risk_score: int = 0

    # User annotations & diff state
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
        return any(s.port in (22, 2022, 2222) for s in self.services)

    def ssh_port(self) -> int:
        for p in (22, 2222, 2022):
            if any(s.port == p for s in self.services):
                return p
        return 22

    def has_rdp(self) -> bool:
        return any(s.port == 3389 for s in self.services)

    def has_vnc(self) -> bool:
        return any(s.port in (5900, 5901) for s in self.services)

    def vnc_port(self) -> int:
        for p in (5900, 5901):
            if any(s.port == p for s in self.services):
                return p
        return 5900

    def has_smb(self) -> bool:
        return any(s.port == 445 for s in self.services)

    def has_sftp(self) -> bool:
        return self.has_ssh()

    def open_ports_list(self) -> list[int]:
        return sorted({s.port for s in self.services})

    def all_services(self) -> list[ServiceInfo]:
        return list(self.services) + list(self.udp_services)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["services"] = [s.to_dict() for s in self.services]
        d["udp_services"] = [s.to_dict() for s in self.udp_services]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HostRecord":
        svcs = [ServiceInfo.from_dict(s) for s in d.get("services", [])]
        udp_svcs = [ServiceInfo.from_dict(s) for s in d.get("udp_services", [])]
        return cls(
            ip=d.get("ip", ""),
            alive_probe=bool(d.get("alive_probe", False)),
            probe_method=d.get("probe_method", ""),
            arp_state=d.get("arp_state", ""),
            mac=d.get("mac", ""),
            vendor=d.get("vendor", ""),
            local_hostname=d.get("local_hostname", ""),
            rtt_ms=d.get("rtt_ms"),
            ttl=d.get("ttl"),
            ipv6_addrs=d.get("ipv6_addrs", []) or [],
            os_guess=d.get("os_guess", ""),
            os_accuracy=int(d.get("os_accuracy", 0) or 0),
            firewall_status=d.get("firewall_status", ""),
            port_states=d.get("port_states", {}) or {},
            ptr=d.get("ptr", {}) or {},
            avahi=d.get("avahi", ""),
            mdns=d.get("mdns", {}) or {},
            netbios=d.get("netbios", []) or [],
            ssdp=d.get("ssdp", {}) or {},
            wsdd=d.get("wsdd"),
            cast=d.get("cast"),
            ubnt=d.get("ubnt"),
            mndp=d.get("mndp"),
            snmp=d.get("snmp"),
            ipp=d.get("ipp"),
            smb=d.get("smb"),
            nfs_exports=d.get("nfs_exports", []) or [],
            rsync_modules=d.get("rsync_modules", []) or [],
            smart_device=d.get("smart_device"),
            game_server=d.get("game_server"),
            db_info=d.get("db_info", []) or [],
            rtsp_sip=d.get("rtsp_sip"),
            dns_version=d.get("dns_version", ""),
            ntp_info=d.get("ntp_info"),
            lldp_info=d.get("lldp_info", []) or [],
            dhcp_server_info=d.get("dhcp_server_info"),
            dhcp_fingerprint=d.get("dhcp_fingerprint", ""),
            upnp_forwards=d.get("upnp_forwards", []) or [],
            switch_port=d.get("switch_port", ""),
            upstream_switch_ip=d.get("upstream_switch_ip", ""),
            upstream_port_name=d.get("upstream_port_name", ""),
            cockpit=d.get("cockpit"),
            klipper=d.get("klipper"),
            hypervisor=d.get("hypervisor"),
            services=svcs,
            udp_services=udp_svcs,
            nse_scripts=d.get("nse_scripts", {}) or {},
            deep_scanned=bool(d.get("deep_scanned", False)),
            audited=bool(d.get("audited", False)),
            best_name=d.get("best_name", ""),
            summary=d.get("summary", ""),
            category=normalize_category_key(d.get("category", "unknown")),
            auto_category=normalize_category_key(d.get("auto_category", "")) if d.get("auto_category") else "",
            category_override=normalize_category_key(d.get("category_override", "")) if d.get("category_override") else "",
            discovery_tags=d.get("discovery_tags", []) or [],
            dns_mismatch=bool(d.get("dns_mismatch", False)),
            security_findings=d.get("security_findings", []) or [],
            suppressed_findings=d.get("suppressed_findings", []) or [],
            risk_level=d.get("risk_level", "clean"),
            risk_score=int(d.get("risk_score", 0) or 0),
            custom_label=d.get("custom_label", ""),
            notes=d.get("notes", ""),
            diff_status=d.get("diff_status", "online"),
            diff_details=d.get("diff_details", ""),
        )
