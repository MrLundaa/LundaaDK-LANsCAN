"""Auto-detect local network interfaces, subnets, gateways, and DNS resolvers."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess

from .models import NetworkInterfaceInfo


def _run_cmd(cmd: list[str], timeout: float = 3.0) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=timeout)
    except Exception:
        return ""


def get_local_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return ""


def get_interface_mac(iface: str) -> str:
    path = f"/sys/class/net/{iface}/address"
    try:
        if os.path.exists(path):
            with open(path, "r") as f:
                return f.read().strip().lower()
    except Exception:
        pass
    return ""


def get_default_gateways() -> dict[str, str]:
    """Return mapping of interface -> default gateway IPv4."""
    gws: dict[str, str] = {}
    out = _run_cmd(["ip", "-4", "route", "show", "default"])
    for line in out.splitlines():
        parts = line.split()
        gw = ""
        dev = ""
        if "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts):
                gw = parts[idx + 1]
        if "dev" in parts:
            idx = parts.index("dev")
            if idx + 1 < len(parts):
                dev = parts[idx + 1]
        if dev and gw:
            gws[dev] = gw
    return gws


def get_dns_info(iface: str) -> tuple[list[str], str]:
    """Parse DNS servers and search domain from resolvectl and /etc/resolv.conf."""
    servers: list[str] = []
    domain = ""

    out = _run_cmd(["resolvectl", "status", iface])
    if out:
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("DNS Servers:") or s.startswith("Current DNS Server:"):
                vals = s.split(":", 1)[1].strip().split()
                for v in vals:
                    ip = v.split("%")[0].split("#")[0]
                    try:
                        addr = ipaddress.ip_address(ip)
                        if addr.version == 4 and ip not in servers and not ip.startswith("127."):
                            servers.append(ip)
                    except ValueError:
                        pass
            elif s.startswith("DNS Domain:") and not domain:
                dom = s.split(":", 1)[1].strip().split()[0]
                if dom and dom != "~.":
                    domain = dom.lstrip("~")

    # Fallback / supplement from /etc/resolv.conf
    try:
        with open("/etc/resolv.conf", "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[1]
                        try:
                            addr = ipaddress.ip_address(ip)
                            if addr.version == 4 and not ip.startswith("127.") and ip not in servers:
                                servers.append(ip)
                        except ValueError:
                            pass
                elif (line.startswith("search") or line.startswith("domain")) and not domain:
                    parts = line.split()
                    if len(parts) >= 2:
                        domain = parts[1]
    except Exception:
        pass

    return servers, domain


def detect_interfaces() -> list[NetworkInterfaceInfo]:
    """Detect all UP IPv4 non-loopback interfaces and their subnets."""
    gateways = get_default_gateways()
    local_host = get_local_hostname()
    results: list[NetworkInterfaceInfo] = []

    out = _run_cmd(["ip", "-4", "-br", "addr", "show"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        iface = parts[0].split("@")[0]
        state = parts[1]
        if iface == "lo" or state == "DOWN":
            continue
        for token in parts[2:]:
            if "/" not in token:
                continue
            try:
                iface_ip = ipaddress.IPv4Interface(token)
                net = iface_ip.network
                hosts = list(net.hosts())
                if hosts:
                    range_str = f"{hosts[0]}-{hosts[-1]}"
                else:
                    range_str = str(net)
                dns_servers, dns_domain = get_dns_info(iface)
                gw = gateways.get(iface, "")
                results.append(
                    NetworkInterfaceInfo(
                        name=iface,
                        ip=str(iface_ip.ip),
                        prefixlen=net.prefixlen,
                        network_cidr=str(net),
                        range_str=range_str,
                        mac=get_interface_mac(iface),
                        gateway=gw,
                        dns_servers=dns_servers,
                        dns_domain=dns_domain,
                        local_hostname=local_host,
                    )
                )
            except ValueError:
                continue

    # Prioritize interfaces with a default gateway first
    results.sort(key=lambda x: (0 if x.gateway else 1, x.name))
    return results


def parse_target_ips(target: str) -> list[str]:
    """Parse CIDR ('192.168.1.0/24'), dash range ('192.168.1.1-192.168.1.254' or '192.168.1.1-254'), or comma-separated IPs."""
    target = target.strip()
    if not target:
        return []

    ips: list[str] = []
    seen: set[str] = set()

    def add_ip(addr_str: str) -> None:
        if addr_str not in seen:
            seen.add(addr_str)
            ips.append(addr_str)

    for part in re.split(r"[,;\s]+", target):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            net = ipaddress.IPv4Network(part, strict=False)
            if net.num_addresses > 4096:
                raise ValueError(f"Range {part} has {net.num_addresses} addresses (max 4096 for LAN scan).")
            for h in net.hosts():
                add_ip(str(h))
        elif "-" in part:
            left, right = part.split("-", 1)
            start_ip = ipaddress.IPv4Address(left.strip())
            if "." in right:
                end_ip = ipaddress.IPv4Address(right.strip())
            else:
                # Shorthand like 192.168.1.1-254
                prefix = ".".join(left.strip().split(".")[:3])
                end_ip = ipaddress.IPv4Address(f"{prefix}.{right.strip()}")
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Invalid IP range: {part} (end < start).")
            count = int(end_ip) - int(start_ip) + 1
            if count > 4096:
                raise ValueError(f"Range {part} has {count} addresses (max 4096 for LAN scan).")
            for val in range(int(start_ip), int(end_ip) + 1):
                add_ip(str(ipaddress.IPv4Address(val)))
        else:
            addr = ipaddress.IPv4Address(part)
            add_ip(str(addr))

    return ips
