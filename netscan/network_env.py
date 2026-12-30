"""Cross-platform (Linux, macOS & Windows) auto-detection of network interfaces, subnets, gateways, and DNS resolvers."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys

from .models import NetworkInterfaceInfo

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"


def _subproc_kwargs() -> dict:
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def _run_cmd(cmd: list[str], timeout: float = 4.0) -> str:
    try:
        return subprocess.check_output(
            cmd, text=True, stderr=subprocess.DEVNULL, errors="ignore", timeout=timeout, **_subproc_kwargs()
        )
    except Exception:
        return ""


MAX_TARGET_HOSTS = 65536
LARGE_SUBNET_THRESHOLD = 1024


def local_slash24_range(ip: str) -> str:
    """Return the enclosing /24 usable host range (e.g. '10.10.0.1-10.10.0.254') for quick local scanning."""
    try:
        net = ipaddress.IPv4Network(f"{ip.strip()}/24", strict=False)
        return f"{net.network_address + 1}-{net.broadcast_address - 1}"
    except ValueError:
        return ""


def count_target_ips(target: str) -> int:
    """Fast O(1) host count estimate for UI badges & large-subnet warnings (no giant list allocation)."""
    target = target.strip()
    if not target:
        return 0
    total = 0
    for part in re.split(r"[,;\s]+", target):
        part = part.strip()
        if not part:
            continue
        try:
            if "/" in part:
                net = ipaddress.IPv4Network(part, strict=False)
                total += max(1, net.num_addresses - 2) if net.num_addresses > 2 else net.num_addresses
            elif "-" in part:
                left, right = part.split("-", 1)
                start_ip = ipaddress.IPv4Address(left.strip())
                if "." in right:
                    end_ip = ipaddress.IPv4Address(right.strip())
                else:
                    prefix = ".".join(left.strip().split(".")[:3])
                    end_ip = ipaddress.IPv4Address(f"{prefix}.{right.strip()}")
                if int(end_ip) >= int(start_ip):
                    total += int(end_ip) - int(start_ip) + 1
            else:
                ipaddress.IPv4Address(part)
                total += 1
        except ValueError:
            return 0
    return total


def _range_str_for_network(net: ipaddress.IPv4Network) -> str:
    if net.num_addresses > 2:
        return f"{net.network_address + 1}-{net.broadcast_address - 1}"
    return str(net)
def get_local_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return ""


# ------------------------------------------------------------------
# Linux implementation
# ------------------------------------------------------------------
def get_interface_mac(iface: str) -> str:
    if IS_WINDOWS:
        return ""
    path = f"/sys/class/net/{iface}/address"
    try:
        if os.path.exists(path):
            with open(path, "r") as f:
                return f.read().strip().lower()
    except Exception:
        pass
    return ""


def get_default_gateways() -> dict[str, str]:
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


def _detect_interfaces_linux() -> list[NetworkInterfaceInfo]:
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
                range_str = _range_str_for_network(net)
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

    results.sort(key=lambda x: (0 if x.gateway else 1, x.name))
    return results


# ------------------------------------------------------------------
# Windows 10 / 11 implementation (PowerShell Get-NetIPConfiguration)
# ------------------------------------------------------------------
def _detect_interfaces_windows() -> list[NetworkInterfaceInfo]:
    local_host = get_local_hostname()
    results: list[NetworkInterfaceInfo] = []

    ps_script = (
        "Get-NetIPConfiguration | ForEach-Object {"
        "  $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue;"
        "  if ($ad -and $ad.Status -eq 'Up' -and $_.IPv4Address) {"
        "    [PSCustomObject]@{"
        "      Name = $_.InterfaceAlias;"
        "      IP = $_.IPv4Address[0].IPAddress;"
        "      Prefix = $_.IPv4Address[0].PrefixLength;"
        "      MAC = ($ad.MacAddress -replace '-', ':').ToLower();"
        "      GW = if ($_.IPv4DefaultGateway) { $_.IPv4DefaultGateway[0].NextHop } else { '' };"
        "      DNS = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses });"
        "      Domain = if ($_.NetProfile) { $_.NetProfile.Name } else { '' };"
        "    }"
        "  }"
        "} | ConvertTo-Json -Depth 4"
    )
    out = _run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script], timeout=8.0).strip()
    if out:
        try:
            raw = json.loads(out)
            items = raw if isinstance(raw, list) else [raw]
            for it in items:
                ip = str(it.get("IP", "")).strip()
                prefix = int(it.get("Prefix", 24) or 24)
                if not ip or ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                iface_ip = ipaddress.IPv4Interface(f"{ip}/{prefix}")
                net = iface_ip.network
                range_str = _range_str_for_network(net)
                dns_raw = it.get("DNS") or []
                if isinstance(dns_raw, str):
                    dns_raw = [dns_raw]
                dns_clean = []
                for d in dns_raw:
                    try:
                        if ipaddress.ip_address(d).version == 4 and d not in dns_clean:
                            dns_clean.append(d)
                    except ValueError:
                        pass
                results.append(
                    NetworkInterfaceInfo(
                        name=str(it.get("Name", "Ethernet")),
                        ip=ip,
                        prefixlen=prefix,
                        network_cidr=str(net),
                        range_str=range_str,
                        mac=str(it.get("MAC", "")).lower(),
                        gateway=str(it.get("GW", "")),
                        dns_servers=dns_clean,
                        dns_domain="",
                        local_hostname=local_host,
                    )
                )
        except Exception:
            pass

    # Fallback using local outbound socket if PowerShell is restricted
    if not results:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            iface_ip = ipaddress.IPv4Interface(f"{ip}/24")
            net = iface_ip.network
            hosts = list(net.hosts())
            results.append(
                NetworkInterfaceInfo(
                    name="Default",
                    ip=ip,
                    prefixlen=24,
                    network_cidr=str(net),
                    range_str=f"{hosts[0]}-{hosts[-1]}",
                    local_hostname=local_host,
                )
            )
        except Exception:
            pass

    results.sort(key=lambda x: (0 if x.gateway else 1, x.name))
    return results


# ------------------------------------------------------------------
# macOS (Darwin) implementation (ifconfig + route + scutil --dns)
# ------------------------------------------------------------------
def _detect_interfaces_macos() -> list[NetworkInterfaceInfo]:
    local_host = get_local_hostname()
    results: list[NetworkInterfaceInfo] = []

    # Default gateway & interface via `route -n get default`
    gw_ip = ""
    gw_iface = ""
    route_out = _run_cmd(["route", "-n", "get", "default"])
    for ln in route_out.splitlines():
        s = ln.strip()
        if s.startswith("gateway:"):
            gw_ip = s.split(":", 1)[1].strip()
        elif s.startswith("interface:"):
            gw_iface = s.split(":", 1)[1].strip()

    # DNS servers via `scutil --dns` (fallback to /etc/resolv.conf)
    dns_servers: list[str] = []
    dns_domain = ""
    sc_out = _run_cmd(["scutil", "--dns"])
    for ln in sc_out.splitlines():
        s = ln.strip()
        m = re.match(r"^nameserver\[\d+\]\s*:\s*([0-9\.]+)$", s)
        if m:
            ip = m.group(1)
            if ip not in dns_servers and not ip.startswith("127."):
                dns_servers.append(ip)
        elif s.startswith("search domain[") and not dns_domain and ":" in s:
            dns_domain = s.split(":", 1)[1].strip()
    if not dns_servers:
        dns_servers, dns_domain = get_dns_info("")

    # Parse `ifconfig` blocks
    if_out = _run_cmd(["ifconfig"])
    cur_iface = ""
    cur_mac = ""
    cur_up = False
    for ln in if_out.splitlines():
        if ln and not ln[0].isspace() and ":" in ln:
            cur_iface = ln.split(":", 1)[0].strip()
            cur_mac = ""
            cur_up = "UP" in ln and "RUNNING" in ln
            continue
        if not cur_iface or cur_iface.startswith("lo") or not cur_up:
            continue
        s = ln.strip()
        if s.startswith("ether "):
            cur_mac = s.split()[1].strip().lower()
        elif s.startswith("inet "):
            parts = s.split()
            if len(parts) >= 4 and parts[2] == "netmask":
                ip = parts[1]
                if ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                mask_raw = parts[3]
                try:
                    if mask_raw.startswith("0x"):
                        mask_int = int(mask_raw, 16)
                        mask_str = str(ipaddress.IPv4Address(mask_int))
                    else:
                        mask_str = mask_raw
                    iface_ip = ipaddress.IPv4Interface(f"{ip}/{mask_str}")
                    net = iface_ip.network
                    results.append(
                        NetworkInterfaceInfo(
                            name=cur_iface,
                            ip=str(iface_ip.ip),
                            prefixlen=net.prefixlen,
                            network_cidr=str(net),
                            range_str=_range_str_for_network(net),
                            mac=cur_mac,
                            gateway=gw_ip if cur_iface == gw_iface else "",
                            dns_servers=list(dns_servers),
                            dns_domain=dns_domain,
                            local_hostname=local_host,
                        )
                    )
                except ValueError:
                    continue

    results.sort(key=lambda x: (0 if x.gateway else 1, x.name))
    return results


def detect_interfaces() -> list[NetworkInterfaceInfo]:
    if IS_WINDOWS:
        return _detect_interfaces_windows()
    if IS_MACOS:
        return _detect_interfaces_macos()
    return _detect_interfaces_linux()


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
            if net.num_addresses > MAX_TARGET_HOSTS:
                raise ValueError(f"Range {part} has {net.num_addresses} addresses (max {MAX_TARGET_HOSTS} / /16 for LAN scan).")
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
            if count > MAX_TARGET_HOSTS:
                raise ValueError(f"Range {part} has {count} addresses (max {MAX_TARGET_HOSTS} / /16 for LAN scan).")
            for val in range(int(start_ip), int(end_ip) + 1):
                add_ip(str(ipaddress.IPv4Address(val)))
        else:
            addr = ipaddress.IPv4Address(part)
            add_ip(str(addr))
        if len(ips) > MAX_TARGET_HOSTS:
            raise ValueError(f"Combined target exceeds {MAX_TARGET_HOSTS} addresses (max /16 for LAN scan).")

    return ips
