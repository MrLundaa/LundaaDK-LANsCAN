"""Opt-In Read-Only Live DHCP Pool Utilization & Lease Monitor (Pure Python Stdlib).

Supports popular homelab & SMB DHCP/DNS servers without storing credentials:
- AdGuard Home (`/control/dhcp/status`)
- Pi-hole (`/api/dhcp/leases`)
- OPNsense (`/api/dhcpv4/leases/searchLease`)
- UniFi Controller (`/proxy/network/api/s/default/stat/sta`)

Computes live pool utilization %, remaining free IPs, high-water exhaustion alerts (>= 85%),
and lease IP->hostname/MAC maps to enrich the Visual /24 IPAM Heatmap.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import ssl
import urllib.error
import urllib.request
from typing import Any


def compute_pool_utilization(
    pool_start: str,
    pool_end: str,
    leases: list[dict[str, str]],
    provider: str = "",
) -> dict[str, Any]:
    """Calculate DHCP pool size, active lease utilization %, remaining IPs, and exhaustion alert."""
    pool_size = 0
    try:
        if pool_start and pool_end:
            s = int(ipaddress.IPv4Address(pool_start.strip()))
            e = int(ipaddress.IPv4Address(pool_end.strip()))
            if e >= s:
                pool_size = (e - s) + 1
    except ValueError:
        pool_size = 0

    active = len(leases)
    if pool_size > 0:
        pct = min(100.0, round((active / pool_size) * 100.0, 1))
        remaining = max(0, pool_size - active)
    else:
        pct = 0.0
        remaining = 0

    warning = ""
    if pool_size > 0 and pct >= 90.0:
        warning = f"CRITICAL: DHCP pool is {pct:.0f}% full — only {remaining} IP(s) remaining!"
    elif pool_size > 0 and pct >= 80.0:
        warning = f"WARNING: DHCP pool is {pct:.0f}% full ({remaining} IP(s) remaining)."

    lease_by_ip = {l["ip"]: l for l in leases if l.get("ip")}
    return {
        "provider": provider,
        "pool_start": pool_start,
        "pool_end": pool_end,
        "pool_size": pool_size,
        "active_leases": active,
        "utilization_pct": pct,
        "remaining_ips": remaining,
        "warning": warning,
        "leases": leases,
        "lease_by_ip": lease_by_ip,
        "error": "",
    }


def parse_adguard_dhcp_status(data: dict[str, Any]) -> dict[str, Any]:
    """Parse AdGuard Home `/control/dhcp/status` JSON payload."""
    v4 = data.get("v4") if isinstance(data.get("v4"), dict) else {}
    start_ip = str(v4.get("range_start") or "")
    end_ip = str(v4.get("range_end") or "")
    leases: list[dict[str, str]] = []
    for key in ("leases", "static_leases"):
        items = data.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            ip = str(item.get("ip") or "").strip()
            if not ip:
                continue
            leases.append({
                "ip": ip,
                "mac": str(item.get("mac") or "").upper(),
                "hostname": str(item.get("hostname") or "").strip(),
                "expires": "Static" if key == "static_leases" else str(item.get("expires") or ""),
            })
    return compute_pool_utilization(start_ip, end_ip, leases, provider="AdGuard Home")


def parse_pihole_dhcp_leases(data: Any, pool_start: str = "", pool_end: str = "") -> dict[str, Any]:
    """Parse Pi-hole v6 `/api/dhcp/leases` JSON payload."""
    raw_list = data.get("leases", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    leases: list[dict[str, str]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        if not ip:
            continue
        leases.append({
            "ip": ip,
            "mac": str(item.get("hwaddr") or item.get("mac") or "").upper(),
            "hostname": str(item.get("name") or item.get("hostname") or "").strip(),
            "expires": str(item.get("expires") or ""),
        })
    return compute_pool_utilization(pool_start, pool_end, leases, provider="Pi-hole")


def parse_opnsense_dhcp_leases(data: dict[str, Any], pool_start: str = "", pool_end: str = "") -> dict[str, Any]:
    """Parse OPNsense `/api/dhcpv4/leases/searchLease` JSON payload."""
    rows = data.get("rows") if isinstance(data.get("rows"), list) else []
    leases: list[dict[str, str]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        if str(item.get("state") or "").lower() == "expired":
            continue
        ip = str(item.get("address") or item.get("ip") or "").strip()
        if not ip:
            continue
        leases.append({
            "ip": ip,
            "mac": str(item.get("mac") or "").upper(),
            "hostname": str(item.get("hostname") or item.get("descr") or "").strip(),
            "expires": str(item.get("ends") or item.get("type") or ""),
        })
    return compute_pool_utilization(pool_start, pool_end, leases, provider="OPNsense")


def parse_unifi_clients_as_leases(data: dict[str, Any], pool_start: str = "", pool_end: str = "") -> dict[str, Any]:
    """Parse UniFi `/proxy/network/api/s/default/stat/sta` JSON payload."""
    rows = data.get("data") if isinstance(data.get("data"), list) else []
    leases: list[dict[str, str]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "").strip()
        if not ip:
            continue
        leases.append({
            "ip": ip,
            "mac": str(item.get("mac") or "").upper(),
            "hostname": str(item.get("name") or item.get("hostname") or "").strip(),
            "expires": "Active",
        })
    return compute_pool_utilization(pool_start, pool_end, leases, provider="UniFi")


def fetch_dhcp_pool_status(
    provider: str,
    base_url: str,
    username: str = "",
    secret: str = "",
    pool_start: str = "",
    pool_end: str = "",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Opt-in read-only HTTP(S) query to a local DHCP server to fetch live lease & pool utilization."""
    prov = (provider or "adguard").strip().lower()
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return {"error": "Server URL is required (e.g. http://192.168.1.2:3000).", "leases": []}
    if not base.startswith(("http://", "https://")):
        base = "http://" + base

    headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "LANsCAN-DHCP-Monitor"}
    if prov == "adguard":
        url = f"{base}/control/dhcp/status"
        if username or secret:
            tok = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
    elif prov == "pihole":
        url = f"{base}/api/dhcp/leases"
        if secret:
            headers["X-FTL-SID"] = secret
    elif prov == "opnsense":
        url = f"{base}/api/dhcpv4/leases/searchLease"
        if username or secret:
            tok = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
    elif prov == "unifi":
        url = f"{base}/proxy/network/api/s/default/stat/sta"
        if secret:
            headers["X-API-KEY"] = secret
    else:
        return {"error": f"Unsupported DHCP provider: {provider}", "leases": []}

    req = urllib.request.Request(url, headers=headers, method="GET")
    # Self-signed certs are standard on local LAN routers/OPNsense/UniFi controllers
    ctx = ssl._create_unverified_context() if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        data = json.loads(raw)
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            e.close()
        except Exception:
            pass
        return {"error": f"HTTP {code} from {url} (verify credentials / API key).", "leases": []}
    except Exception as e:
        return {"error": f"Could not reach {url}: {e}", "leases": []}

    if prov == "adguard":
        return parse_adguard_dhcp_status(data if isinstance(data, dict) else {})
    if prov == "pihole":
        return parse_pihole_dhcp_leases(data, pool_start=pool_start, pool_end=pool_end)
    if prov == "opnsense":
        return parse_opnsense_dhcp_leases(data if isinstance(data, dict) else {}, pool_start=pool_start, pool_end=pool_end)
    return parse_unifi_clients_as_leases(data if isinstance(data, dict) else {}, pool_start=pool_start, pool_end=pool_end)
