"""IPv6 Full Neighbor Discovery (ff02::1 All-Nodes, ff02::2 All-Routers) & Rogue-RA Detector.

Cross-platform (Linux, macOS, Windows) zero-root IPv6 neighbor discovery:
- Triggers safe link-local multicast echo requests to ff02::1 and ff02::2
- Reads OS IPv6 neighbor cache (ip -6 neigh / ndp -an / netsh interface ipv6 show neighbors)
- Attaches IPv6 addresses to matching MAC hosts, flags IPv6-only devices, and detects unexpected/rogue IPv6 routers!
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from typing import Any


def _subproc_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def _run_cmd(cmd: list[str], timeout: float = 3.0) -> str:
    try:
        return subprocess.check_output(
            cmd, text=True, stderr=subprocess.DEVNULL, errors="ignore", timeout=timeout, **_subproc_kwargs()
        )
    except Exception:
        return ""


def _norm_mac(mac: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", (mac or ""))
    if len(cleaned) != 12:
        return ""
    low = cleaned.lower()
    if low in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(low[i : i + 2] for i in range(0, 12, 2))


def parse_ipv6_neighbors_output(text: str, platform_hint: str = "") -> list[dict[str, Any]]:
    """Parse Linux (`ip -6 neigh`), macOS (`ndp -an`), or Windows (`netsh interface ipv6 show neighbors`) output."""
    plat = platform_hint or sys.platform
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue

        if plat.startswith("linux"):
            # Example: fe80::1 dev eth0 lladdr 74:ac:b9:11:22:33 router REACHABLE
            parts = s.split()
            if len(parts) < 4 or "lladdr" not in parts:
                continue
            raw_ip = parts[0].split("%")[0]
            ll_idx = parts.index("lladdr")
            if ll_idx + 1 >= len(parts):
                continue
            mac = _norm_mac(parts[ll_idx + 1])
            is_router = "router" in [p.lower() for p in parts]
            state = parts[-1].upper()
            if state in ("FAILED", "INCOMPLETE"):
                continue
        elif plat == "darwin":
            # Example: fe80::1%en0  74:ac:b9:11:22:33  en0  23h59m  R  R
            parts = s.split()
            if len(parts) < 3 or ":" not in parts[0] or "incomplete" in s.lower():
                continue
            raw_ip = parts[0].split("%")[0]
            mac = _norm_mac(parts[1])
            # In macOS ndp -an, flags column contains 'R' for router
            is_router = any(p == "R" for p in parts[4:])
        else:
            # Windows: fe80::1   74-ac-b9-11-22-33   Reachable (router)
            m = re.match(r"^([0-9a-fA-F:]+)(?:%\d+)?\s+([0-9a-fA-F\-:]{17})\s+(.*)$", s)
            if not m:
                continue
            raw_ip = m.group(1)
            mac = _norm_mac(m.group(2))
            rest_l = m.group(3).lower()
            if "incomplete" in rest_l or "unreachable" in rest_l:
                continue
            is_router = "router" in rest_l

        if not mac:
            continue
        try:
            addr = ipaddress.IPv6Address(raw_ip)
            if addr.is_multicast or addr.is_loopback:
                continue
            ip_norm = str(addr)
        except ValueError:
            continue

        key = (ip_norm, mac)
        if key not in seen:
            seen.add(key)
            rows.append({"ip": ip_norm, "mac": mac, "is_router": is_router})

    return rows


def discover_ipv6_neighbors(interface: str = "") -> dict[str, Any]:
    """Trigger ff02::1 (All-Nodes) & ff02::2 (All-Routers) multicast discovery and read IPv6 neighbor table."""
    # Best-effort link-local multicast wake-up (zero-root!)
    if sys.platform.startswith("linux") and interface:
        _run_cmd(["ping", "-6", "-c", "2", "-W", "1", f"ff02::1%{interface}"], timeout=2.5)
        _run_cmd(["ping", "-6", "-c", "1", "-W", "1", f"ff02::2%{interface}"], timeout=2.0)
        raw = _run_cmd(["ip", "-6", "neigh", "show", "dev", interface], timeout=2.5)
        if not raw:
            raw = _run_cmd(["ip", "-6", "neigh", "show"], timeout=2.5)
    elif sys.platform == "darwin":
        if interface:
            _run_cmd(["ping6", "-c", "2", "-I", interface, "ff02::1"], timeout=2.5)
            _run_cmd(["ping6", "-c", "1", "-I", interface, "ff02::2"], timeout=2.0)
        raw = _run_cmd(["ndp", "-an"], timeout=2.5)
    elif sys.platform == "win32":
        raw = _run_cmd(["netsh", "interface", "ipv6", "show", "neighbors"], timeout=3.0)
    else:
        raw = ""

    neighbors = parse_ipv6_neighbors_output(raw)
    by_mac: dict[str, list[str]] = {}
    router_macs: set[str] = set()
    for n in neighbors:
        by_mac.setdefault(n["mac"], [])
        if n["ip"] not in by_mac[n["mac"]]:
            by_mac[n["mac"]].append(n["ip"])
        if n["is_router"]:
            router_macs.add(n["mac"])

    return {
        "neighbors": neighbors,
        "by_mac": by_mac,
        "router_macs": sorted(router_macs),
    }


def detect_rogue_ipv6_routers(
    router_macs: list[str],
    gateway_mac: str = "",
) -> list[str]:
    """Return list of unexpected IPv6 router MACs (potential Rogue RA / SLAAC MITM)."""
    gw_m = _norm_mac(gateway_mac)
    if not gw_m:
        # Only flag if multiple distinct MACs advertise as IPv6 routers on the same L2 segment
        return router_macs[1:] if len(router_macs) > 1 else []
    return [m for m in router_macs if m != gw_m]
