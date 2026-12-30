"""Opt-In Read-Only Wi-Fi Controller Client -> Access Point Auto-Topology Connector (Pure Stdlib).

Supports:
- UniFi OS / Network Controller (`/proxy/network/api/s/<site>/stat/sta` & `stat/device`)
- MikroTik RouterOS v7 REST API (`/rest/interface/wireless/registration-table` & `/rest/interface/wifi/registration-table`)

Automatically maps every wireless client to its exact Access Point (IP/name), SSID, band
(2.4 / 5 / 6 GHz), channel, and RSSI dBm — drawing accurate dashed wireless topology edges
without requiring SNMP on consumer/prosumer APs. Zero stored passwords.
"""

from __future__ import annotations

import base64
import json
import ssl
import urllib.request
from typing import Any

from .models import HostRecord


def _channel_to_band(channel: int | None, radio: str = "") -> str:
    rl = (radio or "").lower()
    if "6g" in rl or "6e" in rl or "6ghz" in rl:
        return "6 GHz"
    if "na" in rl or "5g" in rl or "5ghz" in rl:
        return "5 GHz"
    if "ng" in rl or "2g" in rl or "2.4" in rl:
        return "2.4 GHz"
    if channel is None:
        return "Wi-Fi"
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    return "6 GHz" if channel > 177 else "Wi-Fi"


def parse_unifi_wifi_clients(
    sta_list: list[dict[str, Any]],
    dev_list: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Normalize UniFi Controller active client & AP device JSON into Wi-Fi association records."""
    ap_by_mac: dict[str, dict[str, str]] = {}
    for d in dev_list or []:
        if not isinstance(d, dict):
            continue
        amac = str(d.get("mac") or "").strip().lower()
        if amac:
            ap_by_mac[amac] = {
                "ip": str(d.get("ip") or "").strip(),
                "name": str(d.get("name") or d.get("model") or amac).strip(),
            }

    out: list[dict[str, Any]] = []
    for s in sta_list or []:
        if not isinstance(s, dict):
            continue
        if s.get("is_wired") is True:
            continue
        mac = str(s.get("mac") or "").strip().lower()
        ip = str(s.get("ip") or s.get("fixed_ip") or "").strip()
        ap_mac = str(s.get("ap_mac") or "").strip().lower()
        ap_info = ap_by_mac.get(ap_mac, {})
        ap_ip = ap_info.get("ip", "")
        ap_name = ap_info.get("name", "") or ap_mac
        essid = str(s.get("essid") or "").strip()
        ch = s.get("channel")
        ch_i = int(ch) if isinstance(ch, (int, float)) else None
        band = _channel_to_band(ch_i, str(s.get("radio") or ""))
        sig = s.get("signal")
        rssi = int(sig) if isinstance(sig, (int, float)) else None
        out.append({
            "client_mac": mac,
            "client_ip": ip,
            "ap_mac": ap_mac,
            "ap_ip": ap_ip,
            "ap_name": ap_name,
            "ssid": essid,
            "channel": ch_i,
            "band": band,
            "rssi_dbm": rssi,
        })
    return out


def parse_mikrotik_wifi_clients(
    reg_list: list[dict[str, Any]],
    ap_ip: str = "",
    ap_name: str = "MikroTik AP",
) -> list[dict[str, Any]]:
    """Normalize MikroTik RouterOS wireless/wifi registration-table JSON into Wi-Fi association records."""
    out: list[dict[str, Any]] = []
    for row in reg_list or []:
        if not isinstance(row, dict):
            continue
        mac = str(row.get("mac-address") or "").strip().lower()
        if not mac:
            continue
        ip = str(row.get("last-ip") or "").strip()
        ssid = str(row.get("ssid") or row.get("interface") or "").strip()
        sig_s = str(row.get("signal-strength") or row.get("signal") or "").split("@")[0].strip()
        try:
            rssi = int(sig_s) if sig_s else None
        except ValueError:
            rssi = None
        band = _channel_to_band(None, str(row.get("band") or row.get("interface") or ""))
        out.append({
            "client_mac": mac,
            "client_ip": ip,
            "ap_mac": "",
            "ap_ip": ap_ip.strip(),
            "ap_name": ap_name.strip(),
            "ssid": ssid,
            "channel": None,
            "band": band,
            "rssi_dbm": rssi,
        })
    return out


def fetch_unifi_wifi_associations(
    base_url: str,
    username: str,
    password: str,
    site: str = "default",
    verify_tls: bool = False,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Read-only UniFi OS / Network Controller query for Wi-Fi client -> AP associations."""
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return {"ok": False, "associations": [], "error": "UniFi Controller URL is required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(),
    )
    login_body = json.dumps({"username": username, "password": password}).encode("utf-8")
    is_os = True
    try:
        with opener.open(
            urllib.request.Request(f"{url}/api/auth/login", data=login_body, headers={"Content-Type": "application/json"}, method="POST"),
            timeout=timeout,
        ):
            pass
    except Exception:
        is_os = False
        try:
            with opener.open(
                urllib.request.Request(f"{url}/api/login", data=login_body, headers={"Content-Type": "application/json"}, method="POST"),
                timeout=timeout,
            ):
                pass
        except Exception as e2:
            return {"ok": False, "associations": [], "error": f"UniFi login failed: {e2}"}

    prefix = f"/proxy/network/api/s/{site}" if is_os else f"/api/s/{site}"
    try:
        with opener.open(f"{url}{prefix}/stat/sta", timeout=timeout) as r1:
            sta = json.loads(r1.read(2_000_000).decode("utf-8", errors="ignore")).get("data") or []
        with opener.open(f"{url}{prefix}/stat/device", timeout=timeout) as r2:
            devs = json.loads(r2.read(2_000_000).decode("utf-8", errors="ignore")).get("data") or []
        assoc = parse_unifi_wifi_clients(sta, devs)
        return {"ok": True, "provider": "unifi", "associations": assoc, "error": ""}
    except Exception as e:
        return {"ok": False, "associations": [], "error": str(e)}


def fetch_mikrotik_wifi_associations(
    base_url: str,
    username: str,
    password: str,
    verify_tls: bool = False,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Read-only MikroTik RouterOS v7 REST API query for wireless registration-table clients."""
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return {"ok": False, "associations": [], "error": "MikroTik REST URL is required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    import urllib.parse
    ap_ip = urllib.parse.urlparse(url).hostname or ""
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {auth}", "Accept": "application/json"}
    for ep in ("/rest/interface/wifi/registration-table", "/rest/interface/wireless/registration-table"):
        try:
            req = urllib.request.Request(f"{url}{ep}", headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                rows = json.loads(resp.read(1_000_000).decode("utf-8", errors="ignore"))
                if isinstance(rows, list):
                    return {
                        "ok": True,
                        "provider": "mikrotik",
                        "associations": parse_mikrotik_wifi_clients(rows, ap_ip=ap_ip),
                        "error": "",
                    }
        except Exception:
            continue
    return {"ok": False, "associations": [], "error": "Could not read MikroTik REST wireless/wifi registration-table."}


def apply_wifi_associations_to_hosts(
    hosts: list[HostRecord],
    associations: list[dict[str, Any]],
    override_topology_links: dict[str, dict[str, str]] | None = None,
) -> int:
    """Apply Wi-Fi Client -> AP associations to matching HostRecords & editable Topology links."""
    by_mac = {h.mac.lower(): h for h in hosts if h.mac}
    by_ip = {h.ip: h for h in hosts if h.ip}
    matched = 0
    for a in associations or []:
        cmac = str(a.get("client_mac") or "").lower()
        cip = str(a.get("client_ip") or "")
        h = by_mac.get(cmac) or by_ip.get(cip)
        if h is None:
            continue
        ap_ip = str(a.get("ap_ip") or "")
        if not ap_ip and a.get("ap_mac"):
            ap_h = by_mac.get(str(a["ap_mac"]).lower())
            if ap_h:
                ap_ip = ap_h.ip
        if not ap_ip or ap_ip == h.ip:
            continue
        parts = [p for p in (a.get("ssid"), a.get("band"), f"{a['rssi_dbm']}dBm" if a.get("rssi_dbm") is not None else "") if p]
        lbl = " · ".join(parts) or "Wi-Fi"
        h.upstream_switch_ip = ap_ip
        h.upstream_port_name = lbl
        if override_topology_links is not None:
            override_topology_links[h.ip] = {
                "parent_ip": ap_ip,
                "link_type": "wifi",
                "port_label": lbl,
            }
        matched += 1
    return matched
