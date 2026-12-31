"""Field Sysadmin Pro Tools (100% Pure Python Stdlib — Zero External Dependencies):
1. Cross-Router SNMP ARP Table MAC Resolver (RFC 1213/4293 IP-MIB::ipNetToMediaPhysAddress)
   — resolves real MAC addresses & IEEE OUI vendors even across Layer-3 routed VLANs.
2. Safe Read-Only SNMP Printer-MIB (RFC 3805, 1.3.6.1.2.1.43) Toner/Ink & Page Counter Telemetry
   — strictly UDP 161 SNMP read-only (zero touch on raw printer spooler ports 515 & 9100-9107!).
3. Opt-In SMB Guest / Writable Share Risk Auditor
   — evaluates SMB shares & optional pure-stdlib SMB2 negotiate/guest posture to flag high-risk writable shares.
"""

from __future__ import annotations

import socket
import struct
from typing import Any

from .models import HostRecord
from .snmp_portmap import snmp_walk_subtree
from .snmp_telemetry import snmpv3_walk_subtree

# RFC 1213 IP-MIB ARP / Neighbor table: .1.3.6.1.2.1.4.22.1.2.<ifIndex>.<a.b.c.d> -> 6-byte MAC
OID_IP_NET_TO_MEDIA_PHYS = "1.3.6.1.2.1.4.22.1.2"

# RFC 3805 Printer-MIB (100% read-only UDP 161 — never touches raw ports 515 or 9100-9107)
OID_PRT_SERIAL = "1.3.6.1.2.1.43.5.1.1.17"
OID_PRT_LIFE_COUNT = "1.3.6.1.2.1.43.10.2.1.4"
OID_PRT_SUPPLY_DESCR = "1.3.6.1.2.1.43.11.1.1.6"
OID_PRT_SUPPLY_MAX = "1.3.6.1.2.1.43.11.1.1.8"
OID_PRT_SUPPLY_LEVEL = "1.3.6.1.2.1.43.11.1.1.9"

_HIGH_RISK_WRITABLE_SHARE_NAMES = {
    "public", "share", "shared", "backup", "backups", "data", "files",
    "users", "home", "temp", "tmp", "transfer", "drop", "netlogon", "sysvol", "media", "software",
}


def _format_snmp_mac(raw_val: Any) -> str:
    if isinstance(raw_val, (bytes, bytearray)) and len(raw_val) == 6:
        return ":".join(f"{b:02x}" for b in raw_val)
    s = str(raw_val or "").strip()
    if len(s) == 6 and any(ord(c) > 127 or ord(c) < 32 for c in s):
        return ":".join(f"{ord(c):02x}" for c in s)
    clean = s.lower().replace("-", ":")
    parts = [p for p in clean.split(":") if p]
    if len(parts) == 6 and all(len(p) <= 2 for p in parts):
        return ":".join(p.zfill(2) for p in parts)
    return ""


def parse_snmp_arp_table(rows: list[tuple[str, Any]]) -> dict[str, str]:
    """Parse IP-MIB::ipNetToMediaPhysAddress SNMP walk rows into {ip_str: mac_str}."""
    ip_to_mac: dict[str, str] = {}
    prefix = OID_IP_NET_TO_MEDIA_PHYS + "."
    for oid, val in rows or []:
        if not oid.startswith(prefix):
            continue
        tail = oid[len(prefix):].split(".")
        # Format: <ifIndex>.<o1>.<o2>.<o3>.<o4>
        if len(tail) < 5:
            continue
        octets = tail[-4:]
        if not all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
            continue
        ip_str = ".".join(octets)
        mac = _format_snmp_mac(val)
        if mac and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            ip_to_mac[ip_str] = mac
    return ip_to_mac


def query_router_snmp_arp_table(
    router_ip: str,
    community: str = "public",
    snmp_version: str = "2c",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    v3_priv_pass: str = "",
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Query a router / L3 switch SNMP ARP table (`ipNetToMediaPhysAddress`) for cross-VLAN MACs."""
    try:
        if snmp_version == "3" and v3_user:
            rows = snmpv3_walk_subtree(
                router_ip, OID_IP_NET_TO_MEDIA_PHYS,
                username=v3_user, auth_pass=v3_auth_pass,
                auth_proto=v3_auth_proto, priv_pass=v3_priv_pass,
                timeout=timeout, max_rows=512,
            )
        else:
            rows = snmp_walk_subtree(router_ip, OID_IP_NET_TO_MEDIA_PHYS, community=community, timeout=timeout, max_rows=512)
        mapping = parse_snmp_arp_table(rows)
        return {"ok": bool(mapping), "router_ip": router_ip, "ip_to_mac": mapping, "count": len(mapping), "error": "" if mapping else "No ARP entries returned via SNMP."}
    except Exception as e:
        return {"ok": False, "router_ip": router_ip, "ip_to_mac": {}, "count": 0, "error": str(e)}


def apply_cross_router_macs(
    hosts: list[HostRecord],
    ip_to_mac: dict[str, str],
    oui_lookup_fn=None,
) -> int:
    """Fill missing MAC addresses & OUI vendors on hosts discovered across Layer-3 routed subnets."""
    updated = 0
    for h in hosts or []:
        if h.ip in ip_to_mac and not h.mac:
            h.mac = ip_to_mac[h.ip]
            if callable(oui_lookup_fn) and not h.vendor:
                v = oui_lookup_fn(h.mac)
                if v:
                    h.vendor = v
            updated += 1
    return updated


# ------------------------------------------------------------------
# Safe Read-Only SNMP Printer-MIB (RFC 3805) Telemetry (UDP 161 Only)
# ------------------------------------------------------------------
def parse_printer_mib_supplies(
    descr_rows: list[tuple[str, Any]],
    max_rows: list[tuple[str, Any]],
    level_rows: list[tuple[str, Any]],
    life_rows: list[tuple[str, Any]] | None = None,
    serial_rows: list[tuple[str, Any]] | None = None,
) -> dict[str, Any]:
    """Parse Printer-MIB (RFC 3805) walk rows into supplies %, low-supply alerts, serial & page count."""
    def _idx_map(rows: list[tuple[str, Any]] | None, base_oid: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        pref = base_oid + "."
        for oid, val in rows or []:
            if oid.startswith(pref):
                out[oid[len(pref):]] = val
        return out

    desc_m = _idx_map(descr_rows, OID_PRT_SUPPLY_DESCR)
    max_m = _idx_map(max_rows, OID_PRT_SUPPLY_MAX)
    lvl_m = _idx_map(level_rows, OID_PRT_SUPPLY_LEVEL)

    supplies: list[dict[str, Any]] = []
    alerts: list[str] = []
    for key in sorted(desc_m.keys()):
        name = str(desc_m[key] or "").strip().strip("\x00")
        if not name:
            continue
        try:
            mx = int(max_m.get(key, 0))
            lv = int(lvl_m.get(key, -1))
        except (TypeError, ValueError):
            mx, lv = 0, -1
        pct: int | None = None
        if mx > 0 and lv >= 0:
            pct = max(0, min(100, int(round((lv / mx) * 100.0))))
        elif lv == -3:
            pct = None  # RFC 3805: "some remaining space/supply" (unknown exact %)
        status = "ok"
        if pct is not None:
            if pct <= 5:
                status = "critical"
                alerts.append(f"CRITICAL: {name} is at {pct}% (replace immediately)")
            elif pct <= 15:
                status = "warning"
                alerts.append(f"LOW: {name} is at {pct}%")
        supplies.append({"name": name, "level": lv, "max_capacity": mx, "pct": pct, "status": status})

    page_count: int | None = None
    for _oid, v in life_rows or []:
        try:
            iv = int(v)
            if iv >= 0:
                page_count = max(page_count or 0, iv)
        except (TypeError, ValueError):
            pass

    serial = ""
    for _oid, v in serial_rows or []:
        sv = str(v or "").strip().strip("\x00")
        if sv:
            serial = sv
            break

    return {
        "serial_number": serial,
        "page_count": page_count,
        "supplies": supplies,
        "alerts": alerts,
    }


def query_printer_snmp_supplies(
    ip: str,
    community: str = "public",
    timeout: float = 1.8,
) -> dict[str, Any]:
    """Safely poll a network printer over SNMP UDP 161 (Printer-MIB RFC 3805) for toner & page counts."""
    try:
        desc_r = snmp_walk_subtree(ip, OID_PRT_SUPPLY_DESCR, community=community, timeout=timeout, max_rows=32)
        max_r = snmp_walk_subtree(ip, OID_PRT_SUPPLY_MAX, community=community, timeout=timeout, max_rows=32)
        lvl_r = snmp_walk_subtree(ip, OID_PRT_SUPPLY_LEVEL, community=community, timeout=timeout, max_rows=32)
        life_r = snmp_walk_subtree(ip, OID_PRT_LIFE_COUNT, community=community, timeout=timeout, max_rows=8)
        ser_r = snmp_walk_subtree(ip, OID_PRT_SERIAL, community=community, timeout=timeout, max_rows=4)
        parsed = parse_printer_mib_supplies(desc_r, max_r, lvl_r, life_r, ser_r)
        ok = bool(parsed["supplies"] or parsed["page_count"] is not None or parsed["serial_number"])
        parsed["ok"] = ok
        parsed["ip"] = ip
        parsed["error"] = "" if ok else "No SNMP Printer-MIB response (verify SNMP read-only is enabled on printer)."
        return parsed
    except Exception as e:
        return {"ok": False, "ip": ip, "serial_number": "", "page_count": None, "supplies": [], "alerts": [], "error": str(e)}


# ------------------------------------------------------------------
# Opt-In SMB2 Guest / Writable Share Risk Auditor (Pure Stdlib)
# ------------------------------------------------------------------
def probe_smb2_signing_posture(ip: str, port: int = 445, timeout: float = 1.5) -> dict[str, Any]:
    """Pure-stdlib SMB2 Negotiate probe checking SMB dialect & whether SMB signing is required."""
    # Minimal SMB2 Negotiate Protocol Request (Dialect 0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
    dialects = struct.pack("<HHHHH", 0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
    neg_req = struct.pack("<HHHHI16sII", 36, 5, 1, 0, 0, b"\x00" * 16, 0, 0) + dialects
    smb2_hdr = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b"\x00" * 16)
    )
    body = smb2_hdr + neg_req
    frame = struct.pack(">I", len(body)) + body
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(frame)
            resp = s.recv(512)
        if len(resp) < 76 or resp[4:8] != b"\xfeSMB":
            return {"smb2": False, "signing_required": None, "dialect": ""}
        # SMB2 Negotiate Response starts at offset 68 (4-byte NetBIOS len + 64-byte SMB2 header)
        sec_mode = struct.unpack("<H", resp[70:72])[0]
        dialect_i = struct.unpack("<H", resp[72:74])[0]
        dialect_map = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2", 0x0311: "SMB 3.1.1"}
        return {
            "smb2": True,
            "signing_enabled": bool(sec_mode & 0x01),
            "signing_required": bool(sec_mode & 0x02),
            "dialect": dialect_map.get(dialect_i, f"0x{dialect_i:04x}"),
        }
    except Exception:
        return {"smb2": False, "signing_required": None, "dialect": ""}


def evaluate_smb_share_risks(
    shares: list[str],
    writable_shares: list[str] | None = None,
    signing_required: bool | None = None,
) -> list[dict[str, str]]:
    """Evaluate SMB share exposure & signing posture into structured security advisories."""
    findings: list[dict[str, str]] = []
    writable_set = {s.strip().lower() for s in (writable_shares or []) if s.strip()}
    non_ipc = [s.strip() for s in (shares or []) if s.strip() and s.strip().upper() != "IPC$"]

    if writable_set:
        names = ", ".join(sorted(writable_set)[:8])
        findings.append({
            "severity": "high",
            "category": "SMB / Ransomware Risk",
            "title": f"Writable anonymous/guest SMB share(s): {names}",
            "detail": f"Unauthenticated write access detected on SMB share(s): {names}.",
            "explanation": "Guest-writable SMB shares allow any device or compromised host on the LAN to modify, delete, or encrypt files without credentials.",
            "impact": "High ransomware encryption & lateral-movement risk across the local network.",
            "recommendation": "Disable anonymous/guest write access on SMB shares and enforce authenticated per-user ACLs.",
        })
    else:
        risky_named = [s for s in non_ipc if s.lower() in _HIGH_RISK_WRITABLE_SHARE_NAMES]
        if risky_named:
            names = ", ".join(risky_named[:6])
            findings.append({
                "severity": "medium",
                "category": "SMB Share Exposure",
                "title": f"Sensitive guest-browsable SMB share(s): {names}",
                "detail": f"Browsable share(s) exposed without authentication: {names}.",
                "explanation": "Sensitive file/backup shares are visible to unauthenticated SMB sessions.",
                "impact": "Increases exposure of backups or shared data if write permissions or sensitive files exist.",
                "recommendation": "Verify read-only ACLs or require SMB authentication for backup and data shares.",
            })

    if signing_required is False:
        findings.append({
            "severity": "medium",
            "category": "SMB Signing Posture",
            "title": "SMB2/3 message signing is NOT required",
            "detail": "Server responded to SMB2 Negotiate with SecurityMode signing_required=False.",
            "explanation": "Without required SMB signing, an attacker on the same L2 segment could perform NTLM relay or MITM tampering against SMB sessions.",
            "impact": "Facilitates NTLM relay attacks in Windows/Samba workgroup and Active Directory networks.",
            "recommendation": "Enable 'Require SMB signing' (Windows GPO / Samba 'server signing = mandatory').",
        })
    return findings
