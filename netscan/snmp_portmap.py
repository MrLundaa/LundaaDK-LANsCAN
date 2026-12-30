"""SNMP Physical Switch Port Mapper (IEEE 802.1D Bridge MIB, Q-BRIDGE-MIB, IF-MIB).

Pure Python stdlib UDP SNMPv2c GetNextRequest walker (no external dependencies).
Maps discovered host MAC addresses to the exact physical switch + port where they are plugged in.
"""

from __future__ import annotations

import socket
import struct
from typing import Any

from .models import HostRecord


# Standard IETF / IEEE Read-Only MIB OIDs
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"            # IF-MIB::ifDescr
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"          # IF-MIB::ifName
OID_BRIDGE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"  # BRIDGE-MIB::dot1dBasePortIfIndex
OID_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"         # BRIDGE-MIB::dot1dTpFdbPort (.m1.m2.m3.m4.m5.m6 -> bridgePort)
OID_QFDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"    # Q-BRIDGE-MIB::dot1qTpFdbPort (.vlan.m1..m6 -> bridgePort)
OID_QBRIDGE_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"  # Q-BRIDGE-MIB::dot1qVlanStaticName (.vlan -> name)
OID_QBRIDGE_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"       # Q-BRIDGE-MIB::dot1qPvid (.bridgePort -> native vlan)
OID_LLDP_REM_CHASSIS_ID = "1.0.8802.1.1.2.1.4.1.1.5"  # LLDP-MIB::lldpRemChassisId
OID_LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"   # LLDP-MIB::lldpRemPortDesc
OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"    # LLDP-MIB::lldpRemSysName


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _encode_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.strip(".").split(".") if x]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid_str}")
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
        else:
            chunks = []
            while p > 0:
                chunks.append(p & 0x7F)
                p >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return bytes([0x06]) + _ber_len(len(out)) + bytes(out)


def _encode_int(val: int) -> bytes:
    if val == 0:
        raw = b"\x00"
    else:
        length = (val.bit_length() + 8) // 8
        raw = val.to_bytes(length, "big", signed=True)
    return bytes([0x02]) + _ber_len(len(raw)) + raw


def _encode_str(s: str) -> bytes:
    b = s.encode("utf-8", errors="ignore")
    return bytes([0x04]) + _ber_len(len(b)) + b


def _encode_seq(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def build_snmp_getnext(oid: str, community: str = "public", req_id: int = 1) -> bytes:
    """Build a minimal SNMPv2c GetNextRequest PDU."""
    varbind = _encode_seq(0x30, _encode_oid(oid) + b"\x05\x00")
    varbind_list = _encode_seq(0x30, varbind)
    pdu = _encode_seq(
        0xA1,  # GetNextRequest-PDU
        _encode_int(req_id) + _encode_int(0) + _encode_int(0) + varbind_list,
    )
    return _encode_seq(0x30, _encode_int(1) + _encode_str(community) + pdu)


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("EOF")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("EOF len")
    lb = data[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    else:
        nbytes = lb & 0x7F
        if pos + nbytes > len(data):
            raise ValueError("Truncated len")
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        raise ValueError("Truncated value")
    return tag, data[pos : pos + length], pos + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def parse_snmp_getresponse(data: bytes) -> list[tuple[str, Any]]:
    """Parse an SNMPv1/v2c GetResponse packet into [(oid_str, value), ...]."""
    results: list[tuple[str, Any]] = []
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return results
        pos = 0
        _, _, pos = _read_tlv(msg, pos)  # version
        _, _, pos = _read_tlv(msg, pos)  # community
        pdu_tag, pdu, _ = _read_tlv(msg, pos)
        if pdu_tag != 0xA2:  # GetResponse-PDU
            return results
        ppos = 0
        _, _, ppos = _read_tlv(pdu, ppos)  # request-id
        _, err_raw, ppos = _read_tlv(pdu, ppos)  # error-status
        if err_raw and int.from_bytes(err_raw, "big", signed=True) != 0:
            return results
        _, _, ppos = _read_tlv(pdu, ppos)  # error-index
        vb_tag, vblist, _ = _read_tlv(pdu, ppos)
        if vb_tag != 0x30:
            return results
        vpos = 0
        while vpos < len(vblist):
            t, vb, vpos = _read_tlv(vblist, vpos)
            if t != 0x30:
                continue
            oid_tag, oid_raw, oend = _read_tlv(vb, 0)
            if oid_tag != 0x06:
                continue
            oid_str = _decode_oid(oid_raw)
            val_tag, val_raw, _ = _read_tlv(vb, oend)
            if val_tag in (0x80, 0x81, 0x82):  # noSuchObject / noSuchInstance / endOfMibView
                continue
            if val_tag in (0x02, 0x41, 0x42, 0x43):  # INTEGER / Counter / Gauge / TimeTicks
                val: Any = int.from_bytes(val_raw, "big", signed=(val_tag == 0x02)) if val_raw else 0
            elif val_tag == 0x04:  # OCTET STRING
                try:
                    txt = val_raw.decode("utf-8")
                    val = txt if txt.isprintable() else val_raw
                except UnicodeDecodeError:
                    val = val_raw
            elif val_tag == 0x06:
                val = _decode_oid(val_raw)
            else:
                val = val_raw
            results.append((oid_str, val))
    except Exception:
        pass
    return results


def snmp_walk_subtree(
    ip: str,
    root_oid: str,
    community: str = "public",
    timeout: float = 0.65,
    max_rows: int = 256,
) -> list[tuple[str, Any]]:
    """Walk a single SNMP subtree safely using GetNextRequest with strict bounds."""
    rows: list[tuple[str, Any]] = []
    prefix = root_oid.rstrip(".") + "."
    current_oid = root_oid.rstrip(".")
    req_id = 100
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for _ in range(max_rows):
            req_id += 1
            pkt = build_snmp_getnext(current_oid, community=community, req_id=req_id)
            sock.sendto(pkt, (ip, 161))
            data, _ = sock.recvfrom(4096)
            vbs = parse_snmp_getresponse(data)
            if not vbs:
                break
            next_oid, val = vbs[0]
            if not next_oid.startswith(prefix) or next_oid == current_oid:
                break
            rows.append((next_oid, val))
            current_oid = next_oid
    except Exception:
        pass
    finally:
        sock.close()
    return rows


def extract_mac_from_fdb_oid(oid: str, base_oid: str, vlan_prefixed: bool = False) -> tuple[str, int | None]:
    """Decode MAC address (and optional VLAN ID) encoded in BRIDGE-MIB / Q-BRIDGE-MIB OID suffix."""
    prefix = base_oid.rstrip(".") + "."
    if not oid.startswith(prefix):
        return "", None
    tail = oid[len(prefix) :].split(".")
    try:
        nums = [int(x) for x in tail]
    except ValueError:
        return "", None
    vlan: int | None = None
    if vlan_prefixed:
        if len(nums) != 7:
            return "", None
        vlan = nums[0]
        mac_octets = nums[1:]
    else:
        if len(nums) != 6:
            return "", None
        mac_octets = nums
    if any(b < 0 or b > 255 for b in mac_octets):
        return "", None
    mac = ":".join(f"{b:02x}" for b in mac_octets)
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return "", None
    return mac, vlan


def walk_switch_mac_table(
    ip: str,
    community: str = "public",
    timeout: float = 0.65,
    max_rows: int = 256,
) -> dict[str, dict[str, Any]]:
    """Query a switch's SNMP Bridge MIB & IF-MIB and return {mac: {port_name, bridge_port, if_index, vlan, port_mac_count}}."""
    # 1) Interface names (prefer ifName like Gi1/0/14, fallback to ifDescr)
    if_names: dict[int, str] = {}
    for oid, val in snmp_walk_subtree(ip, OID_IF_NAME, community=community, timeout=timeout, max_rows=128):
        try:
            idx = int(oid.rsplit(".", 1)[-1])
            s = str(val).strip()
            if s:
                if_names[idx] = s
        except Exception:
            pass
    if not if_names:
        for oid, val in snmp_walk_subtree(ip, OID_IF_DESCR, community=community, timeout=timeout, max_rows=128):
            try:
                idx = int(oid.rsplit(".", 1)[-1])
                s = str(val).strip()
                if s:
                    if_names[idx] = s
            except Exception:
                pass

    # 2) Bridge port -> ifIndex
    bp_to_if: dict[int, int] = {}
    for oid, val in snmp_walk_subtree(ip, OID_BRIDGE_PORT_IFINDEX, community=community, timeout=timeout, max_rows=128):
        try:
            bp = int(oid.rsplit(".", 1)[-1])
            if isinstance(val, int) and val > 0:
                bp_to_if[bp] = val
        except Exception:
            pass

    # 3) MAC -> bridge port (try Q-BRIDGE-MIB first for VLAN-aware switches, then classic BRIDGE-MIB)
    mac_entries: dict[str, dict[str, Any]] = {}
    q_rows = snmp_walk_subtree(ip, OID_QFDB_PORT, community=community, timeout=timeout, max_rows=max_rows)
    for oid, val in q_rows:
        if not isinstance(val, int) or val <= 0:
            continue
        mac, vlan = extract_mac_from_fdb_oid(oid, OID_QFDB_PORT, vlan_prefixed=True)
        if not mac:
            continue
        if_idx = bp_to_if.get(val, val)
        pname = if_names.get(if_idx) or f"Port {val}"
        mac_entries[mac] = {
            "bridge_port": val,
            "if_index": if_idx,
            "port_name": pname,
            "vlan": vlan,
        }

    if not mac_entries:
        b_rows = snmp_walk_subtree(ip, OID_FDB_PORT, community=community, timeout=timeout, max_rows=max_rows)
        for oid, val in b_rows:
            if not isinstance(val, int) or val <= 0:
                continue
            mac, _ = extract_mac_from_fdb_oid(oid, OID_FDB_PORT, vlan_prefixed=False)
            if not mac:
                continue
            if_idx = bp_to_if.get(val, val)
            pname = if_names.get(if_idx) or f"Port {val}"
            mac_entries[mac] = {
                "bridge_port": val,
                "if_index": if_idx,
                "port_name": pname,
                "vlan": None,
            }

    if not mac_entries:
        return {}

    # Count how many MACs are learned per port so we can distinguish edge access ports from uplink trunks
    port_counts: dict[str, int] = {}
    for entry in mac_entries.values():
        pn = entry["port_name"]
        port_counts[pn] = port_counts.get(pn, 0) + 1
    for entry in mac_entries.values():
        entry["port_mac_count"] = port_counts.get(entry["port_name"], 1)

    return mac_entries


def map_hosts_to_switch_ports(
    hosts: list[HostRecord],
    community: str = "public",
    timeout: float = 0.65,
) -> dict[str, dict[str, Any]]:
    """Query SNMP-enabled switches/routers in `hosts` and populate exact switch-port attachment on each host.

    Smart edge-port preference: when a MAC appears on multiple switches (e.g. an uplink trunk on Core-SW
    with 25 MACs and a dedicated access port on Floor-SW with 1 MAC), we automatically bind the host to
    the port with the FEWEST learned MACs (its true physical access port!).
    """
    candidates = [
        h for h in hosts
        if h.diff_status != "offline"
        and (
            h.snmp is not None
            or h.category in ("switch_ap", "router_gw")
            or any(s.port == 161 for s in h.udp_services)
        )
    ]
    if not candidates:
        return {}

    # Collect MAC tables, VLAN names & LLDP switch-to-switch uplinks from all responding switches
    best_match_by_mac: dict[str, dict[str, Any]] = {}
    vlan_names_global: dict[int, str] = {}
    lldp_links: list[dict[str, Any]] = []
    switch_macs = {h.mac.lower() for h in candidates if h.mac}

    for sw in candidates[:12]:
        table = walk_switch_mac_table(sw.ip, community=community, timeout=timeout)
        lldp_vlan = discover_switch_lldp_and_vlans(sw.ip, community=community, timeout=timeout)
        for vid, vname in (lldp_vlan.get("vlan_names") or {}).items():
            vlan_names_global.setdefault(vid, vname)
        for nb in (lldp_vlan.get("lldp_neighbors") or []):
            lldp_links.append({"switch_ip": sw.ip, "switch_name": sw.display_name(), **nb})
        if not table:
            continue
        sw_name = sw.display_name()
        pvid_map = lldp_vlan.get("port_pvids") or {}
        for mac, info in table.items():
            # Never bind a switch to its own MAC
            if sw.mac and mac == sw.mac.lower():
                continue
            vid = info.get("vlan") or pvid_map.get(info.get("bridge_port", 0))
            cand = {
                "switch_ip": sw.ip,
                "switch_name": sw_name,
                "port_name": info["port_name"],
                "vlan": vid,
                "vlan_name": vlan_names_global.get(vid, "") if vid else "",
                "port_mac_count": info.get("port_mac_count", 1),
                "is_uplink": info.get("port_mac_count", 1) > 4 and mac not in switch_macs,
            }
            prev = best_match_by_mac.get(mac)
            if prev is None or cand["port_mac_count"] < prev["port_mac_count"]:
                best_match_by_mac[mac] = cand

    # Match LLDP switch-to-switch / switch-to-AP neighbors by sysName or chassis MAC
    by_name_or_mac: dict[str, HostRecord] = {}
    for h in hosts:
        if h.mac:
            by_name_or_mac[h.mac.lower()] = h
        if h.best_name:
            by_name_or_mac[h.best_name.lower()] = h
        if h.snmp and h.snmp.get("sysName"):
            by_name_or_mac[str(h.snmp["sysName"]).strip().lower()] = h

    applied: dict[str, dict[str, Any]] = {}
    for nb in lldp_links:
        rem_mac = str(nb.get("remote_mac") or "").lower()
        rem_name = str(nb.get("remote_sys_name") or "").lower()
        target_h = by_name_or_mac.get(rem_mac) or by_name_or_mac.get(rem_name)
        if not target_h or target_h.ip == nb["switch_ip"]:
            continue
        # Only bind infra uplinks when target doesn't already have a direct access port
        if not target_h.upstream_switch_ip:
            lp = nb.get("local_port_name") or f"Port {nb.get('local_port_num', '?')}"
            rp = f" ↔ {nb['remote_port_desc']}" if nb.get("remote_port_desc") else ""
            target_h.upstream_switch_ip = nb["switch_ip"]
            target_h.upstream_port_name = f"LLDP {lp}{rp}"
            target_h.switch_port = f"{nb['switch_name']} · LLDP {lp}{rp}"
            if "lldp" not in target_h.discovery_tags:
                target_h.discovery_tags.append("lldp")
            applied[target_h.ip] = nb

    # Apply Bridge FDB access-port matches to HostRecord objects
    for h in hosts:
        if not h.mac:
            continue
        hit = best_match_by_mac.get(h.mac.lower())
        if not hit or hit["switch_ip"] == h.ip:
            continue
        vname = hit.get("vlan_name") or ""
        vlan_s = f" (VLAN {hit['vlan']}{' ' + vname if vname else ''})" if hit.get("vlan") else ""
        uplink_s = " [via uplink]" if hit.get("is_uplink") else ""
        h.upstream_switch_ip = hit["switch_ip"]
        h.upstream_port_name = f"{hit['port_name']}{vlan_s}"
        h.switch_port = f"{hit['switch_name']} · {hit['port_name']}{vlan_s}{uplink_s}"
        if "snmp" not in h.discovery_tags:
            h.discovery_tags.append("snmp")
        applied[h.ip] = hit

    return applied


def parse_lldp_neighbors(
    sys_name_rows: list[tuple[str, Any]],
    port_desc_rows: list[tuple[str, Any]],
    chassis_rows: list[tuple[str, Any]],
    if_names: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Parse IEEE 802.1AB LLDP-MIB remote neighbor rows (indexed by `.timeMark.localPortNum.remIndex`)."""
    grouped: dict[tuple[int, int], dict[str, Any]] = {}
    nmap = if_names or {}

    def _key(oid: str) -> tuple[int, int] | None:
        parts = oid.rstrip(".").split(".")
        if len(parts) < 3:
            return None
        try:
            return int(parts[-2]), int(parts[-1])  # (localPortNum, remIndex)
        except ValueError:
            return None

    for oid, val in sys_name_rows:
        k = _key(oid)
        if k:
            grouped.setdefault(k, {})["remote_sys_name"] = str(val).strip()
    for oid, val in port_desc_rows:
        k = _key(oid)
        if k:
            grouped.setdefault(k, {})["remote_port_desc"] = str(val).strip()
    for oid, val in chassis_rows:
        k = _key(oid)
        if not k:
            continue
        raw_s = str(val).strip()
        if isinstance(val, (bytes, bytearray)) and len(val) == 6:
            mac = ":".join(f"{b:02x}" for b in val)
        elif len(raw_s) == 6:
            mac = ":".join(f"{ord(c) & 0xFF:02x}" for c in raw_s)
        elif len(raw_s) == 17 and (":" in raw_s or "-" in raw_s):
            mac = raw_s.replace("-", ":").lower()
        else:
            mac = ""
        if mac:
            grouped.setdefault(k, {})["remote_mac"] = mac

    out: list[dict[str, Any]] = []
    for (lport, _idx), info in sorted(grouped.items()):
        out.append({
            "local_port_num": lport,
            "local_port_name": nmap.get(lport, f"Port {lport}"),
            "remote_sys_name": info.get("remote_sys_name", ""),
            "remote_port_desc": info.get("remote_port_desc", ""),
            "remote_mac": info.get("remote_mac", ""),
        })
    return out


def parse_qbridge_vlans(
    vlan_name_rows: list[tuple[str, Any]],
    pvid_rows: list[tuple[str, Any]],
) -> tuple[dict[int, str], dict[int, int]]:
    """Parse Q-BRIDGE-MIB static VLAN names (`vlan_id -> name`) and per-port native PVIDs (`port -> vlan_id`)."""
    vnames: dict[int, str] = {}
    for oid, val in vlan_name_rows:
        try:
            vid = int(oid.rsplit(".", 1)[-1])
            s = str(val).strip()
            if vid > 0 and s:
                vnames[vid] = s
        except Exception:
            pass
    pvids: dict[int, int] = {}
    for oid, val in pvid_rows:
        try:
            pnum = int(oid.rsplit(".", 1)[-1])
            if isinstance(val, int) and val > 0:
                pvids[pnum] = val
        except Exception:
            pass
    return vnames, pvids


def discover_switch_lldp_and_vlans(
    ip: str,
    community: str = "public",
    timeout: float = 0.65,
) -> dict[str, Any]:
    """Query a switch for IEEE 802.1AB LLDP neighbors and Q-BRIDGE-MIB VLAN names & native PVIDs."""
    if_names: dict[int, str] = {}
    for oid, val in snmp_walk_subtree(ip, OID_IF_NAME, community=community, timeout=timeout, max_rows=96):
        try:
            if_names[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
        except Exception:
            pass
    vnames, pvids = parse_qbridge_vlans(
        snmp_walk_subtree(ip, OID_QBRIDGE_VLAN_NAME, community=community, timeout=timeout, max_rows=64),
        snmp_walk_subtree(ip, OID_QBRIDGE_PVID, community=community, timeout=timeout, max_rows=96),
    )
    lldp = parse_lldp_neighbors(
        snmp_walk_subtree(ip, OID_LLDP_REM_SYS_NAME, community=community, timeout=timeout, max_rows=48),
        snmp_walk_subtree(ip, OID_LLDP_REM_PORT_DESC, community=community, timeout=timeout, max_rows=48),
        snmp_walk_subtree(ip, OID_LLDP_REM_CHASSIS_ID, community=community, timeout=timeout, max_rows=48),
        if_names=if_names,
    )
    return {"vlan_names": vnames, "port_pvids": pvids, "lldp_neighbors": lldp}
