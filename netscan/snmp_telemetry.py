"""Rich Switch Front-Panel SNMP Telemetry (SNMPv2c + SNMPv3 USM SHA-256/SHA-1).

Pure Python stdlib (no external SNMP library required).
Reads IF-MIB (port name, admin/oper status, high-speed Mbps, octet counters) and
POWER-ETHERNET-MIB (PoE delivery & classification) + maps connected hosts per port.
"""

from __future__ import annotations

import hashlib
import hmac
import socket
import struct
import time
from typing import Any

from .models import HostRecord
from .snmp_portmap import (
    OID_IF_DESCR,
    OID_IF_NAME,
    _ber_len,
    _encode_int,
    _encode_oid,
    _encode_seq,
    _encode_str,
    _read_tlv,
    parse_snmp_getresponse,
    snmp_walk_subtree,
)

OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"

# RFC 3621 POWER-ETHERNET-MIB (PoE)
OID_POE_DETECT_STATUS = "1.3.6.1.2.1.105.1.1.1.6"   # 1=disabled, 2=searching, 3=deliveringPower, 4=fault
OID_POE_POWER_CLASS = "1.3.6.1.2.1.105.1.1.1.10"    # 1=class0..5=class4
OID_POE_CISCO_MW = "1.3.6.1.4.1.9.9.402.1.2.1.7"    # cpeExtPsePortPwrConsumption (mW)

POE_STATUS_LABELS: dict[int, str] = {
    1: "Disabled",
    2: "Searching",
    3: "Delivering PoE",
    4: "Fault",
    5: "Test",
    6: "Other Fault",
}

POE_CLASS_MAX_WATTS: dict[int, str] = {
    1: "Class 0 (≤15.4W)",
    2: "Class 1 (≤4.0W)",
    3: "Class 2 (≤7.0W)",
    4: "Class 3 (≤15.4W)",
    5: "Class 4 (≤30.0W PoE+)",
}


# ------------------------------------------------------------------
# SNMPv3 USM Key Localization & Packet Codec (RFC 3414 — SHA-1 / SHA-256)
# ------------------------------------------------------------------
def localize_usm_key(password: str, engine_id: bytes, auth_proto: str = "SHA256") -> bytes:
    """RFC 3414 password-to-localized-key derivation for SNMPv3 USM (MD5 / SHA-1 / SHA-256)."""
    algo = (auth_proto or "SHA256").upper().replace("-", "")
    hasher_cls = {"MD5": hashlib.md5, "SHA1": hashlib.sha1, "SHA": hashlib.sha1, "SHA256": hashlib.sha256}.get(
        algo, hashlib.sha256
    )
    pw_bytes = password.encode("utf-8")
    if not pw_bytes:
        return b""
    # Step 1: Ku = Hash(password repeated to 1,048,576 bytes)
    h = hasher_cls()
    target = 1048576
    rep = pw_bytes * ((65536 // len(pw_bytes)) + 1)
    chunk = rep[:65536]
    written = 0
    while written < target:
        take = min(len(chunk), target - written)
        h.update(chunk[:take])
        written += take
    ku = h.digest()
    # Step 2: Kul = Hash(Ku || engineID || Ku)
    return hasher_cls(ku + engine_id + ku).digest()


def _snmpv3_mac_len(auth_proto: str) -> tuple[Any, int]:
    algo = (auth_proto or "SHA256").upper().replace("-", "")
    if algo == "MD5":
        return hashlib.md5, 12
    if algo in ("SHA", "SHA1"):
        return hashlib.sha1, 12
    return hashlib.sha256, 24  # RFC 7860 usmHMAC192SHA256AuthProtocol = 24 bytes


def build_snmpv3_discovery(msg_id: int = 1) -> bytes:
    """Build an empty SNMPv3 USM discovery GetRequest to learn remote authoritative EngineID, Boots & Time."""
    header = _encode_seq(
        0x30,
        _encode_int(msg_id) + _encode_int(65507) + _encode_str("\x04") + _encode_int(3),
    )
    usm = _encode_seq(
        0x30,
        _encode_str("") + _encode_int(0) + _encode_int(0) + _encode_str("") + _encode_str("") + _encode_str(""),
    )
    scoped_pdu = _encode_seq(
        0x30,
        _encode_str("") + _encode_str("") + _encode_seq(0xA0, _encode_int(msg_id) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, b"")),
    )
    return _encode_seq(0x30, _encode_int(3) + header + _encode_seq(0x04, usm) + scoped_pdu)


def parse_snmpv3_engine_params(data: bytes) -> tuple[bytes, int, int] | None:
    """Extract (engine_id, engine_boots, engine_time) from an SNMPv3 Report PDU."""
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        _, ver_raw, pos = _read_tlv(msg, 0)
        if int.from_bytes(ver_raw, "big") != 3:
            return None
        _, _, pos = _read_tlv(msg, pos)  # msgGlobalData
        _, sec_bytes, _ = _read_tlv(msg, pos)  # msgSecurityParameters OCTET STRING
        stag, usm_seq, _ = _read_tlv(sec_bytes, 0)
        if stag != 0x30:
            return None
        _, engine_id, upos = _read_tlv(usm_seq, 0)
        _, boots_raw, upos = _read_tlv(usm_seq, upos)
        _, time_raw, _ = _read_tlv(usm_seq, upos)
        boots = int.from_bytes(boots_raw, "big", signed=True) if boots_raw else 0
        etime = int.from_bytes(time_raw, "big", signed=True) if time_raw else 0
        return engine_id, boots, etime
    except Exception:
        return None


def build_snmpv3_auth_getnext(
    oid: str,
    username: str,
    auth_password: str,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    auth_proto: str = "SHA256",
    msg_id: int = 10,
) -> bytes:
    """Build an authenticated SNMPv3 USM authNoPriv GetNextRequest packet (RFC 3414 / RFC 7860)."""
    use_auth = bool(auth_password)
    flags = b"\x05" if use_auth else b"\x04"  # reportable + authFlag
    header = _encode_seq(
        0x30,
        _encode_int(msg_id) + _encode_int(65507) + _encode_seq(0x04, flags) + _encode_int(3),
    )
    hash_fn, mac_len = _snmpv3_mac_len(auth_proto)
    placeholder = (b"\x00" * mac_len) if use_auth else b""

    def _pack(auth_digest: bytes) -> bytes:
        usm = _encode_seq(
            0x30,
            _encode_seq(0x04, engine_id)
            + _encode_int(engine_boots)
            + _encode_int(engine_time)
            + _encode_str(username)
            + _encode_seq(0x04, auth_digest)
            + _encode_str(""),
        )
        varbind = _encode_seq(0x30, _encode_oid(oid) + b"\x05\x00")
        pdu = _encode_seq(0xA1, _encode_int(msg_id) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, varbind))
        scoped = _encode_seq(0x30, _encode_seq(0x04, engine_id) + _encode_str("") + pdu)
        return _encode_seq(0x30, _encode_int(3) + header + _encode_seq(0x04, usm) + scoped)

    raw_pkt = _pack(placeholder)
    if not use_auth:
        return raw_pkt
    kul = localize_usm_key(auth_password, engine_id, auth_proto=auth_proto)
    digest = hmac.new(kul, raw_pkt, hash_fn).digest()[:mac_len]
    return _pack(digest)


def _parse_snmpv3_response(data: bytes) -> list[tuple[str, Any]]:
    """Parse an SNMPv3 GetResponse scopedPDU into [(oid, value), ...]."""
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return []
        _, ver_raw, pos = _read_tlv(msg, 0)
        if int.from_bytes(ver_raw, "big") != 3:
            return parse_snmp_getresponse(data)
        _, _, pos = _read_tlv(msg, pos)  # msgGlobalData
        _, _, pos = _read_tlv(msg, pos)  # msgSecurityParameters
        stag, scoped, _ = _read_tlv(msg, pos)
        if stag != 0x30:
            return []
        _, _, spos = _read_tlv(scoped, 0)  # contextEngineID
        _, _, spos = _read_tlv(scoped, spos)  # contextName
        pdu_tag, pdu_val, _ = _read_tlv(scoped, spos)
        if pdu_tag != 0xA2:
            return []
        # Reuse v2c parser by wrapping PDU into synthetic v2c envelope
        synth = _encode_seq(0x30, _encode_int(1) + _encode_str("v3") + _encode_seq(0xA2, pdu_val))
        return parse_snmp_getresponse(synth)
    except Exception:
        return []


def snmpv3_walk_subtree(
    ip: str,
    root_oid: str,
    username: str,
    auth_password: str = "",
    auth_proto: str = "SHA256",
    timeout: float = 0.85,
    max_rows: int = 128,
) -> list[tuple[str, Any]]:
    """Walk an SNMP subtree using SNMPv3 USM (auto-discovers EngineID/Boots/Time)."""
    rows: list[tuple[str, Any]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_snmpv3_discovery(1), (ip, 161))
        rep, _ = sock.recvfrom(4096)
        ep = parse_snmpv3_engine_params(rep)
        if not ep:
            return rows
        engine_id, boots, etime = ep
        prefix = root_oid.rstrip(".") + "."
        cur = root_oid.rstrip(".")
        mid = 20
        for _ in range(max_rows):
            mid += 1
            pkt = build_snmpv3_auth_getnext(
                cur,
                username=username,
                auth_password=auth_password,
                engine_id=engine_id,
                engine_boots=boots,
                engine_time=etime,
                auth_proto=auth_proto,
                msg_id=mid,
            )
            sock.sendto(pkt, (ip, 161))
            resp, _ = sock.recvfrom(4096)
            vbs = _parse_snmpv3_response(resp)
            if not vbs:
                break
            next_oid, val = vbs[0]
            if not next_oid.startswith(prefix) or next_oid == cur:
                break
            rows.append((next_oid, val))
            cur = next_oid
    except Exception:
        pass
    finally:
        sock.close()
    return rows


# ------------------------------------------------------------------
# Switch Front-Panel Telemetry Aggregator
# ------------------------------------------------------------------
def _fmt_speed(mbps: int) -> str:
    if mbps <= 0:
        return "—"
    if mbps >= 1000:
        g = mbps / 1000.0
        return f"{int(g)}G" if g == int(g) else f"{g:.1f}G"
    return f"{mbps}M"


def query_switch_front_panel(
    switch_ip: str,
    hosts: list[HostRecord] | None = None,
    snmp_version: str = "2c",
    community: str = "public",
    v3_user: str = "",
    v3_auth_pass: str = "",
    v3_auth_proto: str = "SHA256",
    timeout: float = 0.75,
) -> dict[str, Any]:
    """Fetch complete physical port status, link speed, traffic counters, PoE state, and connected hosts for a switch."""

    def _walk(oid: str, limit: int = 128) -> list[tuple[str, Any]]:
        if snmp_version == "3" and v3_user:
            return snmpv3_walk_subtree(
                switch_ip,
                oid,
                username=v3_user,
                auth_password=v3_auth_pass,
                auth_proto=v3_auth_proto,
                timeout=timeout,
                max_rows=limit,
            )
        return snmp_walk_subtree(switch_ip, oid, community=community, timeout=timeout, max_rows=limit)

    names: dict[int, str] = {}
    for oid, val in _walk(OID_IF_NAME, 128):
        try:
            names[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
        except Exception:
            pass
    descrs: dict[int, str] = {}
    for oid, val in _walk(OID_IF_DESCR, 128):
        try:
            descrs[int(oid.rsplit(".", 1)[-1])] = str(val).strip()
        except Exception:
            pass

    if not names and not descrs:
        return {
            "switch_ip": switch_ip,
            "ports": [],
            "summary": "No SNMP response (verify SNMPv2c community or SNMPv3 credentials and UDP 161 reachability).",
            "error": "No SNMP response",
        }

    if_types: dict[int, int] = {}
    for oid, val in _walk(OID_IF_TYPE, 128):
        try:
            if isinstance(val, int):
                if_types[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass

    oper_st: dict[int, int] = {}
    for oid, val in _walk(OID_IF_OPER_STATUS, 128):
        try:
            if isinstance(val, int):
                oper_st[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass

    admin_st: dict[int, int] = {}
    for oid, val in _walk(OID_IF_ADMIN_STATUS, 128):
        try:
            if isinstance(val, int):
                admin_st[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass

    speeds_mbps: dict[int, int] = {}
    for oid, val in _walk(OID_IF_HIGH_SPEED, 128):
        try:
            if isinstance(val, int) and val > 0:
                speeds_mbps[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass
    if not speeds_mbps:
        for oid, val in _walk(OID_IF_SPEED, 128):
            try:
                if isinstance(val, int) and val > 0:
                    speeds_mbps[int(oid.rsplit(".", 1)[-1])] = val // 1_000_000
            except Exception:
                pass

    in_oct: dict[int, int] = {}
    for oid, val in _walk(OID_IF_IN_OCTETS, 128):
        try:
            if isinstance(val, int):
                in_oct[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass
    out_oct: dict[int, int] = {}
    for oid, val in _walk(OID_IF_OUT_OCTETS, 128):
        try:
            if isinstance(val, int):
                out_oct[int(oid.rsplit(".", 1)[-1])] = val
        except Exception:
            pass

    # PoE detection (POWER-ETHERNET-MIB indexed by group.port)
    poe_status_by_port: dict[int, str] = {}
    for oid, val in _walk(OID_POE_DETECT_STATUS, 96):
        try:
            pnum = int(oid.rsplit(".", 1)[-1])
            if isinstance(val, int):
                poe_status_by_port[pnum] = POE_STATUS_LABELS.get(val, f"Code {val}")
        except Exception:
            pass
    poe_class_by_port: dict[int, str] = {}
    for oid, val in _walk(OID_POE_POWER_CLASS, 96):
        try:
            pnum = int(oid.rsplit(".", 1)[-1])
            if isinstance(val, int):
                poe_class_by_port[pnum] = POE_CLASS_MAX_WATTS.get(val, "")
        except Exception:
            pass
    poe_mw_by_port: dict[int, float] = {}
    for oid, val in _walk(OID_POE_CISCO_MW, 96):
        try:
            pnum = int(oid.rsplit(".", 1)[-1])
            if isinstance(val, int) and val > 0:
                poe_mw_by_port[pnum] = round(val / 1000.0, 1)
        except Exception:
            pass

    # Cross-reference connected hosts mapped to this switch
    clients_by_port: dict[str, list[str]] = {}
    for h in (hosts or []):
        if h.upstream_switch_ip == switch_ip and h.upstream_port_name:
            base_pn = h.upstream_port_name.split("(")[0].strip().lower()
            clients_by_port.setdefault(base_pn, []).append(f"{h.display_name()} ({h.ip})")

    all_idx = sorted(set(names.keys()) | set(descrs.keys()))
    ports: list[dict[str, Any]] = []
    up_cnt = 0
    poe_cnt = 0
    total_poe_w = 0.0
    eth_seq = 0

    for idx in all_idx:
        pname = names.get(idx) or descrs.get(idx) or f"Port {idx}"
        itype = if_types.get(idx, 6)
        # Filter out loopback (24), tunnel (131), and virtual VLAN/CPU interfaces when physical ports exist
        low_n = pname.lower()
        if itype == 24 or low_n.startswith(("lo", "null", "sit", "gre")):
            continue
        is_phys = itype in (6, 62, 69, 117) or any(
            low_n.startswith(p) for p in ("gi", "fa", "te", "tw", "eth", "en", "swp", "sfp", "port", "ge-", "xe-", "1/", "0/")
        )
        if not is_phys and len(all_idx) > 8:
            continue
        eth_seq += 1
        is_up = oper_st.get(idx) == 1
        is_admin_down = admin_st.get(idx) == 2
        if is_up:
            up_cnt += 1
        spd = speeds_mbps.get(idx, 0) if is_up else 0
        poe_st = poe_status_by_port.get(eth_seq) or poe_status_by_port.get(idx, "")
        poe_cls = poe_class_by_port.get(eth_seq) or poe_class_by_port.get(idx, "")
        poe_w = poe_mw_by_port.get(eth_seq) or poe_mw_by_port.get(idx)
        poe_active = poe_st == "Delivering PoE" or (poe_w is not None and poe_w > 0)
        if poe_active:
            poe_cnt += 1
            if poe_w:
                total_poe_w += poe_w
        connected = clients_by_port.get(low_n, []) or clients_by_port.get(f"port {eth_seq}", [])
        ports.append({
            "if_index": idx,
            "seq": eth_seq,
            "name": pname,
            "descr": descrs.get(idx, pname),
            "up": is_up,
            "admin_down": is_admin_down,
            "speed_mbps": spd,
            "speed_label": _fmt_speed(spd),
            "in_mb": round(in_oct.get(idx, 0) / (1024 * 1024), 1),
            "out_mb": round(out_oct.get(idx, 0) / (1024 * 1024), 1),
            "poe_active": poe_active,
            "poe_status": poe_st or ("Active" if poe_active else ""),
            "poe_watts": poe_w,
            "poe_class": poe_cls,
            "connected_hosts": connected,
        })

    poe_part = f" · {poe_cnt} PoE active" + (f" ({total_poe_w:.1f}W)" if total_poe_w > 0 else "") if poe_cnt else ""
    summary = f"{len(ports)} physical port(s) · {up_cnt} UP / {len(ports) - up_cnt} DOWN{poe_part}"
    return {
        "switch_ip": switch_ip,
        "snmp_version": snmp_version,
        "ports": ports,
        "up_count": up_cnt,
        "poe_count": poe_cnt,
        "total_poe_watts": round(total_poe_w, 1),
        "summary": summary,
        "error": "",
    }
