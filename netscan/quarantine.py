"""Opt-In Authorized Infrastructure Quarantine & Release Engine (Pure Python Stdlib).

Zero ARP spoofing: isolates or releases unauthorized LAN hosts cleanly through real
network management interfaces, guarded by mandatory exact-target confirmation:
1. Managed Switch Port Admin-Down / Up via RFC 1157 SNMPv2c SET (`IF-MIB::ifAdminStatus`)
2. UniFi OS / Network Controller API (`block-sta` / `unblock-sta` by MAC)
3. AdGuard Home Client Pause / Resume (`/control/access/list` + `/control/access/set`)
4. OPNsense Firewall Alias Add / Delete (`/api/firewall/alias_util/{add,delete}/<alias>`)

Never stores credentials on disk; every action is strictly opt-in and logged to Timeline.
"""

from __future__ import annotations

import base64
import json
import random
import re
import socket
import ssl
import struct
import urllib.error
import urllib.request
from typing import Any

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def validate_quarantine_confirmation(target: str, confirm_input: str) -> tuple[bool, str]:
    """Require exact target IP or MAC confirmation before executing any isolation/release action."""
    t = (target or "").strip().lower()
    c = (confirm_input or "").strip().lower()
    if not t:
        return False, "Target IP or MAC is required."
    if c != t:
        return False, f"Confirmation mismatch: type exact target '{target.strip()}' to authorize."
    return True, ""


# ------------------------------------------------------------------
# 1. Pure-Stdlib SNMPv2c SET (`IF-MIB::ifAdminStatus.<ifIndex>`)
# ------------------------------------------------------------------
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    chunks = bytearray()
    while n > 0:
        chunks.append(n & 0xFF)
        n >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def _ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(v: int) -> bytes:
    if v == 0:
        return _ber_tlv(0x02, b"\x00")
    out = bytearray()
    x = v
    while x > 0:
        out.append(x & 0xFF)
        x >>= 8
    if out[-1] & 0x80:
        out.append(0)
    out.reverse()
    return _ber_tlv(0x02, bytes(out))


def _ber_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid_str}")
    body = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            body.append(p)
        else:
            enc = [p & 0x7F]
            p >>= 7
            while p > 0:
                enc.append((p & 0x7F) | 0x80)
                p >>= 7
            body.extend(reversed(enc))
    return _ber_tlv(0x06, bytes(body))


def build_snmpv2c_set_int_packet(
    community: str,
    oid: str,
    value: int,
    request_id: int | None = None,
) -> bytes:
    """Construct an RFC 1905 SNMPv2c SetRequest-PDU (0xA3) for an INTEGER OID."""
    rid = request_id if request_id is not None else random.randint(1000, 0x7FFFFFFF)
    varbind = _ber_tlv(0x30, _ber_oid(oid) + _ber_int(value))
    varbind_list = _ber_tlv(0x30, varbind)
    pdu_body = _ber_int(rid) + _ber_int(0) + _ber_int(0) + varbind_list
    pdu = _ber_tlv(0xA3, pdu_body)
    msg = _ber_int(1) + _ber_tlv(0x04, community.encode("utf-8")) + pdu
    return _ber_tlv(0x30, msg)


def parse_snmp_set_response_error_status(data: bytes) -> tuple[bool, int]:
    """Minimal BER parser extracting error-status integer from an SNMP GetResponse-PDU (0xA2)."""
    idx = data.find(b"\xa2")
    if idx < 0 or idx + 4 >= len(data):
        return False, -1
    pos = idx + 1
    ln = data[pos]
    pos += 1
    if ln & 0x80:
        pos += ln & 0x7F
    # Skip request-id INTEGER
    if pos >= len(data) or data[pos] != 0x02:
        return False, -1
    rid_len = data[pos + 1]
    pos += 2 + rid_len
    # Read error-status INTEGER
    if pos + 2 >= len(data) or data[pos] != 0x02:
        return False, -1
    es_len = data[pos + 1]
    err_status = int.from_bytes(data[pos + 2 : pos + 2 + es_len], "big")
    return (err_status == 0), err_status


def set_snmp_port_admin_status(
    switch_ip: str,
    if_index: int,
    community: str,
    quarantine: bool = True,
    port: int = 161,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Set `IF-MIB::ifAdminStatus.<ifIndex>` to 2 (down) to quarantine or 1 (up) to release."""
    if not switch_ip or int(if_index) <= 0 or not community:
        return {"ok": False, "error": "Switch IP, positive ifIndex, and read-write SNMP community are required."}
    oid = f"1.3.6.1.2.1.2.2.1.7.{int(if_index)}"
    val = 2 if quarantine else 1  # RFC 2863: 1=up, 2=down
    pkt = build_snmpv2c_set_int_packet(community, oid, val)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (switch_ip.strip(), int(port)))
        resp, _ = sock.recvfrom(2048)
        ok, err_code = parse_snmp_set_response_error_status(resp)
        action = "quarantined (port admin-down)" if quarantine else "released (port admin-up)"
        if ok:
            return {"ok": True, "provider": "snmp", "detail": f"Switch {switch_ip} ifIndex {if_index} {action}.", "error": ""}
        return {"ok": False, "provider": "snmp", "error": f"Switch rejected SNMP SET (error-status={err_code}; verify RW community)."}
    except Exception as e:
        return {"ok": False, "provider": "snmp", "error": str(e)}
    finally:
        sock.close()


# ------------------------------------------------------------------
# 2. AdGuard Home Client Pause / Unpause
# ------------------------------------------------------------------
def adguard_quarantine_client(
    base_url: str,
    username: str,
    password: str,
    client_id: str,
    quarantine: bool = True,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Add or remove a client IP/MAC in AdGuard Home's `disallowed_clients` access list."""
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return {"ok": False, "provider": "adguard", "error": "AdGuard Home URL is required."}
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json", "User-Agent": "LANsCAN-Quarantine/1.7"}
    try:
        req_get = urllib.request.Request(f"{url}/control/access/list", headers=headers, method="GET")
        with urllib.request.urlopen(req_get, timeout=timeout) as r:
            cur = json.loads(r.read(1_000_000).decode("utf-8", errors="ignore"))
        disallowed = list(cur.get("disallowed_clients") or [])
        cid = client_id.strip()
        if quarantine:
            if cid not in disallowed:
                disallowed.append(cid)
        else:
            disallowed = [x for x in disallowed if x.strip().lower() != cid.lower()]
        body = json.dumps({
            "allowed_clients": cur.get("allowed_clients") or [],
            "disallowed_clients": disallowed,
            "blocked_hosts": cur.get("blocked_hosts") or [],
        }).encode("utf-8")
        req_set = urllib.request.Request(f"{url}/control/access/set", data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req_set, timeout=timeout) as r2:
            ok = 200 <= r2.status < 300
        act = "paused in AdGuard Home disallowed_clients" if quarantine else "released from AdGuard Home disallowed_clients"
        return {"ok": ok, "provider": "adguard", "detail": f"{cid} {act}.", "error": "" if ok else "AdGuard Home rejected request."}
    except Exception as e:
        return {"ok": False, "provider": "adguard", "error": str(e)}


# ------------------------------------------------------------------
# 3. OPNsense Firewall Alias Add / Remove
# ------------------------------------------------------------------
def opnsense_quarantine_ip(
    base_url: str,
    api_key: str,
    api_secret: str,
    alias_name: str,
    ip: str,
    quarantine: bool = True,
    verify_tls: bool = False,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Add or delete an IP address in a configured OPNsense quarantine firewall alias."""
    url = (base_url or "").strip().rstrip("/")
    if not url or not alias_name.strip():
        return {"ok": False, "provider": "opnsense", "error": "OPNsense URL and firewall alias name are required."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    auth = base64.b64encode(f"{api_key}:{api_secret}".encode("utf-8")).decode("ascii")
    op = "add" if quarantine else "delete"
    endpoint = f"{url}/api/firewall/alias_util/{op}/{alias_name.strip()}"
    body = json.dumps({"address": ip.strip()}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Authorization": f"Basic {auth}", "Content-Type": "application/json", "User-Agent": "LANsCAN-Quarantine/1.7"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            ok = 200 <= resp.status < 300
        act = f"added to OPNsense alias '{alias_name}'" if quarantine else f"removed from OPNsense alias '{alias_name}'"
        return {"ok": ok, "provider": "opnsense", "detail": f"{ip} {act}.", "error": "" if ok else f"HTTP {resp.status}"}
    except Exception as e:
        return {"ok": False, "provider": "opnsense", "error": str(e)}


# ------------------------------------------------------------------
# 4. UniFi OS / Network Controller Client Block / Unblock
# ------------------------------------------------------------------
def unifi_quarantine_mac(
    base_url: str,
    username: str,
    password: str,
    mac: str,
    site: str = "default",
    quarantine: bool = True,
    verify_tls: bool = False,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Block or unblock a client MAC via the UniFi OS / Network Controller API (`block-sta` / `unblock-sta`)."""
    url = (base_url or "").strip().rstrip("/")
    mac_l = (mac or "").strip().lower()
    if not url or not _MAC_RE.match(mac_l):
        return {"ok": False, "provider": "unifi", "error": "UniFi URL and valid MAC address (aa:bb:cc:dd:ee:ff) are required."}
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
    csrf = ""
    is_unifi_os = True
    try:
        lreq = urllib.request.Request(
            f"{url}/api/auth/login",
            data=login_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(lreq, timeout=timeout) as lresp:
            csrf = lresp.headers.get("X-CSRF-Token", "")
    except Exception:
        is_unifi_os = False
        try:
            lreq2 = urllib.request.Request(
                f"{url}/api/login",
                data=login_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(lreq2, timeout=timeout):
                pass
        except Exception as e2:
            return {"ok": False, "provider": "unifi", "error": f"UniFi login failed: {e2}"}

    cmd_path = f"/proxy/network/api/s/{site}/cmd/stamgr" if is_unifi_os else f"/api/s/{site}/cmd/stamgr"
    cmd_body = json.dumps({"cmd": "block-sta" if quarantine else "unblock-sta", "mac": mac_l}).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    try:
        creq = urllib.request.Request(f"{url}{cmd_path}", data=cmd_body, headers=hdrs, method="POST")
        with opener.open(creq, timeout=timeout) as cresp:
            ok = 200 <= cresp.status < 300
        act = "blocked on UniFi Controller" if quarantine else "unblocked on UniFi Controller"
        return {"ok": ok, "provider": "unifi", "detail": f"MAC {mac_l} {act}.", "error": "" if ok else f"HTTP {cresp.status}"}
    except Exception as e:
        return {"ok": False, "provider": "unifi", "error": str(e)}


def execute_quarantine_action(
    provider: str,
    target_id: str,
    confirm_input: str,
    quarantine: bool = True,
    **kwargs: Any,
) -> dict[str, Any]:
    """Unified confirmation-guarded quarantine/release entry point."""
    ok_conf, err_conf = validate_quarantine_confirmation(target_id, confirm_input)
    if not ok_conf:
        return {"ok": False, "provider": provider, "error": err_conf}
    p = (provider or "").strip().lower()
    if p == "snmp":
        return set_snmp_port_admin_status(
            switch_ip=str(kwargs.get("switch_ip") or ""),
            if_index=int(kwargs.get("if_index") or 0),
            community=str(kwargs.get("community") or ""),
            quarantine=quarantine,
        )
    if p == "adguard":
        return adguard_quarantine_client(
            base_url=str(kwargs.get("base_url") or ""),
            username=str(kwargs.get("username") or ""),
            password=str(kwargs.get("password") or ""),
            client_id=target_id,
            quarantine=quarantine,
        )
    if p == "opnsense":
        return opnsense_quarantine_ip(
            base_url=str(kwargs.get("base_url") or ""),
            api_key=str(kwargs.get("username") or ""),
            api_secret=str(kwargs.get("password") or ""),
            alias_name=str(kwargs.get("alias_name") or "LANsCAN_Quarantine"),
            ip=target_id,
            quarantine=quarantine,
        )
    if p == "unifi":
        return unifi_quarantine_mac(
            base_url=str(kwargs.get("base_url") or ""),
            username=str(kwargs.get("username") or ""),
            password=str(kwargs.get("password") or ""),
            mac=target_id,
            site=str(kwargs.get("site") or "default"),
            quarantine=quarantine,
        )
    return {"ok": False, "provider": provider, "error": f"Unknown quarantine provider: {provider}"}
