"""Opt-In Read-Only Active Directory / LDAPv3 (RFC 4511) Computer Enricher (Pure Python Stdlib).

Zero external `python-ldap` dependency: encodes minimal RFC 4511 BER BindRequest and
SearchRequest (`objectClass=computer`) over TCP 389 (LDAP) or TCP 636 (LDAPS) to enrich
domain-joined Windows hosts with AD Computer Name, Operating System, Description, and OU.
"""

from __future__ import annotations

import socket
import ssl
from typing import Any

from .models import HostRecord
from .snmp_portmap import _ber_len, _encode_int, _encode_seq, _read_tlv


def _ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_str(s: str, tag: int = 0x04) -> bytes:
    return _ber_tlv(tag, s.encode("utf-8"))


def _ber_bool(val: bool) -> bytes:
    return b"\x01\x01" + (b"\xff" if val else b"\x00")


def _ber_enum(val: int) -> bytes:
    return b"\x0a\x01" + bytes([val & 0xFF])


def build_ldap_simple_bind(msg_id: int, bind_dn: str, password: str) -> bytes:
    """Build an RFC 4511 LDAPv3 Simple BindRequest packet."""
    bind_body = _encode_int(3) + _ber_str(bind_dn) + _ber_str(password, tag=0x80)
    return _encode_seq(0x30, _encode_int(msg_id) + _ber_tlv(0x60, bind_body))


def build_ldap_computer_search(msg_id: int, base_dn: str, size_limit: int = 250) -> bytes:
    """Build an RFC 4511 LDAPv3 subtree SearchRequest for `(objectClass=computer)`."""
    # Filter: equalityMatch [3] (0xA3) { attributeDesc "objectClass", assertionValue "computer" }
    filt = _ber_tlv(0xA3, _ber_str("objectClass") + _ber_str("computer"))
    attrs = _encode_seq(
        0x30,
        b"".join(_ber_str(a) for a in ("cn", "dNSHostName", "operatingSystem", "description")),
    )
    req_body = (
        _ber_str(base_dn)
        + _ber_enum(2)           # wholeSubtree
        + _ber_enum(0)           # neverDerefAliases
        + _encode_int(size_limit)
        + _encode_int(8)         # timeLimit 8s
        + _ber_bool(False)       # typesOnly
        + filt
        + attrs
    )
    return _encode_seq(0x30, _encode_int(msg_id) + _ber_tlv(0x63, req_body))


def parse_ldap_messages(raw: bytes) -> list[tuple[int, int, bytes]]:
    """Decode a stream of BER LDAPMessage frames into [(msg_id, op_tag, op_body), ...]."""
    out: list[tuple[int, int, bytes]] = []
    pos = 0
    n = len(raw)
    while pos < n:
        try:
            tag, body, nxt = _read_tlv(raw, pos)
            if tag != 0x30:
                break
            _, mid_raw, bpos = _read_tlv(body, 0)
            op_tag, op_body, _ = _read_tlv(body, bpos)
            mid = int.from_bytes(mid_raw, "big", signed=True) if mid_raw else 0
            out.append((mid, op_tag, op_body))
            pos = nxt
        except Exception:
            break
    return out


def parse_ldap_search_entry(op_body: bytes) -> dict[str, Any]:
    """Decode an RFC 4511 SearchResultEntry (tag 0x64) into {dn, ou, cn, dns_hostname, os, description}."""
    _, dn_raw, pos = _read_tlv(op_body, 0)
    dn = dn_raw.decode("utf-8", errors="ignore")
    _, attrs_raw, _ = _read_tlv(op_body, pos)
    attrs: dict[str, str] = {}
    apos = 0
    while apos < len(attrs_raw):
        atag, abody, apos = _read_tlv(attrs_raw, apos)
        if atag != 0x30:
            continue
        _, k_raw, ipos = _read_tlv(abody, 0)
        _, vals_raw, _ = _read_tlv(abody, ipos)
        k = k_raw.decode("utf-8", errors="ignore").lower()
        if vals_raw:
            _, v_raw, _ = _read_tlv(vals_raw, 0)
            attrs[k] = v_raw.decode("utf-8", errors="ignore").strip()
    ous = [p.split("=", 1)[1] for p in dn.split(",") if p.strip().upper().startswith("OU=") and "=" in p]
    return {
        "dn": dn,
        "ou": " / ".join(ous),
        "cn": attrs.get("cn", ""),
        "dns_hostname": attrs.get("dnshostname", ""),
        "os": attrs.get("operatingsystem", ""),
        "description": attrs.get("description", ""),
    }


def query_ad_computers(
    server_ip: str,
    base_dn: str,
    bind_dn: str = "",
    password: str = "",
    port: int = 389,
    use_ssl: bool = False,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Query Active Directory / LDAPv3 for computer accounts and return structured records."""
    if not server_ip.strip() or not base_dn.strip():
        return {"computers": [], "error": "LDAP server IP and Base DN (e.g. DC=corp,DC=local) are required."}

    sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((server_ip.strip(), int(port)), timeout=timeout)
        if use_ssl or int(port) == 636:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=server_ip.strip())
        else:
            sock = raw_sock
        sock.settimeout(timeout)

        # 1) Bind
        sock.sendall(build_ldap_simple_bind(1, bind_dn.strip(), password))
        bind_resp = sock.recv(4096)
        msgs = parse_ldap_messages(bind_resp)
        if not msgs or msgs[0][1] != 0x61:
            return {"computers": [], "error": "Unexpected LDAP BindResponse."}
        _, rc_raw, _ = _read_tlv(msgs[0][2], 0)
        rc = int.from_bytes(rc_raw, "big") if rc_raw else -1
        if rc != 0:
            return {"computers": [], "error": f"LDAP Bind rejected (resultCode={rc}). Verify Bind DN / password."}

        # 2) Search objectClass=computer
        sock.sendall(build_ldap_computer_search(2, base_dn.strip()))
        buf = bytearray()
        computers: list[dict[str, Any]] = []
        done = False
        while not done:
            chunk = sock.recv(16384)
            if not chunk:
                break
            buf.extend(chunk)
            for _mid, op_tag, op_body in parse_ldap_messages(bytes(buf)):
                if op_tag == 0x65:  # SearchResultDone
                    done = True
                    break
        for _mid, op_tag, op_body in parse_ldap_messages(bytes(buf)):
            if op_tag == 0x64:
                computers.append(parse_ldap_search_entry(op_body))
        return {"computers": computers, "error": ""}
    except Exception as e:
        return {"computers": [], "error": str(e)}
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def enrich_hosts_with_ad(hosts: list[HostRecord], ad_computers: list[dict[str, Any]]) -> int:
    """Match discovered hosts against AD computer records by short hostname or FQDN, enriching OS & notes."""
    lookup: dict[str, dict[str, Any]] = {}
    for c in ad_computers:
        cn = str(c.get("cn") or "").strip().lower()
        fqdn = str(c.get("dns_hostname") or "").strip().lower()
        if cn:
            lookup[cn] = c
        if fqdn:
            lookup[fqdn] = c
            lookup[fqdn.split(".")[0]] = c

    matched = 0
    for h in hosts:
        candidates = {
            h.display_name().lower(),
            (h.best_name or "").lower(),
            (h.best_name or "").lower().split(".")[0],
        }
        for nb in (h.netbios or []):
            candidates.add(nb.lower())
        hit = next((lookup[k] for k in candidates if k and k in lookup), None)
        if not hit:
            continue
        matched += 1
        if hit.get("os") and not h.os_guess:
            h.os_guess = str(hit["os"])
        ad_tag = " · ".join(x for x in (hit.get("ou"), hit.get("description")) if x)
        if ad_tag and ad_tag not in (h.notes or ""):
            h.notes = (f"{h.notes} | AD: {ad_tag}" if h.notes else f"AD: {ad_tag}").strip()
        if "AD" not in h.discovery_tags:
            h.discovery_tags.append("AD")
    return matched
