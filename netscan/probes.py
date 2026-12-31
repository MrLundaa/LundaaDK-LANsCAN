"""Extra protocol probes: SNMP, safe IPP printer info, SMB/NFS, IPv6, full TLS cert audit, favicon & unauth checks."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

IS_WINDOWS = sys.platform == "win32"


def _subproc_kwargs() -> dict[str, Any]:
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


# ------------------------------------------------------------------
# Pure-Python SNMP v2c GET (UDP 161) — zero external dependencies!
# ------------------------------------------------------------------
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _encode_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.strip(".").split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        chunks = []
        while p > 0:
            chunks.append(p & 0x7F)
            p >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _ber_tlv(0x06, bytes(out))


def _build_snmp_get(community: str, oids: list[str], req_id: int = 1001) -> bytes:
    varbinds = b"".join(_ber_tlv(0x30, _encode_oid(o) + b"\x05\x00") for o in oids)
    vb_seq = _ber_tlv(0x30, varbinds)
    pdu_body = (
        _ber_tlv(0x02, req_id.to_bytes(2, "big"))
        + _ber_tlv(0x02, b"\x00")
        + _ber_tlv(0x02, b"\x00")
        + vb_seq
    )
    pdu = _ber_tlv(0xA0, pdu_body)
    msg = _ber_tlv(0x02, b"\x01") + _ber_tlv(0x04, community.encode("ascii")) + pdu
    return _ber_tlv(0x30, msg)


def _decode_ber_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    num_bytes = first & 0x7F
    val = int.from_bytes(data[pos:pos + num_bytes], "big")
    return val, pos + num_bytes


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    nums = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            nums.append(val)
            val = 0
    return ".".join(str(x) for x in nums)


SNMP_ENTERPRISE_VENDORS: dict[int, str] = {
    9: "Cisco Systems",
    11: "HP / HPE ProCurve",
    43: "3Com / HPE",
    171: "D-Link",
    207: "Allied Telesis",
    318: "APC (Schneider Electric)",
    368: "Axis Communications",
    674: "Dell PowerSwitch",
    890: "Zyxel",
    1602: "Canon",
    1916: "Extreme Networks",
    1991: "Brocade / Ruckus",
    2011: "Huawei",
    2435: "Brother Industries",
    2636: "Juniper Networks",
    4413: "Broadcom / UniFi Switch",
    4526: "Netgear",
    6574: "Synology",
    8072: "Net-SNMP (Linux)",
    11863: "TP-Link",
    12356: "Fortinet",
    14823: "Aruba Networks",
    14988: "MikroTik",
    24681: "QNAP Systems",
    25053: "Ruckus Wireless",
    29671: "Cisco Meraki",
    39165: "Hikvision",
    41112: "Ubiquiti Inc.",
    47196: "Aruba / HPE",
}


def enterprise_vendor_from_oid(oid: str) -> str:
    m = re.match(r"^1\.3\.6\.1\.4\.1\.(\d+)", oid.strip())
    if not m:
        return ""
    return SNMP_ENTERPRISE_VENDORS.get(int(m.group(1)), "")


def probe_snmp(ip: str, communities: tuple[str, ...] = ("public", "private")) -> dict[str, Any] | None:
    """Query standard SNMPv2c system + Bridge MIB OIDs (sysDescr, sysObjectID, sysUpTime, sysName, sysLocation, sysServices, dot1dBaseNumPorts)."""
    oids = [
        "1.3.6.1.2.1.1.1.0",   # sysDescr
        "1.3.6.1.2.1.1.2.0",   # sysObjectID
        "1.3.6.1.2.1.1.3.0",   # sysUpTime
        "1.3.6.1.2.1.1.5.0",   # sysName
        "1.3.6.1.2.1.1.6.0",   # sysLocation
        "1.3.6.1.2.1.1.7.0",   # sysServices (bit 1 = L2 switch/bridge, bit 2 = L3 router)
        "1.3.6.1.2.1.17.1.2.0",  # dot1dBaseNumPorts (IEEE 802.1D Bridge MIB port count!)
    ]
    oid_names = {
        "1.3.6.1.2.1.1.1.0": "sysDescr",
        "1.3.6.1.2.1.1.2.0": "sysObjectID",
        "1.3.6.1.2.1.1.3.0": "sysUpTime",
        "1.3.6.1.2.1.1.5.0": "sysName",
        "1.3.6.1.2.1.1.6.0": "sysLocation",
        "1.3.6.1.2.1.1.7.0": "sysServices",
        "1.3.6.1.2.1.17.1.2.0": "bridgePorts",
    }
    for comm in communities:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.8)
        try:
            pkt = _build_snmp_get(comm, oids)
            sock.sendto(pkt, (ip, 161))
            data, _ = sock.recvfrom(4096)
            if not data or data[0] != 0x30:
                continue
            res = _parse_snmp_varbinds(data, oid_names)
            if res:
                res["community"] = comm
                if res.get("sysObjectID"):
                    ev = enterprise_vendor_from_oid(str(res["sysObjectID"]))
                    if ev:
                        res["enterpriseVendor"] = ev
                return res
        except Exception:
            pass
        finally:
            sock.close()
    return None


def _parse_snmp_varbinds(data: bytes, oid_names: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        # Top SEQUENCE
        pos = 1
        _, pos = _decode_ber_len(data, pos)
        # Skip version INTEGER
        ln, pos = _decode_ber_len(data, pos + 1)
        pos += ln
        # Skip community OCTET STRING
        ln, pos = _decode_ber_len(data, pos + 1)
        pos += ln
        # GetResponse PDU (0xA2)
        if data[pos] != 0xA2:
            return out
        _, pos = _decode_ber_len(data, pos + 1)
        # Skip req_id, err_status, err_index
        for _ in range(3):
            ln, pos = _decode_ber_len(data, pos + 1)
            pos += ln
        # Varbind list SEQUENCE
        if data[pos] != 0x30:
            return out
        vbl_len, pos = _decode_ber_len(data, pos + 1)
        end = pos + vbl_len
        while pos < end:
            if data[pos] != 0x30:
                break
            vb_len, pos = _decode_ber_len(data, pos + 1)
            vb_end = pos + vb_len
            if data[pos] != 0x06:
                pos = vb_end
                continue
            oid_len, pos = _decode_ber_len(data, pos + 1)
            oid_str = _decode_oid(data[pos:pos + oid_len])
            pos += oid_len
            vtag = data[pos]
            vlen, pos = _decode_ber_len(data, pos + 1)
            vraw = data[pos:pos + vlen]
            pos = vb_end
            field_name = oid_names.get(oid_str)
            if not field_name:
                continue
            if vtag == 0x04:  # OCTET STRING
                txt = vraw.decode("utf-8", errors="ignore").strip()
                if txt:
                    out[field_name] = txt[:200]
            elif vtag == 0x06:  # OBJECT IDENTIFIER (sysObjectID)
                oid_val = _decode_oid(vraw)
                if oid_val:
                    out[field_name] = oid_val
            elif vtag == 0x02:  # INTEGER (sysServices, dot1dBaseNumPorts)
                if vraw:
                    out[field_name] = int.from_bytes(vraw, "big", signed=True)
            elif vtag == 0x43:  # TimeTicks (hundredths of a second)
                ticks = int.from_bytes(vraw, "big")
                secs = ticks // 100
                days, rem = divmod(secs, 86400)
                hrs, rem = divmod(rem, 3600)
                out[field_name] = f"{days}d {hrs}h" if days else f"{hrs}h {rem // 60}m"
    except Exception:
        pass
    return out


# ------------------------------------------------------------------
# Safe IPP Printer Attribute Query (TCP 631 — NEVER touches 9100!)
# ------------------------------------------------------------------
def _ipp_attr(tag: int, name: str, value: str) -> bytes:
    nb = name.encode("utf-8")
    vb = value.encode("utf-8")
    return struct.pack("!BH", tag, len(nb)) + nb + struct.pack("!H", len(vb)) + vb


def probe_ipp_printer(ip: str, port: int = 631) -> dict[str, Any] | None:
    """Safely query IPP Get-Printer-Attributes on port 631 (zero paper printed!)."""
    for path in ("/ipp/print", "/ipp", "/"):
        uri = f"ipp://{ip}:{port}{path}"
        body = (
            b"\x01\x01"                  # IPP version 1.1
            b"\x00\x0b"                  # Get-Printer-Attributes (0x000B)
            b"\x00\x00\x00\x01"          # Request ID 1
            b"\x01"                      # Operation attributes tag
            + _ipp_attr(0x47, "attributes-charset", "utf-8")
            + _ipp_attr(0x48, "attributes-natural-language", "en")
            + _ipp_attr(0x45, "printer-uri", uri)
            + _ipp_attr(0x44, "requested-attributes", "printer-make-and-model")
            + _ipp_attr(0x44, "", "printer-info")
            + _ipp_attr(0x44, "", "printer-location")
            + _ipp_attr(0x44, "", "printer-state-message")
            + _ipp_attr(0x44, "", "printer-name")
            + b"\x03"                    # End of attributes tag
        )
        req = urllib.request.Request(
            f"http://{ip}:{port}{path}",
            data=body,
            headers={"Content-Type": "application/ipp", "User-Agent": "LANsCAN/2.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                raw = resp.read(32768)
            parsed = _parse_ipp_response(raw)
            if parsed:
                return parsed
        except Exception:
            continue
    return None


def _parse_ipp_response(raw: bytes) -> dict[str, Any]:
    """Parse IPP binary response attributes into a clean dict."""
    if len(raw) < 9:
        return {}
    wanted = {
        "printer-make-and-model": "make_model",
        "printer-info": "info",
        "printer-location": "location",
        "printer-state-message": "state",
        "printer-name": "name",
    }
    res: dict[str, Any] = {}
    pos = 8
    n = len(raw)
    while pos < n:
        tag = raw[pos]
        pos += 1
        if tag == 0x03:  # end-of-attributes
            break
        if tag < 0x10:   # delimiter tag
            continue
        if pos + 2 > n:
            break
        nlen = struct.unpack("!H", raw[pos:pos + 2])[0]
        pos += 2
        if pos + nlen + 2 > n:
            break
        name = raw[pos:pos + nlen].decode("utf-8", errors="ignore")
        pos += nlen
        vlen = struct.unpack("!H", raw[pos:pos + 2])[0]
        pos += 2
        if pos + vlen > n:
            break
        val_raw = raw[pos:pos + vlen]
        pos += vlen
        key = wanted.get(name)
        if key and vlen > 0 and tag in (0x41, 0x42, 0x44, 0x45, 0x47, 0x48):
            val = val_raw.decode("utf-8", errors="ignore").strip()
            if val and key not in res:
                res[key] = val[:140]
    return res


# ------------------------------------------------------------------
# Full TLS Certificate Inspection (CN, SAN, Issuer, Expiry, Version)
# ------------------------------------------------------------------
def probe_tls_detailed(ip: str, port: int) -> dict[str, Any] | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Allow older TLS versions to detect weak TLS 1.0/1.1 servers!
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except Exception:
        pass
    try:
        with socket.create_connection((ip, port), timeout=1.6) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as ssock:
                tls_ver = ssock.version() or ""
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return {"tls_version": tls_ver}
                info: dict[str, Any] = {"tls_version": tls_ver, "cn": "", "sans": []}
                # 1) Pure-Python cryptography x509 parser (cross-platform, zero external CLI!)
                parsed_via_crypto = False
                try:
                    from cryptography import x509
                    from cryptography.x509.oid import NameOID
                    cert = x509.load_der_x509_certificate(der)
                    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                    if cns:
                        info["cn"] = str(cns[0].value).strip()
                    orgs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                    if orgs:
                        info["organization"] = str(orgs[0].value).strip()
                    icns = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                    if icns:
                        info["issuer"] = str(icns[0].value).strip()
                    else:
                        info["issuer"] = cert.issuer.rfc4514_string()[:80]
                    info["self_signed"] = cert.subject == cert.issuer
                    try:
                        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                        info["sans"] = list(dict.fromkeys(san_ext.value.get_values_for_type(x509.DNSName)))[:8]
                    except Exception:
                        info["sans"] = []
                    dt = getattr(cert, "not_valid_after_utc", None)
                    if dt is None:
                        dt = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
                    info["not_after"] = dt.strftime("%b %d %H:%M:%S %Y GMT")
                    info["days_left"] = (dt - datetime.datetime.now(datetime.timezone.utc)).days
                    parsed_via_crypto = True
                except Exception:
                    pass

                # 2) Fallback to openssl CLI (Linux systems without python-cryptography)
                if not parsed_via_crypto and shutil.which("openssl"):
                    p = subprocess.run(
                        [
                            "openssl", "x509", "-inform", "DER", "-noout",
                            "-subject", "-issuer", "-dates", "-ext", "subjectAltName",
                        ],
                        input=der,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=2.0,
                        **_subproc_kwargs(),
                    )
                    txt = p.stdout.decode("utf-8", errors="ignore")
                    m_sub = re.search(r"subject=([^\n]+)", txt)
                    m_iss = re.search(r"issuer=([^\n]+)", txt)
                    sub_line = m_sub.group(1).strip() if m_sub else ""
                    iss_line = m_iss.group(1).strip() if m_iss else ""

                    m_cn = re.search(r"CN\s*=\s*([^,\n/]+)", sub_line)
                    if m_cn:
                        info["cn"] = m_cn.group(1).strip()
                    m_org = re.search(r"(?:^|[,\s/])O\s*=\s*([^,\n/]+)", sub_line)
                    if m_org:
                        info["organization"] = m_org.group(1).strip().strip('"')
                    m_icn = re.search(r"CN\s*=\s*([^,\n/]+)", iss_line)
                    if m_icn:
                        info["issuer"] = m_icn.group(1).strip()
                    elif iss_line:
                        info["issuer"] = iss_line[:80]

                    info["self_signed"] = bool(sub_line and iss_line and sub_line == iss_line)

                    sans: list[str] = []
                    for m2 in re.finditer(r"DNS:([^,\s]+)", txt):
                        if m2.group(1) not in sans:
                            sans.append(m2.group(1))
                    info["sans"] = sans[:8]

                    m_after = re.search(r"notAfter=(.+)", txt)
                    if m_after:
                        dt_str = m_after.group(1).strip()
                        info["not_after"] = dt_str
                        try:
                            dt = datetime.datetime.strptime(dt_str, "%b %d %H:%M:%S %Y %Z").replace(
                                tzinfo=datetime.timezone.utc
                            )
                            info["days_left"] = (dt - datetime.datetime.now(datetime.timezone.utc)).days
                        except Exception:
                            pass
                return info
    except Exception:
        return None


# ------------------------------------------------------------------
# SMB / NFS Share & Export Discovery
# ------------------------------------------------------------------
def probe_smb(ip: str) -> dict[str, Any] | None:
    if not shutil.which("smbclient"):
        return None
    try:
        proc = subprocess.run(
            ["smbclient", "-N", "-L", f"//{ip}", "--timeout=3"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="ignore",
            timeout=5.0,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        shares: list[str] = []
        workgroup = ""
        in_shares = False
        for line in combined.splitlines():
            if "Sharename" in line and "Type" in line:
                in_shares = True
                continue
            if in_shares:
                if line.strip().startswith("---"):
                    continue
                if not line.strip() or "Reconnecting" in line or "Server" in line:
                    in_shares = False
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[1] in ("Disk", "Printer", "IPC"):
                    shares.append(f"{parts[0]} ({parts[1]})")
            m_wg = re.search(r"Workgroup\s+Master|Domain=\[([^\]]+)\]", line)
            if m_wg and m_wg.group(1):
                workgroup = m_wg.group(1)
        guest_disks = [s for s in shares if s.endswith("(Disk)") and not s.startswith("IPC$")]
        if shares or workgroup or "Anonymous login successful" in combined:
            return {
                "shares": shares[:20],
                "guest_disk_shares": guest_disks[:15],
                "anonymous_ok": "Anonymous login successful" in combined or bool(guest_disks),
                "workgroup": workgroup,
            }
    except Exception:
        pass
    return None


def probe_nfs(ip: str) -> list[str]:
    if not shutil.which("showmount"):
        return []
    try:
        out = subprocess.check_output(
            ["showmount", "-e", "--no-headers", ip],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3.5,
        )
        return [l.strip() for l in out.splitlines() if l.strip()][:20]
    except Exception:
        return []


# ------------------------------------------------------------------
# Pure-Python Cross-Platform NetBIOS (UDP 137 NBSTAT), PTR & mDNS
# ------------------------------------------------------------------
def probe_netbios_udp(ip: str, timeout: float = 0.9) -> list[str]:
    """Pure-Python NetBIOS Name Service (UDP 137) node status query — works on Windows & Linux."""
    # Transaction ID + standard NBSTAT query for wildcard '*'
    pkt = (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    names: list[str] = []
    try:
        sock.sendto(pkt, (ip, 137))
        data, _ = sock.recvfrom(2048)
        if len(data) < 57:
            return []
        num_names = data[56]
        pos = 57
        for _ in range(num_names):
            if pos + 18 > len(data):
                break
            raw_name = data[pos:pos + 15].decode("ascii", errors="ignore").strip()
            suffix = data[pos + 15]
            flags = struct.unpack("!H", data[pos + 16:pos + 18])[0]
            pos += 18
            is_group = bool(flags & 0x8000)
            if not is_group and suffix in (0x00, 0x20) and raw_name and raw_name not in names:
                names.append(raw_name)
    except Exception:
        pass
    finally:
        sock.close()
    return names


def probe_ptr_dnspython(ip: str, server_ip: str | None = None, timeout: float = 1.2) -> list[str]:
    """Cross-platform reverse DNS (PTR) lookup via pure-stdlib RFC 1035 wire client (or dnspython if present)."""
    try:
        import dns.resolver
        import dns.reversename
        res = dns.resolver.Resolver(configure=(server_ip is None))
        if server_ip:
            res.nameservers = [server_ip]
        res.lifetime = timeout
        res.timeout = timeout
        rev = dns.reversename.from_address(ip)
        ans = res.resolve(rev, "PTR")
        return [str(r).rstrip(".") for r in ans if str(r).strip()]
    except Exception:
        pass
    # 100% independent pure-stdlib RFC 1035 UDP:53 PTR fallback (requires zero external tools or libraries)
    if server_ip:
        try:
            from .net_tools import dns_lookup
            parts = ip.strip().split(".")
            if len(parts) == 4:
                arpa = ".".join(reversed(parts)) + ".in-addr.arpa"
                res_d = dns_lookup(arpa, record_types=["PTR"], server=server_ip, timeout=timeout)
                vals = [str(r.get("value") or "").rstrip(".") for r in (res_d.get("records") or []) if r.get("value")]
                if vals:
                    return list(dict.fromkeys(vals))
        except Exception:
            pass
    return []


def discover_mdns_zeroconf(target_set: set[str], duration: float = 2.6) -> dict[str, dict[str, Any]]:
    """Pure-Python mDNS service & hostname discovery using zeroconf (for Windows & minimal Linux)."""
    results: dict[str, dict[str, Any]] = {}
    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
    except Exception:
        return results

    common_types = [
        "_googlecast._tcp.local.",
        "_gmultichannel._tcp.local.",
        "_googlezone._tcp.local.",
        "_androidtvremote2._tcp.local.",
        "_weave._tcp.local.",
        "_kdeconnect._udp.local.",
        "_ihsp._tcp.local.",
        "_ihsh._udp.local.",
        "_meshcop._udp.local.",
        "_trel._udp.local.",
        "_matter._tcp.local.",
        "_matterc._udp.local.",
        "_hap._tcp.local.",
        "_homekit._tcp.local.",
        "_esphomelib._tcp.local.",
        "_home-assistant._tcp.local.",
        "_hue._tcp.local.",
        "_http._tcp.local.",
        "_https._tcp.local.",
        "_ssh._tcp.local.",
        "_sftp-ssh._tcp.local.",
        "_smb._tcp.local.",
        "_ipp._tcp.local.",
        "_ipps._tcp.local.",
        "_printer._tcp.local.",
        "_pdl-datastream._tcp.local.",
        "_workstation._tcp.local.",
        "_airplay._tcp.local.",
        "_raop._tcp.local.",
        "_apple-mobdev2._tcp.local.",
        "_companion-link._tcp.local.",
        "_device-info._tcp.local.",
        "_daap._tcp.local.",
        "_heos._tcp.local.",
        "_sonos._tcp.local.",
        "_spotify-connect._tcp.local.",
        "_octoprint._tcp.local.",
        "_moonraker._tcp.local.",
        "_mqtt._tcp.local.",
        "_coap._udp.local.",
        "_shelly._tcp.local.",
        "_wled._tcp.local.",
        "_daikin._tcp.local.",
        "_homeconnect._tcp.local.",
        "_steam-link._tcp.local.",
        "_oculusal_sp._tcp.local.",
        "_nvstream._tcp.local.",
        "_ndi._tcp.local.",
        "_netaudio-arc._udp.local.",
        "_dante-arc._udp.local.",
    ]

    class _Listener(ServiceListener):
        def add_service(self, zc: Zeroconf, stype: str, name: str) -> None:
            try:
                info = zc.get_service_info(stype, name, timeout=800)
                if not info:
                    return
                addrs = info.parsed_addresses()
                host = (info.server or "").rstrip(".")
                kv: dict[str, str] = {}
                for k, v in (info.properties or {}).items():
                    ks = k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)
                    vs = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else ("" if v is None else str(v))
                    kv[ks] = vs
                short_type = stype.removesuffix(".local.")
                short_name = name.removesuffix(f".{stype}")
                for addr in addrs:
                    if target_set and addr not in target_set:
                        continue
                    entry = results.setdefault(addr, {"hostnames": set(), "services": []})
                    if host:
                        entry["hostnames"].add(host)
                    key = (short_name, short_type, str(info.port))
                    if not any((s["name"], s["type"], s["port"]) == key for s in entry["services"]):
                        entry["services"].append({
                            "name": short_name,
                            "type": short_type,
                            "port": str(info.port),
                            "txt": " ".join(f'"{k}={v}"' for k, v in kv.items())[:240],
                            "kv": kv,
                        })
            except Exception:
                pass

        def remove_service(self, zc: Zeroconf, stype: str, name: str) -> None:
            pass

        def update_service(self, zc: Zeroconf, stype: str, name: str) -> None:
            self.add_service(zc, stype, name)

    zc = None
    try:
        zc = Zeroconf()
        listener = _Listener()
        ServiceBrowser(zc, common_types, listener)
        time.sleep(duration)
    except Exception:
        pass
    finally:
        if zc is not None:
            try:
                zc.close()
            except Exception:
                pass

    for ip in results:
        results[ip]["hostnames"] = sorted(results[ip]["hostnames"])
    return results


# ------------------------------------------------------------------
# IPv6 Neighbor Mapping (MAC -> IPv6 addresses, Linux & Windows)
# ------------------------------------------------------------------
def get_ipv6_neighbors(iface: str = "") -> dict[str, list[str]]:
    """Return mapping of lowercase MAC -> list of IPv6 addresses from kernel neighbor table."""
    by_mac: dict[str, list[str]] = {}
    if IS_WINDOWS:
        try:
            out = subprocess.check_output(
                ["netsh", "interface", "ipv6", "show", "neighbors"],
                text=True,
                stderr=subprocess.DEVNULL,
                errors="ignore",
                timeout=3.5,
                **_subproc_kwargs(),
            )
            for line in out.splitlines():
                m = re.match(r"^\s*([0-9a-fA-F:]+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
                if m:
                    ip6, mac_dash, state = m.groups()
                    if state.lower() in ("unreachable", "incomplete"):
                        continue
                    mac = mac_dash.replace("-", ":").lower()
                    lst = by_mac.setdefault(mac, [])
                    if ip6 not in lst:
                        lst.append(ip6)
        except Exception:
            pass
        return by_mac

    cmd = ["ip", "-6", "neigh", "show"]
    if iface:
        cmd.extend(["dev", iface])
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=3.0)
    except Exception:
        return {}
    for line in out.splitlines():
        parts = line.split()
        if not parts or "lladdr" not in parts:
            continue
        ip6 = parts[0]
        state = parts[-1]
        if state in ("FAILED", "INCOMPLETE"):
            continue
        idx = parts.index("lladdr")
        if idx + 1 < len(parts):
            mac = parts[idx + 1].lower()
            lst = by_mac.setdefault(mac, [])
            if ip6 not in lst:
                lst.append(ip6)
    return by_mac


# ------------------------------------------------------------------
# Unauthenticated & Exposure Checks (Redis, Docker, VNC, MQTT, FTP)
# ------------------------------------------------------------------
def check_unauth_services(ip: str, open_ports: set[int]) -> list[dict[str, Any]]:
    """Safe read-only checks for exposed/unauthenticated high-risk services."""
    findings: list[dict[str, Any]] = []

    # 1) Unauthenticated Redis (6379)
    if 6379 in open_ports:
        try:
            with socket.create_connection((ip, 6379), timeout=1.2) as s:
                s.settimeout(1.2)
                s.sendall(b"PING\r\n")
                resp = s.recv(128).decode("utf-8", errors="ignore")
                if "+PONG" in resp:
                    findings.append({
                        "severity": "critical",
                        "category": "Unauthenticated Service",
                        "title": "Unauthenticated Redis instance",
                        "detail": "Redis on TCP 6379 responded +PONG without requiring AUTH.",
                        "port": 6379,
                        "explanation": "A Redis in-memory database is listening on the network and accepts commands without a password.",
                        "impact": "Anyone on the LAN can read or delete cached data, and misconfigured Redis instances can even be abused to write files or execute code on the host.",
                        "recommendation": "Bind Redis to 127.0.0.1 in redis.conf, set a strong 'requirepass' / ACL password, and block port 6379 at the host firewall.",
                    })
        except Exception:
            pass

    # 2) Unauthenticated Docker Daemon API (2375)
    if 2375 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:2375/version", timeout=1.5) as r:
                body = r.read(2048).decode("utf-8", errors="ignore")
                if "ApiVersion" in body or "Docker" in body:
                    findings.append({
                        "severity": "critical",
                        "category": "Unauthenticated Service",
                        "title": "Unauthenticated Docker API exposed",
                        "detail": "Docker daemon on TCP 2375 answered /version without TLS/auth (full host root equivalent).",
                        "port": 2375,
                        "explanation": "The Docker Engine API is exposed over unencrypted TCP port 2375 with no authentication.",
                        "impact": "Anyone who can reach port 2375 can launch privileged containers and immediately gain full root control over the host machine.",
                        "recommendation": "Disable TCP 2375 immediately (use the local Unix socket, SSH context, or TLS client-certificate auth on port 2376).",
                    })
        except Exception:
            pass

    # 3) VNC without password (5900)
    if 5900 in open_ports:
        try:
            with socket.create_connection((ip, 5900), timeout=1.5) as s:
                s.settimeout(1.5)
                banner = s.recv(16)
                if banner.startswith(b"RFB "):
                    s.sendall(banner[:12])
                    sec = s.recv(32)
                    # RFB 3.7+: first byte is count of security types; type 1 = None (no password!)
                    if len(sec) >= 2 and sec[0] > 0:
                        types = list(sec[1:1 + sec[0]])
                        if 1 in types:
                            findings.append({
                                "severity": "critical",
                                "category": "Unauthenticated Service",
                                "title": "VNC allows passwordless login",
                                "detail": "VNC on TCP 5900 advertises RFB security type 'None' (no authentication).",
                                "port": 5900,
                                "explanation": "This VNC remote-desktop server accepts connections with no password at all.",
                                "impact": "Anyone on the network can view the screen and control the mouse and keyboard instantly.",
                                "recommendation": "Enable a strong VNC password (and TLS/SSH tunneling), or disable VNC if not needed.",
                            })
        except Exception:
            pass

    # 4) Unauthenticated MQTT Broker (1883)
    if 1883 in open_ports:
        try:
            # Minimal MQTT 3.1.1 CONNECT packet with clientId "lanscan"
            connect_pkt = (
                b"\x10\x13"          # CONNECT, remaining length 19
                b"\x00\x04MQTT"      # Protocol Name
                b"\x04"              # Protocol Level 4 (3.1.1)
                b"\x02"              # Clean session, no user/pass
                b"\x00\x05"          # Keep alive 5s
                b"\x00\x07lanscan"   # Client ID
            )
            with socket.create_connection((ip, 1883), timeout=1.2) as s:
                s.settimeout(1.2)
                s.sendall(connect_pkt)
                resp = s.recv(8)
                # CONNACK = 0x20 0x02 <flags> <return_code: 0x00 = accepted>
                if len(resp) >= 4 and resp[0] == 0x20 and resp[3] == 0x00:
                    findings.append({
                        "severity": "high",
                        "category": "Unauthenticated Service",
                        "title": "MQTT broker accepts anonymous connections",
                        "detail": "MQTT on TCP 1883 accepted a CONNECT without username/password.",
                        "port": 1883,
                        "explanation": "This smart-home/IoT MQTT message broker allows clients to connect without credentials.",
                        "impact": "Any device on the LAN can subscribe to smart-home sensor topics or publish commands to control connected IoT devices.",
                        "recommendation": "Set 'allow_anonymous false' in your MQTT broker (e.g., Mosquitto) and configure username/password authentication.",
                    })
        except Exception:
            pass

    # 5) Anonymous FTP check (21)
    if 21 in open_ports:
        try:
            with socket.create_connection((ip, 21), timeout=1.5) as s:
                s.settimeout(1.5)
                s.recv(512)
                s.sendall(b"USER anonymous\r\n")
                r1 = s.recv(512).decode("utf-8", errors="ignore")
                if r1.startswith("331") or r1.startswith("230"):
                    if r1.startswith("331"):
                        s.sendall(b"PASS anonymous@local\r\n")
                        r2 = s.recv(512).decode("utf-8", errors="ignore")
                    else:
                        r2 = r1
                    if r2.startswith("230"):
                        findings.append({
                            "severity": "high",
                            "category": "Unauthenticated Service",
                            "title": "Anonymous FTP login enabled",
                            "detail": "FTP on TCP 21 allowed login with user 'anonymous'.",
                            "port": 21,
                            "explanation": "The FTP server on port 21 accepted a login with the built-in 'anonymous' account without a real password.",
                            "impact": "Anyone on the network can browse (and potentially upload to) the exposed FTP directory without authenticating.",
                            "recommendation": "Disable anonymous FTP access in the device/server settings, or switch to authenticated SFTP.",
                        })
        except Exception:
            pass

    # 6) Unauthenticated Android Debug Bridge — ADB over TCP (5555)
    if 5555 in open_ports:
        try:
            # Read-only ADB CNXN banner check (does NOT execute any shell commands)
            ident = b"host::lanscan\x00"
            checksum = sum(ident) & 0xFFFFFFFF
            pkt = struct.pack("<IIIIII", 0x4E584E43, 0x01000000, 4096, len(ident), checksum, 0x4E584E43 ^ 0xFFFFFFFF) + ident
            with socket.create_connection((ip, 5555), timeout=1.3) as s:
                s.settimeout(1.3)
                s.sendall(pkt)
                resp = s.recv(64)
                if resp.startswith(b"CNXN"):
                    findings.append({
                        "severity": "critical",
                        "category": "Exposed Debug / Threat",
                        "title": "Unauthenticated Android ADB shell exposed (:5555)",
                        "detail": "TCP 5555 accepted ADB CNXN handshake without RSA key authentication.",
                        "port": 5555,
                        "explanation": "Android Debug Bridge (ADB) is listening over Wi-Fi/LAN on port 5555 and accepts connections without authorization. This is heavily targeted by worms and cryptominers (such as ADB.Miner).",
                        "impact": "Any device on the network can silently install apps, pull private files, or run shell commands on this Android TV, streaming box, or phone.",
                        "recommendation": "Disable 'ADB over Network' / 'USB Debugging' in Developer Options immediately, or isolate the device on a firewalled VLAN.",
                    })
                elif resp.startswith(b"AUTH"):
                    findings.append({
                        "severity": "medium",
                        "category": "Exposed Debug / Threat",
                        "title": "Android ADB over TCP enabled (:5555)",
                        "detail": "TCP 5555 responded with ADB AUTH challenge (network debugging active).",
                        "port": 5555,
                        "explanation": "Android Debug Bridge (ADB) over TCP/IP is active on this device. While it requested RSA key authentication, leaving network debugging enabled increases attack surface.",
                        "impact": "If previously authorized keys are compromised or misconfigured, remote debugging access is exposed across the LAN.",
                        "recommendation": "Disable Wireless / Network Debugging in Android Developer Options when not actively developing.",
                    })
        except Exception:
            pass

    # 7) Open Unauthenticated SOCKS5 Proxy (1080 / 9050 Tor SOCKS)
    for sp in (1080, 9050):
        if sp in open_ports:
            try:
                with socket.create_connection((ip, sp), timeout=1.2) as s:
                    s.settimeout(1.2)
                    s.sendall(b"\x05\x01\x00")  # SOCKS5, 1 method: No Authentication (0x00)
                    resp = s.recv(4)
                    if len(resp) >= 2 and resp[0] == 0x05 and resp[1] == 0x00:
                        is_tor = (sp == 9050)
                        findings.append({
                            "severity": "high",
                            "category": "Rogue Proxy / Tunnel",
                            "title": f"Unauthenticated {'Tor ' if is_tor else ''}SOCKS5 proxy exposed (:{sp})",
                            "detail": f"TCP {sp} accepted SOCKS5 NO-AUTH greeting (\\x05\\x00).",
                            "port": sp,
                            "explanation": (
                                f"An unauthenticated {'Tor ' if is_tor else ''}SOCKS5 proxy is listening on port {sp}. "
                                "Compromised hosts, malware, and rogue IoT devices frequently expose SOCKS5 proxies to tunnel or anonymize traffic out of your network."
                            ),
                            "impact": "Any device on the LAN (or attackers pivoting inside) can relay traffic through this host, bypassing firewall rules or masking malicious activity.",
                            "recommendation": "Verify whether this proxy is intentionally hosted. If intentional, bind it to 127.0.0.1 and require authentication; if unexpected, investigate the host immediately for compromise.",
                        })
            except Exception:
                pass

    # 8) Tor ControlPort exposed (9051)
    if 9051 in open_ports:
        try:
            with socket.create_connection((ip, 9051), timeout=1.2) as s:
                s.settimeout(1.2)
                s.sendall(b"PROTOCOLINFO 1\r\n")
                resp = s.recv(256).decode("utf-8", errors="ignore")
                if "PROTOCOLINFO" in resp:
                    findings.append({
                        "severity": "high",
                        "category": "Rogue Proxy / Tunnel",
                        "title": "Tor ControlPort exposed on LAN (:9051)",
                        "detail": "TCP 9051 answered Tor ControlPort PROTOCOLINFO.",
                        "port": 9051,
                        "explanation": "A Tor daemon's administrative ControlPort is reachable from the LAN instead of being bound strictly to localhost.",
                        "impact": "Unauthorized Tor nodes or exposed control ports can be abused to create hidden services or tunnel traffic out of a managed network.",
                        "recommendation": "Verify if Tor is authorized on this host and bind ControlPort to 127.0.0.1 with cookie/password authentication.",
                    })
        except Exception:
            pass

    # 9) Cryptominer / Stratum Mining Listener (3333 / 14444)
    for mp in (3333, 14444):
        if mp in open_ports:
            try:
                with socket.create_connection((ip, mp), timeout=1.2) as s:
                    s.settimeout(1.2)
                    s.sendall(b'{"id":1,"method":"mining.subscribe","params":[]}\n')
                    resp = s.recv(512).decode("utf-8", errors="ignore").lower()
                    if any(k in resp for k in ("mining.", "stratum", "job", "\"result\"")):
                        findings.append({
                            "severity": "high",
                            "category": "Suspicious / Cryptominer",
                            "title": f"Cryptomining Stratum service detected (:{mp})",
                            "detail": f"TCP {mp} responded to Stratum mining.subscribe JSON-RPC.",
                            "port": mp,
                            "explanation": f"Port {mp} responded to a cryptocurrency Stratum mining protocol handshake. Unauthorized cryptominers are one of the most common payloads deployed on compromised servers.",
                            "impact": "Drains CPU/GPU and power, degrades network/host performance, and strongly indicates either shadow-IT mining or a compromised host.",
                            "recommendation": "Verify whether cryptocurrency mining is explicitly authorized on this host. If unexpected, inspect running processes, cron jobs, and containers immediately.",
                        })
            except Exception:
                pass

    return findings


# ------------------------------------------------------------------
# Favicon Hash (for identifying blank / auth-gated web apps)
# ------------------------------------------------------------------
def probe_favicon_hash(ip: str, port: int, scheme: str = "http") -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(f"{scheme}://{ip}:{port}/favicon.ico", headers={"User-Agent": "LANsCAN/2.0"})
    try:
        with opener.open(req, timeout=1.2) as r:
            if r.status == 200:
                data = r.read(65536)
                if data:
                    return hashlib.sha256(data).hexdigest()[:16]
    except Exception:
        pass
    return ""
