"""Extra protocol probes: SNMP, safe IPP printer info, SMB/NFS, IPv6, full TLS cert audit, favicon & unauth checks."""

from __future__ import annotations

import datetime
import hashlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import urllib.error
import urllib.request
from typing import Any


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


def probe_snmp(ip: str, communities: tuple[str, ...] = ("public", "private")) -> dict[str, Any] | None:
    """Query standard SNMPv2c system OIDs (sysDescr, sysUpTime, sysName, sysLocation)."""
    oids = [
        "1.3.6.1.2.1.1.1.0",  # sysDescr
        "1.3.6.1.2.1.1.3.0",  # sysUpTime
        "1.3.6.1.2.1.1.5.0",  # sysName
        "1.3.6.1.2.1.1.6.0",  # sysLocation
    ]
    oid_names = {
        "1.3.6.1.2.1.1.1.0": "sysDescr",
        "1.3.6.1.2.1.1.3.0": "sysUpTime",
        "1.3.6.1.2.1.1.5.0": "sysName",
        "1.3.6.1.2.1.1.6.0": "sysLocation",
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
            # Walk into response PDU -> varbind list
            pos = 1
            _, pos = _decode_ber_len(data, pos)
            # version, community
            for _ in range(2):
                _, pos = _decode_ber_len(data, pos + 1)
                # wait: step past TLV value properly
            # Safer full walk:
            res = _parse_snmp_varbinds(data, oid_names)
            if res:
                res["community"] = comm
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
                if shutil.which("openssl"):
                    p = subprocess.run(
                        [
                            "openssl", "x509", "-inform", "DER", "-noout",
                            "-subject", "-issuer", "-dates", "-ext", "subjectAltName",
                        ],
                        input=der,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=2.0,
                    )
                    txt = p.stdout.decode("utf-8", errors="ignore")
                    m_sub = re.search(r"subject=([^\n]+)", txt)
                    m_iss = re.search(r"issuer=([^\n]+)", txt)
                    sub_line = m_sub.group(1).strip() if m_sub else ""
                    iss_line = m_iss.group(1).strip() if m_iss else ""

                    m_cn = re.search(r"CN\s*=\s*([^,\n/]+)", sub_line)
                    if m_cn:
                        info["cn"] = m_cn.group(1).strip()
                    m_icn = re.search(r"CN\s*=\s*([^,\n/]+)", iss_line)
                    if m_icn:
                        info["issuer"] = m_icn.group(1).strip()
                    elif iss_line:
                        info["issuer"] = iss_line[:80]

                    if sub_line and iss_line and sub_line == iss_line:
                        info["self_signed"] = True
                    else:
                        info["self_signed"] = False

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
                            # OpenSSL format: "Dec 29 15:00:00 2026 GMT"
                            dt = datetime.datetime.strptime(dt_str, "%b %d %H:%M:%S %Y %Z").replace(
                                tzinfo=datetime.timezone.utc
                            )
                            now = datetime.datetime.now(datetime.timezone.utc)
                            info["days_left"] = (dt - now).days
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
# IPv6 Neighbor Mapping (MAC -> IPv6 addresses)
# ------------------------------------------------------------------
def get_ipv6_neighbors(iface: str = "") -> dict[str, list[str]]:
    """Return mapping of lowercase MAC -> list of IPv6 addresses from kernel neighbor table."""
    cmd = ["ip", "-6", "neigh", "show"]
    if iface:
        cmd.extend(["dev", iface])
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=3.0)
    except Exception:
        return {}
    by_mac: dict[str, list[str]] = {}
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
