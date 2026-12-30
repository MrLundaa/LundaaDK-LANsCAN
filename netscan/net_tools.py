"""Built-in Sysadmin Network Diagnostic Toolbox (100% pure Python stdlib).

Includes:
- Multi-Record DNS Inspector (A, AAAA, MX, TXT, NS, SOA, CNAME, PTR) + SPF/DMARC Health Check
- Cross-Platform Hop-by-Hop Traceroute with LAN / CGNAT / Public hop classification
- Pure TCP:43 IANA-referral WHOIS client
- Opt-in Public IP / rDNS / Double-NAT (CGNAT) detector
- IPv4/IPv6 CIDR & VLAN Subnet Calculator
- Multi-Sample LAN Latency, RFC 3550 Jitter & Packet-Loss Stability Monitor
"""

from __future__ import annotations

import ipaddress
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
from typing import Any


DNS_QTYPES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}
DNS_TYPE_NAMES: dict[int, str] = {v: k for k, v in DNS_QTYPES.items()}


def _subproc_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


# ------------------------------------------------------------------
# 1. Pure-Python RFC 1035 Multi-Record DNS Inspector + SPF/DMARC Check
# ------------------------------------------------------------------
def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip().rstrip(".").split("."):
        if not label:
            continue
        b = label.encode("idna", errors="ignore")[:63]
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_dns_name(pkt: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen_offsets: set[int] = set()
    while offset < len(pkt):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = pkt[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(pkt):
                break
            ptr = ((length & 0x3F) << 8) | pkt[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(pkt[offset : offset + length].decode("utf-8", errors="ignore"))
        offset += length
    return ".".join(labels), orig_next


def _query_dns_single(qname: str, qtype: str, server: str, timeout: float = 2.5) -> list[dict[str, Any]]:
    qtype_u = qtype.upper()
    code = DNS_QTYPES.get(qtype_u)
    if code is None:
        return []
    tid = random.randint(1, 65534)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD=1
    question = _encode_dns_name(qname) + struct.pack("!HH", code, 1)
    pkt = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (server, 53))
        resp, _ = sock.recvfrom(4096)
    except Exception:
        return []
    finally:
        sock.close()

    if len(resp) < 12:
        return []
    rtid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", resp[:12])
    if rtid != tid or ancount == 0:
        return []

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(resp, pos)
        pos += 4

    records: list[dict[str, Any]] = []
    for _ in range(ancount):
        if pos >= len(resp):
            break
        rname, pos = _decode_dns_name(resp, pos)
        if pos + 10 > len(resp):
            break
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", resp[pos : pos + 10])
        pos += 10
        rdata_start = pos
        rdata = resp[pos : pos + rdlen]
        pos += rdlen
        tname = DNS_TYPE_NAMES.get(rtype, f"TYPE{rtype}")
        val = ""
        try:
            if rtype == 1 and len(rdata) == 4:
                val = socket.inet_ntoa(rdata)
            elif rtype == 28 and len(rdata) == 16:
                val = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (2, 5, 12):
                val, _ = _decode_dns_name(resp, rdata_start)
            elif rtype == 15 and len(rdata) >= 3:
                pref = struct.unpack("!H", rdata[:2])[0]
                exch, _ = _decode_dns_name(resp, rdata_start + 2)
                val = f"{pref} {exch}"
            elif rtype == 16:
                chunks = []
                i = 0
                while i < len(rdata):
                    ln = rdata[i]
                    i += 1
                    chunks.append(rdata[i : i + ln].decode("utf-8", errors="ignore"))
                    i += ln
                val = "".join(chunks)
            elif rtype == 6:
                mname, p2 = _decode_dns_name(resp, rdata_start)
                rname_soa, p3 = _decode_dns_name(resp, p2)
                if p3 + 20 <= len(resp):
                    serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", resp[p3 : p3 + 20])
                    val = f"{mname} {rname_soa} (serial {serial}, refresh {refresh}s)"
                else:
                    val = f"{mname} {rname_soa}"
            else:
                val = rdata.hex()
        except Exception:
            val = rdata.hex()
        records.append({"name": rname, "type": tname, "ttl": ttl, "value": val})
    return records


def dns_lookup(
    target: str,
    record_types: list[str] | None = None,
    server: str = "1.1.1.1",
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Run multi-record DNS lookup + automatic SPF & DMARC email-security health check."""
    q = (target or "").strip().rstrip(".")
    srv = (server or "1.1.1.1").strip()
    if not q:
        return {"query": "", "server": srv, "records": [], "health": []}

    # Auto-convert raw IP to reverse PTR query
    try:
        ip_obj = ipaddress.ip_address(q)
        qname = ip_obj.reverse_pointer
        types = ["PTR"]
    except ValueError:
        qname = q
        types = [t.upper() for t in (record_types or ["A", "AAAA", "MX", "TXT", "NS", "SOA"])]

    all_records: list[dict[str, Any]] = []
    for t in types:
        all_records.extend(_query_dns_single(qname, t, srv, timeout=timeout))

    health: list[str] = []
    if "PTR" not in types:
        txts = [r["value"] for r in all_records if r["type"] == "TXT"]
        spf = [t for t in txts if t.lower().startswith("v=spf1")]
        if spf:
            policy = "strict (-all)" if "-all" in spf[0] else ("softfail (~all)" if "~all" in spf[0] else "permissive")
            health.append(f"SPF: Present ({policy})")
        else:
            health.append("SPF: Missing (no v=spf1 TXT record)")

        dmarc_recs = _query_dns_single(f"_dmarc.{qname}", "TXT", srv, timeout=timeout)
        dmarc_vals = [r["value"] for r in dmarc_recs if "v=dmarc1" in r["value"].lower()]
        if dmarc_vals:
            m = re.search(r"p=([a-z]+)", dmarc_vals[0], re.IGNORECASE)
            pol = m.group(1) if m else "set"
            health.append(f"DMARC: Present (policy={pol})")
            all_records.extend(dmarc_recs)
        else:
            health.append("DMARC: Missing (_dmarc TXT record not found)")

    return {
        "query": q,
        "server": srv,
        "records": all_records,
        "health": health,
    }


# ------------------------------------------------------------------
# 2. Hop-by-Hop Traceroute with Scope Tagging
# ------------------------------------------------------------------
def _classify_ip_scope(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 4 and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
            return "CGNAT (ISP Shared)"
        if ip_obj.is_private:
            return "LAN / Private"
        if ip_obj.is_loopback:
            return "Loopback"
        return "Public Internet"
    except ValueError:
        return ""


def run_traceroute(target: str, max_hops: int = 20, timeout_sec: float = 1.5) -> dict[str, Any]:
    """Run a cross-platform traceroute and parse hops with RTT and LAN/CGNAT/Public labels."""
    target = (target or "").strip()
    if not target:
        return {"target": "", "hops": [], "error": "Empty target"}
    max_hops = max(1, min(30, int(max_hops)))

    if sys.platform == "win32":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(int(timeout_sec * 1000)), target]
    elif shutil.which("traceroute"):
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", str(max(1, int(timeout_sec))), "-q", "1", target]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-n", "-m", str(max_hops), target]
    else:
        return {"target": target, "hops": [], "error": "No traceroute/tracepath utility found on PATH."}

    hops: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max_hops * (timeout_sec + 0.6) + 8,
            **_subproc_kwargs(),
        )
        raw = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for line in raw.splitlines():
            m = re.match(r"^\s*(\d+)[:\s]+(.+)$", line)
            if not m:
                continue
            hop_num = int(m.group(1))
            rest = m.group(2).strip()
            ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", rest)
            rtt_m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*ms", rest, re.IGNORECASE)
            if ip_m:
                hip = ip_m.group(1)
                hops.append({
                    "hop": hop_num,
                    "ip": hip,
                    "rtt_ms": float(rtt_m.group(1)) if rtt_m else None,
                    "scope": _classify_ip_scope(hip),
                })
            elif "*" in rest or "no reply" in rest.lower() or "timed out" in rest.lower():
                hops.append({"hop": hop_num, "ip": "*", "rtt_ms": None, "scope": "Timeout / Filtered"})
        return {"target": target, "hops": hops, "error": ""}
    except Exception as e:
        return {"target": target, "hops": hops, "error": str(e)}


# ------------------------------------------------------------------
# 3. Pure TCP:43 WHOIS Client (IANA Referral Aware)
# ------------------------------------------------------------------
def _whois_query_server(server: str, query: str, timeout: float = 4.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))
        chunks: list[bytes] = []
        total = 0
        while total < 65536:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        return b"".join(chunks).decode("utf-8", errors="ignore")


def whois_lookup(query: str, timeout: float = 4.0) -> dict[str, Any]:
    """Perform a standard TCP port 43 WHOIS lookup with automatic IANA server referral."""
    q = (query or "").strip()
    if not q:
        return {"query": "", "server": "", "raw": "", "error": "Empty query"}
    try:
        raw = _whois_query_server("whois.iana.org", q, timeout=timeout)
        refer_m = re.search(r"^(?:refer|whois):\s*([a-zA-Z0-9\.\-]+)", raw, re.IGNORECASE | re.MULTILINE)
        server = refer_m.group(1).strip() if refer_m else "whois.iana.org"
        if server and server.lower() != "whois.iana.org":
            try:
                raw2 = _whois_query_server(server, q, timeout=timeout)
                if raw2.strip():
                    raw = raw2
            except Exception:
                pass
        return {"query": q, "server": server, "raw": raw.strip(), "error": ""}
    except Exception as e:
        return {"query": q, "server": "whois.iana.org", "raw": "", "error": str(e)}


# ------------------------------------------------------------------
# 4. Opt-In Public IP / rDNS / Double-NAT (CGNAT) Check
# ------------------------------------------------------------------
def check_public_ip_and_cgnat(router_wan_ip: str = "", timeout: float = 4.0) -> dict[str, Any]:
    """Explicit user-triggered public IP check comparing optional router WAN IP to detect CGNAT / Double NAT."""
    pub_ip = ""
    last_err = ""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "LANsCAN-NetTools/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                cand = r.read(128).decode("utf-8", errors="ignore").strip()
            ipaddress.ip_address(cand)
            pub_ip = cand
            break
        except Exception as e:
            last_err = str(e)

    if not pub_ip:
        return {
            "public_ip": "",
            "rdns": "",
            "router_wan_ip": router_wan_ip,
            "cgnat_status": "Unable to reach public IP service (offline or blocked).",
            "error": last_err,
        }

    rdns = ""
    try:
        rdns = socket.gethostbyaddr(pub_ip)[0]
    except Exception:
        pass

    cgnat_status = "Public IP detected (no UPnP WAN IP to compare — run a LAN scan first to detect Double-NAT/CGNAT)."
    if router_wan_ip:
        try:
            wan_obj = ipaddress.ip_address(router_wan_ip)
            if wan_obj.version == 4 and wan_obj in ipaddress.IPv4Network("100.64.0.0/10"):
                cgnat_status = f"CGNAT DETECTED! Router WAN IP ({router_wan_ip}) is in RFC 6598 Carrier-Grade NAT (100.64.0.0/10), while public IP is {pub_ip}."
            elif wan_obj.is_private:
                cgnat_status = f"DOUBLE NAT DETECTED! Router WAN IP ({router_wan_ip}) is a private address behind another router/modem (Public IP: {pub_ip})."
            elif str(wan_obj) == pub_ip:
                cgnat_status = f"Direct Public WAN IP ({pub_ip}) — No CGNAT or Double NAT detected."
            else:
                cgnat_status = f"WAN IP ({router_wan_ip}) differs from observed Public IP ({pub_ip}) — possible upstream proxy, VPN, or ISP NAT."
        except ValueError:
            pass

    return {
        "public_ip": pub_ip,
        "rdns": rdns,
        "router_wan_ip": router_wan_ip,
        "cgnat_status": cgnat_status,
        "error": "",
    }


# ------------------------------------------------------------------
# 5. IPv4 / IPv6 CIDR & VLAN Subnet Calculator
# ------------------------------------------------------------------
def calculate_subnet(cidr_str: str) -> dict[str, Any]:
    """Compute complete IPv4/IPv6 subnet details plus recommended VLAN splits."""
    s = (cidr_str or "").strip()
    if not s:
        return {"error": "Enter a CIDR such as 192.168.1.0/24 or 10.10.0.42/22"}
    if "/" not in s:
        s += "/24" if ":" not in s else "/64"
    try:
        iface = ipaddress.ip_interface(s)
        net = iface.network
    except ValueError as e:
        return {"error": f"Invalid CIDR: {e}"}

    if net.version == 4:
        usable = max(0, net.num_addresses - 2) if net.prefixlen <= 30 else net.num_addresses
        first_usable = str(net.network_address + 1) if net.prefixlen <= 30 else str(net.network_address)
        last_usable = str(net.broadcast_address - 1) if net.prefixlen <= 30 else str(net.broadcast_address)
        scope = _classify_ip_scope(str(net.network_address))
        splits = []
        for new_p in (net.prefixlen + 1, net.prefixlen + 2, net.prefixlen + 3):
            if new_p <= 30:
                subs = list(net.subnets(new_prefix=new_p))
                splits.append({
                    "prefix": f"/{new_p}",
                    "count": len(subs),
                    "hosts_each": max(0, (1 << (32 - new_p)) - 2),
                    "example": ", ".join(str(x) for x in subs[:4]) + (" …" if len(subs) > 4 else ""),
                })
        return {
            "error": "",
            "version": 4,
            "input": s,
            "cidr": str(net),
            "network": str(net.network_address),
            "broadcast": str(net.broadcast_address),
            "netmask": str(net.netmask),
            "wildcard": str(net.hostmask),
            "prefixlen": net.prefixlen,
            "total_addresses": net.num_addresses,
            "usable_hosts": usable,
            "first_usable": first_usable,
            "last_usable": last_usable,
            "scope": scope,
            "splits": splits,
        }
    else:
        return {
            "error": "",
            "version": 6,
            "input": s,
            "cidr": str(net),
            "network": str(net.network_address),
            "broadcast": "N/A (IPv6 multicast)",
            "netmask": str(net.netmask),
            "wildcard": str(net.hostmask),
            "prefixlen": net.prefixlen,
            "total_addresses": net.num_addresses,
            "usable_hosts": net.num_addresses,
            "first_usable": str(net.network_address),
            "last_usable": str(net.broadcast_address),
            "scope": "Link-Local" if net.is_link_local else ("ULA / Private" if net.is_private else "Global Unicast"),
            "splits": [],
        }


# ------------------------------------------------------------------
# 6. LAN Latency, RFC 3550 Jitter & Packet-Loss Monitor
# ------------------------------------------------------------------
def measure_latency_jitter(target: str, count: int = 10, timeout_sec: float = 1.0) -> dict[str, Any]:
    """Send N probes and compute min/avg/max RTT, RFC 3550 inter-packet jitter, and loss %."""
    count = max(2, min(30, int(count)))
    samples: list[float | None] = []
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_sec * 1000)), target]
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout_sec * 1000)), target]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_sec))), target]

    for _ in range(count):
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 1.5, **_subproc_kwargs())
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            m = re.search(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", out, re.IGNORECASE)
            if m:
                samples.append(float(m.group(1)))
            elif proc.returncode == 0:
                samples.append(round((time.perf_counter() - t0) * 1000.0, 2))
            else:
                samples.append(None)
        except Exception:
            samples.append(None)
        time.sleep(0.12)

    valid = [x for x in samples if x is not None]
    received = len(valid)
    loss_pct = round(((count - received) / count) * 100.0, 1)
    if valid:
        min_ms = min(valid)
        avg_ms = sum(valid) / len(valid)
        max_ms = max(valid)
        diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
        jitter_ms = (sum(diffs) / len(diffs)) if diffs else 0.0
    else:
        min_ms = avg_ms = max_ms = jitter_ms = None

    return {
        "target": target,
        "sent": count,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": round(min_ms, 2) if min_ms is not None else None,
        "avg_ms": round(avg_ms, 2) if avg_ms is not None else None,
        "max_ms": round(max_ms, 2) if max_ms is not None else None,
        "jitter_ms": round(jitter_ms, 2) if jitter_ms is not None else None,
        "samples": samples,
    }


# ------------------------------------------------------------------
# 7. Mail Server Diagnostics (DKIM Selector Check & SMTP STARTTLS / TLS 1.3)
# ------------------------------------------------------------------
COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail")


def check_dkim_records(
    domain: str,
    selectors: list[str] | None = None,
    server: str = "1.1.1.1",
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Query `<selector>._domainkey.<domain>` TXT records to verify DKIM signing keys."""
    dom = (domain or "").strip().rstrip(".")
    if not dom:
        return {"domain": "", "found": [], "checked": [], "summary": "Empty domain"}
    sels = [s.strip() for s in (selectors or list(COMMON_DKIM_SELECTORS)) if s.strip()]
    found: list[dict[str, str]] = []
    for sel in sels:
        qname = f"{sel}._domainkey.{dom}"
        recs = _query_dns_single(qname, "TXT", server, timeout=timeout)
        for r in recs:
            val = str(r.get("value", ""))
            if "v=dkim1" in val.lower() or "p=" in val.lower():
                key_type = "RSA"
                m = re.search(r"k=([a-z0-9\-]+)", val, re.IGNORECASE)
                if m:
                    key_type = m.group(1).upper()
                found.append({"selector": sel, "qname": qname, "key_type": key_type, "record": val[:160]})
    summary = (
        f"DKIM: Found {len(found)} selector(s) ({', '.join(x['selector'] for x in found)})"
        if found
        else f"DKIM: No record matched selectors ({', '.join(sels[:5])})"
    )
    return {"domain": dom, "checked": sels, "found": found, "summary": summary}


def check_smtp_starttls(
    host: str,
    port: int = 587,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Connect to an SMTP server (port 25/587), verify EHLO + STARTTLS, upgrade to TLS, and inspect TLS 1.3 & cert."""
    target = (host or "").strip()
    if not target:
        return {"host": "", "port": port, "error": "Empty mail server host"}

    def _read_smtp_reply(sock: socket.socket) -> str:
        buf = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            lines = buf.decode("utf-8", errors="ignore").splitlines()
            if lines and len(lines[-1]) >= 4 and lines[-1][3] == " ":
                break
        return buf.decode("utf-8", errors="ignore").strip()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target, int(port)))
        banner = _read_smtp_reply(sock)
        sock.sendall(b"EHLO lanscan.local\r\n")
        ehlo = _read_smtp_reply(sock)
        has_starttls = "STARTTLS" in ehlo.upper()
        tls_version = ""
        cipher_name = ""
        cert_cn = ""
        cert_not_after = ""
        if has_starttls:
            sock.sendall(b"STARTTLS\r\n")
            st_rep = _read_smtp_reply(sock)
            if st_rep.startswith("220"):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                tls_sock = ctx.wrap_socket(sock, server_hostname=target)
                tls_version = tls_sock.version() or ""
                c = tls_sock.cipher()
                cipher_name = c[0] if c else ""
                cert = tls_sock.getpeercert() or {}
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            cert_cn = str(v)
                cert_not_after = str(cert.get("notAfter") or "")
                try:
                    tls_sock.sendall(b"QUIT\r\n")
                    tls_sock.close()
                except Exception:
                    pass
                sock = None  # type: ignore[assignment]
        if sock is not None:
            try:
                sock.sendall(b"QUIT\r\n")
            except Exception:
                pass
        return {
            "host": target,
            "port": int(port),
            "banner": banner.splitlines()[0][:140] if banner else "",
            "starttls_supported": has_starttls,
            "tls_version": tls_version,
            "tls13_supported": tls_version == "TLSv1.3",
            "cipher": cipher_name,
            "cert_cn": cert_cn,
            "cert_not_after": cert_not_after,
            "error": "",
        }
    except Exception as e:
        return {
            "host": target,
            "port": int(port),
            "banner": "",
            "starttls_supported": False,
            "tls_version": "",
            "tls13_supported": False,
            "cipher": "",
            "cert_cn": "",
            "cert_not_after": "",
            "error": str(e),
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
