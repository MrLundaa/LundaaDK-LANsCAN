"""SPAN/TAP Passive Packet Decoder (p0f-Style TCP SYN OS FP, JA4 TLS Fingerprint, 802.1Q VLANs, PCAP)
& Read-Only Industrial OT Identity Probes (Modbus TCP MEI 43/14 & OPC UA HEL/ACK).

100% clean-room pure Python stdlib implementation (zero external dependencies):
- Zero-packet SPAN / PCAP frame analysis extracting IPv4, MAC, 802.1Q VLAN ID, passive TCP SYN OS guess,
  and JA4-format TLS ClientHello fingerprints + SNI hostnames.
- Strictly read-only OT identity probes designed for the `OT-Safe (Low-Impact)` scan profile
  (raw printer spooler ports 515 & 9100-9107 are strictly excluded).
"""

from __future__ import annotations

import hashlib
import socket
import struct
import threading
import time
from typing import Any, Callable

# Conservative OT-Safe TCP port list (zero printer spoolers, zero aggressive hammering)
OT_SAFE_PORTS: tuple[int, ...] = (
    22, 80, 102, 161, 443, 502, 1883, 2404, 4840, 8080, 8443, 20000, 44818,
)

# GREASE values ignored in JA4 TLS fingerprinting (RFC 8701)
_GREASE_VALS: set[int] = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


# ------------------------------------------------------------------
# 1. p0f-Style Passive TCP SYN OS Fingerprinting (Zero Packets Sent)
# ------------------------------------------------------------------
def parse_tcp_options(opts_bytes: bytes) -> tuple[list[str], int | None, int | None]:
    """Decode raw TCP header options into (option_layout_tokens, mss, window_scale)."""
    tokens: list[str] = []
    mss: int | None = None
    wscale: int | None = None
    i = 0
    n = len(opts_bytes)
    while i < n:
        kind = opts_bytes[i]
        if kind == 0:  # EOL
            break
        if kind == 1:  # NOP
            tokens.append("N")
            i += 1
            continue
        if i + 1 >= n:
            break
        olen = opts_bytes[i + 1]
        if olen < 2 or i + olen > n:
            break
        val = opts_bytes[i + 2 : i + olen]
        if kind == 2 and len(val) == 2:
            mss = struct.unpack("!H", val)[0]
            tokens.append("M")
        elif kind == 3 and len(val) == 1:
            wscale = val[0]
            tokens.append("W")
        elif kind == 4:
            tokens.append("S")
        elif kind == 8:
            tokens.append("T")
        else:
            tokens.append(f"?{kind}")
        i += olen
    return tokens, mss, wscale


def fingerprint_tcp_syn_os(ttl: int, window: int, opts_bytes: bytes = b"") -> dict[str, Any]:
    """Passively infer client OS family from a captured TCP SYN packet (TTL, Window, TCP option layout)."""
    layout_list, mss, wscale = parse_tcp_options(opts_bytes)
    layout = ",".join(layout_list)
    os_guess = "Unknown OS"
    confidence = "low"

    if 65 <= ttl <= 128:
        # Windows family (initial TTL 128)
        if layout.startswith("M,N,W,N,N,S"):
            os_guess = "Windows 10 / 11 / Server"
            confidence = "high"
        elif window in (8192, 64240, 65535):
            os_guess = "Windows (TTL<=128)"
            confidence = "medium"
        else:
            os_guess = "Windows / Network Appliance"
            confidence = "low"
    elif 33 <= ttl <= 64:
        # Unix / Linux / macOS / iOS / Android (initial TTL 64)
        if layout.startswith("M,S,T,N,W"):
            os_guess = "Linux / Android (modern kernel)"
            confidence = "high"
        elif layout.startswith("M,N,W,N,N,T,S") or (window == 65535 and wscale == 6):
            os_guess = "macOS / iOS (Darwin)"
            confidence = "high"
        elif layout.startswith("M,N,W,S,T"):
            os_guess = "FreeBSD / OPNsense / pfSense"
            confidence = "high"
        elif window == 64240 or window == 29200:
            os_guess = "Linux (TTL<=64)"
            confidence = "medium"
        else:
            os_guess = "Linux / Unix / IoT (TTL<=64)"
            confidence = "low"
    elif ttl > 128:
        os_guess = "Network Switch / Router / Solaris (TTL<=255)"
        confidence = "medium"

    return {
        "os_guess": os_guess,
        "confidence": confidence,
        "ttl": ttl,
        "window": window,
        "mss": mss,
        "wscale": wscale,
        "option_layout": layout,
    }


# ------------------------------------------------------------------
# 2. JA4-Format Passive TLS ClientHello Fingerprinter
# ------------------------------------------------------------------
def compute_tls_ja4_fingerprint(tcp_payload: bytes) -> dict[str, Any] | None:
    """Parse a raw TLS ClientHello record and compute a JA4-format client fingerprint + SNI hostname."""
    if len(tcp_payload) < 48:
        return None
    # TLS Record: ContentType=22 (Handshake), HandshakeType=1 (ClientHello)
    if tcp_payload[0] != 0x16 or tcp_payload[5] != 0x01:
        return None
    try:
        pos = 9  # Skip record hdr (5) + handshake hdr (4)
        client_ver = struct.unpack("!H", tcp_payload[pos : pos + 2])[0]
        pos += 2 + 32  # version + random
        if pos >= len(tcp_payload):
            return None
        sid_len = tcp_payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(tcp_payload):
            return None
        cs_len = struct.unpack("!H", tcp_payload[pos : pos + 2])[0]
        pos += 2
        ciphers: list[int] = []
        for i in range(0, cs_len, 2):
            if pos + i + 2 <= len(tcp_payload):
                c = struct.unpack("!H", tcp_payload[pos + i : pos + i + 2])[0]
                if c not in _GREASE_VALS:
                    ciphers.append(c)
        pos += cs_len
        if pos >= len(tcp_payload):
            return None
        comp_len = tcp_payload[pos]
        pos += 1 + comp_len

        exts: list[int] = []
        sni = ""
        alpn = "00"
        supported_ver = client_ver
        if pos + 2 <= len(tcp_payload):
            ext_total = struct.unpack("!H", tcp_payload[pos : pos + 2])[0]
            pos += 2
            end_ext = min(len(tcp_payload), pos + ext_total)
            while pos + 4 <= end_ext:
                etype, elen = struct.unpack("!HH", tcp_payload[pos : pos + 4])
                pos += 4
                edata = tcp_payload[pos : pos + elen]
                pos += elen
                if etype in _GREASE_VALS:
                    continue
                if etype == 0x0000 and len(edata) >= 5:  # SNI
                    nlen = struct.unpack("!H", edata[3:5])[0]
                    sni = edata[5 : 5 + nlen].decode("ascii", errors="ignore").strip()
                elif etype == 0x0010 and len(edata) >= 4:  # ALPN
                    plen = edata[2]
                    proto = edata[3 : 3 + plen].decode("ascii", errors="ignore")
                    if len(proto) >= 2:
                        alpn = f"{proto[0]}{proto[-1]}"
                    elif len(proto) == 1:
                        alpn = f"{proto[0]}{proto[0]}"
                elif etype == 0x002B and len(edata) >= 3:  # supported_versions
                    vlen = edata[0]
                    vers = [
                        struct.unpack("!H", edata[1 + k : 3 + k])[0]
                        for k in range(0, vlen - 1, 2)
                        if 3 + k <= len(edata)
                    ]
                    clean_v = [v for v in vers if v not in _GREASE_VALS]
                    if clean_v:
                        supported_ver = max(clean_v)
                if etype not in (0x0000, 0x0010):
                    exts.append(etype)

        ver_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
        v_tok = ver_map.get(supported_ver, "00")
        sni_tok = "d" if sni else "i"
        c_cnt = f"{min(len(ciphers), 99):02d}"
        e_cnt = f"{min(len(exts) + (1 if sni else 0) + (1 if alpn != '00' else 0), 99):02d}"
        ja4_a = f"t{v_tok}{sni_tok}{c_cnt}{e_cnt}{alpn}"
        c_str = ",".join(f"{c:04x}" for c in sorted(ciphers))
        e_str = ",".join(f"{e:04x}" for e in sorted(exts))
        ja4_b = hashlib.sha256(c_str.encode("ascii")).hexdigest()[:12] if c_str else "000000000000"
        ja4_c = hashlib.sha256(e_str.encode("ascii")).hexdigest()[:12] if e_str else "000000000000"
        return {
            "ja4": f"{ja4_a}_{ja4_b}_{ja4_c}",
            "sni": sni,
            "tls_version": f"TLS 1.{v_tok[1]}" if v_tok.startswith("1") else v_tok,
            "cipher_count": len(ciphers),
            "alpn": alpn,
        }
    except Exception:
        return None


# ------------------------------------------------------------------
# 3. Raw Ethernet / 802.1Q VLAN / SPAN Frame & PCAP File Analyzer
# ------------------------------------------------------------------
def decode_ethernet_frame(frame: bytes) -> dict[str, Any] | None:
    """Decode a raw Layer-2 Ethernet frame (supports 802.1Q VLAN tags, IPv4 TCP SYN p0f & TLS JA4)."""
    if len(frame) < 14:
        return None
    src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    vlan_id: int | None = None

    if ethertype in (0x8100, 0x88A8) and len(frame) >= 18:
        tci = struct.unpack("!H", frame[14:16])[0]
        vlan_id = tci & 0x0FFF
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18

    if ethertype != 0x0800 or len(frame) < offset + 20:
        return None

    ihl = (frame[offset] & 0x0F) * 4
    ttl = frame[offset + 8]
    proto = frame[offset + 9]
    src_ip = socket.inet_ntoa(frame[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(frame[offset + 16 : offset + 20])
    out: dict[str, Any] = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": src_mac,
        "vlan_id": vlan_id,
        "ttl": ttl,
        "proto": proto,
    }

    if proto == 6 and len(frame) >= offset + ihl + 20:
        tcp_off = offset + ihl
        sport, dport = struct.unpack("!HH", frame[tcp_off : tcp_off + 4])
        data_off = ((frame[tcp_off + 12] >> 4) & 0x0F) * 4
        flags = frame[tcp_off + 13]
        window = struct.unpack("!H", frame[tcp_off + 14 : tcp_off + 16])[0]
        out["sport"] = sport
        out["dport"] = dport
        # Pure SYN packet (SYN=1, ACK=0) -> p0f passive OS fingerprint
        if (flags & 0x12) == 0x02:
            opts = frame[tcp_off + 20 : tcp_off + data_off] if data_off > 20 else b""
            out["p0f"] = fingerprint_tcp_syn_os(ttl, window, opts)
        # Payload -> JA4 TLS ClientHello fingerprint
        payload = frame[tcp_off + data_off :]
        if payload and payload[0] == 0x16:
            ja4 = compute_tls_ja4_fingerprint(payload)
            if ja4:
                out["ja4"] = ja4
    return out


def analyze_pcap_bytes(data: bytes) -> dict[str, Any]:
    """Parse a standard libpcap (`.pcap`) capture buffer offline into per-IP passive telemetry."""
    if len(data) < 24:
        return {"error": "PCAP file too short.", "hosts": {}, "packet_count": 0}
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return {"error": "Unsupported PCAP magic header (standard .pcap required).", "hosts": {}, "packet_count": 0}

    pos = 24
    pkt_count = 0
    hosts: dict[str, dict[str, Any]] = {}
    while pos + 16 <= len(data):
        _ts_s, _ts_u, incl_len, _orig_len = struct.unpack(endian + "IIII", data[pos : pos + 16])
        pos += 16
        frame = data[pos : pos + incl_len]
        pos += incl_len
        pkt_count += 1
        dec = decode_ethernet_frame(frame)
        if not dec:
            continue
        sip = dec["src_ip"]
        rec = hosts.setdefault(sip, {"ip": sip, "mac": dec["src_mac"], "vlans": [], "os_guess": "", "ja4": [], "snis": [], "packets": 0})
        rec["packets"] += 1
        if dec["vlan_id"] is not None and dec["vlan_id"] not in rec["vlans"]:
            rec["vlans"].append(dec["vlan_id"])
        if dec.get("p0f") and not rec["os_guess"]:
            rec["os_guess"] = dec["p0f"]["os_guess"]
        if dec.get("ja4"):
            jf = dec["ja4"]["ja4"]
            if jf not in rec["ja4"]:
                rec["ja4"].append(jf)
            if dec["ja4"].get("sni") and dec["ja4"]["sni"] not in rec["snis"]:
                rec["snis"].append(dec["ja4"]["sni"])
    return {"error": "", "packet_count": pkt_count, "hosts": hosts}


# ------------------------------------------------------------------
# 4. Read-Only Industrial OT Identity Probes (Modbus TCP & OPC UA)
# ------------------------------------------------------------------
def build_modbus_read_device_id_request(unit_id: int = 1, trans_id: int = 1) -> bytes:
    """Build standard read-only Modbus TCP MEI 43/14 (Read Device Identification — Basic) frame."""
    pdu = bytes([0x2B, 0x0E, 0x01, 0x00])  # FC 43 (0x2B), MEI 14 (0x0E), Basic ID (0x01), Obj 0x00
    mbap = struct.pack("!HHHB", trans_id & 0xFFFF, 0, len(pdu) + 1, unit_id & 0xFF)
    return mbap + pdu


def parse_modbus_device_id_response(data: bytes) -> dict[str, str] | None:
    """Parse Modbus TCP MEI 43/14 response extracting VendorName(0), ProductCode(1), and Revision(2)."""
    if len(data) < 14 or data[7] != 0x2B or data[8] != 0x0E:
        return None
    obj_count = data[13]
    pos = 14
    names = {0: "vendor", 1: "product", 2: "revision"}
    out: dict[str, str] = {}
    for _ in range(obj_count):
        if pos + 2 > len(data):
            break
        oid, olen = data[pos], data[pos + 1]
        pos += 2
        val = data[pos : pos + olen].decode("utf-8", errors="ignore").strip("\x00 ")
        pos += olen
        if oid in names and val:
            out[names[oid]] = val[:64]
    return out or None


def probe_modbus_device_id(ip: str, port: int = 502, timeout: float = 1.5) -> dict[str, Any] | None:
    """Safely send a single read-only Modbus MEI 43/14 Device Identification request (TCP 502)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_modbus_read_device_id_request())
            resp = s.recv(512)
        parsed = parse_modbus_device_id_response(resp)
        if parsed:
            desc = " ".join(x for x in (parsed.get("vendor"), parsed.get("product"), parsed.get("revision")) if x)
            return {"type": "Modbus TCP PLC/RTU", "name": parsed.get("product", ""), "model": desc or "Modbus TCP Device", **parsed}
    except Exception:
        pass
    return None


def probe_opcua_endpoint(ip: str, port: int = 4840, timeout: float = 1.5) -> dict[str, Any] | None:
    """Safely send a single read-only OPC UA binary `HEL` greeting on TCP 4840 and verify `ACK`."""
    try:
        ep = f"opc.tcp://{ip}:{port}".encode("utf-8")
        body = struct.pack("<IIIIII", 0, 65535, 65535, 0, 0, len(ep)) + ep
        hdr = b"HELF" + struct.pack("<I", 8 + len(body))
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(hdr + body)
            resp = s.recv(64)
        if resp.startswith(b"ACKF") or resp.startswith(b"ERRF"):
            return {"type": "OPC UA Industrial Server", "name": "", "model": f"OPC UA Server (opc.tcp://{ip}:{port})"}
    except Exception:
        pass
    return None


# ------------------------------------------------------------------
# 5. Live Continuous SPAN/TAP Mirror Streamer (AF_PACKET — Pure Stdlib)
# ------------------------------------------------------------------
class LiveSpanMonitor:
    """Zero-packet continuous SPAN/TAP mirror interface listener (802.1Q VLAN, p0f OS, JA4 TLS).

    Requires Linux raw packet capture (`root` or `CAP_NET_RAW`). Also exposes `ingest_frame()`
    so captured Ethernet frames can be fed programmatically or unit-tested on any platform.
    """

    def __init__(
        self,
        interface: str,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.interface = (interface or "").strip()
        self.on_event = on_event
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.running = False
        self.last_error = ""
        self.packet_count = 0
        self.known_vlans: set[int] = set()
        self.hosts: dict[str, dict[str, Any]] = {}
        self.recent_alerts: list[dict[str, Any]] = []

    def ingest_frame(self, frame: bytes) -> dict[str, Any] | None:
        """Decode one raw Ethernet frame and update live per-IP SPAN telemetry."""
        dec = decode_ethernet_frame(frame)
        if not dec:
            return None
        new_vlan_alert: dict[str, Any] | None = None
        with self._lock:
            self.packet_count += 1
            sip = dec["src_ip"]
            rec = self.hosts.setdefault(
                sip,
                {
                    "ip": sip,
                    "mac": dec["src_mac"],
                    "vlans": [],
                    "os_guess": "",
                    "ja4": [],
                    "snis": [],
                    "packets": 0,
                    "last_seen": "",
                },
            )
            rec["packets"] += 1
            rec["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S")
            vid = dec.get("vlan_id")
            if vid is not None:
                if vid not in rec["vlans"]:
                    rec["vlans"].append(vid)
                if vid not in self.known_vlans:
                    self.known_vlans.add(vid)
                    new_vlan_alert = {
                        "type": "SPAN_NEW_VLAN",
                        "severity": "low",
                        "ip": sip,
                        "vlan_id": vid,
                        "detail": f"New 802.1Q VLAN {vid} observed on SPAN interface {self.interface or 'live'} (first host {sip})",
                        "ts": rec["last_seen"],
                    }
                    self.recent_alerts.append(new_vlan_alert)
                    self.recent_alerts = self.recent_alerts[-100:]
            if dec.get("p0f") and not rec["os_guess"]:
                rec["os_guess"] = dec["p0f"]["os_guess"]
            if dec.get("ja4"):
                jf = dec["ja4"]["ja4"]
                if jf not in rec["ja4"]:
                    rec["ja4"].append(jf)
                sni = dec["ja4"].get("sni")
                if sni and sni not in rec["snis"]:
                    rec["snis"].append(sni)
        if new_vlan_alert and callable(self.on_event):
            try:
                self.on_event(new_vlan_alert)
            except Exception:
                pass
        return dec

    def start(self) -> tuple[bool, str]:
        if self.running:
            return True, f"Live SPAN monitor already running on {self.interface}."
        if not hasattr(socket, "AF_PACKET"):
            self.last_error = "Live AF_PACKET SPAN capture is supported on Linux (use offline .pcap analyzer on Windows/macOS)."
            return False, self.last_error
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            if self.interface:
                sock.bind((self.interface, 0))
            sock.settimeout(0.5)
        except PermissionError:
            self.last_error = f"Permission denied opening raw SPAN capture on '{self.interface}' (run with CAP_NET_RAW or root)."
            return False, self.last_error
        except Exception as e:
            self.last_error = str(e)
            return False, self.last_error

        self._stop.clear()
        self.running = True
        self.last_error = ""

        def _loop() -> None:
            try:
                while not self._stop.is_set():
                    try:
                        raw, _ = sock.recvfrom(65535)
                        self.ingest_frame(raw)
                    except socket.timeout:
                        continue
                    except Exception:
                        break
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
                self.running = False

        self._thread = threading.Thread(target=_loop, name="lanscan-span", daemon=True)
        self._thread.start()
        return True, f"Live SPAN monitor listening on {self.interface or 'all interfaces'}."

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "packet_count": self.packet_count,
                "host_count": len(self.hosts),
                "vlans": sorted(self.known_vlans),
                "hosts": list(self.hosts.values())[:200],
                "recent_alerts": list(self.recent_alerts[-25:]),
                "error": self.last_error,
            }


# ------------------------------------------------------------------
# 6. Pure-Stdlib Promiscuous NIC / Hidden Packet Sniffer Detector
# ------------------------------------------------------------------
# Standard non-broadcast software-filter MAC (FF:FF:FF:FF:FF:FE):
# Normal NICs drop this frame in hardware; NICs in promiscuous mode forward it to the OS stack,
# which sees its own target IP in the ARP request and replies!
PROMISCUOUS_TEST_DST_MAC = b"\xff\xff\xff\xff\xff\xfe"


def build_promiscuous_arp_probe(src_mac: bytes, src_ip: str, target_ip: str) -> bytes:
    """Build a standard Ethernet/ARP unicast-IP frame addressed to non-broadcast MAC FF:FF:FF:FF:FF:FE."""
    eth = PROMISCUOUS_TEST_DST_MAC + src_mac + struct.pack("!H", 0x0806)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,       # HTYPE Ethernet
        0x0800,  # PTYPE IPv4
        6,       # HLEN
        4,       # PLEN
        1,       # OPER Request
        src_mac,
        socket.inet_aton(src_ip),
        b"\x00" * 6,
        socket.inet_aton(target_ip),
    )
    return eth + arp


def classify_promiscuous_arp_reply(frame: bytes, expected_target_ips: set[str]) -> dict[str, str] | None:
    """Classify an incoming Ethernet ARP Reply frame; returns suspect host info if it replied to our probe."""
    if len(frame) < 42:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != 0x0806:
        return None
    oper = struct.unpack("!H", frame[20:22])[0]
    if oper != 2:  # ARP Reply
        return None
    sender_mac = ":".join(f"{b:02x}" for b in frame[22:28])
    sender_ip = socket.inet_ntoa(frame[28:32])
    if sender_ip in expected_target_ips:
        return {
            "ip": sender_ip,
            "mac": sender_mac,
            "reason": "Host replied to non-broadcast MAC (FF:FF:FF:FF:FF:FE) ARP probe — likely running in promiscuous packet-sniffing mode.",
        }
    return None


def detect_promiscuous_hosts(
    interface: str,
    src_ip: str,
    target_ips: list[str],
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Opt-in active promiscuous NIC detector (Linux AF_PACKET, requires CAP_NET_RAW/root)."""
    if not hasattr(socket, "AF_PACKET"):
        return {"ok": False, "suspects": [], "error": "Promiscuous ARP probe requires Linux raw AF_PACKET socket."}
    clean_targets = [ip.strip() for ip in target_ips if ip.strip() and ip.strip() != src_ip][:128]
    if not clean_targets:
        return {"ok": True, "suspects": [], "error": ""}
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0806))
        sock.bind((interface, 0))
        src_mac = sock.getsockname()[4]
        sock.settimeout(0.2)
    except PermissionError:
        return {"ok": False, "suspects": [], "error": f"Permission denied on '{interface}' (requires root or CAP_NET_RAW)."}
    except Exception as e:
        return {"ok": False, "suspects": [], "error": str(e)}

    suspects_by_ip: dict[str, dict[str, str]] = {}
    target_set = set(clean_targets)
    try:
        for tip in clean_targets:
            sock.send(build_promiscuous_arp_probe(src_mac, src_ip, tip))
        deadline = time.monotonic() + max(0.5, timeout)
        while time.monotonic() < deadline:
            try:
                raw, _ = sock.recvfrom(2048)
                hit = classify_promiscuous_arp_reply(raw, target_set)
                if hit:
                    suspects_by_ip[hit["ip"]] = hit
            except socket.timeout:
                continue
            except Exception:
                break
    finally:
        sock.close()
    return {"ok": True, "tested_count": len(clean_targets), "suspects": list(suspects_by_ip.values()), "error": ""}
