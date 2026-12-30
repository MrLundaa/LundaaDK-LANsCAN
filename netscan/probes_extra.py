"""Wave 1 universal protocol probes: WS-Discovery/ONVIF, MikroTik MNDP, Smart Home/AV, DBs, RTSP/SIP, rsync, NUT UPS, DNS/NTP, Valve A2S & Minecraft."""

from __future__ import annotations

import json
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any


# ------------------------------------------------------------------
# Broadcast / Multicast Discovery: WS-Discovery (ONVIF/Win/Printers)
# ------------------------------------------------------------------
def discover_wsdd(target_set: set[str], timeout: float = 2.6) -> dict[str, dict[str, Any]]:
    """Multicast WS-Discovery Probe on 239.255.255.250:3702 (ONVIF cameras, Windows PCs, NVRs, Printers)."""
    results: dict[str, dict[str, Any]] = {}
    msg_id = f"urn:uuid:{uuid.uuid4()}"
    soap = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        '<e:Header>'
        f'<w:MessageID>{msg_id}</w:MessageID>'
        '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        '</e:Header>'
        '<e:Body><d:Probe/></e:Body></e:Envelope>'
    ).encode("utf-8")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(soap, ("239.255.255.250", 3702))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(8192)
                ip = addr[0]
                if target_set and ip not in target_set:
                    continue
                text = data.decode("utf-8", errors="ignore")
                types = re.findall(r"<[^:>]*:?Types[^>]*>([^<]+)<", text, re.I)
                scopes = re.findall(r"<[^:>]*:?Scopes[^>]*>([^<]+)<", text, re.I)
                xaddrs = re.findall(r"<[^:>]*:?XAddrs[^>]*>([^<]+)<", text, re.I)

                model = ""
                name = ""
                scope_tokens = " ".join(scopes).split()
                for tok in scope_tokens:
                    dec = urllib.parse.unquote(tok)
                    if "/hardware/" in dec.lower() and not model:
                        model = dec.split("/hardware/", 1)[1].strip("/")
                    elif "/name/" in dec.lower() and not name:
                        name = dec.split("/name/", 1)[1].strip("/")

                types_clean = sorted({t.strip() for chunk in types for t in chunk.split() if t.strip()})
                is_onvif = any("onvif" in s.lower() or "networkvideotransmitter" in s.lower() for s in types_clean + scope_tokens)
                results[ip] = {
                    "name": name,
                    "model": model,
                    "onvif": is_onvif,
                    "types": types_clean[:6],
                    "xaddrs": [x.strip() for chunk in xaddrs for x in chunk.split() if x.strip()][:4],
                }
            except socket.timeout:
                break
    except Exception:
        pass
    finally:
        sock.close()
    return results


# ------------------------------------------------------------------
# Broadcast Discovery: MikroTik MNDP (UDP 5678)
# ------------------------------------------------------------------
def discover_mndp(target_set: set[str], timeout: float = 2.0, subnet_broadcast: str = "") -> dict[str, dict[str, Any]]:
    """Query MikroTik Neighbor Discovery Protocol on UDP 5678."""
    results: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.35)
    try:
        dests = ["255.255.255.255"]
        if subnet_broadcast and subnet_broadcast not in dests:
            dests.append(subnet_broadcast)
        for dst in dests:
            try:
                sock.sendto(b"\x00\x00\x00\x00", (dst, 5678))
            except Exception:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if target_set and ip not in target_set:
                    continue
                if len(data) < 8:
                    continue
                pos = 4
                info: dict[str, Any] = {}
                while pos + 4 <= len(data):
                    t, ln = struct.unpack("!HH", data[pos:pos + 4])
                    pos += 4
                    val = data[pos:pos + ln]
                    pos += ln
                    if t == 0x05:
                        info["identity"] = val.decode("utf-8", errors="ignore").strip("\x00")
                    elif t == 0x07:
                        info["version"] = val.decode("utf-8", errors="ignore").strip("\x00")
                    elif t == 0x08:
                        info["platform"] = val.decode("utf-8", errors="ignore").strip("\x00")
                    elif t == 0x0a and len(val) == 4:
                        info["uptime_sec"] = struct.unpack("<I", val)[0]
                    elif t == 0x0c:
                        info["board"] = val.decode("utf-8", errors="ignore").strip("\x00")
                    elif t == 0x10:
                        info["interface"] = val.decode("utf-8", errors="ignore").strip("\x00")
                if info:
                    results[ip] = info
            except socket.timeout:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


# ------------------------------------------------------------------
# Broadcast Discovery: iRobot Roomba/Braava (UDP 5678) & Xiaomi/Roborock MiIO (UDP 54321)
# ------------------------------------------------------------------
def describe_irobot_sku(sku: str) -> str:
    s = (sku or "").strip().upper()
    if not s:
        return "iRobot Robot Vacuum"
    if s.startswith(("Y01", "Y05")):
        fam = "Roomba Combo Essential"
    elif s.startswith(("C7", "C9")):
        fam = "Roomba Combo"
    elif len(s) >= 2 and s[0] == "R" and s[1] in "6789":
        fam = f"Roomba {s[1]}00 Series"
    elif len(s) >= 2 and s[0] == "I" and s[1].isdigit():
        fam = "Roomba i-Series"
    elif len(s) >= 2 and s[0] == "J" and s[1].isdigit():
        fam = "Roomba j-Series"
    elif len(s) >= 2 and s[0] == "S" and s[1].isdigit():
        fam = "Roomba s-Series"
    elif s.startswith("M6"):
        fam = "Braava jet m6"
    else:
        fam = "iRobot Roomba"
    return f"{fam} ({s})"


def discover_roomba(
    target_set: set[str],
    timeout: float = 1.6,
    subnet_broadcast: str = "",
    host_ips: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Broadcast + unicast iRobot UDP 5678 'irobotmcs' discovery for Roomba & Braava robot vacuums."""
    results: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.3)
    try:
        dests = ["255.255.255.255"]
        if subnet_broadcast and subnet_broadcast not in dests:
            dests.append(subnet_broadcast)
        for dst in dests:
            try:
                sock.sendto(b"irobotmcs", (dst, 5678))
            except Exception:
                pass
        # Also unicast to discovered alive hosts (handles Windows / multi-NIC / VLANs where broadcast drops!)
        for hip in (host_ips or [])[:256]:
            try:
                sock.sendto(b"irobotmcs", (hip, 5678))
            except Exception:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if target_set and ip not in target_set:
                    continue
                txt = data.decode("utf-8", errors="ignore").strip()
                if not txt.startswith("{"):
                    continue
                j = json.loads(txt)
                raw_name = str(j.get("robotname") or "").strip()
                hostname = str(j.get("hostname") or "").strip()
                sku = str(j.get("sku") or "").strip()
                sw = str(j.get("sw") or "").strip()
                mac = str(j.get("mac") or "").strip().lower()
                if raw_name or hostname or sku or mac:
                    model_desc = describe_irobot_sku(sku)
                    if raw_name and raw_name.lower() != "irobot":
                        disp = raw_name
                    elif sku:
                        disp = model_desc
                    else:
                        disp = raw_name or hostname
                    full_model = f"{model_desc} · fw {sw}" if sw else model_desc
                    results[ip] = {
                        "type": "iRobot Vacuum",
                        "name": disp,
                        "model": full_model,
                        "sku": sku,
                        "sw": sw,
                        "mac": mac,
                    }
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


def discover_miio(target_set: set[str], timeout: float = 1.2, subnet_broadcast: str = "") -> dict[str, dict[str, Any]]:
    """Broadcast 32-byte Xiaomi / Roborock / Dreame / Yeelight MiIO hello on UDP 54321."""
    results: dict[str, dict[str, Any]] = {}
    hello = b"\x21\x31\x00\x20" + b"\xff" * 28
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.28)
    try:
        dests = ["255.255.255.255"]
        if subnet_broadcast and subnet_broadcast not in dests:
            dests.append(subnet_broadcast)
        for dst in dests:
            try:
                sock.sendto(hello, (dst, 54321))
            except Exception:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(512)
                ip = addr[0]
                if target_set and ip not in target_set:
                    continue
                if len(data) >= 32 and data[:2] == b"\x21\x31":
                    dev_id = struct.unpack("!I", data[8:12])[0]
                    results[ip] = {
                        "type": "Xiaomi / Roborock MiIO",
                        "name": "",
                        "model": f"MiIO Device (id {dev_id})",
                    }
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


def parse_xbox_smartglass_response(data: bytes) -> dict[str, str] | None:
    """Parse Xbox SmartGlass UDP 5050 Discovery Response (type 0xDD01)."""
    if len(data) < 16:
        return None
    try:
        mtype, _plen, _ver = struct.unpack(">HHH", data[:6])
        if mtype != 0xDD01:
            return None
        flags, ctype = struct.unpack(">IH", data[6:12])
        pos = 12
        nlen = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        if pos + nlen > len(data):
            return None
        name = data[pos:pos + nlen].decode("utf-8", errors="ignore").strip("\x00").strip()
        pos += nlen + 1
        uuid_s = ""
        if pos + 2 <= len(data):
            ulen = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            if pos + ulen <= len(data):
                uuid_s = data[pos:pos + ulen].decode("utf-8", errors="ignore").strip("\x00").strip()
        ctype_label = {
            1: "Xbox One / Series S|X",
            2: "Xbox 360",
            3: "Xbox DevKit",
        }.get(ctype, "Xbox Console")
        return {
            "type": "Xbox Console",
            "name": name,
            "model": ctype_label,
            "vendor": "Microsoft Corporation",
            "uuid": uuid_s,
            "flags": f"0x{flags:08x}",
        }
    except Exception:
        return None


def parse_playstation_ddp_response(data: bytes, default_model: str = "PlayStation") -> dict[str, str] | None:
    """Parse Sony PlayStation DDP (UDP 987 PS4 / UDP 9302 PS5) HTTP-style response."""
    try:
        txt = data.decode("utf-8", errors="ignore")
        if "HTTP/1.1" not in txt or ("host-type" not in txt.lower() and "host-name" not in txt.lower()):
            return None
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
        status_line = lines[0] if lines else ""
        kv: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        host_name = kv.get("host-name", "")
        host_type = kv.get("host-type", "") or default_model
        sys_ver = kv.get("system-version", "")
        app_name = kv.get("running-app-name", "")
        fw_fmt = ""
        if len(sys_ver) >= 4 and sys_ver[:4].isdigit():
            major = int(sys_ver[:2])
            minor = sys_ver[2:4]
            fw_fmt = f"fw {major}.{minor}"
        standby = "620" in status_line or "standby" in status_line.lower()
        extras = [x for x in [fw_fmt, "Rest Mode" if standby else "", f"Playing: {app_name}" if app_name else ""] if x]
        model = f"Sony {host_type} ({' · '.join(extras)})" if extras else f"Sony {host_type}"
        return {
            "type": "PlayStation Console",
            "name": host_name or f"Sony {host_type}",
            "model": model,
            "vendor": "Sony Interactive Entertainment",
        }
    except Exception:
        return None


def discover_gaming_consoles(
    target_set: set[str],
    timeout: float = 1.4,
    subnet_broadcast: str = "",
    host_ips: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Universal read-only LAN discovery for gaming consoles (Xbox SmartGlass UDP 5050, PlayStation DDP UDP 987/9302, Steam Remote Play UDP 27036)."""
    results: dict[str, dict[str, Any]] = {}
    dests = ["255.255.255.255"]
    if subnet_broadcast and subnet_broadcast not in dests:
        dests.append(subnet_broadcast)
    unicast_ips = [ip for ip in (host_ips or [])[:256] if ip not in dests]

    # 1) Microsoft Xbox SmartGlass Discovery (UDP 5050)
    xbox_req = struct.pack(">HHHIHHH", 0xDD00, 10, 0, 0, 3, 0, 2)
    # 2) Sony PlayStation DDP (UDP 987 = PS4, UDP 9302 = PS5)
    ps4_req = b"SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00020020\n"
    ps5_req = b"SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00030010\n"
    # 3) Valve Steam Remote Play / Steam Deck Discovery (UDP 27036)
    # Magic 0xFFFFFFFF + 0x214C5FA0 + header len(4) + header(msg_type=1) + body len(2) + discovery(seq=1)
    steam_hdr = b"\x08\x01\x10\x01"
    steam_body = b"\x08\x01"
    steam_req = b"\xff\xff\xff\xff\x21\x4c\x5f\xa0" + struct.pack("<I", len(steam_hdr)) + steam_hdr + struct.pack("<I", len(steam_body)) + steam_body

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.25)
    try:
        for dst in dests:
            for port, payload in ((5050, xbox_req), (987, ps4_req), (9302, ps5_req), (27036, steam_req)):
                try:
                    sock.sendto(payload, (dst, port))
                except Exception:
                    pass
        for uip in unicast_ips:
            for port, payload in ((5050, xbox_req), (987, ps4_req), (9302, ps5_req)):
                try:
                    sock.sendto(payload, (uip, port))
                except Exception:
                    pass

        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip, sport = addr[0], addr[1]
                if target_set and ip not in target_set:
                    continue
                if sport == 5050 or (len(data) >= 6 and data[:2] == b"\xdd\x01"):
                    parsed = parse_xbox_smartglass_response(data)
                    if parsed:
                        results[ip] = parsed
                elif sport in (987, 9302) or data.startswith(b"HTTP/1.1"):
                    parsed = parse_playstation_ddp_response(data, default_model="PS5" if sport == 9302 else "PS4")
                    if parsed:
                        results[ip] = parsed
                elif sport == 27036 and len(data) > 16 and data[:8] == b"\xff\xff\xff\xff\x21\x4c\x5f\xa0":
                    # Extract printable ASCII hostname if present in Steam Remote Play status protobuf
                    txt = data[12:].decode("utf-8", errors="ignore")
                    m_deck = re.search(r"(steamdeck|steamos|steamlink|bazzite|chimeraos)[a-zA-Z0-9._-]*", txt, re.IGNORECASE)
                    if m_deck and ip not in results:
                        results[ip] = {
                            "type": "Steam Gaming Device",
                            "name": m_deck.group(0),
                            "model": "Valve Steam Deck / SteamOS" if "deck" in m_deck.group(0).lower() or "steamos" in m_deck.group(0).lower() else "Steam Remote Play",
                            "vendor": "Valve Corporation",
                        }
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


def parse_netgear_nsdp_response(data: bytes) -> dict[str, Any] | None:
    """Parse Netgear Switch Discovery Protocol (NSDP, UDP 63322) Read Response (version 1, op 0x02)."""
    if len(data) < 36 or data[0] != 0x01 or data[1] != 0x02:
        return None
    if data[24:28] != b"NSDP":
        return None
    pos = 32
    model = name = fw = mac = ""
    ports = 0
    try:
        while pos + 4 <= len(data):
            tlv_t, tlv_l = struct.unpack("!HH", data[pos:pos + 4])
            pos += 4
            if tlv_t == 0xFFFF:
                break
            if pos + tlv_l > len(data):
                break
            val = data[pos:pos + tlv_l]
            pos += tlv_l
            if tlv_t == 0x0001:  # Model
                model = val.decode("utf-8", errors="ignore").strip("\x00").strip()
            elif tlv_t == 0x0003:  # Switch Name
                name = val.decode("utf-8", errors="ignore").strip("\x00").strip()
            elif tlv_t == 0x0004 and len(val) == 6:  # MAC
                mac = ":".join(f"{b:02x}" for b in val)
            elif tlv_t == 0x000D:  # Firmware version
                fw = val.decode("utf-8", errors="ignore").strip("\x00").strip()
            elif tlv_t == 0x000F and len(val) >= 1:  # Port count
                ports = val[0]
    except Exception:
        pass
    if not (model or name):
        return None
    details = [x for x in [f"{ports} ports" if ports else "", f"fw {fw}" if fw else ""] if x]
    desc = f"Netgear {model} ({' · '.join(details)})" if (model and details) else (f"Netgear {model}" if model else "Netgear Managed Switch")
    return {
        "type": "Managed Switch (NSDP)",
        "name": name or f"Netgear {model}".strip(),
        "model": desc,
        "vendor": "NETGEAR",
        "mac": mac,
        "ports": ports,
    }


def discover_managed_switches(
    target_set: set[str],
    timeout: float = 1.2,
    subnet_broadcast: str = "",
) -> dict[str, dict[str, Any]]:
    """Universal read-only UDP switch discovery: Netgear NSDP (63322) + TP-Link Omada/JetStream (29810)."""
    results: dict[str, dict[str, Any]] = {}
    dests = ["255.255.255.255"]
    if subnet_broadcast and subnet_broadcast not in dests:
        dests.append(subnet_broadcast)

    # Netgear NSDP v1 Read Request (header 32B + TLVs for model, name, mac, fw, ports + end marker)
    nsdp_hdr = (
        b"\x01\x01"           # version=1, op=ReadRequest(1)
        + b"\x00" * 6         # result + reserved
        + b"\x00" * 6         # client MAC (0 = broadcast)
        + b"\x00" * 6         # server MAC (0 = all switches)
        + b"\x00\x00"         # reserved
        + b"\x00\x01"         # seq=1
        + b"NSDP"             # signature
        + b"\x00" * 4         # reserved
    )
    nsdp_tlvs = b"".join(struct.pack("!HH", t, 0) for t in (0x0001, 0x0003, 0x0004, 0x000D, 0x000F)) + b"\xff\xff\x00\x00"
    nsdp_req = nsdp_hdr + nsdp_tlvs

    # TP-Link Omada Discovery Request (UDP 29810)
    omada_req = b"\x01\x00\x00\x00\x00\x00\x00\x00"

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.25)
    try:
        for dst in dests:
            for port, payload in ((63322, nsdp_req), (29810, omada_req)):
                try:
                    sock.sendto(payload, (dst, port))
                except Exception:
                    pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip, sport = addr[0], addr[1]
                if target_set and ip not in target_set:
                    continue
                if sport in (63322, 63323, 63324) or (len(data) >= 28 and data[24:28] == b"NSDP"):
                    parsed = parse_netgear_nsdp_response(data)
                    if parsed:
                        results[ip] = parsed
                elif sport == 29810 and len(data) > 12:
                    txt = data.decode("utf-8", errors="ignore")
                    idx = txt.find("{")
                    if idx >= 0:
                        try:
                            j = json.loads(txt[idx:])
                            body = j.get("body", j) if isinstance(j, dict) else {}
                            mdl = str(body.get("deviceModel") or body.get("model") or "").strip()
                            nm = str(body.get("deviceName") or body.get("name") or "").strip()
                            fw = str(body.get("firmwareVersion") or body.get("fwVer") or "").strip()
                            mac = str(body.get("mac") or "").replace("-", ":").lower().strip()
                            if mdl or nm:
                                results[ip] = {
                                    "type": "Managed Switch (Omada)",
                                    "name": nm or f"TP-Link {mdl}".strip(),
                                    "model": f"TP-Link {mdl} · fw {fw}" if (mdl and fw) else f"TP-Link {mdl or 'Omada Device'}",
                                    "vendor": "TP-Link Technologies",
                                    "mac": mac,
                                }
                        except Exception:
                            pass
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


def discover_lldp_unprivileged() -> list[dict[str, str]]:
    """Zero-root Linux LLDP neighbor reader via NetworkManager (nmcli) or lldpd (lldpctl)."""
    neighbors: list[dict[str, str]] = []
    # 1) Try lldpctl -f json (lldpd daemon)
    if shutil.which("lldpctl"):
        try:
            out = subprocess.check_output(["lldpctl", "-f", "json"], text=True, stderr=subprocess.DEVNULL, timeout=2.5)
            data = json.loads(out)
            ifaces = (data.get("lldp") or {}).get("interface") or []
            if isinstance(ifaces, dict):
                ifaces = [ifaces]
            for iface in ifaces:
                for _iname, details in (iface.items() if isinstance(iface, dict) else []):
                    chassis = details.get("chassis") or {}
                    port_info = details.get("port") or {}
                    for sys_name, cinfo in (chassis.items() if isinstance(chassis, dict) else []):
                        if not isinstance(cinfo, dict):
                            continue
                        cmac = str((cinfo.get("id") or {}).get("value") or "").lower()
                        sdesc = str(cinfo.get("descr") or "").strip()
                        mgmt = cinfo.get("mgmt-ip") or ""
                        if isinstance(mgmt, list):
                            mgmt = str(mgmt[0]) if mgmt else ""
                        pid = str((port_info.get("id") or {}).get("value") or "").strip()
                        neighbors.append({
                            "protocol": "LLDP",
                            "system_name": sys_name,
                            "system_desc": sdesc[:140],
                            "chassis_mac": cmac,
                            "mgmt_ip": str(mgmt),
                            "port_id": pid,
                        })
            if neighbors:
                return neighbors
        except Exception:
            pass
    # 2) Try NetworkManager built-in LLDP cache (nmcli -m multiline device lldp)
    if shutil.which("nmcli"):
        try:
            out = subprocess.check_output(
                ["nmcli", "-m", "multiline", "device", "lldp"],
                text=True, stderr=subprocess.DEVNULL, timeout=2.5,
            )
            cur: dict[str, str] = {}
            for raw in out.splitlines():
                line = raw.strip()
                if not line or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k = k.strip().upper()
                v = v.strip()
                if k == "NEIGHBOR" and cur:
                    neighbors.append(cur)
                    cur = {"protocol": "LLDP"}
                elif k == "NEIGHBOR":
                    cur = {"protocol": "LLDP"}
                elif k == "CHASSIS ID":
                    cur["chassis_mac"] = v.lower()
                elif k == "PORT ID":
                    cur["port_id"] = v
                elif k == "SYSTEM NAME":
                    cur["system_name"] = v
                elif k == "SYSTEM DESCRIPTION":
                    cur["system_desc"] = v[:140]
                elif k == "MANAGEMENT ADDRESS":
                    if "." in v and not cur.get("mgmt_ip"):
                        cur["mgmt_ip"] = v
            if cur and (cur.get("chassis_mac") or cur.get("system_name")):
                neighbors.append(cur)
        except Exception:
            pass
    return neighbors


# ------------------------------------------------------------------
# Smart Home / AV / IoT Direct APIs (Sonos, Samsung TV, Roku, Hue, NUT UPS)
# ------------------------------------------------------------------
def probe_sonos(ip: str) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:1400/xml/device_description.xml", timeout=1.5) as r:
            root = ET.fromstring(r.read(32768))
        room = model = ""
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag == "roomName" and elem.text and not room:
                room = elem.text.strip()
            elif tag == "modelName" and elem.text and not model:
                model = elem.text.strip()
        if room or model:
            return {"type": "Sonos", "name": room, "model": model}
    except Exception:
        pass
    return None


def probe_samsung_tv(ip: str) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:8001/api/v2/", timeout=1.5) as r:
            data = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
        dev = data.get("device", {})
        if isinstance(dev, dict) and (dev.get("name") or dev.get("modelName")):
            return {
                "type": "Samsung TV",
                "name": dev.get("name", ""),
                "model": dev.get("modelName", ""),
                "os": dev.get("OS", "Tizen"),
            }
    except Exception:
        pass
    return None


def probe_roku(ip: str) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:8060/query/device-info", timeout=1.5) as r:
            root = ET.fromstring(r.read(16384))
        name = model = ""
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag in ("user-device-name", "friendly-device-name") and elem.text and not name:
                name = elem.text.strip()
            elif tag == "model-name" and elem.text and not model:
                model = elem.text.strip()
        if name or model:
            return {"type": "Roku", "name": name, "model": model}
    except Exception:
        pass
    return None


def probe_hue_bridge(ip: str) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}/api/config", timeout=1.5) as r:
            data = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and data.get("bridgeid"):
            return {
                "type": "Philips Hue Bridge",
                "name": data.get("name", "Philips Hue"),
                "model": data.get("modelid", ""),
                "swversion": data.get("swversion", ""),
            }
    except Exception:
        pass
    return None


def probe_denon_avr(ip: str, ports: tuple[int, ...] = (80, 8080)) -> dict[str, Any] | None:
    """Query Denon / Marantz AVR Deviceinfo.xml for exact model & friendly zone name."""
    for port in ports:
        try:
            url = f"http://{ip}:{port}/goform/Deviceinfo.xml" if port != 80 else f"http://{ip}/goform/Deviceinfo.xml"
            with urllib.request.urlopen(url, timeout=1.3) as r:
                raw = r.read(16384)
            root = ET.fromstring(raw)
            brand = model = friendly = ""
            for elem in root.iter():
                tag = elem.tag.split("}")[-1].lower()
                txt = (elem.text or "").strip()
                if not txt:
                    continue
                if tag == "brandcode" and not brand:
                    brand = "Denon" if txt == "0" else ("Marantz" if txt == "1" else "Denon/Marantz")
                elif tag == "modelname" and not model:
                    model = txt
                elif tag in ("friendlyname", "devicename") and not friendly:
                    friendly = txt
            if model or friendly or brand:
                return {
                    "type": f"{brand or 'Denon/Marantz'} AVR",
                    "name": friendly or model,
                    "model": model,
                }
        except Exception:
            continue
    return None


def probe_airplay(ip: str, port: int = 7000) -> dict[str, Any] | None:
    """Lightweight AirPlay / Apple TV / HomePod server header probe on TCP 7000."""
    try:
        with socket.create_connection((ip, port), timeout=1.2) as s:
            s.settimeout(1.2)
            s.sendall(f"GET /info HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: LANsCAN\r\n\r\n".encode())
            data = s.recv(2048).decode("utf-8", errors="ignore")
            if "AirTunes" in data or "AirPlay" in data:
                m_srv = re.search(r"^Server:\s*(.+)$", data, re.I | re.M)
                srv = m_srv.group(1).strip()[:60] if m_srv else "AirPlay"
                return {"type": "AirPlay", "name": "", "model": srv}
    except Exception:
        pass
    return None


def probe_nut_ups(ip: str, port: int = 3493) -> dict[str, Any] | None:
    """Query Network UPS Tools (NUT) daemon on TCP 3493."""
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.settimeout(1.5)
            s.sendall(b"LIST UPS\n")
            data = s.recv(2048).decode("utf-8", errors="ignore")
            ups_list: list[str] = []
            for m in re.finditer(r'UPS\s+(\S+)\s+"([^"]*)"', data):
                ups_list.append(f"{m.group(1)}: {m.group(2)}" if m.group(2) else m.group(1))
            if ups_list:
                return {"type": "NUT UPS", "name": ups_list[0], "ups_list": ups_list[:5]}
    except Exception:
        pass
    return None


# ------------------------------------------------------------------
# Databases, Caches & Infrastructure (MySQL, ES, Influx, Memcached, etcd, rsync)
# ------------------------------------------------------------------
def probe_mysql(ip: str, port: int = 3306) -> dict[str, Any] | None:
    """Parse MySQL / MariaDB initial server greeting packet."""
    try:
        with socket.create_connection((ip, port), timeout=1.4) as s:
            s.settimeout(1.4)
            data = s.recv(256)
            if len(data) > 6 and data[4] == 10:  # MySQL protocol v10
                nul = data.find(b"\x00", 5)
                if nul > 5:
                    ver = data[5:nul].decode("utf-8", errors="ignore").strip()
                    engine = "MariaDB" if "mariadb" in ver.lower() else "MySQL"
                    return {"engine": engine, "port": port, "version": ver, "unauth": False}
    except Exception:
        pass
    return None


def probe_elasticsearch(ip: str, port: int = 9200) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:{port}/", timeout=1.5) as r:
            data = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and ("cluster_name" in data or "version" in data):
            ver = data.get("version", {}).get("number", "") if isinstance(data.get("version"), dict) else ""
            return {
                "engine": "Elasticsearch",
                "port": port,
                "version": ver,
                "cluster": data.get("cluster_name", ""),
                "unauth": True,
            }
    except Exception:
        pass
    return None


def probe_influxdb(ip: str, port: int = 8086) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:{port}/ping", timeout=1.5) as r:
            ver = r.headers.get("X-Influxdb-Version", "")
            if ver or r.status == 204:
                return {"engine": "InfluxDB", "port": port, "version": ver, "unauth": False}
    except Exception:
        pass
    return None


def probe_memcached(ip: str, port: int = 11211) -> dict[str, Any] | None:
    try:
        with socket.create_connection((ip, port), timeout=1.2) as s:
            s.settimeout(1.2)
            s.sendall(b"version\r\n")
            resp = s.recv(128).decode("utf-8", errors="ignore").strip()
            if resp.startswith("VERSION "):
                return {"engine": "Memcached", "port": port, "version": resp.split(" ", 1)[1], "unauth": True}
    except Exception:
        pass
    return None


def probe_etcd(ip: str, port: int = 2379) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:{port}/version", timeout=1.4) as r:
            data = json.loads(r.read(4096).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and "etcdserver" in data:
            return {"engine": "etcd", "port": port, "version": data.get("etcdserver", ""), "unauth": True}
    except Exception:
        pass
    return None


def probe_rsync(ip: str, port: int = 873) -> list[str]:
    """List anonymous rsync daemon modules on TCP 873."""
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.settimeout(1.5)
            banner = s.recv(256).decode("utf-8", errors="ignore")
            if not banner.startswith("@RSYNCD:"):
                return []
            s.sendall(b"@RSYNCD: 31.0\n\n")
            data = b""
            while len(data) < 4096:
                try:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                    if b"@RSYNCD: EXIT" in data:
                        break
                except socket.timeout:
                    break
            mods: list[str] = []
            for line in data.decode("utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("@RSYNCD:"):
                    continue
                mods.append(line[:80])
            return mods[:15]
    except Exception:
        pass
    return []


# ------------------------------------------------------------------
# Cameras (RTSP), VoIP (SIP), DNS version.bind & NTP
# ------------------------------------------------------------------
def probe_rtsp(ip: str, port: int = 554) -> str:
    try:
        with socket.create_connection((ip, port), timeout=1.4) as s:
            s.settimeout(1.4)
            s.sendall(f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: LANsCAN\r\n\r\n".encode())
            resp = s.recv(1024).decode("utf-8", errors="ignore")
            if "RTSP/1." in resp:
                m = re.search(r"^Server:\s*(.+)$", resp, re.I | re.M)
                return m.group(1).strip()[:80] if m else "RTSP Stream"
    except Exception:
        pass
    return ""


def probe_sip(ip: str, port: int = 5060) -> str:
    """Send a lightweight UDP SIP OPTIONS request to identify VoIP PBX/phones."""
    call_id = uuid.uuid4().hex[:12]
    req = (
        f"OPTIONS sip:{ip}:{port} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}\r\n"
        f"From: <sip:lanscan@local>;tag={call_id}\r\n"
        f"To: <sip:{ip}:{port}>\r\n"
        f"Call-ID: {call_id}@local\r\n"
        f"CSeq: 1 OPTIONS\r\n"
        f"Max-Forwards: 70\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.2)
    try:
        sock.sendto(req, (ip, port))
        data, _ = sock.recvfrom(2048)
        resp = data.decode("utf-8", errors="ignore")
        if "SIP/2.0" in resp:
            m = re.search(r"^(?:User-Agent|Server):\s*(.+)$", resp, re.I | re.M)
            return m.group(1).strip()[:80] if m else "SIP Endpoint"
    except Exception:
        pass
    finally:
        sock.close()
    return ""


def probe_dns_version(ip: str) -> str:
    if not shutil.which("dig"):
        return ""
    try:
        out = subprocess.check_output(
            ["dig", "+short", "+time=1", "+tries=1", f"@{ip}", "CH", "TXT", "version.bind"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        ).strip().strip('"')
        if out and not out.startswith(";"):
            return out[:80]
    except Exception:
        pass
    return ""


def probe_ntp(ip: str) -> dict[str, Any] | None:
    """Query NTP server on UDP 123 using a standard 48-byte NTPv3 client packet."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    try:
        pkt = b"\x1b" + b"\x00" * 47  # LI=0, VN=3, Mode=3 (client)
        sock.sendto(pkt, (ip, 123))
        data, _ = sock.recvfrom(64)
        if len(data) >= 48 and (data[0] & 0x07) == 4:  # Mode 4 = Server
            stratum = data[1]
            ref_raw = data[12:16]
            if stratum <= 1:
                ref = ref_raw.decode("ascii", errors="ignore").strip("\x00")
            else:
                ref = ".".join(str(b) for b in ref_raw)
            return {"stratum": stratum, "refid": ref}
    except Exception:
        pass
    finally:
        sock.close()
    return None


# ------------------------------------------------------------------
# Live Game & Voice Server Queries (Valve A2S_INFO, Minecraft, TeamSpeak)
# ------------------------------------------------------------------
def _read_cstr(data: bytes, pos: int) -> tuple[str, int]:
    nul = data.find(b"\x00", pos)
    if nul == -1:
        return data[pos:].decode("utf-8", errors="ignore"), len(data)
    return data[pos:nul].decode("utf-8", errors="ignore"), nul + 1


GAME_UDP_A2S_PORTS: tuple[int, ...] = (
    2303, 2305,              # Bohemia Interactive (Arma 3, Arma Reforger, DayZ)
    2457, 2458,              # Valheim / Steam query
    7777, 7778,              # Unreal Engine (ARK, Conan Exiles, Satisfactory, Terraria, etc.)
    8211,                    # Palworld
    15637, 15777,            # Enshrouded, Satisfactory legacy query
    16261, 16262,            # Project Zomboid
    17777, 17778,            # Icarus / Unreal query
    26900, 26901, 26902,     # 7 Days to Die
    27015, 27016, 27017, 27018, 27019, 27020, 27030,  # Valve Source / Steamworks standard query range
    27165, 27166,            # Squad, V Rising, Steamworks
    28015, 28016,            # Rust
)
QUAKE_UDP_PORTS: tuple[int, ...] = (26000, 27960, 28960)   # Quake 3 / id Tech / CoD / Wolfenstein:ET / Xonotic
BEDROCK_UDP_PORTS: tuple[int, ...] = (19132, 19133)        # Minecraft Bedrock / PocketMine / Nukkit
GAMESPY1_UDP_PORTS: tuple[int, ...] = (7778, 27900)        # Classic Unreal / UT / Battlefield / GameSpy1


def _friendly_a2s_label(srv_name: str, game_name: str, folder: str, map_name: str, players: str, port: int) -> dict[str, Any]:
    """Derive a clean human-readable game title dynamically from any Valve/Steam A2S_INFO response."""
    g = game_name.strip()
    f = folder.strip()
    s = srv_name.strip()
    generic_status = {"waiting", "dedicated", "unknown", "none", "server", "default", "playing", "lobby"}
    if g and g.lower() not in generic_status:
        game_lbl = g
    elif f and f.lower() not in generic_status:
        # Format folder names like 'arma3' -> 'Arma3', 'valheim' -> 'Valheim', 'zomboid' -> 'Zomboid'
        game_lbl = f[0].upper() + f[1:] if f.islower() else f
    elif s:
        game_lbl = s[:48]
    else:
        game_lbl = f"Game Server (:{port})"
    return {
        "type": "Valve A2S",
        "port": port,
        "name": s,
        "game": game_lbl,
        "map": map_name.strip(),
        "players": players,
    }


def _parse_quake_status(data: bytes, port: int) -> dict[str, Any] | None:
    """Parse Quake 3 / id Tech / CoD / Xonotic '\\xff\\xff\\xff\\xffstatusResponse\\n\\key\\val...' packet."""
    try:
        lines = data[4:].decode("utf-8", errors="ignore").splitlines()
        if len(lines) < 2 or "statusresponse" not in lines[0].lower():
            return None
        tokens = lines[1].lstrip("\\").split("\\")
        kv: dict[str, str] = {}
        for i in range(0, len(tokens) - 1, 2):
            kv[tokens[i].lower()] = re.sub(r"\^[0-9a-zA-Z]", "", tokens[i + 1]).strip()
        game = kv.get("gamename") or kv.get("fs_game") or "Quake / id Tech Server"
        hostname = kv.get("sv_hostname") or game
        mapname = kv.get("mapname", "")
        max_p = kv.get("sv_maxclients", "")
        cur_p = max(0, len([l for l in lines[2:] if l.strip()]))
        players = f"{cur_p}/{max_p}" if max_p else (str(cur_p) if cur_p else "")
        return {
            "type": "Quake/idTech",
            "port": port,
            "name": hostname[:60],
            "game": game[:48],
            "map": mapname[:40],
            "players": players,
        }
    except Exception:
        return None


def _parse_gamespy1_status(data: bytes, port: int) -> dict[str, Any] | None:
    """Parse classic GameSpy1 '\\key\\value\\...\\final\\' response (Unreal, UT, Battlefield, Halo)."""
    try:
        txt = data.decode("utf-8", errors="ignore")
        if "\\" not in txt or ("gamename" not in txt.lower() and "hostname" not in txt.lower()):
            return None
        tokens = txt.lstrip("\\").split("\\")
        kv: dict[str, str] = {}
        for i in range(0, len(tokens) - 1, 2):
            kv[tokens[i].lower()] = tokens[i + 1].strip()
        game = kv.get("gamename") or kv.get("gametype") or "GameSpy Server"
        hostname = kv.get("hostname") or game
        mapname = kv.get("mapname", "")
        num_p = kv.get("numplayers", "")
        max_p = kv.get("maxplayers", "")
        players = f"{num_p}/{max_p}" if num_p and max_p else ""
        return {
            "type": "GameSpy",
            "port": port,
            "name": hostname[:60],
            "game": game[:48],
            "map": mapname[:40],
            "players": players,
        }
    except Exception:
        return None


def probe_game_servers_udp(ip: str, extra_ports: list[int] | None = None, duration: float = 0.38) -> dict[str, Any] | None:
    """Universal single-socket multi-protocol UDP game server discovery (zero root required).
    Probes Valve/Steam A2S_INFO (hundreds of Steam games + dynamic open ports), Minecraft Bedrock/RakNet,
    Quake 3/id Tech/CoD/Xonotic getstatus, and GameSpy1 — discovering multiple games per host."""
    a2s_ports = list(dict.fromkeys(list(GAME_UDP_A2S_PORTS) + list(extra_ports or [])))
    query = b"\xff\xff\xff\xffTSource Engine Query\x00"
    quake_q = b"\xff\xff\xff\xffgetstatus\n"
    gs1_q = b"\\status\\"
    bedrock_ping = (
        b"\x01"
        + struct.pack("!Q", int(time.time() * 1000))
        + b"\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78"
        + b"\x00\x00\x00\x00\x12\x34\x56\x78"
    )
    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    challenged_ports: set[int] = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.08)
    try:
        for p in a2s_ports:
            try:
                sock.sendto(query, (ip, p))
            except Exception:
                pass
        for p in BEDROCK_UDP_PORTS:
            try:
                sock.sendto(bedrock_ping, (ip, p))
            except Exception:
                pass
        for p in QUAKE_UDP_PORTS:
            try:
                sock.sendto(quake_q, (ip, p))
            except Exception:
                pass
        for p in GAMESPY1_UDP_PORTS:
            try:
                sock.sendto(gs1_q, (ip, p))
            except Exception:
                pass

        end = time.monotonic() + duration
        while time.monotonic() < end:
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] != ip or len(data) < 5:
                    continue
                sport = addr[1]
                # 1) A2S Challenge response (0x41 'A') -> immediately reply with challenge token
                if data[:5] == b"\xff\xff\xff\xffA" and len(data) >= 9 and sport not in challenged_ports:
                    challenged_ports.add(sport)
                    try:
                        sock.sendto(query + data[5:9], (ip, sport))
                        end = max(end, time.monotonic() + 0.18)
                    except Exception:
                        pass
                # 2) A2S_INFO response (0x49 'I')
                elif data[:5] == b"\xff\xff\xff\xffI" and len(data) > 10:
                    pos = 6
                    srv_name, pos = _read_cstr(data, pos)
                    map_name, pos = _read_cstr(data, pos)
                    folder, pos = _read_cstr(data, pos)
                    game_name, pos = _read_cstr(data, pos)
                    players = ""
                    if pos + 4 <= len(data):
                        pos += 2  # app_id
                        players = f"{data[pos]}/{data[pos + 1]}"
                    entry = _friendly_a2s_label(srv_name, game_name, folder, map_name, players, sport)
                    dedup_key = (entry["game"].lower(), entry["name"].lower())
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        found.append(entry)
                # 3) Source Engine explicit status/ban reply (0x6C 'l') -> confirmed Source server!
                elif data[:5] == b"\xff\xff\xff\xffl":
                    dedup_key = ("valve/source", str(sport))
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        found.append({
                            "type": "Valve A2S",
                            "port": sport,
                            "name": f"Valve/Source Server (:{sport})",
                            "game": "Valve/Source Game Server",
                            "map": "",
                            "players": "",
                        })
                # 4) Quake 3 / id Tech / CoD / Xonotic statusResponse
                elif data[:4] == b"\xff\xff\xff\xff" and b"statusResponse" in data[:32]:
                    qentry = _parse_quake_status(data, sport)
                    if qentry:
                        dedup_key = (qentry["game"].lower(), qentry["name"].lower())
                        if dedup_key not in seen_keys:
                            seen_keys.add(dedup_key)
                            found.append(qentry)
                # 5) Minecraft Bedrock / RakNet Unconnected Pong (0x1C)
                elif sport in BEDROCK_UDP_PORTS and data[0] == 0x1C and len(data) > 35:
                    try:
                        slen = struct.unpack("!H", data[33:35])[0]
                        payload = data[35:35 + slen].decode("utf-8", errors="ignore")
                        parts = payload.split(";")
                        if len(parts) >= 6 and parts[0] in ("MCPE", "MCEE"):
                            entry = {
                                "type": "Minecraft Bedrock",
                                "port": sport,
                                "name": parts[1].strip() or "Minecraft Bedrock",
                                "game": f"Minecraft Bedrock {parts[3]}".strip(),
                                "map": parts[7].strip() if len(parts) > 7 else "",
                                "players": f"{parts[4]}/{parts[5]}",
                            }
                            dedup_key = ("minecraft bedrock", entry["name"].lower())
                            if dedup_key not in seen_keys:
                                seen_keys.add(dedup_key)
                                found.append(entry)
                    except Exception:
                        pass
                # 6) Classic GameSpy1 response
                elif data.startswith(b"\\") and (b"gamename" in data.lower() or b"hostname" in data.lower()):
                    gentry = _parse_gamespy1_status(data, sport)
                    if gentry:
                        dedup_key = (gentry["game"].lower(), gentry["name"].lower())
                        if dedup_key not in seen_keys:
                            seen_keys.add(dedup_key)
                            found.append(gentry)
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        sock.close()

    if not found:
        return None
    return merge_game_server_entries(found)


def merge_game_server_entries(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Merge multiple detected game server entries on one host into a unified record."""
    if not entries:
        return None
    dedup: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for e in entries:
        key = (str(e.get("game", "")).lower(), int(e.get("port", 0) or 0))
        if key not in seen:
            seen.add(key)
            dedup.append(e)
    primary = dict(dedup[0])
    primary["servers"] = dedup
    primary["ports"] = sorted({int(s["port"]) for s in dedup if s.get("port")})
    if len(dedup) > 1:
        primary["game"] = ", ".join(str(s.get("game") or "Game") for s in dedup[:5])
    return primary


def probe_fivem(ip: str, port: int = 30120) -> dict[str, Any] | None:
    """Probe Cfx.re FiveM / RedM dedicated server HTTP /info.json endpoint."""
    try:
        req = urllib.request.Request(f"http://{ip}:{port}/info.json", headers={"User-Agent": "LANsCAN/2.0"})
        with urllib.request.urlopen(req, timeout=1.3) as r:
            data = json.loads(r.read(32768).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and ("vars" in data or "server" in data or "resources" in data):
            v = data.get("vars") if isinstance(data.get("vars"), dict) else {}
            game_raw = str(v.get("gamename", "")).lower()
            game = "RedM" if "rdr" in game_raw else "FiveM (GTA V)"
            name = str(v.get("sv_projectName") or v.get("sv_hostname") or game).strip()[:60]
            max_p = str(v.get("sv_maxClients", "")).strip()
            return {"type": "FiveM/Cfx", "port": port, "name": name, "game": game, "players": f"max {max_p}" if max_p else ""}
    except Exception:
        pass
    return None


def probe_satisfactory(ip: str, port: int = 7777) -> dict[str, Any] | None:
    """Probe Satisfactory 1.0+ HTTPS Dedicated Server API (POST /api/v1 HealthCheck)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    payload = json.dumps({"function": "HealthCheck", "data": {"clientCustomData": ""}}).encode("utf-8")
    req = urllib.request.Request(
        f"https://{ip}:{port}/api/v1",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "LANsCAN/2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.3, context=ctx) as r:
            data = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and isinstance(data.get("data"), dict) and "health" in data["data"]:
            health = str(data["data"].get("health", "")).strip()
            return {
                "type": "Satisfactory API",
                "port": port,
                "name": "Satisfactory Dedicated Server",
                "game": "Satisfactory",
                "map": health,
                "players": "",
            }
    except Exception:
        pass
    return None


def probe_assetto_corsa(ip: str, port: int = 8081) -> dict[str, Any] | None:
    """Probe Assetto Corsa dedicated server HTTP /INFO endpoint."""
    try:
        req = urllib.request.Request(f"http://{ip}:{port}/INFO", headers={"User-Agent": "LANsCAN/2.0"})
        with urllib.request.urlopen(req, timeout=1.2) as r:
            data = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and "track" in data and "clients" in data and "maxclients" in data:
            return {
                "type": "Assetto Corsa",
                "port": port,
                "name": str(data.get("name") or "Assetto Corsa Server")[:60],
                "game": "Assetto Corsa",
                "map": str(data.get("track", ""))[:40],
                "players": f"{data.get('clients', 0)}/{data.get('maxclients', 0)}",
            }
    except Exception:
        pass
    return None


def probe_valve_a2s(ip: str, ports: list[int]) -> dict[str, Any] | None:
    """Backwards-compatible wrapper querying Valve A2S on the given UDP ports."""
    return probe_game_servers_udp(ip, extra_ports=ports)


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _read_varint(sock: socket.socket) -> int:
    num = 0
    for i in range(5):
        b = sock.recv(1)
        if not b:
            return -1
        byte = b[0]
        num |= (byte & 0x7F) << (7 * i)
        if not (byte & 0x80):
            return num
    return -1


def probe_minecraft(ip: str, port: int = 25565) -> dict[str, Any] | None:
    """Query Minecraft Java Edition Server List Ping (TCP 25565)."""
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.settimeout(1.5)
            host_b = ip.encode("utf-8")
            handshake = (
                b"\x00"
                + _encode_varint(760)
                + _encode_varint(len(host_b)) + host_b
                + struct.pack("!H", port)
                + b"\x01"
            )
            s.sendall(_encode_varint(len(handshake)) + handshake)
            s.sendall(b"\x01\x00")  # Status request
            pkt_len = _read_varint(s)
            if pkt_len <= 0 or pkt_len > 65535:
                return None
            pkt_id = _read_varint(s)
            if pkt_id != 0:
                return None
            json_len = _read_varint(s)
            buf = b""
            while len(buf) < json_len:
                chunk = s.recv(min(4096, json_len - len(buf)))
                if not chunk:
                    break
                buf += chunk
            data = json.loads(buf.decode("utf-8", errors="ignore"))
            ver = data.get("version", {}).get("name", "")
            pl = data.get("players", {})
            desc = data.get("description", "")
            if isinstance(desc, dict):
                desc = desc.get("text", "")
            motd = re.sub(r"§.", "", str(desc)).strip()[:80]
            return {
                "type": "Minecraft",
                "port": port,
                "name": motd or "Minecraft Server",
                "game": f"Minecraft {ver}".strip(),
                "players": f"{pl.get('online', 0)}/{pl.get('max', 0)}",
            }
    except Exception:
        pass
    return None


def probe_teamspeak(ip: str, port: int = 10011) -> dict[str, Any] | None:
    try:
        with socket.create_connection((ip, port), timeout=1.2) as s:
            s.settimeout(1.2)
            b = s.recv(256).decode("utf-8", errors="ignore").strip()
            if "TS3" in b or "TeamSpeak" in b:
                return {"type": "TeamSpeak 3", "port": port, "game": "TeamSpeak 3 Server", "name": "TeamSpeak 3"}
    except Exception:
        pass
    return None
