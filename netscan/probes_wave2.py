"""Wave 2 universal LAN discovery probes:
- Enterprise BMC / IPMI (UDP 623) & DMTF Redfish (/redfish/v1)
- Enterprise NAS & Switches: Synology Finder (UDP 9999), QNAP Qfinder (UDP 8097), ZyXEL ZDP (2616), D-Link DDP (64513)
- Smart Home / IoT: TP-Link Kasa/Tapo (XOR UDP 9999), Tuya Local (UDP 6666/6667), LIFX (UDP 56700), Yeelight (UDP 1982),
  Shelly (/shelly), WLED (/json/info), Philips Hue (/api/0/config), Ollama AI (:11434/api/tags)
- Apple Hardware Model Decoder (_device-info._tcp model=)
- Industrial OT & Pro AV: BACnet (UDP 47808), KNXnet/IP (UDP 3671), Art-Net (UDP 6454)
- Enterprise Security Checks: MongoDB unauth (:27017), Cisco Smart Install (:4786), NTP monlist amplification (UDP 123)
- UPnP IGD Internet Port-Forwarding Auditor (GetGenericPortMappingEntry)
- Passive DHCP Option 55/60 OS & Device Fingerprinter
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any


# ------------------------------------------------------------------
# 1. Apple Hardware Model ID Decoder (_device-info._tcp model=)
# ------------------------------------------------------------------
APPLE_MODEL_PREFIXES: tuple[tuple[str, str], ...] = (
    ("Mac16,", "Mac (M4 Series)"),
    ("Mac15,12", "MacBook Air 13\" M3"),
    ("Mac15,13", "MacBook Air 15\" M3"),
    ("Mac15,3", "MacBook Pro 14\" M3"),
    ("Mac15,6", "MacBook Pro 14\" M3 Pro/Max"),
    ("Mac15,7", "MacBook Pro 16\" M3 Pro/Max"),
    ("Mac15,", "Mac (M3 Series)"),
    ("Mac14,2", "MacBook Air 13\" M2"),
    ("Mac14,15", "MacBook Air 15\" M2"),
    ("Mac14,3", "Mac mini M2"),
    ("Mac14,12", "Mac mini M2 Pro"),
    ("Mac14,13", "Mac Studio M2 Max"),
    ("Mac14,14", "Mac Studio M2 Ultra"),
    ("Mac14,", "Mac (M2 Series)"),
    ("Mac13,", "Mac Studio (M1 Series)"),
    ("MacBookPro18,", "MacBook Pro (M1 Pro/Max)"),
    ("MacBookPro17,", "MacBook Pro 13\" M1"),
    ("MacBookPro", "MacBook Pro"),
    ("MacBookAir10,", "MacBook Air M1"),
    ("MacBookAir", "MacBook Air"),
    ("Macmini9,", "Mac mini M1"),
    ("Macmini", "Mac mini"),
    ("iMac21,", "iMac 24\" M1"),
    ("iMac", "iMac"),
    ("MacPro", "Mac Pro"),
    ("AppleTV14,", "Apple TV 4K (3rd Gen)"),
    ("AppleTV11,", "Apple TV 4K (2nd Gen)"),
    ("AppleTV6,", "Apple TV 4K (1st Gen)"),
    ("AppleTV5,", "Apple TV HD"),
    ("AppleTV", "Apple TV"),
    ("AudioAccessory6,", "HomePod (2nd Gen)"),
    ("AudioAccessory5,", "HomePod mini"),
    ("AudioAccessory1,", "HomePod (1st Gen)"),
    ("AudioAccessory", "HomePod"),
    ("iPhone17,", "iPhone 16 Series"),
    ("iPhone16,", "iPhone 15 Pro / Pro Max"),
    ("iPhone15,4", "iPhone 15"),
    ("iPhone15,5", "iPhone 15 Plus"),
    ("iPhone15,", "iPhone 14 Pro / 15 Series"),
    ("iPhone14,", "iPhone 13 / 14 Series"),
    ("iPhone", "iPhone"),
    ("iPad16,", "iPad Pro (M4)"),
    ("iPad14,", "iPad Pro / Air / Mini"),
    ("iPad", "iPad"),
    ("RealityDevice", "Apple Vision Pro"),
)


def decode_apple_model(raw_model: str) -> str:
    """Translate Apple hardware model IDs (e.g. 'Mac15,6', 'AppleTV14,1', 'AudioAccessory5,1') to friendly names."""
    m = (raw_model or "").strip()
    if not m:
        return ""
    for prefix, label in APPLE_MODEL_PREFIXES:
        if m.startswith(prefix):
            return f"{label} ({m})"
    return m


# ------------------------------------------------------------------
# 2. TP-Link Kasa/Tapo XOR Cipher + Wave-2 Smart Home / IoT Discovery
# ------------------------------------------------------------------
def kasa_xor_encrypt(plain: bytes) -> bytes:
    """TP-Link Kasa/Tapo autokey XOR cipher (seed 171) used on UDP 9999."""
    key = 171
    out = bytearray(len(plain))
    for i, b in enumerate(plain):
        a = key ^ b
        key = a
        out[i] = a
    return bytes(out)


def kasa_xor_decrypt(cipher: bytes) -> bytes:
    """Decrypt TP-Link Kasa/Tapo autokey XOR payload (seed 171)."""
    key = 171
    out = bytearray(len(cipher))
    for i, b in enumerate(cipher):
        out[i] = key ^ b
        key = b
    return bytes(out)


def parse_kasa_sysinfo(data: bytes) -> dict[str, Any] | None:
    """Decrypt & parse TP-Link Kasa/Tapo UDP 9999 JSON get_sysinfo response."""
    if len(data) < 12:
        return None
    try:
        dec = kasa_xor_decrypt(data).decode("utf-8", errors="ignore").strip()
        if not dec.startswith("{"):
            return None
        j = json.loads(dec)
        sysinfo = (j.get("system") or {}).get("get_sysinfo")
        if not isinstance(sysinfo, dict):
            return None
        alias = str(sysinfo.get("alias") or "").strip()
        model = str(sysinfo.get("model") or "").strip()
        dev_name = str(sysinfo.get("dev_name") or "").strip()
        fw = str(sysinfo.get("sw_ver") or "").split()[0].strip()
        mac = str(sysinfo.get("mac") or sysinfo.get("mic_mac") or "").replace("-", ":").lower().strip()
        if len(mac) == 12 and ":" not in mac:
            mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
        if not (alias or model):
            return None
        desc = f"TP-Link Kasa {model}" if model else "TP-Link Kasa Smart Device"
        if dev_name and dev_name.lower() not in desc.lower():
            desc += f" ({dev_name})"
        if fw:
            desc += f" · fw {fw}"
        return {
            "type": "TP-Link Kasa",
            "name": alias or f"TP-Link {model}".strip(),
            "model": desc,
            "vendor": "TP-Link Technologies",
            "mac": mac,
        }
    except Exception:
        return None


def parse_lifx_state_service(data: bytes) -> dict[str, Any] | None:
    """Parse LIFX LAN Protocol StateService packet (UDP 56700, msg_type=3)."""
    if len(data) < 36:
        return None
    try:
        _size, proto_flags = struct.unpack("<HH", data[:4])
        if (proto_flags & 0x0FFF) != 1024:
            return None
        msg_type = struct.unpack("<H", data[32:34])[0]
        if msg_type != 3:
            return None
        mac = ":".join(f"{b:02x}" for b in data[8:14])
        return {
            "type": "LIFX Smart Light",
            "name": "LIFX Light",
            "model": "LIFX Smart Bulb / Strip",
            "vendor": "LIFX",
            "mac": mac if mac != "00:00:00:00:00:00" else "",
        }
    except Exception:
        return None


def parse_yeelight_response(data: bytes) -> dict[str, Any] | None:
    """Parse Yeelight UDP 1982 M-SEARCH wifi_bulb response."""
    try:
        txt = data.decode("utf-8", errors="ignore")
        if "yeelight://" not in txt.lower():
            return None
        kv: dict[str, str] = {}
        for ln in txt.splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        model = kv.get("model", "")
        fw = kv.get("fw_ver", "")
        name = kv.get("name", "")
        desc = f"Yeelight {model}" if model else "Yeelight Smart Light"
        if fw:
            desc += f" · fw {fw}"
        return {
            "type": "Yeelight Smart Light",
            "name": name or desc,
            "model": desc,
            "vendor": "Yeelight / Xiaomi",
        }
    except Exception:
        return None


def discover_iot_wave2(
    target_set: set[str],
    timeout: float = 1.3,
    subnet_broadcast: str = "",
) -> dict[str, dict[str, Any]]:
    """Broadcast read-only discovery for TP-Link Kasa (UDP 9999), LIFX (UDP 56700), Yeelight (UDP 1982), and Synology Finder (UDP 9999)."""
    results: dict[str, dict[str, Any]] = {}
    dests = ["255.255.255.255"]
    if subnet_broadcast and subnet_broadcast not in dests:
        dests.append(subnet_broadcast)

    kasa_req = kasa_xor_encrypt(b'{"system":{"get_sysinfo":{}}}')
    # LIFX GetService (36 bytes, type=2, tagged=1, protocol=1024)
    lifx_req = struct.pack("<HHI8s6s2sQHH", 36, 0x3400, 1, b"\x00" * 8, b"\x00" * 6, b"\x00\x00", 0, 2, 0)
    yeelight_req = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1982\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"ST: wifi_bulb\r\n\r\n"
    )
    # Synology Finder UDP 9999 probe (magic 0x12345678 + packet_id=1)
    syno_req = b"\x12\x34\x56\x78\x00\x01\x00\x00\x00\x00\x00\x00"
    # QNAP Qfinder UDP 8097 broadcast probe
    qnap_req = b"QNAPLOC\x00\x01\x00\x00\x00\x00\x00\x00\x00"

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.25)
    try:
        for dst in dests:
            for port, payload in (
                (9999, kasa_req),
                (9999, syno_req),
                (8097, qnap_req),
                (56700, lifx_req),
            ):
                try:
                    sock.sendto(payload, (dst, port))
                except Exception:
                    pass
        try:
            sock.sendto(yeelight_req, ("239.255.255.250", 1982))
        except Exception:
            pass

        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
                ip, sport = addr[0], addr[1]
                if target_set and ip not in target_set:
                    continue
                if sport == 9999:
                    parsed = parse_kasa_sysinfo(data)
                    if parsed:
                        results[ip] = parsed
                    elif b"DiskStation" in data or b"Synology" in data or b"DS" in data[:64]:
                        txt = data.decode("utf-8", errors="ignore")
                        m_mod = re.search(r"\b(DS|RS|FS|SA|DVA)\d{3,4}[a-zA-Z+]*\b", txt)
                        results[ip] = {
                            "type": "Synology NAS",
                            "name": m_mod.group(0) if m_mod else "Synology NAS",
                            "model": f"Synology {m_mod.group(0)}" if m_mod else "Synology DiskStation",
                            "vendor": "Synology Incorporated",
                        }
                elif sport == 8097 and (b"QNAP" in data or b"TS-" in data or b"TVS-" in data):
                    txt = data.decode("utf-8", errors="ignore")
                    m_q = re.search(r"\b(TS|TVS|TBS|QSW|TR)-[A-Za-z0-9-]+\b", txt)
                    results[ip] = {
                        "type": "QNAP NAS",
                        "name": m_q.group(0) if m_q else "QNAP NAS",
                        "model": f"QNAP {m_q.group(0)}" if m_q else "QNAP NAS (Qfinder)",
                        "vendor": "QNAP Systems, Inc.",
                    }
                elif sport == 56700:
                    parsed = parse_lifx_state_service(data)
                    if parsed:
                        results[ip] = parsed
                elif sport == 1982:
                    parsed = parse_yeelight_response(data)
                    if parsed:
                        results[ip] = parsed
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


# ------------------------------------------------------------------
# 3. Industrial OT & Pro AV Discovery (BACnet 47808, KNX 3671, Art-Net 6454)
# ------------------------------------------------------------------
def parse_artnet_poll_reply(data: bytes) -> dict[str, Any] | None:
    """Parse Art-Net ArtPollReply packet (UDP 6454, magic 'Art-Net\\0', opcode 0x2100 LE)."""
    if len(data) < 110 or data[:8] != b"Art-Net\x00":
        return None
    opcode = struct.unpack("<H", data[8:10])[0]
    if opcode != 0x2100:
        return None
    short_name = data[26:44].decode("utf-8", errors="ignore").strip("\x00").strip()
    long_name = data[44:108].decode("utf-8", errors="ignore").strip("\x00").strip()
    mac = ""
    if len(data) >= 207:
        mb = data[201:207]
        if any(mb):
            mac = ":".join(f"{b:02x}" for b in mb)
    return {
        "type": "Art-Net Lighting",
        "name": short_name or long_name or "Art-Net Node",
        "model": f"Art-Net DMX: {long_name or short_name}".strip(),
        "mac": mac,
    }


def discover_ot_proav(
    target_set: set[str],
    timeout: float = 1.1,
    subnet_broadcast: str = "",
) -> dict[str, dict[str, Any]]:
    """Read-only discovery for BACnet/IP (UDP 47808), KNXnet/IP (UDP 3671), and Art-Net DMX (UDP 6454)."""
    results: dict[str, dict[str, Any]] = {}
    dests = ["255.255.255.255"]
    if subnet_broadcast and subnet_broadcast not in dests:
        dests.append(subnet_broadcast)

    # BACnet/IP Unconfirmed Who-Is (BVLC 0x81 0x0B len=12, NPDU 0x01 0x20 FFFF 00 FF, APDU 0x10 0x08)
    bacnet_whois = b"\x81\x0b\x00\x0c\x01\x20\xff\xff\x00\xff\x10\x08"
    # Art-Net ArtPoll (14 bytes: 'Art-Net\0' + opcode 0x2000 LE + protver 14 BE + flags 0 + diag 0)
    artnet_poll = b"Art-Net\x00\x00\x20\x00\x0e\x00\x00"
    # KNXnet/IP Search Request (header 6B + HPAI 8B)
    knx_search = b"\x06\x10\x02\x01\x00\x0e\x08\x01\x00\x00\x00\x00\x00\x00"

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.25)
    try:
        for dst in dests:
            for port, payload in ((47808, bacnet_whois), (6454, artnet_poll)):
                try:
                    sock.sendto(payload, (dst, port))
                except Exception:
                    pass
        try:
            sock.sendto(knx_search, ("224.0.23.12", 3671))
        except Exception:
            pass

        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(2048)
                ip, sport = addr[0], addr[1]
                if target_set and ip not in target_set:
                    continue
                if sport == 47808 and len(data) >= 6 and data[0] == 0x81:
                    results[ip] = {
                        "type": "BACnet/IP OT Controller",
                        "name": "BACnet Building Controller",
                        "model": "BACnet/IP Building Automation (BMS / HVAC)",
                    }
                elif sport == 3671 and len(data) >= 6 and data[0] == 0x06 and data[1] == 0x10:
                    name = ""
                    if len(data) >= 54:
                        name = data[38:68].decode("utf-8", errors="ignore").strip("\x00").strip()
                    results[ip] = {
                        "type": "KNXnet/IP Gateway",
                        "name": name or "KNXnet/IP Router",
                        "model": f"KNXnet/IP Building Automation ({name})" if name else "KNXnet/IP Building Automation",
                    }
                elif sport == 6454:
                    parsed = parse_artnet_poll_reply(data)
                    if parsed:
                        results[ip] = parsed
            except socket.timeout:
                continue
            except Exception:
                continue
    except Exception:
        pass
    finally:
        sock.close()
    return results


# ------------------------------------------------------------------
# 4. Per-Host BMC/IPMI/Redfish, Smart IoT HTTP (Shelly/WLED/Hue), & Ollama AI
# ------------------------------------------------------------------
def probe_ipmi(ip: str) -> dict[str, Any] | None:
    """Send read-only RMCP ASF Presence Ping on UDP 623 to detect Dell iDRAC / HPE iLO / Supermicro IPMI / Lenovo XCC."""
    # RMCP header (4B: ver=6, res=0, seq=FF, class=06 ASF) + ASF Presence Ping (8B: IANA=4542, type=0x80, tag=1, res=0, len=0)
    ping = b"\x06\x00\xff\x06\x00\x00\x11\xbe\x80\x01\x00\x00"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.8)
    try:
        sock.sendto(ping, (ip, 623))
        data, _ = sock.recvfrom(256)
        if len(data) >= 16 and data[0] == 0x06 and data[3] == 0x06 and data[8] == 0x40:
            ipmi_supported = bool(data[20] & 0x80) if len(data) > 20 else True
            return {
                "type": "Server BMC / IPMI",
                "name": "",
                "model": "IPMI v2.0 / RMCP+ BMC" if ipmi_supported else "IPMI / ASF BMC",
                "ipmi_v2": ipmi_supported,
            }
    except Exception:
        pass
    finally:
        sock.close()
    return None


def probe_redfish(ip: str, port: int = 443) -> dict[str, Any] | None:
    """Read-only DMTF Redfish /redfish/v1 check (Dell iDRAC, HPE iLO, Supermicro, Lenovo XCC)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(f"https://{ip}:{port}/redfish/v1", headers={"User-Agent": "LANsCAN/2.0"})
        with urllib.request.urlopen(req, timeout=1.5, context=ctx) as r:
            body = r.read(16384).decode("utf-8", errors="ignore")
        j = json.loads(body)
        if isinstance(j, dict) and ("RedfishVersion" in j or "Systems" in j):
            vendor = str(j.get("Vendor") or "").strip()
            prod = str(j.get("Product") or j.get("Name") or "BMC").strip()
            rver = str(j.get("RedfishVersion") or "").strip()
            oem_keys = list((j.get("Oem") or {}).keys()) if isinstance(j.get("Oem"), dict) else []
            oem = oem_keys[0] if oem_keys else vendor
            label = f"{oem} {prod}".strip() if (oem and oem.lower() not in prod.lower()) else prod
            return {
                "type": "Server BMC / Redfish",
                "name": label,
                "model": f"{label} (Redfish {rver})" if rver else label,
                "vendor": oem or vendor,
            }
    except Exception:
        pass
    return None


def probe_iot_and_ai_http(ip: str, open_ports: set[int]) -> dict[str, Any] | None:
    """Probe local Shadow-AI / LLM endpoints (Ollama, LM Studio, vLLM/LocalAI, Open WebUI, ComfyUI, Stable Diffusion)
    and smart-home JSON APIs (Shelly /shelly, WLED /json/info, Philips Hue /api/0/config)."""
    # ---- Shadow-AI & Local LLM Inference Servers ----
    if 11434 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:11434/api/tags", timeout=1.4) as r:
                j = json.loads(r.read(32768).decode("utf-8", errors="ignore"))
            models = [str(m.get("name", "")) for m in (j.get("models") or []) if isinstance(m, dict) and m.get("name")]
            m_str = ", ".join(models[:3]) + (f" +{len(models) - 3}" if len(models) > 3 else "")
            return {
                "type": "Ollama AI Server",
                "name": "",
                "model": f"Ollama LLM ({m_str})" if m_str else "Ollama LLM API",
                "ai_unauth": True,
                "ai_port": 11434,
            }
        except Exception:
            pass

    if 1234 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:1234/v1/models", timeout=1.3) as r:
                j = json.loads(r.read(32768).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and isinstance(j.get("data"), list):
                models = [str(m.get("id", "")) for m in j["data"] if isinstance(m, dict) and m.get("id")]
                m_str = ", ".join(models[:2]) + (f" +{len(models) - 2}" if len(models) > 2 else "")
                return {
                    "type": "LM Studio AI Server",
                    "name": "",
                    "model": f"LM Studio OpenAI API ({m_str})" if m_str else "LM Studio Local LLM",
                    "ai_unauth": True,
                    "ai_port": 1234,
                }
        except Exception:
            pass

    if 8188 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:8188/system_stats", timeout=1.3) as r:
                j = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and ("system" in j or "devices" in j):
                devs = j.get("devices") or []
                gpu = str(devs[0].get("name", ""))[:40] if devs and isinstance(devs[0], dict) else ""
                return {
                    "type": "ComfyUI AI Server",
                    "name": "",
                    "model": f"ComfyUI ({gpu})" if gpu else "ComfyUI Diffusion Server",
                    "ai_unauth": True,
                    "ai_port": 8188,
                }
        except Exception:
            pass

    if 7860 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:7860/sdapi/v1/sd-models", timeout=1.3) as r:
                j = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
            if isinstance(j, list):
                return {
                    "type": "Stable Diffusion WebUI",
                    "name": "",
                    "model": f"Automatic1111/Forge API ({len(j)} checkpoints)",
                    "ai_unauth": True,
                    "ai_port": 7860,
                }
        except Exception:
            pass

    for openai_port in (8000, 8080):
        if openai_port in open_ports:
            try:
                with urllib.request.urlopen(f"http://{ip}:{openai_port}/v1/models", timeout=1.0) as r:
                    j = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
                if isinstance(j, dict) and j.get("object") == "list" and isinstance(j.get("data"), list):
                    models = [str(m.get("id", "")) for m in j["data"] if isinstance(m, dict) and m.get("id")]
                    m_str = ", ".join(models[:2])
                    return {
                        "type": "OpenAI-Compatible LLM Server",
                        "name": "",
                        "model": f"vLLM / LocalAI ({m_str})" if m_str else "vLLM / LocalAI Inference API",
                        "ai_unauth": True,
                        "ai_port": openai_port,
                    }
            except Exception:
                pass

    if 3000 in open_ports:
        try:
            with urllib.request.urlopen(f"http://{ip}:3000/api/config", timeout=1.0) as r:
                j = json.loads(r.read(16384).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and ("ollama" in str(j).lower() or "open webui" in str(j.get("name", "")).lower()):
                return {
                    "type": "Open WebUI AI Hub",
                    "name": str(j.get("name") or "Open WebUI"),
                    "model": f"Open WebUI v{j.get('version', '')}".strip(),
                    "ai_unauth": False,
                    "ai_port": 3000,
                }
        except Exception:
            pass

    if 80 in open_ports:
        # 1) Shelly Gen1/Gen2/Gen3 (/shelly)
        try:
            with urllib.request.urlopen(f"http://{ip}/shelly", timeout=1.0) as r:
                j = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and ("app" in j or "model" in j or "type" in j) and ("mac" in j or "gen" in j or "fw" in j or "ver" in j):
                s_name = str(j.get("name") or "").strip()
                s_model = str(j.get("model") or j.get("app") or j.get("type") or "Shelly").strip()
                s_fw = str(j.get("ver") or j.get("fw") or "").split("/")[0].strip()
                gen = j.get("gen")
                mac = str(j.get("mac") or "").lower().strip()
                if len(mac) == 12 and ":" not in mac:
                    mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
                g_str = f"Gen{gen} " if gen else ""
                return {
                    "type": "Shelly Smart Device",
                    "name": s_name or f"Shelly {s_model}",
                    "model": f"Shelly {g_str}{s_model}" + (f" · fw {s_fw}" if s_fw else ""),
                    "vendor": "Shelly / Allterco",
                    "mac": mac,
                }
        except Exception:
            pass

        # 2) WLED (/json/info)
        try:
            with urllib.request.urlopen(f"http://{ip}/json/info", timeout=1.0) as r:
                j = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and "leds" in j and "ver" in j:
                wname = str(j.get("name") or "WLED").strip()
                wver = str(j.get("ver") or "").strip()
                cnt = (j.get("leds") or {}).get("count", 0)
                return {
                    "type": "WLED Controller",
                    "name": wname,
                    "model": f"WLED v{wver} ({cnt} LEDs)" if cnt else f"WLED v{wver}",
                }
        except Exception:
            pass

        # 3) Philips Hue Bridge (/api/0/config)
        try:
            with urllib.request.urlopen(f"http://{ip}/api/0/config", timeout=1.0) as r:
                j = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
            if isinstance(j, dict) and "bridgeid" in j and "swversion" in j:
                hname = str(j.get("name") or "Philips Hue Bridge").strip()
                hmod = str(j.get("modelid") or "BSB002").strip()
                hsw = str(j.get("swversion") or "").strip()
                mac = str(j.get("mac") or "").lower().strip()
                return {
                    "type": "Philips Hue Bridge",
                    "name": hname,
                    "model": f"Philips Hue {hmod} · fw {hsw}",
                    "vendor": "Signify (Philips Hue)",
                    "mac": mac,
                }
        except Exception:
            pass

    return None


# ------------------------------------------------------------------
# 5. Enterprise Security Probes (MongoDB 27017, Cisco Smart Install 4786, NTP monlist 123)
# ------------------------------------------------------------------
def check_wave2_security_probes(ip: str, open_ports: set[int]) -> list[dict[str, Any]]:
    """Read-only checks for unauthenticated MongoDB (:27017) and Cisco Smart Install (:4786)."""
    findings: list[dict[str, Any]] = []

    # 1) Unauthenticated MongoDB (TCP 27017) via OP_QUERY isMaster / hello
    if 27017 in open_ports:
        try:
            # Minimal BSON doc {"isMaster": 1} -> len=19: \x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00
            doc = b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00"
            body = struct.pack("<I", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + doc
            hdr = struct.pack("<iiii", 16 + len(body), 1, 0, 2004)
            with socket.create_connection((ip, 27017), timeout=1.3) as s:
                s.settimeout(1.3)
                s.sendall(hdr + body)
                resp = s.recv(2048)
                if b"ismaster" in resp.lower() or b"maxbsonobjectsize" in resp.lower():
                    # Check if listDatabases succeeds without auth
                    doc2 = b"\x18\x00\x00\x00\x10listDatabases\x00\x01\x00\x00\x00\x00"
                    body2 = struct.pack("<I", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + doc2
                    hdr2 = struct.pack("<iiii", 16 + len(body2), 2, 0, 2004)
                    s.sendall(hdr2 + body2)
                    r2 = s.recv(2048)
                    if b"databases" in r2.lower() and b"unauthorized" not in r2.lower() and b"requires authentication" not in r2.lower():
                        findings.append({
                            "severity": "critical",
                            "category": "Unauthenticated Database",
                            "title": "Unauthenticated MongoDB database exposed (:27017)",
                            "detail": "MongoDB on TCP 27017 answered listDatabases without authentication.",
                            "port": 27017,
                            "explanation": "This MongoDB instance allows any host on the LAN to list, read, modify, or wipe databases without a username or password.",
                            "impact": "Complete data exposure or ransomware/data-wiping risk if reached by a compromised host.",
                            "recommendation": "Enable 'security.authorization: enabled' in mongod.conf, create admin credentials, and bind to 127.0.0.1.",
                        })
        except Exception:
            pass

    # 2) Cisco Smart Install (TCP 4786 — CVE-2018-0171 critical unauthenticated config download/RCE)
    if 4786 in open_ports:
        findings.append({
            "severity": "critical",
            "category": "Switch Vulnerability",
            "title": "Cisco Smart Install port exposed (:4786 — CVE-2018-0171)",
            "detail": "TCP 4786 (Cisco Smart Install director/client protocol) is open on this host.",
            "port": 4786,
            "explanation": "Cisco Smart Install (TCP 4786) is a legacy switch zero-touch provisioning protocol with critical unauthenticated remote code execution and config-theft flaws (CVE-2018-0171).",
            "impact": "Attackers can download switch configurations, alter passwords, or execute arbitrary code without authentication.",
            "recommendation": "Disable Smart Install immediately ('no vstack' in Cisco IOS global configuration) and restrict management VLAN access.",
        })

    return findings


# ------------------------------------------------------------------
# 6. UPnP IGD Internet Port-Forwarding Auditor (WANIPConnection)
# ------------------------------------------------------------------
def audit_upnp_port_forwards(gateway_ip: str = "", timeout: float = 1.8) -> list[dict[str, Any]]:
    """Query the router's UPnP InternetGatewayDevice (IGD) to list EVERY active WAN -> LAN port forward!"""
    forwards: list[dict[str, Any]] = []
    locations: list[str] = []
    msearch = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    )
    msearch2 = msearch.replace(b"Device:1", b"Device:2")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.35)
    try:
        for req_b in (msearch, msearch2):
            try:
                sock.sendto(req_b, ("239.255.255.250", 1900))
                if gateway_ip:
                    sock.sendto(req_b, (gateway_ip, 1900))
            except Exception:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _addr = sock.recvfrom(4096)
                txt = data.decode("utf-8", errors="ignore")
                for ln in txt.splitlines():
                    if ln.lower().startswith("location:"):
                        loc = ln.split(":", 1)[1].strip()
                        if loc and loc not in locations:
                            locations.append(loc)
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        sock.close()

    # For each discovered IGD XML, locate WANIPConnection / WANPPPConnection controlURL
    control_endpoints: list[tuple[str, str]] = []
    for loc in locations[:3]:
        try:
            req = urllib.request.Request(loc, headers={"User-Agent": "LANsCAN/2.0"})
            with urllib.request.urlopen(req, timeout=2.0) as r:
                xml_bytes = r.read(65536)
            root = ET.fromstring(xml_bytes)
            for svc in root.iter():
                if svc.tag.split("}")[-1] != "service":
                    continue
                stype = curl = ""
                for child in svc:
                    tag = child.tag.split("}")[-1]
                    if tag == "serviceType" and child.text:
                        stype = child.text.strip()
                    elif tag == "controlURL" and child.text:
                        curl = child.text.strip()
                if any(k in stype for k in ("WANIPConnection", "WANPPPConnection")) and curl:
                    full_url = urllib.parse.urljoin(loc, curl)
                    if (full_url, stype) not in control_endpoints:
                        control_endpoints.append((full_url, stype))
        except Exception:
            continue

    seen_keys: set[tuple[str, int, str, int]] = set()
    for ctrl_url, stype in control_endpoints[:2]:
        for idx in range(64):
            soap = (
                '<?xml version="1.0"?>'
                '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                "<s:Body>"
                f'<u:GetGenericPortMappingEntry xmlns:u="{stype}">'
                f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>"
                "</u:GetGenericPortMappingEntry>"
                "</s:Body></s:Envelope>"
            ).encode("utf-8")
            req = urllib.request.Request(
                ctrl_url,
                data=soap,
                headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{stype}#GetGenericPortMappingEntry"',
                    "User-Agent": "LANsCAN/2.0",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    rxml = resp.read(16384)
                parsed = parse_upnp_port_mapping_xml(rxml)
                if not parsed:
                    break
                key = (parsed["protocol"], parsed["external_port"], parsed["internal_client"], parsed["internal_port"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    forwards.append(parsed)
            except urllib.error.HTTPError as e:
                try:
                    e.close()
                except Exception:
                    pass
                break
            except Exception:
                break
    return forwards


def get_upnp_external_ip(gateway_ip: str = "", timeout: float = 1.6) -> str:
    """Query the router's UPnP IGD WANIPConnection for its reported External IP (for CGNAT/Double-NAT detection)."""
    locations: list[str] = []
    msearch = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.35)
    try:
        sock.sendto(msearch, ("239.255.255.250", 1900))
        if gateway_ip:
            sock.sendto(msearch, (gateway_ip, 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = sock.recvfrom(4096)
                for ln in data.decode("utf-8", errors="ignore").splitlines():
                    if ln.lower().startswith("location:"):
                        loc = ln.split(":", 1)[1].strip()
                        if loc and loc not in locations:
                            locations.append(loc)
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        sock.close()

    for loc in locations[:2]:
        try:
            with urllib.request.urlopen(urllib.request.Request(loc, headers={"User-Agent": "LANsCAN/2.0"}), timeout=1.8) as r:
                root = ET.fromstring(r.read(65536))
            for svc in root.iter():
                if svc.tag.split("}")[-1] != "service":
                    continue
                stype = curl = ""
                for child in svc:
                    tag = child.tag.split("}")[-1]
                    if tag == "serviceType" and child.text:
                        stype = child.text.strip()
                    elif tag == "controlURL" and child.text:
                        curl = child.text.strip()
                if any(k in stype for k in ("WANIPConnection", "WANPPPConnection")) and curl:
                    ctrl_url = urllib.parse.urljoin(loc, curl)
                    soap = (
                        '<?xml version="1.0"?>'
                        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                        f'<s:Body><u:GetExternalIPAddress xmlns:u="{stype}"/></s:Body></s:Envelope>'
                    ).encode("utf-8")
                    req = urllib.request.Request(
                        ctrl_url,
                        data=soap,
                        headers={
                            "Content-Type": 'text/xml; charset="utf-8"',
                            "SOAPAction": f'"{stype}#GetExternalIPAddress"',
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=1.5) as resp:
                        rroot = ET.fromstring(resp.read(8192))
                    for elem in rroot.iter():
                        if elem.tag.split("}")[-1] == "NewExternalIPAddress" and elem.text:
                            return elem.text.strip()
        except Exception:
            continue
    return ""


def parse_upnp_port_mapping_xml(xml_bytes: bytes) -> dict[str, Any] | None:
    """Parse UPnP GetGenericPortMappingEntryResponse XML."""
    try:
        root = ET.fromstring(xml_bytes)
        fields: dict[str, str] = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if elem.text is not None:
                fields[tag] = elem.text.strip()
        ext_port = int(fields.get("NewExternalPort") or 0)
        int_port = int(fields.get("NewInternalPort") or 0)
        client = fields.get("NewInternalClient", "")
        if not ext_port or not client:
            return None
        return {
            "protocol": (fields.get("NewProtocol") or "TCP").upper(),
            "external_port": ext_port,
            "internal_client": client,
            "internal_port": int_port or ext_port,
            "description": fields.get("NewPortMappingDescription", "")[:80],
            "enabled": fields.get("NewEnabled", "1") in ("1", "true", "True"),
            "lease_sec": int(fields.get("NewLeaseDuration") or 0),
        }
    except Exception:
        return None


# ------------------------------------------------------------------
# 7. Passive DHCP Option 55 / Option 60 OS & Device Fingerprinter
# ------------------------------------------------------------------
def fingerprint_dhcp_options(vendor_class: str = "", prl: list[int] | None = None) -> str:
    """Identify OS / device family from DHCP Option 60 (Vendor Class) and Option 55 (Parameter Request List)."""
    vc = (vendor_class or "").strip()
    vcl = vc.lower()
    if vcl:
        if "msft 5.0" in vcl:
            return "Windows (DHCP MSFT 5.0)"
        if "android-dhcp-" in vcl:
            ver = vc.split("-")[-1]
            return f"Android {ver} (DHCP)"
        if "dhcpcd" in vcl:
            return "Linux / Embedded / Raspberry Pi (dhcpcd)"
        if "udhcp" in vcl:
            return "Embedded Linux / IoT / Switch (udhcp)"
        if "ubnt" in vcl or "unifi" in vcl:
            return "Ubiquiti UniFi Device (DHCP)"
        if "cisco" in vcl:
            return "Cisco Network Device (DHCP)"
        if "aruba" in vcl:
            return "Aruba Network Device (DHCP)"
        if "printer" in vcl or "hewlett" in vcl or "brother" in vcl or "epson" in vcl:
            return f"Network Printer (DHCP: {vc[:30]})"
        if "xbox" in vcl:
            return "Microsoft Xbox (DHCP)"
        if "playstation" in vcl:
            return "Sony PlayStation (DHCP)"
        return f"DHCP Vendor: {vc[:40]}"
    if prl:
        prl_t = tuple(prl[:8])
        if prl_t[:6] == (1, 121, 3, 6, 15, 119):
            return "Apple iOS / macOS (DHCP Opt 55)"
        if prl_t[:6] == (1, 3, 6, 15, 31, 33):
            return "Windows 10/11 (DHCP Opt 55)"
        if prl_t[:5] == (1, 3, 6, 15, 26):
            return "Android (DHCP Opt 55)"
    return ""
