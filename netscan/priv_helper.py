#!/usr/bin/env python3
"""Privileged scan helper invoked once via pkexec for ARP sweep, SYN/OS/UDP scan, Rogue DHCP check & LLDP/CDP listening."""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any


def run_arp_scan(iface: str, targets: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    if not shutil.which("arp-scan") or not iface:
        return found
    try:
        cmd = ["arp-scan", "--interface", iface, "--retry", "2", "--quiet"] + targets
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=45)
        for line in out.splitlines():
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})", line.strip())
            if m:
                found[m.group(1)] = m.group(2).lower()
    except Exception:
        pass
    return found


def detect_dhcp_servers(iface: str, timeout: float = 2.8) -> list[dict[str, Any]]:
    """Broadcast a read-only DHCPDISCOVER (never requests a lease) and record ALL responding DHCP servers."""
    servers: dict[str, dict[str, Any]] = {}
    try:
        mac_path = f"/sys/class/net/{iface}/address"
        if not iface or not os.path.exists(mac_path):
            return []
        with open(mac_path, "r", encoding="utf-8") as mf:
            mac_str = mf.read().strip()
        mac_bytes = bytes(int(x, 16) for x in mac_str.split(":"))
        xid = random.randint(1, 0xFFFFFFFF)

        # Build RFC 2131 DHCPDISCOVER packet (Broadcast flag = 0x8000 so replies reach us cleanly)
        pkt = struct.pack("!BBBBIHHIIII", 1, 1, 6, 0, xid, 0, 0x8000, 0, 0, 0, 0)
        pkt += mac_bytes + b"\x00" * 10
        pkt += b"\x00" * 192
        pkt += b"\x63\x82\x53\x63"              # DHCP magic cookie
        pkt += b"\x35\x01\x01"                  # Option 53: DHCP Discover
        pkt += b"\x37\x04\x01\x03\x06\x0f"      # Param request: subnet, router, dns, domain
        pkt += b"\xff"                          # End

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\x00")
            except Exception:
                pass
            sock.settimeout(timeout)
            sock.bind(("0.0.0.0", 68))
            sock.sendto(pkt, ("255.255.255.255", 67))

            end = time.time() + timeout
            while time.time() < end:
                try:
                    data, addr = sock.recvfrom(2048)
                    if len(data) < 244 or data[0] != 2:  # BOOTREPLY
                        continue
                    rx_xid = struct.unpack("!I", data[4:8])[0]
                    if rx_xid != xid:
                        continue
                    if data[236:240] != b"\x63\x82\x53\x63":
                        continue
                    yiaddr = socket.inet_ntoa(data[16:20])
                    siaddr = socket.inet_ntoa(data[20:24])
                    srv_id = addr[0]
                    router = ""
                    dns_list: list[str] = []
                    domain = ""
                    msg_type = 0
                    pos = 240
                    while pos < len(data):
                        opt = data[pos]
                        pos += 1
                        if opt == 0:
                            continue
                        if opt == 255 or pos >= len(data):
                            break
                        olen = data[pos]
                        pos += 1
                        oval = data[pos:pos + olen]
                        pos += olen
                        if opt == 53 and olen == 1:
                            msg_type = oval[0]
                        elif opt == 54 and olen == 4:
                            srv_id = socket.inet_ntoa(oval)
                        elif opt == 3 and olen >= 4:
                            router = socket.inet_ntoa(oval[:4])
                        elif opt == 6 and olen >= 4:
                            dns_list = [socket.inet_ntoa(oval[i:i + 4]) for i in range(0, olen - 3, 4)]
                        elif opt == 15:
                            domain = oval.decode("utf-8", errors="ignore").strip("\x00")
                    if msg_type == 2:  # DHCPOFFER
                        servers[srv_id] = {
                            "server_ip": srv_id,
                            "siaddr": siaddr,
                            "offered_ip": yiaddr,
                            "router": router,
                            "dns": dns_list,
                            "domain": domain,
                        }
                except socket.timeout:
                    break
    except Exception:
        pass
    return list(servers.values())


def _parse_lldp_frame(payload: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"protocol": "LLDP"}
    pos = 0
    while pos + 2 <= len(payload):
        hdr = struct.unpack("!H", payload[pos:pos + 2])[0]
        t = (hdr >> 9) & 0x7F
        ln = hdr & 0x1FF
        pos += 2
        val = payload[pos:pos + ln]
        pos += ln
        if t == 0:  # End of LLDPDU
            break
        elif t == 1 and ln > 1:  # Chassis ID
            if val[0] == 4 and len(val) >= 7:
                info["chassis_mac"] = ":".join(f"{b:02x}" for b in val[1:7])
            else:
                info["chassis_id"] = val[1:].decode("utf-8", errors="ignore").strip("\x00")
        elif t == 2 and ln > 1:  # Port ID
            info["port_id"] = val[1:].decode("utf-8", errors="ignore").strip("\x00")
        elif t == 4:
            info["port_desc"] = val.decode("utf-8", errors="ignore").strip("\x00")
        elif t == 5:
            info["system_name"] = val.decode("utf-8", errors="ignore").strip("\x00")
        elif t == 6:
            info["system_desc"] = val.decode("utf-8", errors="ignore").strip("\x00")[:140]
        elif t == 8 and ln >= 6:  # Management Address
            alen = val[0]
            if alen == 5 and val[1] == 1 and len(val) >= 6:  # IPv4
                info["mgmt_ip"] = socket.inet_ntoa(val[2:6])
    return info


def _parse_cdp_frame(payload: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"protocol": "CDP"}
    if len(payload) < 4:
        return info
    pos = 4  # skip version(1), ttl(1), checksum(2)
    while pos + 4 <= len(payload):
        t, ln = struct.unpack("!HH", payload[pos:pos + 4])
        if ln < 4:
            break
        val = payload[pos + 4:pos + ln]
        pos += ln
        if t == 0x0001:
            info["system_name"] = val.decode("utf-8", errors="ignore").strip("\x00")
        elif t == 0x0003:
            info["port_id"] = val.decode("utf-8", errors="ignore").strip("\x00")
        elif t == 0x0005:
            info["system_desc"] = val.decode("utf-8", errors="ignore").strip("\x00")[:140]
        elif t == 0x0006:
            info["platform"] = val.decode("utf-8", errors="ignore").strip("\x00")
        elif t == 0x000a and len(val) == 2:
            info["vlan"] = struct.unpack("!H", val)[0]
    return info


def _parse_dhcp_client_packet(udp_payload: bytes) -> dict[str, Any] | None:
    """Passively parse DHCP Discover/Request (UDP 68->67) for Option 12 Hostname, Option 55 PRL, and Option 60 Vendor Class."""
    if len(udp_payload) < 244 or udp_payload[0] != 1:  # BOOTREQUEST only
        return None
    if udp_payload[236:240] != b"\x63\x82\x53\x63":
        return None
    chaddr = ":".join(f"{b:02x}" for b in udp_payload[28:34])
    ciaddr = socket.inet_ntoa(udp_payload[12:16])
    req_ip = ""
    hostname = ""
    vendor_class = ""
    prl: list[int] = []
    pos = 240
    while pos < len(udp_payload):
        opt = udp_payload[pos]
        if opt == 255:
            break
        if opt == 0:
            pos += 1
            continue
        if pos + 2 > len(udp_payload):
            break
        ln = udp_payload[pos + 1]
        val = udp_payload[pos + 2:pos + 2 + ln]
        pos += 2 + ln
        if opt == 12:
            hostname = val.decode("utf-8", errors="ignore").strip("\x00").strip()
        elif opt == 50 and len(val) == 4:
            req_ip = socket.inet_ntoa(val)
        elif opt == 55:
            prl = list(val)
        elif opt == 60:
            vendor_class = val.decode("utf-8", errors="ignore").strip("\x00").strip()
    if not (hostname or vendor_class or prl):
        return None
    try:
        from netscan.probes_wave2 import fingerprint_dhcp_options
        fp = fingerprint_dhcp_options(vendor_class, prl)
    except Exception:
        fp = f"DHCP Vendor: {vendor_class[:40]}" if vendor_class else ""
    ip_out = req_ip if req_ip and req_ip != "0.0.0.0" else (ciaddr if ciaddr != "0.0.0.0" else "")
    return {"mac": chaddr, "ip": ip_out, "hostname": hostname, "vendor_class": vendor_class, "fingerprint": fp}


def listen_lldp_cdp(iface: str, duration: float = 5.0) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Passively sniff Layer-2 LLDP (0x88cc), Cisco CDP, and DHCP Option 12/55/60 client fingerprints."""
    seen: dict[str, dict[str, Any]] = {}
    dhcp_fps: dict[str, dict[str, Any]] = {}
    if not iface:
        return [], []
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as sock:
            sock.bind((iface, 0))
            sock.settimeout(0.8)
            end = time.time() + duration
            while time.time() < end:
                try:
                    frame = sock.recv(2048)
                    if len(frame) < 20:
                        continue
                    dst = frame[:6]
                    src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
                    ethertype = struct.unpack("!H", frame[12:14])[0]
                    if ethertype == 0x88CC:  # LLDP
                        parsed = _parse_lldp_frame(frame[14:])
                        parsed["src_mac"] = src_mac
                        key = f"lldp:{src_mac}:{parsed.get('port_id', '')}"
                        seen[key] = parsed
                    elif dst == b"\x01\x00\x0c\xcc\xcc\xcc" and len(frame) > 22:
                        if frame[20:22] == b"\x20\x00":
                            parsed = _parse_cdp_frame(frame[22:])
                            parsed["src_mac"] = src_mac
                            key = f"cdp:{src_mac}:{parsed.get('port_id', '')}"
                            seen[key] = parsed
                    elif ethertype == 0x0800 and len(frame) > 280:
                        # IPv4 UDP port 68 -> 67 (Passive DHCP Discover/Request fingerprinting)
                        ihl = (frame[14] & 0x0F) * 4
                        proto = frame[23]
                        if proto == 17 and len(frame) >= 14 + ihl + 8:
                            sport, dport = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
                            if dport == 67 and sport == 68:
                                dfp = _parse_dhcp_client_packet(frame[14 + ihl + 8:])
                                if dfp and dfp.get("mac"):
                                    dhcp_fps[dfp["mac"]] = dfp
                except socket.timeout:
                    continue
    except Exception:
        pass
    return list(seen.values()), list(dhcp_fps.values())


def parse_nmap_xml(xml_path: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not os.path.exists(xml_path) or os.path.getsize(xml_path) == 0:
        return out
    try:
        tree = ET.parse(xml_path)
        for host in tree.getroot().findall("host"):
            addr = host.find("address[@addrtype='ipv4']")
            if addr is None:
                continue
            ip = addr.attrib["addr"]
            entry: dict[str, Any] = {
                "ports": [],
                "port_states": {"open": 0, "closed": 0, "filtered": 0},
                "os_guess": "",
                "os_accuracy": 0,
                "mac": "",
            }
            mac_el = host.find("address[@addrtype='mac']")
            if mac_el is not None:
                entry["mac"] = mac_el.attrib.get("addr", "").lower()

            ports_el = host.find("ports")
            if ports_el is not None:
                for extra in ports_el.findall("extraports"):
                    st = extra.attrib.get("state", "")
                    cnt = int(extra.attrib.get("count", "0") or 0)
                    if "filtered" in st:
                        entry["port_states"]["filtered"] += cnt
                    elif st == "closed":
                        entry["port_states"]["closed"] += cnt
                for p in ports_el.findall("port"):
                    st_el = p.find("state")
                    st = st_el.attrib.get("state", "") if st_el is not None else ""
                    pid = int(p.attrib["portid"])
                    proto = p.attrib.get("protocol", "tcp")
                    if st == "open" or st == "open|filtered":
                        svc = p.find("service")
                        sname = svc.attrib.get("name", "") if svc is not None else ""
                        if st == "open" or (proto == "udp" and sname):
                            entry["ports"].append({"port": pid, "proto": proto, "service": sname, "state": st})
                        if st == "open":
                            entry["port_states"]["open"] += 1
                        else:
                            entry["port_states"]["filtered"] += 1
                    elif "filtered" in st:
                        entry["port_states"]["filtered"] += 1
                    elif st == "closed":
                        entry["port_states"]["closed"] += 1

            os_el = host.find("os")
            if os_el is not None:
                matches = os_el.findall("osmatch")
                if matches:
                    best = max(matches, key=lambda m: int(m.attrib.get("accuracy", "0") or 0))
                    entry["os_guess"] = best.attrib.get("name", "")
                    entry["os_accuracy"] = int(best.attrib.get("accuracy", "0") or 0)

            out[ip] = entry
    except Exception:
        pass
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--action", choices=["arp", "scan", "full"], required=True)
    parser.add_argument("--iface", default="")
    parser.add_argument("--ports", default="")
    parser.add_argument("--udp", action="store_true")
    parser.add_argument("--os-fp", action="store_true")
    parser.add_argument("--dhcp-lldp", action="store_true")
    parser.add_argument("--min-rate", type=int, default=1000)
    parser.add_argument("--out", required=True)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()

    result: dict[str, Any] = {}

    if args.action in ("arp", "full"):
        arp_map = run_arp_scan(args.iface, args.targets)
        if not arp_map and shutil.which("nmap"):
            fd, xp = tempfile.mkstemp(prefix="lanscan_pr_", suffix=".xml")
            os.close(fd)
            try:
                subprocess.run(
                    ["nmap", "-sn", "-PR", "-n", "-oX", xp] + args.targets,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=45,
                )
                parsed = parse_nmap_xml(xp)
                arp_map = {ip: d.get("mac", "") for ip, d in parsed.items()}
            finally:
                try:
                    os.remove(xp)
                except Exception:
                    pass
        result["arp"] = arp_map

    if args.dhcp_lldp and args.iface:
        result["dhcp_servers"] = detect_dhcp_servers(args.iface, timeout=2.5)
        lldp_items, dhcp_fps = listen_lldp_cdp(args.iface, duration=5.0)
        result["lldp_cdp"] = lldp_items
        result["dhcp_fingerprints"] = dhcp_fps

    if args.action in ("scan", "full"):
        scan_targets = sorted(result.get("arp", {}).keys()) if args.action == "full" and result.get("arp") else args.targets
        if shutil.which("nmap") and scan_targets:
            fd, xp = tempfile.mkstemp(prefix="lanscan_syn_", suffix=".xml")
            os.close(fd)
            try:
                cmd = [
                    "nmap", "-sS", "-Pn", "-n", "-T4",
                    "--min-rate", str(args.min_rate), "--max-retries", "1",
                    "--exclude-ports", "515,9100-9107",
                    "-p", args.ports,
                    "-oX", xp,
                ]
                if args.os_fp:
                    cmd.extend(["-O", "--osscan-guess", "--max-os-tries", "1"])
                cmd.extend(scan_targets)
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240)
                result["tcp"] = parse_nmap_xml(xp)
            finally:
                try:
                    os.remove(xp)
                except Exception:
                    pass

            if args.udp:
                fd2, xp2 = tempfile.mkstemp(prefix="lanscan_udp_", suffix=".xml")
                os.close(fd2)
                try:
                    udp_ports = "53,67,69,123,137,161,500,514,1900,3478,3702,4500,5060,5353,5678,9987,10001,19132,27015,28015,51820"
                    cmd_u = [
                        "nmap", "-sU", "-Pn", "-n", "-T4",
                        "--open", "--max-retries", "1", "--min-rate", "400",
                        "-p", udp_ports,
                        "-oX", xp2,
                    ] + scan_targets
                    subprocess.run(cmd_u, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                    result["udp"] = parse_nmap_xml(xp2)
                finally:
                    try:
                        os.remove(xp2)
                    except Exception:
                        pass

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
