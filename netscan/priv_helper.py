#!/usr/bin/env python3
"""Privileged scan helper invoked once via pkexec for ARP sweep, SYN/OS scan, UDP scan, and firewall mapping."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any


def run_arp_scan(iface: str, targets: list[str]) -> dict[str, str]:
    """Run true Layer-2 arp-scan and return {ip: mac}."""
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
    parser.add_argument("--min-rate", type=int, default=1000)
    parser.add_argument("--out", required=True)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()

    result: dict[str, Any] = {}

    if args.action in ("arp", "full"):
        arp_map = run_arp_scan(args.iface, args.targets)
        # Fallback to nmap -sn -PR if arp-scan didn't return anything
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

    if args.action in ("scan", "full"):
        scan_targets = sorted(result.get("arp", {}).keys()) if args.action == "full" and result.get("arp") else args.targets
        # Privileged TCP SYN + optional OS Fingerprinting + optional Top UDP scan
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
                    udp_ports = "53,67,69,123,137,161,500,514,1900,3478,4500,5353,9987,10001,27015,28015,51820"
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
