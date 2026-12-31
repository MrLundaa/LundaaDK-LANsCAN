"""Wave 10 (v1.8.0) unit tests:
- Expanded Deep SSH / WinRM Inventory parser (hardware/BIOS serial, packages, updates, disk & ZFS alerts)
- UniFi & MikroTik Wi-Fi Client -> Access Point Auto-Topology connector
- SPAN/TAP Passive Packet Decoder (802.1Q VLAN, p0f TCP SYN OS FP, JA4 TLS FP, offline .pcap analyzer)
- Explicit OT-Safe (Low-Impact) scan mode + read-only Modbus TCP MEI 43/14 & OPC UA HEL/ACK probes
- CLI `--analyze-pcap` and `--mode ot_safe` handling
"""

from __future__ import annotations

import io
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from contextlib import redirect_stdout

from netscan import cli
from tests import isolated_storage
from netscan.models import HostRecord
from netscan.passive_ot import (
    OT_SAFE_PORTS,
    analyze_pcap_bytes,
    build_modbus_read_device_id_request,
    compute_tls_ja4_fingerprint,
    decode_ethernet_frame,
    fingerprint_tcp_syn_os,
    parse_modbus_device_id_response,
    probe_modbus_device_id,
    probe_opcua_endpoint,
)
from netscan.ssh_inspector import parse_deep_inventory_output
from netscan.wifi_controller import (
    apply_wifi_associations_to_hosts,
    parse_mikrotik_wifi_clients,
    parse_unifi_wifi_clients,
)


def _build_synthetic_tls_client_hello(sni: str = "proxmox.lan", alpn: str = "h2") -> bytes:
    """Build a minimal valid TLS 1.3 ClientHello with GREASE, SNI, ALPN, and supported_versions."""
    # SNI extension (0x0000)
    sni_b = sni.encode("ascii")
    sni_entry = bytes([0]) + struct.pack("!H", len(sni_b)) + sni_b
    sni_body = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_body)) + sni_body

    # ALPN extension (0x0010)
    alpn_b = alpn.encode("ascii")
    alpn_list = bytes([len(alpn_b)]) + alpn_b
    alpn_body = struct.pack("!H", len(alpn_list)) + alpn_list
    ext_alpn = struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body

    # supported_versions extension (0x002B) with GREASE + TLS 1.3 + TLS 1.2
    sv_vals = struct.pack("!HHH", 0x1A1A, 0x0304, 0x0303)
    sv_body = bytes([len(sv_vals)]) + sv_vals
    ext_sv = struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    # GREASE extension (0x2A2A) + key_share (0x0033)
    ext_grease = struct.pack("!HH", 0x2A2A, 0)
    ext_ks = struct.pack("!HH", 0x0033, 2) + b"\x00\x00"

    all_exts = ext_grease + ext_sni + ext_alpn + ext_sv + ext_ks

    # Ciphers: GREASE 0x0A0A + TLS_AES_128_GCM_SHA256 (0x1301) + TLS_AES_256_GCM_SHA384 (0x1302)
    ciphers = struct.pack("!HHH", 0x0A0A, 0x1301, 0x1302)

    ch_body = (
        struct.pack("!H", 0x0303)  # legacy version TLS 1.2
        + (b"\x11" * 32)  # random
        + b"\x00"  # session_id len = 0
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(all_exts))
        + all_exts
    )
    hs = bytes([0x01]) + struct.pack("!I", len(ch_body))[1:] + ch_body
    rec = bytes([0x16, 0x03, 0x01]) + struct.pack("!H", len(hs)) + hs
    return rec


def _build_eth_vlan_ipv4_tcp(
    src_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    ttl: int,
    flags: int,
    window: int,
    tcp_opts: bytes = b"",
    payload: bytes = b"",
    vlan_id: int | None = None,
) -> bytes:
    # Pad TCP options to 4-byte boundary
    if len(tcp_opts) % 4 != 0:
        tcp_opts += b"\x00" * (4 - (len(tcp_opts) % 4))
    tcp_hlen = 20 + len(tcp_opts)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        1000,
        0,
        (tcp_hlen // 4) << 4,
        flags,
        window,
        0,
        0,
    ) + tcp_opts

    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        ttl,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )

    dst_mac = b"\xaa\xbb\xcc\xdd\xee\xff"
    if vlan_id is not None:
        eth = dst_mac + src_mac + struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, 0x0800)
    else:
        eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    return eth + ip_hdr + tcp_hdr + payload


class TestWave10V18(unittest.TestCase):
    def test_deep_inventory_parser_linux_and_zfs_alerts(self) -> None:
        raw = """===HARDWARE===
ThinkCentre M720q
LENOVO
PC1234567
===PACKAGES===
openssh-server=1:9.6p1-3
nginx=1.24.0-2
===PKGCOUNT===
642
===UPDATES===
openssl/noble-updates 3.0.13-0ubuntu3.5 amd64
===DISKS===
/dev/nvme0n1p2 100G 96G 4G 96% /
/dev/sda1 2.0T 1.7T 300G 87% /data
===ZFS===
rpool 443G 400G 43G 90% DEGRADED
"""
        parsed = parse_deep_inventory_output(raw)
        self.assertEqual(parsed["hardware_model"], "ThinkCentre M720q")
        self.assertEqual(parsed["hardware_vendor"], "LENOVO")
        self.assertEqual(parsed["serial_number"], "PC1234567")
        self.assertEqual(parsed["package_count"], 642)
        self.assertEqual(parsed["pending_update_count"], 1)
        self.assertEqual(len(parsed["disks"]), 2)
        self.assertEqual(len(parsed["zfs_pools"]), 1)
        alerts_txt = "\n".join(parsed["disk_alerts"])
        self.assertIn("CRITICAL: /", alerts_txt)
        self.assertIn("WARNING: /data", alerts_txt)
        self.assertIn("ZFS pool 'rpool' health is DEGRADED", alerts_txt)

    def test_deep_inventory_filters_oem_placeholder_serial(self) -> None:
        raw = """===HARDWARE===
Custom PC
ASUS
To Be Filled By O.E.M.
===PACKAGES===
===DISKS===
"""
        parsed = parse_deep_inventory_output(raw)
        self.assertEqual(parsed["serial_number"], "")

    def test_wifi_controller_unifi_and_mikrotik_topology_linking(self) -> None:
        unifi_sta = [
            {"mac": "aa:bb:cc:11:22:33", "ip": "10.10.0.50", "ap_mac": "74:ac:b9:00:00:01", "essid": "HomeWiFi", "channel": 36, "radio": "na", "signal": -54, "is_wired": False},
            {"mac": "aa:bb:cc:99:99:99", "ip": "10.10.0.51", "ap_mac": "74:ac:b9:00:00:01", "is_wired": True},
        ]
        unifi_devs = [
            {"mac": "74:ac:b9:00:00:01", "ip": "10.10.0.2", "name": "U6-Pro-Office"},
        ]
        assoc = parse_unifi_wifi_clients(unifi_sta, unifi_devs)
        self.assertEqual(len(assoc), 1)
        self.assertEqual(assoc[0]["ap_ip"], "10.10.0.2")
        self.assertEqual(assoc[0]["band"], "5 GHz")
        self.assertEqual(assoc[0]["rssi_dbm"], -54)

        hosts = [
            HostRecord(ip="10.10.0.2", mac="74:ac:b9:00:00:01", best_name="U6-Pro-Office"),
            HostRecord(ip="10.10.0.50", mac="aa:bb:cc:11:22:33", best_name="Phone"),
        ]
        topo_links: dict[str, dict[str, str]] = {}
        matched = apply_wifi_associations_to_hosts(hosts, assoc, override_topology_links=topo_links)
        self.assertEqual(matched, 1)
        self.assertEqual(hosts[1].upstream_switch_ip, "10.10.0.2")
        self.assertIn("HomeWiFi", hosts[1].upstream_port_name)
        self.assertIn("5 GHz", hosts[1].upstream_port_name)
        self.assertIn("-54dBm", hosts[1].upstream_port_name)
        self.assertEqual(topo_links["10.10.0.50"]["link_type"], "wifi")

        mt_rows = [
            {"mac-address": "DE:AD:BE:EF:11:22", "last-ip": "10.10.0.60", "ssid": "Lab6G", "signal-strength": "-61@-72", "band": "6ghz-ax"},
        ]
        mt_assoc = parse_mikrotik_wifi_clients(mt_rows, ap_ip="10.10.0.3", ap_name="cAP-ax")
        self.assertEqual(len(mt_assoc), 1)
        self.assertEqual(mt_assoc[0]["band"], "6 GHz")
        self.assertEqual(mt_assoc[0]["rssi_dbm"], -61)

    def test_p0f_tcp_syn_os_fingerprinting(self) -> None:
        # Windows 10/11: TTL 128, MSS + NOP + WSCALE + NOP + NOP + SACK
        win_opts = bytes([2, 4, 0x05, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2])
        win = fingerprint_tcp_syn_os(128, 64240, win_opts)
        self.assertIn("Windows", win["os_guess"])
        self.assertEqual(win["confidence"], "high")
        self.assertEqual(win["mss"], 1460)
        self.assertEqual(win["wscale"], 8)

        # Linux: TTL 64, MSS + SACK + TS + NOP + WSCALE
        lin_opts = bytes([2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7])
        lin = fingerprint_tcp_syn_os(64, 64240, lin_opts)
        self.assertIn("Linux", lin["os_guess"])
        self.assertEqual(lin["confidence"], "high")

        # macOS / iOS: TTL 64, window 65535, wscale 6
        mac_opts = bytes([2, 4, 0x05, 0xB4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2])
        mac = fingerprint_tcp_syn_os(64, 65535, mac_opts)
        self.assertIn("macOS", mac["os_guess"])

    def test_tls_ja4_and_pcap_8021q_analyzer(self) -> None:
        ch = _build_synthetic_tls_client_hello(sni="proxmox.lan", alpn="h2")
        ja4 = compute_tls_ja4_fingerprint(ch)
        self.assertIsNotNone(ja4)
        assert ja4 is not None
        self.assertTrue(ja4["ja4"].startswith("t13d02"))
        self.assertTrue(ja4["ja4"].split("_")[0].endswith("h2"))
        self.assertEqual(ja4["sni"], "proxmox.lan")
        self.assertEqual(ja4["cipher_count"], 2)  # GREASE filtered out

        # Build two VLAN-20 Ethernet frames: 1) Linux SYN, 2) TLS ClientHello
        lin_opts = bytes([2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7])
        f1 = _build_eth_vlan_ipv4_tcp(b"\x00\x11\x22\x33\x44\x55", "10.20.0.42", "10.20.0.1", 51234, 443, 64, 0x02, 64240, tcp_opts=lin_opts, vlan_id=20)
        f2 = _build_eth_vlan_ipv4_tcp(b"\x00\x11\x22\x33\x44\x55", "10.20.0.42", "10.20.0.1", 51234, 443, 64, 0x18, 64240, payload=ch, vlan_id=20)

        dec1 = decode_ethernet_frame(f1)
        self.assertIsNotNone(dec1)
        assert dec1 is not None
        self.assertEqual(dec1["vlan_id"], 20)
        self.assertIn("Linux", dec1["p0f"]["os_guess"])

        # Wrap into standard little-endian libpcap (.pcap)
        pcap_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        rec1 = struct.pack("<IIII", 1700000000, 0, len(f1), len(f1)) + f1
        rec2 = struct.pack("<IIII", 1700000001, 0, len(f2), len(f2)) + f2
        pcap_bytes = pcap_hdr + rec1 + rec2

        res = analyze_pcap_bytes(pcap_bytes)
        self.assertEqual(res["error"], "")
        self.assertEqual(res["packet_count"], 2)
        h = res["hosts"]["10.20.0.42"]
        self.assertEqual(h["vlans"], [20])
        self.assertIn("Linux", h["os_guess"])
        self.assertEqual(h["snis"], ["proxmox.lan"])
        self.assertEqual(len(h["ja4"]), 1)

        # CLI --analyze-pcap JSON output & --mode ot_safe parser test
        parsed_mode = cli.build_arg_parser().parse_args(["--scan", "10.10.0.1", "--mode", "ot_safe"])
        self.assertEqual(parsed_mode.mode, "ot_safe")
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tf:
            tf.write(pcap_bytes)
            pcap_path = tf.name
        try:
            buf = io.StringIO()
            args_pcap = cli.build_arg_parser().parse_args(["--analyze-pcap", pcap_path, "--format", "json"])
            with isolated_storage(), redirect_stdout(buf):
                rc = cli.run_cli(args_pcap)
            self.assertEqual(rc, 0)
            out_json = json.loads(buf.getvalue())
            self.assertEqual(out_json["packet_count"], 2)
            self.assertIn("10.20.0.42", out_json["hosts"])
        finally:
            os.unlink(pcap_path)

    def test_ot_safe_ports_and_modbus_opcua_loopback_probes(self) -> None:
        # Printer safety invariant: raw printer ports strictly excluded
        self.assertNotIn(515, OT_SAFE_PORTS)
        for p in range(9100, 9108):
            self.assertNotIn(p, OT_SAFE_PORTS)
        self.assertIn(502, OT_SAFE_PORTS)
        self.assertIn(4840, OT_SAFE_PORTS)

        # Modbus MEI 43/14 frame builder & parser
        req = build_modbus_read_device_id_request(unit_id=1, trans_id=7)
        self.assertEqual(req[7], 0x2B)
        self.assertEqual(req[8], 0x0E)

        def _obj(oid: int, text: str) -> bytes:
            b = text.encode("ascii")
            return bytes([oid, len(b)]) + b

        objs = _obj(0, "Schneider Electric") + _obj(1, "M340") + _obj(2, "v3.10")
        pdu = bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x03]) + objs
        mbap = struct.pack("!HHHB", 7, 0, len(pdu) + 1, 1)
        mb_resp = mbap + pdu

        parsed = parse_modbus_device_id_response(mb_resp)
        self.assertEqual(parsed, {"vendor": "Schneider Electric", "product": "M340", "revision": "v3.10"})

        # Loopback TCP server test for probe_modbus_device_id
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port_mb = srv.getsockname()[1]

            def _serve_mb() -> None:
                try:
                    conn, _ = srv.accept()
                    with conn:
                        conn.recv(64)
                        conn.sendall(mb_resp)
                finally:
                    srv.close()

            t1 = threading.Thread(target=_serve_mb, daemon=True)
            t1.start()
            mb_info = probe_modbus_device_id("127.0.0.1", port=port_mb, timeout=2.0)
            t1.join(timeout=2.0)
        finally:
            srv.close()
        self.assertIsNotNone(mb_info)
        assert mb_info is not None
        self.assertIn("Schneider Electric", mb_info["model"])

        # Loopback TCP server test for probe_opcua_endpoint
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv2.bind(("127.0.0.1", 0))
            srv2.listen(1)
            port_ua = srv2.getsockname()[1]

            def _serve_ua() -> None:
                try:
                    conn, _ = srv2.accept()
                    with conn:
                        hdr = conn.recv(128)
                        if hdr.startswith(b"HELF"):
                            conn.sendall(b"ACKF" + struct.pack("<IIIIII", 28, 0, 65535, 65535, 0, 0))
                finally:
                    srv2.close()

            t2 = threading.Thread(target=_serve_ua, daemon=True)
            t2.start()
            ua_info = probe_opcua_endpoint("127.0.0.1", port=port_ua, timeout=2.0)
            t2.join(timeout=2.0)
        finally:
            srv2.close()
        self.assertIsNotNone(ua_info)
        assert ua_info is not None
        self.assertEqual(ua_info["type"], "OPC UA Industrial Server")

    def test_pure_python_port_scan_fallback_respects_port_spec_without_nmap(self) -> None:
        from unittest.mock import patch
        from netscan import engine

        scanner = engine.NetworkScanner()
        captured: dict[str, object] = {}

        def fake_py_scan(ips, ports, max_workers=128):
            captured["ports"] = list(ports)
            captured["max_workers"] = max_workers
            return {ip: [] for ip in ips}, {ip: {"open": 0, "closed": 0, "filtered": 0} for ip in ips}

        with patch.object(engine, "find_nmap_bin", return_value=""), patch.object(scanner, "_python_port_scan", side_effect=fake_py_scan):
            scanner._run_nmap_ports(["127.0.0.1"], "22,80,502,515,4840,9100", min_rate=40)

        self.assertEqual(captured["ports"], [22, 80, 502, 4840])
        self.assertEqual(captured["max_workers"], 16)


if __name__ == "__main__":
    unittest.main()
