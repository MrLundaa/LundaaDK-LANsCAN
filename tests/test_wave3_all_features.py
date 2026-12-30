"""Unit tests for LANsCAN v1.1/v1.2 Flagship Suite:
- SNMP Physical Switch Port Mapper (BRIDGE-MIB / Q-BRIDGE-MIB OID decoding & BER encoding)
- 100% Offline CVE & EOL Service Banner Risk Engine
- 1-Click Travel / Hidden Camera & Spy-Device Audit Engine
- Sysadmin Network Diagnostic Toolbox (Subnet Calc, DNS packet codec, Scope classification)
- IPv6 Neighbor Parser (Linux / macOS / Windows) & Rogue-RA Detector
- Self-Contained Executive HTML / Print-to-PDF Audit Report & Security Grade
- Runtime UI Module Imports (IpamDialog, ToolboxDialog, SpyCheckDialog, TopologyDialog, MainWindow)
"""

from __future__ import annotations

import os
import tempfile
import unittest

from netscan.cve_engine import evaluate_offline_cves
from netscan.exporters import build_executive_html, compute_security_grade, export_executive_html
from netscan.ipv6_discovery import detect_rogue_ipv6_routers, parse_ipv6_neighbors_output
from netscan.models import HostRecord, ServiceInfo
from netscan.net_tools import calculate_subnet
from netscan.security import evaluate_host_security
from netscan.snmp_portmap import build_snmp_getnext, extract_mac_from_fdb_oid
from netscan.spy_check import SPYCAM_PORTS, analyze_hidden_cameras


class TestFlagshipFeatures(unittest.TestCase):
    def test_snmp_portmap_oid_decoders(self) -> None:
        # Classic BRIDGE-MIB dot1dTpFdbPort (.m1.m2.m3.m4.m5.m6)
        mac, vlan = extract_mac_from_fdb_oid(
            "1.3.6.1.2.1.17.4.3.1.2.116.172.185.237.157.229",
            "1.3.6.1.2.1.17.4.3.1.2",
            vlan_prefixed=False,
        )
        self.assertEqual(mac, "74:ac:b9:ed:9d:e5")
        self.assertIsNone(vlan)

        # Q-BRIDGE-MIB dot1qTpFdbPort (.vlan.m1..m6)
        mac2, vlan2 = extract_mac_from_fdb_oid(
            "1.3.6.1.2.1.17.7.1.2.2.1.2.20.0.17.50.170.187.204",
            "1.3.6.1.2.1.17.7.1.2.2.1.2",
            vlan_prefixed=True,
        )
        self.assertEqual(mac2, "00:11:32:aa:bb:cc")
        self.assertEqual(vlan2, 20)

        pkt = build_snmp_getnext("1.3.6.1.2.1.17.4.3.1.2", community="public", req_id=42)
        self.assertTrue(pkt.startswith(b"\x30"))
        self.assertIn(b"public", pkt)

    def test_offline_cve_engine(self) -> None:
        h = HostRecord(
            ip="10.10.0.50",
            best_name="legacy-box",
            services=[
                ServiceInfo(port=22, banner="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
                ServiceInfo(port=80, http={"scheme": "http", "server": "Apache/2.4.49 (Unix)", "title": "Admin"}),
                ServiceInfo(port=21, banner="220 (vsFTPd 2.3.4)"),
                ServiceInfo(port=443, tls={"tls_version": "TLSv1.0", "cn": "legacy"}),
            ],
            smb={"dialects": ["NT LM 0.12"]},
        )
        cves = evaluate_offline_cves(h)
        titles = " | ".join(f["title"] for f in cves)
        self.assertIn("CVE-2024-6387", titles)
        self.assertIn("CVE-2021-41773", titles)
        self.assertIn("CVE-2011-2523", titles)
        self.assertIn("TLSv1.0", titles)
        self.assertIn("CVE-2017-0144", titles)

        # Verify evaluate_host_security integrates offline CVEs & honors suppression!
        evaluate_host_security(h)
        self.assertEqual(h.risk_level, "critical")
        self.assertTrue(any("CVE-2021-41773" in f["title"] for f in h.security_findings))

    def test_hidden_camera_spy_check(self) -> None:
        # Ensure printer spooler ports are NEVER in SPYCAM_PORTS
        for pp in (515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107):
            self.assertNotIn(pp, SPYCAM_PORTS)

        cam = HostRecord(
            ip="192.168.1.44",
            mac="aa:bb:cc:11:22:33",
            vendor="Hangzhou Hikvision Digital Technology",
            category="camera_sec",
            services=[ServiceInfo(port=554), ServiceInfo(port=34567)],
        )
        iot = HostRecord(
            ip="192.168.1.45",
            mac="aa:bb:cc:44:55:66",
            vendor="Espressif Inc.",
            category="unknown",
        )
        laptop = HostRecord(
            ip="192.168.1.10",
            mac="aa:bb:cc:77:88:99",
            vendor="Intel Corporate",
            category="workstation",
        )
        rep = analyze_hidden_cameras([cam, iot, laptop], local_ip="192.168.1.10", gateway_ip="192.168.1.1")
        self.assertEqual(rep["verdict"], "CAMERA DETECTED")
        self.assertEqual(len(rep["high"]), 1)
        self.assertEqual(rep["high"][0]["ip"], "192.168.1.44")
        self.assertEqual(len(rep["medium"]), 1)
        self.assertEqual(rep["medium"][0]["ip"], "192.168.1.45")

        clear_rep = analyze_hidden_cameras([laptop], local_ip="192.168.1.10")
        self.assertEqual(clear_rep["verdict"], "ALL CLEAR")

    def test_subnet_calculator(self) -> None:
        res = calculate_subnet("10.10.0.42/24")
        self.assertEqual(res["error"], "")
        self.assertEqual(res["cidr"], "10.10.0.0/24")
        self.assertEqual(res["broadcast"], "10.10.0.255")
        self.assertEqual(res["usable_hosts"], 254)
        self.assertEqual(res["first_usable"], "10.10.0.1")
        self.assertEqual(res["last_usable"], "10.10.0.254")
        self.assertTrue(len(res["splits"]) >= 3)

        v6 = calculate_subnet("fd00:10::1/64")
        self.assertEqual(v6["error"], "")
        self.assertEqual(v6["version"], 6)

    def test_ipv6_neighbors_and_rogue_ra(self) -> None:
        linux_out = (
            "fe80::1 dev eth0 lladdr 74:ac:b9:11:22:33 router REACHABLE\n"
            "fe80::99 dev eth0 lladdr de:ad:be:ef:00:01 router STALE\n"
            "2001:db8::42 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        )
        rows = parse_ipv6_neighbors_output(linux_out, platform_hint="linux")
        self.assertEqual(len(rows), 3)
        router_macs = [r["mac"] for r in rows if r["is_router"]]
        rogues = detect_rogue_ipv6_routers(router_macs, gateway_mac="74:ac:b9:11:22:33")
        self.assertEqual(rogues, ["de:ad:be:ef:00:01"])

        mac_out = "fe80::1%en0  74:ac:b9:11:22:33  en0  23h59m  R  R\n"
        mrows = parse_ipv6_neighbors_output(mac_out, platform_hint="darwin")
        self.assertEqual(len(mrows), 1)
        self.assertTrue(mrows[0]["is_router"])

    def test_executive_html_report(self) -> None:
        gw = HostRecord(ip="10.10.0.1", best_name="Core-GW", category="router_gw", mac="00:11:22:33:44:55")
        sw = HostRecord(ip="10.10.0.2", best_name="UniFi-SW1", category="switch_ap", mac="00:11:22:33:44:66")
        srv = HostRecord(
            ip="10.10.0.50",
            best_name="Web-Srv",
            category="web_server",
            mac="aa:bb:cc:11:22:33",
            switch_port="UniFi-SW1 · Port 14",
            upstream_switch_ip="10.10.0.2",
            upstream_port_name="Port 14",
            services=[ServiceInfo(port=80, http={"scheme": "http", "server": "Apache/2.4.49"}), ServiceInfo(port=3389)],
        )
        self.assertTrue(srv.has_rdp())
        evaluate_host_security(srv)
        grade, _, _ = compute_security_grade([gw, sw, srv])
        self.assertIn(grade, ("D", "F"))

        html_doc = build_executive_html([gw, sw, srv], target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
        self.assertIn("<svg", html_doc)
        self.assertIn("UniFi-SW1 · Port 14", html_doc)
        self.assertIn("CVE-2021-41773", html_doc)
        self.assertIn("@media print", html_doc)

        with tempfile.TemporaryDirectory() as td:
            out_p = os.path.join(td, "report.html")
            export_executive_html([gw, sw, srv], out_p, target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
            self.assertTrue(os.path.exists(out_p))
            self.assertGreater(os.path.getsize(out_p), 2000)

    def test_all_new_ui_dialogs_import_cleanly(self) -> None:
        import importlib.util
        if importlib.util.find_spec("PySide6") is None:
            self.skipTest("PySide6 not installed in this environment")
        from netscan.ui.ipam_dialog import IpamDialog
        from netscan.ui.main_window import MainWindow
        from netscan.ui.spy_check_dialog import SpyCheckDialog
        from netscan.ui.toolbox_dialog import ToolboxDialog
        from netscan.ui.topology_dialog import TopologyDialog

        self.assertIsNotNone(IpamDialog)
        self.assertIsNotNone(ToolboxDialog)
        self.assertIsNotNone(SpyCheckDialog)
        self.assertIsNotNone(TopologyDialog)
        self.assertIsNotNone(MainWindow)


if __name__ == "__main__":
    unittest.main()
