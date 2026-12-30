"""Wave 9 Unit Tests (v1.7.0):
- Offline CISA KEV & CVE Pack Parser, Enrichment Badges & Opt-In Loopback Feed Updater
- Opt-In Authorized Quarantine Engine (Mandatory Target Confirmation + SNMPv2c SET BER Packet + Mock UDP Switch)
- Live IP-Conflict Detection (Passive MAC Flapping + 24h Multi-MAC IP History Audit Trail)
- BLE Tracker & Covert-Camera Classifier (AirTag, SmartTag, Tile, V380, ESP32-CAM)
- Web Hub v1.7.0 Endpoints (/api/ip-history, /api/ip-conflicts, /api/cve-pack) + MCP + CLI
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.request

from netscan.cli import build_arg_parser
from netscan.cve_engine import (
    enrich_findings_with_kev,
    evaluate_offline_cves,
    get_cve_pack_status,
    parse_cisa_kev_catalog,
    update_offline_cve_pack,
)
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord, ServiceInfo
from netscan.passive_sensor import PassiveTrafficSensor
from netscan.quarantine import (
    build_snmpv2c_set_int_packet,
    execute_quarantine_action,
    parse_snmp_set_response_error_status,
    set_snmp_port_admin_status,
    validate_quarantine_confirmation,
)
from netscan.spy_check import classify_ble_device, parse_bluetoothctl_devices
from netscan.storage import StorageManager
from netscan.web_server import WebAgentState, create_web_server


class TestWave9V17(unittest.TestCase):
    def test_cisa_kev_pack_parsing_enrichment_and_updater(self) -> None:
        sample_feed = {
            "catalogVersion": "2026.12.30",
            "dateReleased": "2026-12-30T12:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-6387",
                    "vendorProject": "OpenBSD",
                    "product": "OpenSSH",
                    "vulnerabilityName": "OpenSSH regreSSHion RCE",
                    "dateAdded": "2024-07-01",
                    "knownRansomwareCampaignUse": "Known",
                    "requiredAction": "Upgrade OpenSSH to 9.8p1+.",
                }
            ],
        }
        pack = parse_cisa_kev_catalog(sample_feed)
        self.assertEqual(pack["count"], 1)
        self.assertIn("CVE-2024-6387", pack["kev"])

        # Enrich finding with KEV -> badges [CISA KEV] and escalates ransomware KEV to critical
        f = [{"severity": "high", "title": "OpenSSH 9.6p1 regreSSHion (CVE-2024-6387)", "detail": "", "impact": "", "recommendation": ""}]
        enriched = enrich_findings_with_kev(f, pack=pack)
        self.assertTrue(enriched[0]["kev"])
        self.assertIn("[CISA KEV]", enriched[0]["title"])
        self.assertEqual(enriched[0]["severity"], "critical")

        # Built-in offline KEV tagging works even with zero internet (Apache 2.4.49 -> CVE-2021-41773)
        h = HostRecord(ip="10.10.0.99", services=[ServiceInfo(port=80, http={"server": "Apache/2.4.49 (Unix)"})])
        cves = evaluate_offline_cves(h)
        self.assertTrue(any(x.get("kev") and "[CISA KEV]" in x["title"] for x in cves))

        # Loopback HTTP test of opt-in update_offline_cve_pack()
        payload_bytes = json.dumps(sample_feed).encode("utf-8")

        class _KevHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload_bytes)))
                self.end_headers()
                self.wfile.write(payload_bytes)

        srv = http.server.HTTPServer(("127.0.0.1", 0), _KevHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                dest = os.path.join(td, "cve_pack.json")
                res = update_offline_cve_pack(pack_path=dest, feed_url=f"http://127.0.0.1:{port}/kev.json")
                self.assertTrue(res["ok"], msg=res.get("error"))
                self.assertEqual(res["kev_count"], 1)
                st = get_cve_pack_status(pack_path=dest)
                self.assertTrue(st["custom_pack_installed"])
                self.assertEqual(st["catalog_version"], "2026.12.30")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_quarantine_confirmation_guard_and_snmpv2c_set_loopback(self) -> None:
        ok, err = validate_quarantine_confirmation("10.10.0.77", "10.10.0.78")
        self.assertFalse(ok)
        self.assertIn("Confirmation mismatch", err)

        res_blocked = execute_quarantine_action("snmp", "10.10.0.77", "wrong-ip", switch_ip="10.10.0.2", if_index=5, community="private")
        self.assertFalse(res_blocked["ok"])

        pkt = build_snmpv2c_set_int_packet("private", "1.3.6.1.2.1.2.2.1.7.5", 2, request_id=42)
        self.assertIn(b"private", pkt)
        self.assertIn(b"\xa3", pkt)  # SetRequest-PDU

        # Mock UDP SNMP agent returning GetResponse with error-status = 0
        mock_resp = b"\x30\x16\x02\x01\x01\x04\x07private\xa2\x08\x02\x01\x2a\x02\x01\x00\x02\x01\x00"
        ok_r, ec = parse_snmp_set_response_error_status(mock_resp)
        self.assertTrue(ok_r)
        self.assertEqual(ec, 0)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sport = sock.getsockname()[1]

        def _udp_agent() -> None:
            sock.settimeout(2.0)
            try:
                _data, addr = sock.recvfrom(2048)
                sock.sendto(mock_resp, addr)
            except Exception:
                pass

        t = threading.Thread(target=_udp_agent, daemon=True)
        t.start()
        try:
            r = set_snmp_port_admin_status("127.0.0.1", 5, "private", quarantine=True, port=sport, timeout=2.0)
            t.join(timeout=2.0)
            self.assertTrue(r["ok"], msg=r.get("error"))
            self.assertIn("admin-down", r["detail"])
        finally:
            sock.close()

    def test_live_ip_conflict_detector_and_per_ip_lease_history(self) -> None:
        # 1) Passive sensor flapping MAC detection -> IP_CONFLICT
        sensor = PassiveTrafficSensor(
            network_label="10.10.0.0/24",
            known_hosts=[HostRecord(ip="10.10.0.158", mac="AA:BB:CC:DD:EE:01")],
        )
        ev1 = sensor.process_observation("10.10.0.158", mac="AA:BB:CC:DD:EE:02", source="ARP")
        self.assertIsNotNone(ev1)
        self.assertEqual(ev1["event_type"], "MAC_CHANGED")

        # Flapping back to MAC 01 within 300s proves two hosts are fighting over 10.10.0.158!
        ev2 = sensor.process_observation("10.10.0.158", mac="AA:BB:CC:DD:EE:01", source="ARP")
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2["event_type"], "IP_CONFLICT")
        self.assertIn("10.10.0.158", sensor.ip_conflicts)

        # 2) Persistent Per-IP Lease History & 24h Conflict Detection in StorageManager
        with tempfile.TemporaryDirectory() as td:
            import netscan.storage as st_mod
            orig_ip = st_mod.IP_HISTORY_PATH
            orig_set = st_mod.SETTINGS_PATH
            st_mod.IP_HISTORY_PATH = os.path.join(td, "ip_history.json")
            st_mod.SETTINGS_PATH = os.path.join(td, "settings.json")
            try:
                st = StorageManager()
                c1 = st.record_ip_history([HostRecord(ip="10.10.0.158", mac="aa:bb:cc:dd:ee:01", best_name="Device-A", vendor="Apple")])
                self.assertEqual(len(c1), 0)
                c2 = st.record_ip_history([HostRecord(ip="10.10.0.158", mac="aa:bb:cc:dd:ee:02", best_name="Device-B", vendor="Intel")])
                self.assertEqual(len(c2), 1)
                self.assertEqual(c2[0]["ip"], "10.10.0.158")

                hist = st.get_ip_history("10.10.0.158")
                self.assertEqual(len(hist), 2)
                confs = st.detect_ip_conflicts(24)
                self.assertEqual(len(confs), 1)

                # Web Hub endpoints + MCP tools
                agent = WebAgentState(storage=st, target_range="10.10.0.1-10.10.0.254", interval_sec=0)
                httpd = create_web_server(agent, host="127.0.0.1", port=0)
                wport = httpd.server_address[1]
                wt = threading.Thread(target=httpd.serve_forever, daemon=True)
                wt.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{wport}/api/ip-history?ip=10.10.0.158", timeout=3) as r:
                        d = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(len(d["history"]), 2)
                    with urllib.request.urlopen(f"http://127.0.0.1:{wport}/api/ip-conflicts", timeout=3) as r:
                        cd = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(len(cd), 1)
                    with urllib.request.urlopen(f"http://127.0.0.1:{wport}/api/cve-pack", timeout=3) as r:
                        kp = json.loads(r.read().decode("utf-8"))
                        self.assertGreaterEqual(kp["kev_count"], 7)
                finally:
                    httpd.shutdown()
                    httpd.server_close()

                m1 = handle_mcp_request(
                    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "get_ip_history", "arguments": {"ip": "10.10.0.158"}}},
                    storage=st,
                )
                self.assertFalse(m1["result"]["isError"])
                self.assertIn("Device-A", m1["result"]["content"][0]["text"])
            finally:
                st_mod.IP_HISTORY_PATH = orig_ip
                st_mod.SETTINGS_PATH = orig_set

    def test_ble_tracker_and_covert_camera_classifier_and_cli_flags(self) -> None:
        raw = (
            "Device 11:22:33:44:55:66 Apple AirTag RSSI: -48\n"
            "Device AA:BB:CC:11:22:33 V380-MiniCam-9921 RSSI: -62\n"
            "Device DE:AD:BE:EF:00:01 Bose QC45 Headphones RSSI: -75\n"
        )
        devs = parse_bluetoothctl_devices(raw)
        self.assertEqual(len(devs), 3)
        self.assertEqual(devs[0]["level"], "high")
        self.assertEqual(devs[0]["category"], "BLE Tracker")
        self.assertIn("Very Close", devs[0]["proximity"])
        self.assertEqual(devs[1]["level"], "high")
        self.assertEqual(devs[1]["category"], "BLE Camera / IoT")
        self.assertEqual(devs[2]["level"], "clean")

        st = classify_ble_device("22:33:44:55:66:77", "Galaxy SmartTag2", rssi=-65)
        self.assertEqual(st["level"], "high")
        self.assertIn("Same Room", st["proximity"])

        parser = build_arg_parser()
        args = parser.parse_args(["--update-cve-db", "--ip-conflicts", "--ip-history", "10.10.0.5"])
        self.assertTrue(args.update_cve_db)
        self.assertTrue(args.ip_conflicts)
        self.assertEqual(args.ip_history, "10.10.0.5")

    def test_unified_family_theme_and_vector_icons(self) -> None:
        from netscan.ui.theme import get_theme_stylesheet
        self.assertIn("#0b1120", get_theme_stylesheet("dark"))
        self.assertIn("#2563eb", get_theme_stylesheet("dark"))
        self.assertIn("#f8fafc", get_theme_stylesheet("light"))
        self.assertEqual(get_theme_stylesheet("system"), "")
        try:
            from PySide6.QtWidgets import QApplication
            from netscan.ui.icons import get_action_icon, get_category_icon
            _app = QApplication.instance() or QApplication([])
            for name in ("radar", "topology", "tools", "manual", "palette", "history", "export", "heart", "shield", "lan", "security", "theme_dark", "theme_light"):
                ico = get_action_icon(name)
                self.assertFalse(ico.isNull(), msg=f"Icon {name} was null")
            for cat in ("router_gw", "switch_ap", "dns_server", "web_server", "server", "game_server", "storage", "workstation", "mobile", "camera_sec", "smarthome", "printer_3d", "power_iot"):
                cico = get_category_icon(cat)
                self.assertFalse(cico.isNull(), msg=f"Category icon {cat} was null")
        except ImportError:
            pass


if __name__ == "__main__":
    unittest.main()
