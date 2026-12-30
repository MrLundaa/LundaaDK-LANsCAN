"""Wave 5 Unit Tests: Passive Sensor, SNMPv3 AES-128 authPriv & OID Explorer,
Windows WinRM Inspector + Safe Reboot Guard, 2D Wi-Fi Floorplan Heatmap,
DHCP Pool Utilization + Multi-Site Sync Nodes, WAN Bufferbloat / ISP Outage,
Shadow-AI Security Advisory, and DKIM/SMTP Mail Diagnostics.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.request

from netscan.dhcp_monitor import (
    parse_adguard_dhcp_status,
    parse_opnsense_dhcp_leases,
    parse_pihole_dhcp_leases,
    parse_unifi_clients_as_leases,
)
from netscan.engine import HOMELAB_PORTS, RAW_PRINTER_PORTS
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord
from netscan.passive_sensor import (
    PassiveTrafficSensor,
    parse_arp_table_output,
    parse_passive_mdns_hint,
    parse_passive_ssdp_hint,
)
from netscan.security import evaluate_host_security
from netscan.snmp_telemetry import (
    _parse_snmpv3_response,
    aes128_cfb_decrypt,
    aes128_cfb_encrypt,
    aes128_encrypt_block,
    build_snmpv3_auth_getnext,
    localize_usm_key,
)
from netscan.ssh_inspector import parse_windows_inspection_output, remote_power_action
from netscan.storage import StorageManager
from netscan.wan_diagnostics import IspOutageMonitor, grade_bufferbloat
from netscan.web_server import WebAgentState, create_web_server, push_sync_snapshot
from netscan.wifi_heatmap import HeatmapSample, interpolate_heatmap_grid, rssi_to_rgba, summarize_heatmap


class TestWave5Frontier(unittest.TestCase):
    def test_fips197_aes128_vector_and_snmpv3_authpriv_roundtrip(self) -> None:
        # Official NIST FIPS-197 Appendix B AES-128 test vector
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected_ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(aes128_encrypt_block(key, pt), expected_ct)

        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        msg = b"LANsCAN SNMPv3 authPriv RFC 3826 AES-128-CFB test payload!!"
        ct = aes128_cfb_encrypt(key, iv, msg)
        self.assertNotEqual(ct, msg)
        self.assertEqual(aes128_cfb_decrypt(key, iv, ct), msg)

        eid = bytes.fromhex("80001f888001020304")
        pkt = build_snmpv3_auth_getnext(
            "1.3.6.1.2.1.1.1.0",
            username="netadmin",
            auth_password="AuthSecret123",
            engine_id=eid,
            engine_boots=5,
            engine_time=12345,
            auth_proto="SHA256",
            priv_password="PrivSecret456",
            priv_salt=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        )
        # Verify msgFlags == 0x07 (reportable | priv | auth) is present in packet
        self.assertIn(b"\x04\x01\x07", pkt)
        self.assertEqual(len(localize_usm_key("PrivSecret456", eid, "SHA256")), 32)
        self.assertEqual(_parse_snmpv3_response(b"invalid", priv_password="x"), [])

    def test_passive_traffic_sensor_arp_mdns_ssdp_and_mac_swap(self) -> None:
        arp_sample = """
IP address       HW type     Flags       HW address            Mask     Device
10.10.0.1        0x1         0x2         74:ac:b9:11:22:33     *        eth0
10.10.0.25       0x1         0x0         00:00:00:00:00:00     *        eth0
10.10.0.42       0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
"""
        parsed = dict(parse_arp_table_output(arp_sample))
        self.assertEqual(parsed, {"10.10.0.1": "74:AC:B9:11:22:33", "10.10.0.42": "AA:BB:CC:DD:EE:FF"})

        # Synthetic mDNS label payload ending in .local
        mdns_raw = b"\x00" * 12 + b"\x07macbook\x05local\x00"
        self.assertEqual(parse_passive_mdns_hint(mdns_raw), "macbook.local")
        ssdp_raw = b"NOTIFY * HTTP/1.1\r\nSERVER: Linux/5.15 UPnP/1.0 Sonos/78\r\nNT: upnp:rootdevice\r\n\r\n"
        self.assertIn("Sonos", parse_passive_ssdp_hint(ssdp_raw))

        events: list[dict] = []
        sensor = PassiveTrafficSensor(
            network_label="10.10.0.0/24",
            known_hosts=[HostRecord(ip="10.10.0.1", mac="74:ac:b9:11:22:33")],
            on_event=events.append,
        )
        # Known host should NOT alert
        self.assertIsNone(sensor.process_observation("10.10.0.1", "74:ac:b9:11:22:33", source="ARP"))
        # Brand-new host alerts immediately
        ev1 = sensor.process_observation("10.10.0.99", "de:ad:be:ef:00:01", source="ARP", hint="guest-phone")
        self.assertIsNotNone(ev1)
        self.assertEqual(ev1["event_type"], "HOST_JOINED")
        # MAC change on existing IP triggers CRITICAL MAC_CHANGED
        ev2 = sensor.process_observation("10.10.0.1", "de:ad:be:ef:99:99", source="ARP")
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2["event_type"], "MAC_CHANGED")
        self.assertEqual(ev2["severity"], "critical")
        self.assertEqual(len(events), 2)

    def test_windows_inspector_parser_and_safe_power_guard(self) -> None:
        raw = """===OS===
Microsoft Windows 11 Pro (Build 26100)
===USER===
CORP\\alice
===CPU===
AMD Ryzen 7 7840U (16 logical)
===MEM===
11200/32768 MB
===DISK===
C: 210.5/953.0 GB (742.5 GB free)
===BITLOCKER===
On
===UPTIME===
4d 11h 22m
"""
        parsed = parse_windows_inspection_output(raw)
        self.assertIn("Windows 11 Pro", parsed["os"])
        self.assertEqual(parsed["logged_on_user"], "CORP\\alice")
        self.assertEqual(parsed["bitlocker"], "On")

        # Safe Remote Power MUST refuse if confirm_ip does not match target ip exactly
        ok, msg = remote_power_action("10.10.0.50", action="reboot", target_os="linux", confirm_ip="10.10.0.51")
        self.assertFalse(ok)
        self.assertIn("Confirmation mismatch", msg)
        ok2, msg2 = remote_power_action("10.10.0.50", action="format_disk", target_os="linux", confirm_ip="10.10.0.50")
        self.assertFalse(ok2)
        self.assertIn("Unsupported", msg2)

    def test_wifi_floorplan_heatmap_interpolation_and_dead_zones(self) -> None:
        samples = [
            HeatmapSample(0.15, 0.20, -42, "Living Room AP"),
            HeatmapSample(0.50, 0.50, -64, "Hallway"),
            HeatmapSample(0.88, 0.85, -86, "Back Garage"),
        ]
        grid = interpolate_heatmap_grid(samples, cols=20, rows=16)
        self.assertEqual(len(grid), 16)
        self.assertEqual(len(grid[0]), 20)
        # Top-left near AP should be much stronger than bottom-right garage
        self.assertGreater(grid[3][3], grid[13][17])
        summary = summarize_heatmap(samples, grid)
        self.assertEqual(summary["sample_count"], 3)
        self.assertEqual(summary["min_dbm"], -86)
        self.assertEqual(summary["max_dbm"], -42)
        r_hi, g_hi, _, _ = rssi_to_rgba(-40)
        r_lo, g_lo, _, _ = rssi_to_rgba(-88)
        self.assertGreater(g_hi, r_hi)
        self.assertGreater(r_lo, g_lo)

    def test_dhcp_pool_parsers_and_exhaustion_warning(self) -> None:
        ag = parse_adguard_dhcp_status({
            "v4": {"range_start": "10.10.0.100", "range_end": "10.10.0.109"},  # 10 IPs
            "leases": [{"ip": f"10.10.0.{100 + i}", "mac": f"aa:bb:cc:00:00:0{i}", "hostname": f"dev-{i}"} for i in range(9)],
            "static_leases": [],
        })
        self.assertEqual(ag["pool_size"], 10)
        self.assertEqual(ag["active_leases"], 9)
        self.assertEqual(ag["utilization_pct"], 90.0)
        self.assertEqual(ag["remaining_ips"], 1)
        self.assertIn("CRITICAL", ag["warning"])

        ph = parse_pihole_dhcp_leases({"leases": [{"ip": "10.10.0.50", "hwaddr": "11:22:33:44:55:66", "name": "nas"}]})
        self.assertEqual(ph["active_leases"], 1)
        opn = parse_opnsense_dhcp_leases({
            "rows": [
                {"address": "10.10.0.20", "mac": "aa:bb:cc:11:22:33", "hostname": "workstation", "state": "active"},
                {"address": "10.10.0.21", "mac": "aa:bb:cc:11:22:34", "hostname": "old", "state": "expired"},
            ]
        })
        self.assertEqual(opn["active_leases"], 1)
        uf = parse_unifi_clients_as_leases({"data": [{"ip": "10.10.0.30", "mac": "de:ad:be:ef:00:10", "name": "AppleTV"}]})
        self.assertEqual(uf["active_leases"], 1)

    def test_wan_bufferbloat_isp_monitor_and_shadow_ai_security(self) -> None:
        g1, _ = grade_bufferbloat(12.0, 14.5)
        g2, _ = grade_bufferbloat(12.0, 480.0)
        self.assertEqual(g1, "A+")
        self.assertEqual(g2, "F")

        transitions: list[tuple[str, str, str]] = []
        mon = IspOutageMonitor(on_transition=lambda et, sev, d: transitions.append((et, sev, d)))
        self.assertIsNone(mon.evaluate_sample(True, 14.2))
        t1 = mon.evaluate_sample(False, None)
        self.assertIsNotNone(t1)
        self.assertEqual(t1[0], "ISP_OUTAGE")
        t2 = mon.evaluate_sample(True, 18.0)
        self.assertIsNotNone(t2)
        self.assertEqual(t2[0], "ISP_RESTORED")
        self.assertEqual(len(transitions), 2)

        # Shadow-AI security finding & printer safety invariant
        self.assertFalse(set(HOMELAB_PORTS) & RAW_PRINTER_PORTS)
        self.assertIn(1234, HOMELAB_PORTS)
        self.assertIn(7860, HOMELAB_PORTS)
        h = HostRecord(
            ip="10.10.0.77",
            smart_device={"type": "LM Studio AI Server", "model": "LM Studio (llama3)", "ai_unauth": True, "ai_port": 1234},
        )
        evaluate_host_security(h)
        self.assertTrue(any(f.get("category") == "Shadow AI" for f in h.security_findings))

    def test_multisite_sync_hub_api_and_mcp_list_sites(self) -> None:
        import netscan.storage as st_mod
        with tempfile.TemporaryDirectory() as td:
            orig_sites = st_mod.SITES_PATH
            orig_tl = st_mod.TIMELINE_PATH
            st_mod.SITES_PATH = os.path.join(td, "remote_sites.json")
            st_mod.TIMELINE_PATH = os.path.join(td, "timeline.json")
            try:
                storage = StorageManager()
                agent = WebAgentState(storage=storage, target_range="10.10.0.1-254", interval_sec=0, auth_token="syncsecret")
                srv = create_web_server(agent, host="127.0.0.1", port=0)
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    ok, _ = push_sync_snapshot(
                        f"http://127.0.0.1:{port}",
                        site_name="Branch-VLAN20",
                        target="10.20.0.0/24",
                        gateway="10.20.0.1",
                        hosts=[HostRecord(ip="10.20.0.10", best_name="branch-nas")],
                        auth_token="syncsecret",
                    )
                    self.assertTrue(ok)
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/nodes",
                        headers={"Authorization": "Bearer syncsecret"},
                    )
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        nodes = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(nodes), 1)
                    self.assertEqual(nodes[0]["site_name"], "Branch-VLAN20")

                    mcp_resp = handle_mcp_request(
                        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "list_remote_sites", "arguments": {}}},
                        storage=storage,
                    )
                    self.assertIsNotNone(mcp_resp)
                    self.assertIn("Branch-VLAN20", mcp_resp["result"]["content"][0]["text"])
                finally:
                    srv.shutdown()
                    srv.server_close()
            finally:
                st_mod.SITES_PATH = orig_sites
                st_mod.TIMELINE_PATH = orig_tl

    def test_wave5_ui_dialogs_import_cleanly(self) -> None:
        try:
            import PySide6  # noqa: F401
        except ImportError:
            self.skipTest("PySide6 not installed in minimal Python environment")
        from netscan.ui.heatmap_dialog import WifiHeatmapDialog
        from netscan.ui.ipam_dialog import IpamDialog
        from netscan.ui.switch_panel_dialog import SwitchPanelDialog
        from netscan.ui.toolbox_dialog import ToolboxDialog

        self.assertIsNotNone(WifiHeatmapDialog)
        self.assertIsNotNone(IpamDialog)
        self.assertIsNotNone(SwitchPanelDialog)
        self.assertIsNotNone(ToolboxDialog)


if __name__ == "__main__":
    unittest.main()
