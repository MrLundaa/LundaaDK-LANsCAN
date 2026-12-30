"""Wave 6 Enterprise Unit Tests:
Prometheus /metrics + Grafana JSON, Syslog (RFC 3164/5424) & SNMP Traps,
NetFlow v5 / sFlow v5 Bandwidth Top-Talkers, Config Backup & Drift Diff,
Scheduled Executive Reports, Maintenance Windows / Quiet Hours, and LDAPv3 AD Enrichment.
"""

from __future__ import annotations

import datetime
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
import urllib.request

from netscan.config_backup import list_config_snapshots, save_config_snapshot
from netscan.flow_collector import FlowTopTalkersCollector, parse_netflow_v5, parse_sflow_v5
from netscan.ldap_enrich import (
    _ber_str,
    _ber_tlv,
    build_ldap_computer_search,
    build_ldap_simple_bind,
    enrich_hosts_with_ad,
    parse_ldap_messages,
    parse_ldap_search_entry,
)
from netscan.models import HostRecord
from netscan.prometheus_exporter import render_prometheus_metrics
from netscan.report_scheduler import generate_scheduled_report_files
from netscan.snmp_portmap import _encode_int, _encode_oid, _encode_seq, _encode_str
from netscan.storage import StorageManager
from netscan.trap_syslog import parse_snmp_trap_packet, parse_syslog_packet
from netscan.watchdog import evaluate_watchdog_alerts, is_host_snoozed, is_in_quiet_hours
from netscan.web_server import WebAgentState, create_web_server


class TestWave6Enterprise(unittest.TestCase):
    def test_prometheus_metrics_and_grafana_dashboard_json(self) -> None:
        hosts = [
            HostRecord(ip="10.10.0.1", best_name="udm-pro", mac="74:ac:b9:11:22:33", category="router_gw", rtt_ms=1.2),
            HostRecord(ip="10.10.0.50", best_name="nas", mac="aa:bb:cc:dd:ee:01", category="nas_storage", diff_status="offline"),
        ]
        txt = render_prometheus_metrics(
            hosts,
            target_range="10.10.0.1-254",
            uptimes={"74:ac:b9:11:22:33": 99.5},
            isp_status={"running": True, "online": True, "last_rtt_ms": 11.4},
            trap_syslog_stats={"syslog_count": 7, "trap_count": 2},
            flow_top_talkers=[{"ip": "10.10.0.1", "total_bytes": 409600}],
        )
        self.assertIn("lanscan_hosts_online", txt)
        self.assertIn("lanscan_security_grade_score", txt)
        self.assertIn("lanscan_host_uptime_pct", txt)
        self.assertIn("lanscan_isp_online 1", txt)
        self.assertIn("lanscan_syslog_messages_total 7", txt)
        self.assertIn('lanscan_netflow_bytes_total{ip="10.10.0.1"} 409600', txt)

        # Verify Grafana dashboard JSON is valid
        dash_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "packaging", "grafana", "lanscan_grafana_dashboard.json")
        with open(dash_path, "r", encoding="utf-8") as f:
            dash = json.load(f)
        self.assertEqual(dash["uid"], "lanscan-overview-v1")
        self.assertGreaterEqual(len(dash["panels"]), 6)

    def test_syslog_rfc3164_rfc5424_and_snmpv2c_trap_parsers(self) -> None:
        # <131> = facility 16 (local0), severity 3 (ERROR -> high)
        s1 = parse_syslog_packet(b"<131>Dec 30 21:05:00 core-sw1 linkDown on Gi1/0/4", src_ip="10.10.0.2")
        self.assertEqual(s1["severity_label"], "ERROR")
        self.assertEqual(s1["severity"], "high")
        self.assertEqual(s1["source_tag"], "core-sw1")
        self.assertIn("linkDown", s1["message"])

        # RFC 5424 <10> = facility 1, severity 2 (CRITICAL)
        s2 = parse_syslog_packet(b"<10>1 2026-12-30T21:05:00Z ups-1 nut 123 - - UPS on battery!", src_ip="10.10.0.9")
        self.assertEqual(s2["severity"], "critical")
        self.assertIn("UPS on battery", s2["message"])

        # Synthetic SNMPv2c Trap2-PDU (0xA7) for linkDown (1.3.6.1.6.3.1.1.5.3)
        vb1 = _encode_seq(0x30, _encode_oid("1.3.6.1.6.3.1.1.4.1.0") + _encode_oid("1.3.6.1.6.3.1.1.5.3"))
        vb2 = _encode_seq(0x30, _encode_oid("1.3.6.1.2.1.2.2.1.2.4") + _encode_str("Gi1/0/4"))
        pdu = _encode_seq(0xA7, _encode_int(99) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, vb1 + vb2))
        pkt = _encode_seq(0x30, _encode_int(1) + _encode_str("public") + pdu)
        trap = parse_snmp_trap_packet(pkt, src_ip="10.10.0.2")
        self.assertIsNotNone(trap)
        self.assertEqual(trap["trap_name"], "linkDown")
        self.assertEqual(trap["severity"], "high")
        self.assertIn("Gi1/0/4", trap["message"])

    def test_netflow_v5_sflow_v5_and_top_talkers(self) -> None:
        # Build synthetic NetFlow v5 packet (1 flow record: 10.10.0.50 -> 1.1.1.1:443, 500000 bytes)
        hdr = struct.pack("!HHIIIIBBH", 5, 1, 1000, 1700000000, 0, 1, 0, 0, 0)
        rec = bytearray(48)
        rec[0:4] = socket.inet_aton("10.10.0.50")
        rec[4:8] = socket.inet_aton("1.1.1.1")
        struct.pack_into("!II", rec, 16, 420, 500000)
        struct.pack_into("!HH", rec, 32, 54321, 443)
        rec[38] = 6  # TCP
        flows = parse_netflow_v5(hdr + bytes(rec))
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["src_ip"], "10.10.0.50")
        self.assertEqual(flows[0]["dst_port"], 443)
        self.assertEqual(flows[0]["bytes"], 500000)

        # Build synthetic sFlow v5 packet with 1 raw Ethernet+IPv4+TCP sample (sampling_rate=100, frame_len=1500)
        eth_ip_tcp = (
            b"\x00" * 12 + b"\x08\x00"  # Ethernet IPv4
            + bytes([0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0])
            + socket.inet_aton("10.10.0.88")
            + socket.inet_aton("10.10.0.10")
            + struct.pack("!HH", 51000, 445)
        )
        raw_hdr_rec = struct.pack("!IIII", 1, 1500, 4, len(eth_ip_tcp)) + eth_ip_tcp
        sample_body = struct.pack("!IIIIIIII", 1, 1, 100, 1000, 0, 1, 2, 1) + struct.pack("!II", 1, len(raw_hdr_rec)) + raw_hdr_rec
        sf_pkt = struct.pack("!II", 5, 1) + socket.inet_aton("10.10.0.2") + struct.pack("!IIII", 0, 1, 5000, 1) + struct.pack("!II", 1, len(sample_body)) + sample_body
        sflows = parse_sflow_v5(sf_pkt)
        self.assertEqual(len(sflows), 1)
        self.assertEqual(sflows[0]["src_ip"], "10.10.0.88")
        self.assertEqual(sflows[0]["dst_port"], 445)
        self.assertEqual(sflows[0]["bytes"], 150000)

        col = FlowTopTalkersCollector(netflow_port=0, sflow_port=0)
        col.ingest_flows(flows + sflows)
        top = col.get_top_talkers(5)
        self.assertEqual(top[0]["ip"], "10.10.0.50")
        self.assertEqual(top[0]["tx_bytes"], 500000)

    def test_config_backup_snapshots_and_drift_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            s1 = save_config_snapshot("10.10.0.1", "hostname router1\ninterface eth0\n ip address 10.10.0.1/24\n", profile="cisco_ios", base_dir=td)
            self.assertFalse(s1["changed_from_previous"])
            time.sleep(1.05)  # ensure distinct second timestamp
            s2 = save_config_snapshot("10.10.0.1", "hostname router1\ninterface eth0\n ip address 10.10.0.1/24\n no shutdown\n", profile="cisco_ios", base_dir=td)
            self.assertTrue(s2["changed_from_previous"])
            self.assertIn("+ no shutdown", s2["diff"])
            snaps = list_config_snapshots("10.10.0.1", base_dir=td)
            self.assertEqual(len(snaps), 2)

    def test_maintenance_windows_quiet_hours_and_snooze(self) -> None:
        # Overnight wraparound 23:00 -> 06:00
        self.assertTrue(is_in_quiet_hours("23:00", "06:00", datetime.datetime(2026, 12, 30, 23, 30)))
        self.assertTrue(is_in_quiet_hours("23:00", "06:00", datetime.datetime(2026, 12, 30, 3, 15)))
        self.assertFalse(is_in_quiet_hours("23:00", "06:00", datetime.datetime(2026, 12, 30, 14, 0)))

        h_new = HostRecord(ip="10.10.0.77", mac="aa:bb:cc:11:22:33", best_name="proxmox")
        base = [HostRecord(ip="10.10.0.1", mac="74:ac:b9:11:22:33")]
        now_dt = datetime.datetime(2026, 12, 30, 3, 0)
        # Suppressed by global quiet hours
        self.assertEqual(evaluate_watchdog_alerts([h_new], base, quiet_start="02:00", quiet_end="04:00", quiet_enabled=True, now_dt=now_dt), [])
        # Suppressed by per-host snooze
        snooze_map = {"10.10.0.77": now_dt.timestamp() + 3600}
        self.assertTrue(is_host_snoozed("10.10.0.77", "", snooze_map, now_ts=now_dt.timestamp()))
        self.assertEqual(evaluate_watchdog_alerts([h_new], base, snoozed_hosts=snooze_map, now_dt=now_dt), [])
        # Active alert when outside quiet hours and not snoozed
        self.assertEqual(len(evaluate_watchdog_alerts([h_new], base, now_dt=now_dt)), 1)

    def test_scheduled_report_generation_and_web_metrics_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hosts = [HostRecord(ip="10.10.0.1", best_name="gateway", category="router_gw")]
            files = generate_scheduled_report_files(hosts, target_range="10.10.0.1-254", gateway_ip="10.10.0.1", output_dir=td)
            self.assertTrue(os.path.exists(files["html_path"]))
            self.assertTrue(os.path.exists(files["json_path"]))

            storage = StorageManager()
            agent = WebAgentState(storage=storage, target_range="10.10.0.1-254", interval_sec=0)
            agent.hosts = hosts
            srv = create_web_server(agent, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as resp:
                    body = resp.read().decode("utf-8")
                self.assertIn("lanscan_hosts_online", body)
                self.assertIn("lanscan_security_grade_score", body)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_ldapv3_ber_codec_and_ad_host_enrichment(self) -> None:
        bind_pkt = build_ldap_simple_bind(1, "CN=readonly,DC=corp,DC=local", "secret")
        search_pkt = build_ldap_computer_search(2, "DC=corp,DC=local")
        self.assertTrue(bind_pkt.startswith(b"\x30"))
        self.assertTrue(search_pkt.startswith(b"\x30"))

        # Build synthetic RFC 4511 SearchResultEntry (0x64)
        def _attr(k: str, v: str) -> bytes:
            return _encode_seq(0x30, _ber_str(k) + _encode_seq(0x31, _ber_str(v)))

        entry_body = _ber_str("CN=FIN-PC01,OU=Finance,OU=Workstations,DC=corp,DC=local") + _encode_seq(
            0x30,
            _attr("cn", "FIN-PC01")
            + _attr("dNSHostName", "fin-pc01.corp.local")
            + _attr("operatingSystem", "Windows 11 Enterprise")
            + _attr("description", "CFO Workstation"),
        )
        msg = _encode_seq(0x30, _encode_int(2) + _ber_tlv(0x64, entry_body))
        decoded = parse_ldap_messages(msg)
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0][1], 0x64)
        comp = parse_ldap_search_entry(decoded[0][2])
        self.assertEqual(comp["cn"], "FIN-PC01")
        self.assertEqual(comp["ou"], "Finance / Workstations")

        host = HostRecord(ip="10.10.0.44", best_name="fin-pc01.corp.local")
        matched = enrich_hosts_with_ad([host], [comp])
        self.assertEqual(matched, 1)
        self.assertEqual(host.os_guess, "Windows 11 Enterprise")
        self.assertIn("Finance / Workstations", host.notes)
        self.assertIn("AD", host.discovery_tags)

    def test_wave6_ui_dialog_imports_cleanly(self) -> None:
        # Test Topology overrides persistence + User Manual loader even without PySide6
        import netscan.storage as st_mod
        with tempfile.TemporaryDirectory() as td:
            orig = st_mod.SETTINGS_PATH
            st_mod.SETTINGS_PATH = os.path.join(td, "settings.json")
            try:
                st = StorageManager()
                st.save_topology_overrides(
                    "10.10.0.1-254@10.10.0.1",
                    {
                        "links": {"10.10.0.50": {"parent_ip": "10.10.0.2", "link_type": "wifi", "port_label": "AP-1"}},
                        "positions": {"10.10.0.50": [120.5, 340.0]},
                    },
                )
                reloaded = StorageManager().get_topology_overrides("10.10.0.1-254@10.10.0.1")
                self.assertEqual(reloaded["links"]["10.10.0.50"]["link_type"], "wifi")
                self.assertEqual(reloaded["positions"]["10.10.0.50"], [120.5, 340.0])
            finally:
                st_mod.SETTINGS_PATH = orig

        try:
            import PySide6  # noqa: F401
        except ImportError:
            self.skipTest("PySide6 not installed")
        from netscan.ui.enterprise_dialog import EnterpriseMonitorDialog
        from netscan.ui.main_window import MainWindow
        from netscan.ui.manual_dialog import UserManualDialog, load_user_manual_markdown
        from netscan.ui.topology_dialog import TopologyDialog

        self.assertIn("Interactive Editable Network Topology Map", load_user_manual_markdown())
        self.assertIsNotNone(EnterpriseMonitorDialog)
        self.assertIsNotNone(UserManualDialog)
        self.assertIsNotNone(TopologyDialog)
        self.assertIsNotNone(MainWindow)


if __name__ == "__main__":
    unittest.main()
