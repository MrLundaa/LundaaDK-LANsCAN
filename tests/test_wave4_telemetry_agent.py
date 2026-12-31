"""Unit tests for LANsCAN v1.2.0 Wave (Telemetry, Timeline, Wi-Fi, Web Agent, MCP, SSH, SpeedTest)."""

from __future__ import annotations

import importlib.util
import json
import unittest
import urllib.request

from netscan.cli import build_arg_parser, has_cli_action
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord, ServiceInfo
from netscan.snmp_telemetry import build_snmpv3_auth_getnext, build_snmpv3_discovery, localize_usm_key
from netscan.speedtest import LanSpeedTestServer, run_lan_speed_test
from netscan.ssh_inspector import format_custom_command, parse_ip_list_file, parse_ssh_inspection_output
from netscan.storage import StorageManager
from netscan.web_server import WebAgentState, build_web_dashboard_html, create_web_server
from netscan.wifi_analyzer import analyze_wifi_environment, parse_netsh_wifi_output, parse_nmcli_wifi_output


class TestWave4TelemetryAndAgent(unittest.TestCase):
    def test_snmpv3_usm_key_localization_and_packets(self) -> None:
        eid = bytes.fromhex("80001f8880e9630000d61ff449")
        kul_sha256 = localize_usm_key("SuperSecretPass123", eid, auth_proto="SHA256")
        kul_sha1 = localize_usm_key("SuperSecretPass123", eid, auth_proto="SHA1")
        self.assertEqual(len(kul_sha256), 32)
        self.assertEqual(len(kul_sha1), 20)

        disc = build_snmpv3_discovery(1)
        self.assertTrue(disc.startswith(b"\x30"))

        auth_pkt = build_snmpv3_auth_getnext(
            "1.3.6.1.2.1.2.2.1.2",
            username="netadmin",
            auth_password="SuperSecretPass123",
            engine_id=eid,
            engine_boots=5,
            engine_time=1234,
            auth_proto="SHA256",
            msg_id=42,
        )
        self.assertIn(b"netadmin", auth_pkt)
        self.assertIn(eid, auth_pkt)

    def test_wifi_parsers_congestion_and_evil_twin_detection(self) -> None:
        nmcli_sample = (
            r"AA\:BB\:CC\:11\:22\:01:HomeWiFi:6:2437:88:WPA2:*" + "\n"
            r"DE\:AD\:BE\:EF\:00\:99:HomeWiFi:6:2437:95:--:" + "\n"
            r"AA\:BB\:CC\:11\:22\:02:Neighbor5G:36:5180:65:WPA3:" + "\n"
        )
        aps = parse_nmcli_wifi_output(nmcli_sample)
        self.assertEqual(len(aps), 3)
        self.assertEqual(aps[0]["bssid"], "aa:bb:cc:11:22:01")
        self.assertTrue(aps[0]["in_use"])

        analysis = analyze_wifi_environment(aps)
        self.assertEqual(analysis["count_24"], 2)
        self.assertEqual(analysis["count_5"], 1)
        self.assertIn(analysis["best_channel_24"], (1, 11))  # Ch 6 is congested!
        # Must flag Evil-Twin AP (same SSID broadcast both WPA2 and OPEN)
        self.assertTrue(any("Evil-Twin" in a["title"] and a["severity"] == "critical" for a in analysis["alerts"]))

        netsh_sample = (
            "SSID 1 : OfficeNet\n"
            "    Authentication          : WPA2-Personal\n"
            "    BSSID 1                 : 11:22:33:44:55:66\n"
            "         Signal             : 82%\n"
            "         Channel            : 44\n"
        )
        waps = parse_netsh_wifi_output(netsh_sample)
        self.assertEqual(len(waps), 1)
        self.assertEqual(waps[0]["band"], "5 GHz")
        self.assertEqual(waps[0]["channel"], 44)

    def test_ssh_inspector_ip_list_and_custom_action_templates(self) -> None:
        raw_ssh = (
            "===OS===\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
            "===KERNEL===\n6.1.0-28-amd64\n"
            "===UPTIME===\nup 14 days, 3 hours\n"
            "===CPU===\n8\n0.42 0.38 0.31\n"
            "===MEM===\n4120/16384 MB\n"
            "===DISK===\n48G/250G (20%)\n"
            "===DOCKER===\nadguard (Up 14 days)\ngrafana (Up 14 days)\n"
            "===REBOOT===\nYES\n"
        )
        parsed = parse_ssh_inspection_output(raw_ssh)
        self.assertIn("Debian", parsed["os"])
        self.assertEqual(parsed["cpu_cores"], "8")
        self.assertEqual(len(parsed["docker_containers"]), 2)
        self.assertTrue(parsed["reboot_required"])

        targets = parse_ip_list_file("# Lab list\n10.10.0.1, 10.10.0.2\n10.10.1.0/24 # VLAN 10\ninvalid-entry\n192.168.1.1-50\n")
        self.assertEqual(targets, ["10.10.0.1", "10.10.0.2", "10.10.1.0/24", "192.168.1.1-50"])

        h = HostRecord(ip="10.10.0.50", mac="aa:bb:cc:11:22:33", best_name="bad;rm -rf /", services=[ServiceInfo(port=2222)])
        cmd = format_custom_command("ssh -p {ssh_port} {ip} # {hostname}", h)
        self.assertIn("2222", cmd)
        self.assertIn("10.10.0.50", cmd)
        self.assertNotIn(";", cmd)

    def test_local_lan_speedtest_loopback(self) -> None:
        srv = LanSpeedTestServer(bind_host="127.0.0.1", port=0)
        port = srv.start()
        try:
            res = run_lan_speed_test("127.0.0.1", port=port, duration_sec=1.0)
            self.assertEqual(res["error"], "")
            self.assertGreater(res["upload_mbps"], 1.0)
            self.assertGreater(res["download_mbps"], 1.0)
            self.assertIsNotNone(res["rtt_ms"])
        finally:
            srv.stop()

    def test_mcp_server_and_web_dashboard_rest_api(self) -> None:
        from tests import isolated_storage

        with isolated_storage():
            st = StorageManager()
            init_r = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, storage=st)
            self.assertEqual(init_r["result"]["protocolVersion"], "2024-11-05")

            tools_r = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, storage=st)
            names = [t["name"] for t in tools_r["result"]["tools"]]
            self.assertIn("list_hosts", names)
            self.assertIn("calculate_subnet", names)

            calc_r = handle_mcp_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calculate_subnet", "arguments": {"cidr": "10.10.0.0/24"}}},
                storage=st,
            )
            self.assertFalse(calc_r["result"]["isError"])
            self.assertIn("10.10.0.255", calc_r["result"]["content"][0]["text"])

            # CLI flags recognized
            p = build_arg_parser()
            self.assertTrue(has_cli_action(p.parse_args(["--web", "--port", "8765"])))
            self.assertTrue(has_cli_action(p.parse_args(["--mcp"])))
            self.assertTrue(has_cli_action(p.parse_args(["--speedtest-server"])))

            # Web Dashboard server + Bearer token enforcement on loopback
            agent = WebAgentState(st, target_range="10.10.0.0/24", interval_sec=0, auth_token="secret123")
            agent.hosts = [HostRecord(ip="10.10.0.1", best_name="Core-GW", category="router_gw")]
            httpd = create_web_server(agent, host="127.0.0.1", port=0)
            port = httpd.server_address[1]
            import threading
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                # Unauthorized without token
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=2.0)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # Authorized with ?token=
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status?token=secret123", timeout=2.0) as r:
                    body = json.loads(r.read().decode("utf-8"))
                self.assertEqual(body["host_count"], 1)

                html_page = build_web_dashboard_html(agent)
                self.assertIn("Core-GW", html_page)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_wave4_ui_dialogs_import_cleanly(self) -> None:
        if importlib.util.find_spec("PySide6") is None:
            self.skipTest("PySide6 not installed")
        from netscan.ui.switch_panel_dialog import SwitchPanelDialog
        from netscan.ui.timeline_dialog import TimelineDialog
        from netscan.ui.wifi_dialog import WifiAnalyzerDialog

        self.assertIsNotNone(TimelineDialog)
        self.assertIsNotNone(SwitchPanelDialog)
        self.assertIsNotNone(WifiAnalyzerDialog)


if __name__ == "__main__":
    unittest.main()
