"""Unit tests for Track A Sysadmin Power Pack: WoL, Subnet/VLAN profiles, and Headless CLI mode."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from unittest import mock

import netscan.storage as storage_mod
from netscan.cli import build_arg_parser, has_cli_action, run_cli
from netscan.models import HostRecord, ServiceInfo
from netscan.tools import build_wol_packet, normalize_mac


class TestSysadminTools(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        base = self._tmpdir.name
        self._patches = [
            mock.patch.object(storage_mod, "CONFIG_DIR", base),
            mock.patch.object(storage_mod, "SETTINGS_PATH", os.path.join(base, "settings.json")),
            mock.patch.object(storage_mod, "ANNOTATIONS_PATH", os.path.join(base, "annotations.json")),
            mock.patch.object(storage_mod, "NETWORKS_PATH", os.path.join(base, "networks.json")),
            mock.patch.object(storage_mod, "TIMELINE_PATH", os.path.join(base, "timeline.json")),
            mock.patch.object(storage_mod, "UPTIME_PATH", os.path.join(base, "uptime.json")),
            mock.patch.object(storage_mod, "SITES_PATH", os.path.join(base, "remote_sites.json")),
            mock.patch.object(storage_mod, "IP_HISTORY_PATH", os.path.join(base, "ip_history.json")),
            mock.patch.object(storage_mod, "HISTORY_DIR", os.path.join(base, "history")),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmpdir.cleanup()

    def test_wol_packet_construction_and_validation(self) -> None:
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac("00:00:00:00:00:00"), "")
        self.assertEqual(normalize_mac("ff:ff:ff:ff:ff:ff"), "")

        pkt = build_wol_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:], bytes.fromhex("aabbccddeeff") * 16)

        with self.assertRaises(ValueError):
            build_wol_packet("invalid-mac")

    def test_subnet_profiles_crud_persistence(self) -> None:
        st = storage_mod.StorageManager()
        p1 = st.add_subnet_profile("IoT VLAN", "10.20.0.0/24", gateway_ip="10.20.0.1", mode="quick")
        self.assertEqual(p1["id"], "prof_iot_vlan")
        p2 = st.add_subnet_profile("IoT VLAN", "10.20.1.0/24", mode="full")
        self.assertEqual(p2["id"], "prof_iot_vlan_2")

        reloaded = storage_mod.StorageManager()
        self.assertEqual(len(reloaded.get_subnet_profiles()), 2)
        reloaded.delete_subnet_profile(p1["id"])
        self.assertEqual(len(reloaded.get_subnet_profiles()), 1)

    def test_cli_arg_detection(self) -> None:
        parser = build_arg_parser()
        self.assertFalse(has_cli_action(parser.parse_args([])))
        self.assertTrue(has_cli_action(parser.parse_args(["--scan", "10.10.0.0/24"])))
        self.assertTrue(has_cli_action(parser.parse_args(["--wol", "aa:bb:cc:dd:ee:ff"])))
        self.assertTrue(has_cli_action(parser.parse_args(["--list-profiles"])))
        self.assertTrue(has_cli_action(parser.parse_args(["--list-networks"])))

    def test_cli_headless_scan_json_diff_and_exit_codes(self) -> None:
        parser = build_arg_parser()
        st = storage_mod.StorageManager()
        # Seed baseline with one clean host
        st.save_network_baseline(
            "10.10.0.0/24",
            "",
            [HostRecord(ip="10.10.0.1", mac="00:11:22:33:44:01", best_name="gw", category="router_gw")],
        )

        # Mock scan returning baseline host + a brand new HIGH-risk host
        mock_hosts = [
            HostRecord(ip="10.10.0.1", mac="00:11:22:33:44:01", best_name="gw", category="router_gw"),
            HostRecord(
                ip="10.10.0.99",
                mac="de:ad:be:ef:00:99",
                best_name="rogue-box",
                category="server",
                risk_level="high",
                services=[ServiceInfo(port=23)],
            ),
        ]

        out_json = os.path.join(self._tmpdir.name, "scan.json")
        with mock.patch("netscan.cli.detect_interfaces", return_value=[]), \
             mock.patch("netscan.cli.NetworkScanner.run_scan", return_value=mock_hosts):
            # 1) --fail-on-changes returns exit code 2 and writes valid JSON
            args = parser.parse_args([
                "--scan", "10.10.0.0/24",
                "--format", "json",
                "--out", out_json,
                "--diff",
                "--fail-on-changes",
                "--quiet",
            ])
            rc = run_cli(args)
            self.assertEqual(rc, 2)
            with open(out_json, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["host_count"], 2)
            by_ip = {h["ip"]: h for h in data["hosts"]}
            self.assertEqual(by_ip["10.10.0.99"]["diff_status"], "new")

            # 2) --fail-on-risk high returns exit code 3 when not failing on changes
            args_risk = parser.parse_args([
                "--scan", "10.10.0.0/24",
                "--format", "table",
                "--fail-on-risk", "high",
                "--quiet",
            ])
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_risk = run_cli(args_risk)
            self.assertEqual(rc_risk, 3)
            self.assertIn("10.10.0.99", buf.getvalue())
            self.assertIn("HIGH", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
