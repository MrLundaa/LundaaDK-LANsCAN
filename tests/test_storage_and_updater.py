"""Unit tests for StorageManager (custom categories, annotations, per-network baselines, diffing) and updater."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

import netscan.storage as storage_mod
from netscan.models import HostRecord, ServiceInfo
from netscan.network_env import count_target_ips, local_slash24_range, parse_target_ips
from netscan.updater import is_newer_version, parse_semver


class TestStorageAndUpdater(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        base = self._tmpdir.name
        self._patches = [
            mock.patch.object(storage_mod, "CONFIG_DIR", base),
            mock.patch.object(storage_mod, "SETTINGS_PATH", os.path.join(base, "settings.json")),
            mock.patch.object(storage_mod, "ANNOTATIONS_PATH", os.path.join(base, "annotations.json")),
            mock.patch.object(storage_mod, "NETWORKS_PATH", os.path.join(base, "networks.json")),
            mock.patch.object(storage_mod, "HISTORY_DIR", os.path.join(base, "history")),
        ]
        for p in self._patches:
            p.start()
        self.storage = storage_mod.StorageManager()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmpdir.cleanup()

    def test_custom_categories_and_override_persistence(self) -> None:
        created = self.storage.add_custom_category("Homelab Cluster", color="#10b981")
        self.assertEqual(created["id"], "custom_homelab_cluster")

        # Duplicate label gets unique suffix
        created2 = self.storage.add_custom_category("Homelab Cluster", color="#3b82f6")
        self.assertEqual(created2["id"], "custom_homelab_cluster_2")

        host = HostRecord(ip="10.10.0.50", mac="aa:bb:cc:dd:ee:ff", category="server", auto_category="server")
        self.storage.set_host_annotation(host, "Proxmox Node 1", "Primary hypervisor", category_override=created["id"])

        # Reload fresh StorageManager from disk and verify override persists even on a new IP (keyed by MAC)
        reloaded = storage_mod.StorageManager()
        moved = HostRecord(ip="10.10.0.55", mac="aa:bb:cc:dd:ee:ff", category="server", auto_category="server")
        reloaded.apply_annotations([moved])
        self.assertEqual(moved.custom_label, "Proxmox Node 1")
        self.assertEqual(moved.category_override, created["id"])
        self.assertEqual(moved.category, created["id"])

        # Deleting custom category clears override cleanly
        reloaded.delete_custom_category(created["id"])
        check = HostRecord(ip="10.10.0.55", mac="aa:bb:cc:dd:ee:ff", category="server", auto_category="server")
        reloaded.apply_annotations([check])
        self.assertEqual(check.category_override, "")
        self.assertEqual(check.category, "server")

    def test_per_network_baselines_and_rich_diff(self) -> None:
        baseline = [
            HostRecord(ip="10.10.0.1", mac="00:11:22:33:44:01", best_name="gw", services=[ServiceInfo(port=443)]),
            HostRecord(
                ip="10.10.0.10",
                mac="00:11:22:33:44:10",
                best_name="server-a",
                risk_level="clean",
                services=[ServiceInfo(port=22), ServiceInfo(port=80)],
            ),
            HostRecord(ip="10.10.0.20", mac="00:11:22:33:44:20", best_name="printer"),
        ]
        self.storage.save_network_baseline("10.10.0.0/24", "10.10.0.1", baseline, name="Home LAN")

        # Separate network must not collide
        other = self.storage.get_network_baseline("192.168.1.0/24", "192.168.1.1")
        self.assertIsNone(other)

        loaded = self.storage.get_network_baseline("10.10.0.0/24", "10.10.0.1")
        self.assertIsNotNone(loaded)
        meta, base_hosts = loaded  # type: ignore[misc]
        self.assertEqual(meta["name"], "Home LAN")
        self.assertEqual(len(base_hosts), 3)

        current = [
            # Unchanged gateway
            HostRecord(ip="10.10.0.1", mac="00:11:22:33:44:01", best_name="gw", services=[ServiceInfo(port=443)]),
            # Changed server: IP moved, port 23 opened, port 80 closed, risk escalated
            HostRecord(
                ip="10.10.0.11",
                mac="00:11:22:33:44:10",
                best_name="server-b",
                risk_level="high",
                services=[ServiceInfo(port=22), ServiceInfo(port=23)],
            ),
            # Brand new unknown device (intruder)
            HostRecord(ip="10.10.0.99", mac="de:ad:be:ef:00:99", best_name="rogue-box"),
            # 10.10.0.20 missing -> offline ghost
        ]
        diffed = self.storage.compute_diff(current, base_hosts)
        by_ip = {h.ip: h for h in diffed}

        self.assertEqual(by_ip["10.10.0.1"].diff_status, "online")
        self.assertEqual(by_ip["10.10.0.11"].diff_status, "changed")
        self.assertIn("IP changed", by_ip["10.10.0.11"].diff_details)
        self.assertIn("Name changed", by_ip["10.10.0.11"].diff_details)
        self.assertIn("+ports 23", by_ip["10.10.0.11"].diff_details)
        self.assertIn("-ports 80", by_ip["10.10.0.11"].diff_details)
        self.assertIn("Risk escalated", by_ip["10.10.0.11"].diff_details)
        self.assertEqual(by_ip["10.10.0.99"].diff_status, "new")
        self.assertEqual(by_ip["10.10.0.20"].diff_status, "offline")

    def test_updater_semver_and_target_parser(self) -> None:
        self.assertEqual(parse_semver("v0.4.3"), (0, 4, 3))
        self.assertEqual(parse_semver("1.2.10"), (1, 2, 10))
        self.assertEqual(parse_semver("invalid"), (0, 0, 0))
        self.assertTrue(is_newer_version("v0.4.4", "0.4.3"))
        self.assertTrue(is_newer_version("0.5.0", "0.4.9"))
        self.assertFalse(is_newer_version("0.4.3", "0.4.3"))
        self.assertFalse(is_newer_version("0.4.2", "0.4.3"))

        self.assertEqual(len(parse_target_ips("10.10.0.0/30")), 2)
        self.assertEqual(parse_target_ips("10.10.0.5-8"), ["10.10.0.5", "10.10.0.6", "10.10.0.7", "10.10.0.8"])
        self.assertEqual(parse_target_ips("10.10.0.5-10.10.0.6"), ["10.10.0.5", "10.10.0.6"])
        self.assertEqual(parse_target_ips("10.10.0.42"), ["10.10.0.42"])

        # Scalable /16 (255.255.0.0) support
        self.assertEqual(count_target_ips("10.10.0.0/16"), 65534)
        self.assertEqual(len(parse_target_ips("10.10.0.0/16")), 65534)
        self.assertEqual(local_slash24_range("10.10.42.19"), "10.10.42.1-10.10.42.254")
        with self.assertRaises(ValueError):
            parse_target_ips("10.10.0.0/15")


if __name__ == "__main__":
    unittest.main()
