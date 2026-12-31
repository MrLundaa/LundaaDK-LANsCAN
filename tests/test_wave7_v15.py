"""Wave 7 Unit Tests (v1.5.0):
- SNMP LLDP-MIB Switch-to-Switch Uplink & Q-BRIDGE-MIB VLAN Discovery
- 30-Second Critical Service Uptime Monitor (HTTP/TCP loopback + DOWN/RECOVERED transitions + Prometheus)
- NetBox CSV Export & Mini-DCIM Printable Rack/QR SVG Asset Label Sheet
"""

from __future__ import annotations

import csv
import os
import socket
import tempfile
import threading
import unittest

from netscan.models import HostRecord
from netscan.netbox_dcim import (
    build_asset_matrix_svg,
    build_printable_asset_sheet_html,
    export_netbox_csv,
)
from netscan.prometheus_exporter import render_prometheus_metrics
from netscan.service_monitor import CriticalServiceMonitor, probe_service_target
from netscan.snmp_portmap import parse_lldp_neighbors, parse_qbridge_vlans
from netscan.storage import StorageManager


class TestWave7V15(unittest.TestCase):
    def test_snmp_lldp_neighbors_and_qbridge_vlans(self) -> None:
        vnames, pvids = parse_qbridge_vlans(
            [
                ("1.3.6.1.2.1.17.7.1.4.3.1.1.10", "Trusted"),
                ("1.3.6.1.2.1.17.7.1.4.3.1.1.20", "IoT"),
            ],
            [
                ("1.3.6.1.2.1.17.7.1.4.5.1.1.4", 20),
                ("1.3.6.1.2.1.17.7.1.4.5.1.1.8", 10),
            ],
        )
        self.assertEqual(vnames[20], "IoT")
        self.assertEqual(pvids[4], 20)

        neighbors = parse_lldp_neighbors(
            [("1.0.8802.1.1.2.1.4.1.1.9.100.24.1", "USW-Office-8")],
            [("1.0.8802.1.1.2.1.4.1.1.8.100.24.1", "Port 1 Uplink")],
            [("1.0.8802.1.1.2.1.4.1.1.5.100.24.1", b"\x74\xac\xb9\x11\x22\x33")],
            if_names={24: "SFP+ 24"},
        )
        self.assertEqual(len(neighbors), 1)
        self.assertEqual(neighbors[0]["local_port_name"], "SFP+ 24")
        self.assertEqual(neighbors[0]["remote_sys_name"], "USW-Office-8")
        self.assertEqual(neighbors[0]["remote_mac"], "74:ac:b9:11:22:33")

    def test_critical_service_monitor_tcp_loopback_and_prometheus(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def _accept_loop() -> None:
            for _ in range(2):
                try:
                    c, _ = srv.accept()
                    c.close()
                except OSError:
                    break

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        try:
            r_up = probe_service_target(f"tcp://127.0.0.1:{port}", timeout=2.0)
            self.assertTrue(r_up["up"])
            self.assertIsNotNone(r_up["latency_ms"])

            transitions: list[tuple[str, str, str, str]] = []
            mon = CriticalServiceMonitor(
                services=[{"name": "LocalTest", "target": f"tcp://127.0.0.1:{port}"}],
                on_transition=lambda et, sev, nm, d: transitions.append((et, sev, nm, d)),
            )
            snap1 = mon.check_all_once()
            self.assertTrue(snap1[0]["up"])
            self.assertEqual(snap1[0]["uptime_pct"], 100.0)

            prom = render_prometheus_metrics([], watched_services=snap1)
            self.assertIn('lanscan_service_up{name="LocalTest"', prom)
            self.assertIn("lanscan_service_latency_ms", prom)
        finally:
            t.join(timeout=2.0)
            srv.close()

        # After closing socket, next check should transition to SERVICE_DOWN!
        snap2 = mon.check_all_once()
        self.assertFalse(snap2[0]["up"])
        self.assertEqual(snap2[0]["uptime_pct"], 50.0)
        self.assertTrue(any(tr[0] == "SERVICE_DOWN" for tr in transitions))

    def test_netbox_csv_and_printable_qr_asset_sheet(self) -> None:
        hosts = [
            HostRecord(ip="10.10.0.1", best_name="udm-pro", mac="74:ac:b9:11:22:33", vendor="Ubiquiti", category="router_gw", switch_port="Core · Port 1"),
            HostRecord(ip="10.10.0.50", best_name="nas", mac="aa:bb:cc:dd:ee:01", vendor="Synology", category="nas_storage"),
        ]
        meta = {
            "74:ac:b9:11:22:33": {"location": "Utility Closet", "rack_u": "U1", "serial": "UDM-12345", "warranty_until": "2028-12"},
        }
        with tempfile.TemporaryDirectory() as td:
            csv_path = os.path.join(td, "netbox.csv")
            cnt = export_netbox_csv(hosts, csv_path, asset_meta=meta)
            self.assertEqual(cnt, 2)
            with open(csv_path, "r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(rows[0]["address"], "10.10.0.1/24")
            self.assertEqual(rows[0]["rack_u"], "U1")
            self.assertEqual(rows[0]["serial"], "UDM-12345")

            svg = build_asset_matrix_svg("LANsCAN|10.10.0.1")
            self.assertIn("<svg", svg)
            self.assertIn("<rect", svg)
            html_sheet = build_printable_asset_sheet_html(hosts, asset_meta=meta)
            self.assertIn("Utility Closet", html_sheet)
            self.assertIn("UDM-12345", html_sheet)
            self.assertIn("<svg", html_sheet)

            # Storage persistence for watched services & DCIM metadata
            import netscan.storage as st_mod
            orig = st_mod.SETTINGS_PATH
            st_mod.SETTINGS_PATH = os.path.join(td, "settings.json")
            try:
                st = StorageManager()
                st.save_watched_services([{"name": "Proxmox", "target": "https://10.10.0.10:8006"}])
                st.save_host_asset_metadata("74:ac:b9:11:22:33", meta["74:ac:b9:11:22:33"])
                st2 = StorageManager()
                self.assertEqual(len(st2.get_watched_services()), 1)
                self.assertEqual(st2.get_asset_metadata_map()["74:ac:b9:11:22:33"]["rack_u"], "U1")
            finally:
                st_mod.SETTINGS_PATH = orig


if __name__ == "__main__":
    unittest.main()
