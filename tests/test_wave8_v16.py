"""Wave 8 Unit Tests (v1.6.0):
- Proxmox VE Hypervisor Auto-Topology Nesting & Storage/RAM Health Alerts (+ Prometheus metrics)
- Home Assistant Pure-Stdlib OASIS MQTT 3.1.1 Client & Auto-Discovery Publisher (with loopback mock broker)
- Editable Topology Diagram Exports: Draw.io (.drawio XML), Mermaid (.mmd), and Visio (.vsdx OpenXML ZIP)
- Web Hub Pairing & Diagram Endpoints (/api/pair-info, /api/hypervisor, /api/topology.*) + MCP + CLI
"""

from __future__ import annotations

import io
import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from netscan.cli import build_arg_parser
from netscan.diagram_export import (
    build_topology_vsdx_bytes,
    export_topology_drawio,
    export_topology_mermaid,
    export_topology_vsdx,
)
from netscan.ha_mqtt import (
    build_ha_discovery_messages,
    build_mqtt_connect_packet,
    build_mqtt_publish_packet,
    encode_remaining_length,
    publish_home_assistant_discovery,
)
from netscan.hypervisor_sync import (
    apply_hypervisor_to_hosts,
    evaluate_hypervisor_health,
    normalize_pve_token,
    parse_proxmox_resources,
    parse_pve_net_config,
)
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord, ServiceInfo
from netscan.prometheus_exporter import render_prometheus_metrics
from netscan.storage import StorageManager
from netscan.web_server import WebAgentState, create_web_server


class TestWave8V16(unittest.TestCase):
    def test_proxmox_parsing_health_alerts_and_topology_nesting(self) -> None:
        self.assertEqual(normalize_pve_token("root@pam!ro=abc-123"), "PVEAPIToken=root@pam!ro=abc-123")
        self.assertEqual(normalize_pve_token("PVEAPIToken=root@pam!ro=abc-123"), "PVEAPIToken=root@pam!ro=abc-123")

        macs, ips = parse_pve_net_config({
            "net0": "virtio=BC:24:11:FE:F8:EC,bridge=vmbr0",
            "net1": "name=eth0,bridge=vmbr0,hwaddr=bc:24:11:a3:c8:e0,ip=10.10.0.5/24,gw=10.10.0.1",
        })
        self.assertEqual(macs, ["bc:24:11:fe:f8:ec", "bc:24:11:a3:c8:e0"])
        self.assertEqual(ips, ["10.10.0.5"])

        resources = [
            {
                "type": "node", "node": "proxmox", "status": "online",
                "cpu": 0.25, "maxcpu": 16,
                "mem": int(116 * 1024**3), "maxmem": int(125 * 1024**3),
                "disk": int(13 * 1024**3), "maxdisk": int(62 * 1024**3),
                "uptime": 172800,
            },
            {
                "type": "storage", "node": "proxmox", "storage": "local",
                "plugintype": "dir", "status": "available",
                "disk": int(430 * 1024**3), "maxdisk": int(443 * 1024**3),
            },
            {
                "type": "storage", "node": "proxmox", "storage": "storage-zfs",
                "plugintype": "zfspool", "status": "available",
                "disk": int(367 * 1024**3), "maxdisk": int(2200 * 1024**3),
            },
            {
                "type": "qemu", "node": "proxmox", "vmid": 210, "name": "LUNDAADK-W1-SER",
                "status": "running", "cpu": 0.12, "mem": int(8 * 1024**3), "maxmem": int(16 * 1024**3),
            },
            {
                "type": "lxc", "node": "proxmox", "vmid": 110, "name": "agh1",
                "status": "running", "cpu": 0.01, "mem": int(256 * 1024**2), "maxmem": int(512 * 1024**2),
            },
        ]
        guest_cfgs = {
            ("proxmox", "qemu", 210): {"net0": "virtio=BC:24:11:FE:F8:EC,bridge=vmbr0"},
            ("proxmox", "lxc", 110): {"net0": "name=eth0,hwaddr=BC:24:11:A3:C8:E0,ip=10.10.0.5/24"},
        }
        snap = parse_proxmox_resources(resources, guest_configs=guest_cfgs, host_ip="10.10.0.200")
        self.assertEqual(len(snap["nodes"]), 1)
        self.assertEqual(len(snap["storages"]), 2)
        self.assertEqual(len(snap["guests"]), 2)

        # local pool is 97.1% full -> CRITICAL alert; node RAM is 92.8% -> HIGH alert!
        ev_types = {a["event_type"] for a in snap["alerts"]}
        self.assertIn("HYPERVISOR_STORAGE_CRITICAL", ev_types)
        self.assertIn("HYPERVISOR_RAM_HIGH", ev_types)

        hosts = [
            HostRecord(ip="10.10.0.200", best_name="proxmox.lundaa.org", mac="fc:34:97:0e:81:c0", category="server"),
            HostRecord(ip="10.10.0.210", best_name="LUNDAADK-W1-SER", mac="bc:24:11:fe:f8:ec", category="server"),
            HostRecord(ip="10.10.0.5", best_name="agh1", mac="bc:24:11:a3:c8:e0", category="dns_server"),
        ]
        ov_links: dict[str, dict[str, str]] = {}
        res = apply_hypervisor_to_hosts(hosts, snap, override_topology_links=ov_links)
        self.assertEqual(res["matched"], 2)
        self.assertEqual(hosts[0].hypervisor["role"], "hypervisor")
        self.assertEqual(hosts[1].upstream_switch_ip, "10.10.0.200")
        self.assertIn("VM 210", hosts[1].upstream_port_name)
        self.assertEqual(ov_links["10.10.0.210"]["link_type"], "vm")
        self.assertEqual(ov_links["10.10.0.5"]["parent_ip"], "10.10.0.200")

        # Prometheus metrics export for hypervisor pools & node RAM
        prom = render_prometheus_metrics(hosts, hypervisor_status=snap)
        self.assertIn('lanscan_hypervisor_storage_used_pct{node="proxmox",storage="local"}', prom)
        self.assertIn('lanscan_hypervisor_ram_used_pct{node="proxmox"}', prom)

    def test_home_assistant_mqtt_311_packets_and_mock_broker(self) -> None:
        self.assertEqual(encode_remaining_length(0), b"\x00")
        self.assertEqual(encode_remaining_length(127), b"\x7f")
        self.assertEqual(encode_remaining_length(128), b"\x80\x01")
        self.assertEqual(encode_remaining_length(16384), b"\x80\x80\x01")

        cpkt = build_mqtt_connect_packet(client_id="lanscan-test", username="ha", password="secret")
        self.assertEqual(cpkt[0], 0x10)
        self.assertIn(b"MQTT", cpkt)
        self.assertIn(b"lanscan-test", cpkt)

        ppkt = build_mqtt_publish_packet("homeassistant/sensor/test/state", "42", retain=True)
        self.assertEqual(ppkt[0], 0x31)
        self.assertIn(b"homeassistant/sensor/test/state", ppkt)

        hosts = [
            HostRecord(ip="10.10.0.1", best_name="UDM-Pro", mac="74:fa:29:14:d0:7f", category="router_gw"),
            HostRecord(ip="10.10.0.50", best_name="Offline-PC", mac="aa:bb:cc:dd:ee:01", diff_status="offline"),
        ]
        msgs = build_ha_discovery_messages(hosts)
        topics = [m[0] for m in msgs]
        self.assertIn("homeassistant/sensor/lanscan_hub_online_hosts/config", topics)
        self.assertIn("homeassistant/device_tracker/lanscan_74_fa_29_14_d0_7f/config", topics)
        state_map = {t: p for t, p, _ in msgs}
        self.assertEqual(state_map["lanscan/hub/online_hosts"], "1")
        self.assertEqual(state_map["lanscan/device/74_fa_29_14_d0_7f/state"], "home")
        self.assertEqual(state_map["lanscan/device/aa_bb_cc_dd_ee_01/state"], "not_home")

        # Loopback mock MQTT 3.1.1 broker test
        received = bytearray()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def _broker() -> None:
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                first = conn.recv(4096)
                received.extend(first)
                conn.sendall(b"\x20\x02\x00\x00")  # CONNACK Accepted
                while True:
                    chunk = conn.recv(8192)
                    if not chunk:
                        break
                    received.extend(chunk)
                    if chunk.endswith(b"\xe0\x00"):
                        break
                conn.close()
            except Exception:
                pass

        t = threading.Thread(target=_broker, daemon=True)
        t.start()
        try:
            res = publish_home_assistant_discovery(hosts, broker_host="127.0.0.1", broker_port=port, username="u", password="p")
            t.join(timeout=3.0)
            self.assertTrue(res["ok"], msg=res.get("error"))
            self.assertEqual(res["tracked_hosts"], 2)
            self.assertIn(b"homeassistant/device_tracker/lanscan_74_fa_29_14_d0_7f/config", bytes(received))
            self.assertTrue(bytes(received).endswith(b"\xe0\x00"))
        finally:
            srv.close()

    def test_editable_diagram_exports_drawio_mermaid_and_vsdx(self) -> None:
        hosts = [
            HostRecord(ip="10.10.0.1", best_name="UDM-Pro", category="router_gw"),
            HostRecord(ip="10.10.0.200", best_name="Proxmox", category="server", hypervisor={"role": "hypervisor", "running_guests": 1, "guest_count": 1}),
            HostRecord(ip="10.10.0.210", best_name="WinServer", category="server", upstream_switch_ip="10.10.0.200", upstream_port_name="VM 210", hypervisor={"role": "guest", "guest_type": "qemu", "vmid": 210, "parent_ip": "10.10.0.200"}),
            HostRecord(ip="10.10.0.103", best_name="Pixel-9", category="mobile", services=[ServiceInfo(port=443)]),
        ]
        ov = {"positions": {"10.10.0.200": [150.0, 260.0]}, "links": {}}

        # 1) Draw.io mxGraph XML
        drawio_xml = export_topology_drawio(hosts, gateway_ip="10.10.0.1", overrides=ov)
        root = ET.fromstring(drawio_xml)
        self.assertEqual(root.tag, "mxfile")
        self.assertIn("UDM-Pro", drawio_xml)
        self.assertIn("VM 210", drawio_xml)

        # 2) Mermaid flowchart
        mmd = export_topology_mermaid(hosts, gateway_ip="10.10.0.1", overrides=ov)
        self.assertTrue(mmd.startswith("flowchart TD"))
        self.assertIn("UDM-Pro", mmd)
        self.assertIn("VM 210", mmd)
        self.assertIn(":::hypervisor", mmd)

        # 3) Visio .vsdx OpenXML ZIP archive
        vsdx_bytes = build_topology_vsdx_bytes(hosts, gateway_ip="10.10.0.1", overrides=ov)
        with zipfile.ZipFile(io.BytesIO(vsdx_bytes), "r") as zf:
            names = set(zf.namelist())
            for req_part in ("[Content_Types].xml", "_rels/.rels", "visio/document.xml", "visio/pages/pages.xml", "visio/pages/page1.xml"):
                self.assertIn(req_part, names)
                ET.fromstring(zf.read(req_part))
            page1 = zf.read("visio/pages/page1.xml").decode("utf-8")
            self.assertIn("UDM-Pro", page1)
            self.assertIn("WinServer", page1)

        with tempfile.TemporaryDirectory() as td:
            vpath = os.path.join(td, "topo.vsdx")
            export_topology_vsdx(hosts, vpath, gateway_ip="10.10.0.1")
            self.assertTrue(os.path.exists(vpath) and os.path.getsize(vpath) > 300)

    def test_web_hub_v16_endpoints_mcp_and_cli_flags(self) -> None:
        parser = build_arg_parser()
        args = parser.parse_args([
            "--web", "--proxmox-url", "https://10.10.0.200:8006", "--proxmox-token", "u@pam!t=123",
            "--mqtt-host", "10.10.0.218", "--mqtt-port", "1883", "--export-diagram", "topo.drawio",
        ])
        self.assertEqual(args.proxmox_url, "https://10.10.0.200:8006")
        self.assertEqual(args.mqtt_host, "10.10.0.218")
        self.assertEqual(args.export_diagram, "topo.drawio")

        with tempfile.TemporaryDirectory() as td:
            import netscan.storage as st_mod
            orig = st_mod.SETTINGS_PATH
            st_mod.SETTINGS_PATH = os.path.join(td, "settings.json")
            try:
                st = StorageManager()
                agent = WebAgentState(storage=st, target_range="10.10.0.1-10.10.0.254", interval_sec=0)
                agent.hosts = [
                    HostRecord(ip="10.10.0.1", best_name="GW", category="router_gw"),
                    HostRecord(ip="10.10.0.200", best_name="Proxmox", category="server"),
                ]
                httpd = create_web_server(agent, host="127.0.0.1", port=0)
                port = httpd.server_address[1]
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/pair-info", timeout=3) as r:
                        pinfo = json.loads(r.read().decode("utf-8"))
                        self.assertEqual(pinfo["host_count"], 2)
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/topology.drawio", timeout=3) as r:
                        self.assertIn("<mxfile", r.read().decode("utf-8"))
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/topology.mmd", timeout=3) as r:
                        self.assertIn("flowchart TD", r.read().decode("utf-8"))
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/topology.vsdx", timeout=3) as r:
                        raw_vsdx = r.read()
                        self.assertTrue(zipfile.is_zipfile(io.BytesIO(raw_vsdx)))
                finally:
                    httpd.shutdown()
                    httpd.server_close()

                # MCP export_topology_mermaid tool
                mresp = handle_mcp_request(
                    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "export_topology_mermaid", "arguments": {}}},
                    storage=st,
                )
                self.assertIsNotNone(mresp)
                self.assertFalse(mresp["result"]["isError"])
            finally:
                st_mod.SETTINGS_PATH = orig


if __name__ == "__main__":
    unittest.main()
