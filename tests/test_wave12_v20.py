"""Wave 12 (v2.0.0) unit tests:
- Offline OS/App End-of-Life (EOL) & Deep-Package CVE Engine (`eol_engine.py`)
- Hybrid Cloud & Extended Hypervisor Connectors (TrueNAS SCALE, Kubernetes/k3s, Tailscale, Hyper-V)
- Read-Only Industrial OT Decoders: BACnet/IP (`UDP 47808`) & EtherNet/IP CIP (`UDP 44818`)
- Web Hub 2.0: Multi-User RBAC (PBKDF2-HMAC-SHA256, Basic auth, signed session cookie, Audit Log),
  Installable Mobile/iOS PWA (`/manifest.json`, `/sw.js`), Browser `/24` IPAM Grid & `GET /api/eol`
"""

from __future__ import annotations

import base64
import datetime
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from netscan import storage
from netscan.eol_engine import evaluate_eol_and_packages, evaluate_host_lifecycle
from netscan.hypervisor_sync import (
    parse_hyperv_vms_output,
    parse_k8s_nodes_and_services,
    parse_tailscale_status_json,
    parse_truenas_pools_and_vms,
)
from netscan.models import HostRecord
from netscan.passive_ot import (
    build_bacnet_whois_request,
    build_enip_list_identity_request,
    parse_bacnet_iam_response,
    parse_enip_list_identity_response,
    probe_bacnet_whois,
    probe_enip_list_identity,
)
from netscan.web_rbac import RbacManager, hash_password, verify_password
from netscan.web_server import WebAgentState, create_web_server


class TestWave12V20(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_dir = storage.CONFIG_DIR
        self._orig_portable = storage.PORTABLE_MODE

    def tearDown(self) -> None:
        storage._apply_config_dir(self._orig_dir)
        storage.PORTABLE_MODE = self._orig_portable

    def test_offline_eol_and_deep_package_cve_engine(self) -> None:
        ref = datetime.date(2026, 12, 31)
        res = evaluate_eol_and_packages(
            "Ubuntu 20.04 LTS · Proxmox VE 7.4",
            packages=["openssh-server=1:9.6p1-3", "apache2=2.4.49-1"],
            pending_update_count=12,
            today=ref,
        )
        self.assertEqual(res["grade"], "F")
        self.assertTrue(any(h["product"] == "Ubuntu 20.04 LTS" and h["status"] == "eol_expired" for h in res["eol_hits"]))
        self.assertTrue(any(h["product"] == "Proxmox VE 7" and h["status"] == "eol_expired" for h in res["eol_hits"]))
        self.assertTrue(any(c["cve"] == "CVE-2024-6387" for c in res["package_cves"]))
        self.assertTrue(any(c["cve"] == "CVE-2021-41773" for c in res["package_cves"]))

        h_clean = HostRecord(ip="10.10.0.5", os_guess="Debian 12 Bookworm", best_name="pve-node")
        clean = evaluate_host_lifecycle(h_clean, today=ref)
        self.assertEqual(clean["grade"], "A")
        self.assertEqual(clean["findings"], [])

    def test_hybrid_connectors_truenas_k8s_tailscale_hyperv(self) -> None:
        tn = parse_truenas_pools_and_vms(
            pools_json=[{"name": "tank", "status": "DEGRADED", "healthy": False, "size": 1000, "allocated": 920}],
            vms_json=[{"id": 3, "name": "haos", "status": {"state": "RUNNING"}, "devices": [{"attributes": {"mac": "00:a0:98:11:22:33"}}]}],
            host_ip="10.10.0.20",
        )
        self.assertEqual(len(tn["storages"]), 1)
        self.assertEqual(tn["guests"][0]["macs"], ["00:a0:98:11:22:33"])
        self.assertTrue(any("DEGRADED" in a["detail"] for a in tn["alerts"]))

        k8s = parse_k8s_nodes_and_services(
            nodes_doc={"items": [{"metadata": {"name": "k3s-1"}, "status": {"addresses": [{"type": "InternalIP", "address": "10.10.0.31"}], "conditions": [{"type": "Ready", "status": "True"}], "nodeInfo": {"kubeletVersion": "v1.31.2+k3s1"}}}]},
            services_doc={"items": [{"metadata": {"name": "traefik", "namespace": "kube-system"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 443}]}, "status": {"loadBalancer": {"ingress": [{"ip": "10.10.0.35"}]}}}]},
        )
        self.assertEqual(k8s["nodes"][0]["ip"], "10.10.0.31")
        self.assertEqual(k8s["services"][0]["external_ips"], ["10.10.0.35"])

        ts = parse_tailscale_status_json({
            "Peer": {
                "nodekey:1": {"HostName": "home-hub", "DNSName": "home-hub.ts.net.", "TailscaleIPs": ["100.64.0.12", "fd7a::12"], "OS": "linux", "Online": True, "ExitNodeOption": True}
            }
        })
        self.assertEqual(len(ts), 1)
        self.assertEqual(ts[0]["ip"], "100.64.0.12")
        self.assertTrue(ts[0]["exit_node"])

        hv = parse_hyperv_vms_output(json.dumps([{"Name": "WinDC01", "Id": "abc-123", "State": "Running", "NetworkAdapters": [{"MacAddress": "00155D010203"}]}]), parent_ip="10.10.0.40")
        self.assertEqual(len(hv), 1)
        self.assertEqual(hv[0]["macs"], ["00:15:5d:01:02:03"])

    def test_bacnet_and_enip_ot_probes_loopback(self) -> None:
        self.assertEqual(build_bacnet_whois_request()[:2], b"\x81\x0a")
        # Build synthetic BACnet I-Am response: Device Instance 1234, MaxAPDU 1476, Seg 3, Vendor ID 15 (Cornell/Johnson)
        obj_id = (8 << 22) | 1234
        iam_pkt = (
            bytes([0x81, 0x0A, 0x00, 0x16, 0x01, 0x00, 0x10, 0x00, 0xC4])
            + struct.pack("!I", obj_id)
            + bytes([0x22, 0x05, 0xC4, 0x91, 0x03, 0x21, 0x0F])
        )
        parsed_bac = parse_bacnet_iam_response(iam_pkt)
        self.assertIsNotNone(parsed_bac)
        assert parsed_bac is not None
        self.assertEqual(parsed_bac["device_instance"], 1234)
        self.assertEqual(parsed_bac["vendor_id"], 15)

        srv_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_b.bind(("127.0.0.1", 0))
        port_b = srv_b.getsockname()[1]

        def _serve_bac() -> None:
            data, addr = srv_b.recvfrom(256)
            if data == build_bacnet_whois_request():
                srv_b.sendto(iam_pkt, addr)
            srv_b.close()

        tb = threading.Thread(target=_serve_bac, daemon=True)
        tb.start()
        live_bac = probe_bacnet_whois("127.0.0.1", port=port_b, timeout=2.0)
        tb.join(timeout=2.0)
        self.assertIsNotNone(live_bac)
        assert live_bac is not None
        self.assertEqual(live_bac["device_instance"], 1234)

        # Synthetic EtherNet/IP ListIdentity response: Vendor 1 (Rockwell), CompactLogix, rev 32.11
        pname = b"1769-L33ER/A"
        cip_item = (
            struct.pack("<H", 1) + (b"\x00" * 16)
            + struct.pack("<HHHBBHI", 1, 14, 150, 32, 11, 0, 0x00ABCDEF)
            + bytes([len(pname)]) + pname + b"\x00"
        )
        enip_body = struct.pack("<HHH", 1, 0x000C, len(cip_item)) + cip_item
        enip_resp = struct.pack("<HHII8sI", 0x0063, len(enip_body), 0, 0, b"\x00" * 8, 0) + enip_body
        parsed_enip = parse_enip_list_identity_response(enip_resp)
        self.assertIsNotNone(parsed_enip)
        assert parsed_enip is not None
        self.assertIn("Rockwell", parsed_enip["vendor"])
        self.assertEqual(parsed_enip["name"], "1769-L33ER/A")
        self.assertEqual(parsed_enip["revision"], "32.11")

        srv_e = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_e.bind(("127.0.0.1", 0))
        port_e = srv_e.getsockname()[1]

        def _serve_enip() -> None:
            data, addr = srv_e.recvfrom(256)
            if data == build_enip_list_identity_request():
                srv_e.sendto(enip_resp, addr)
            srv_e.close()

        te = threading.Thread(target=_serve_enip, daemon=True)
        te.start()
        live_enip = probe_enip_list_identity("127.0.0.1", port=port_e, timeout=2.0)
        te.join(timeout=2.0)
        self.assertIsNotNone(live_enip)
        assert live_enip is not None
        self.assertEqual(live_enip["name"], "1769-L33ER/A")

    def test_web_hub_20_rbac_pwa_ipam_and_eol_api(self) -> None:
        h = hash_password("s3cret!")
        self.assertTrue(verify_password("s3cret!", h))
        self.assertFalse(verify_password("wrong", h))

        with tempfile.TemporaryDirectory() as tmp:
            storage.enable_portable_mode(tmp)
            rbac = RbacManager()
            self.assertTrue(rbac.add_user("alice", "viewpass", "viewer"))
            self.assertTrue(rbac.add_user("bob", "adminpass", "admin"))
            tok = rbac.issue_session_cookie("bob", "admin")
            self.assertEqual(rbac.verify_session_cookie(tok)["role"], "admin")

            st_mgr = storage.StorageManager()
            agent = WebAgentState(storage=st_mgr, target_range="10.10.0.0/24", interval_sec=0)
            agent.hosts = [HostRecord(ip="10.10.0.10", best_name="legacy-win10", os_guess="Windows 10 Build 19045")]
            httpd = create_web_server(agent, host="127.0.0.1", port=0)
            port_w = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                # Unauthenticated blocked when RBAC enabled
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port_w}/api/eol", timeout=3)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # Viewer can GET /manifest.json, /api/eol, and / (with PWA + IPAM)
                alice_auth = "Basic " + base64.b64encode(b"alice:viewpass").decode("ascii")
                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port_w}/manifest.json", headers={"Authorization": alice_auth}), timeout=3) as r_m:
                    mj = json.loads(r_m.read().decode("utf-8"))
                self.assertEqual(mj["short_name"], "LANsCAN")

                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port_w}/api/eol", headers={"Authorization": alice_auth}), timeout=3) as r_e:
                    ej = json.loads(r_e.read().decode("utf-8"))
                self.assertEqual(len(ej), 1)
                self.assertEqual(ej[0]["grade"], "D")

                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port_w}/", headers={"Authorization": alice_auth}), timeout=3) as r_h:
                    html_doc = r_h.read().decode("utf-8")
                self.assertIn("Visual /24 IPAM Quick Map", html_doc)
                self.assertIn("/manifest.json", html_doc)

                # Viewer CANNOT POST /api/scan (requires operator+)
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port_w}/api/scan", data=b"", headers={"Authorization": alice_auth}, method="POST"), timeout=3)
                self.assertEqual(ctx2.exception.code, 401)
                ctx2.exception.close()

                # Admin CAN GET /api/audit-log
                bob_auth = "Basic " + base64.b64encode(b"bob:adminpass").decode("ascii")
                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port_w}/api/audit-log", headers={"Authorization": bob_auth}), timeout=3) as r_a:
                    aj = json.loads(r_a.read().decode("utf-8"))
                self.assertTrue(any(e["action"] == "RBAC_USER_ADDED" for e in aj))
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
