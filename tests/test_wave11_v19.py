"""Wave 11 (v1.9.0) unit tests:
- Zero-Install Portable USB Mode (`enable_portable_mode`, path redirection)
- Live Continuous SPAN Monitor (`LiveSpanMonitor`) & Promiscuous Sniffer Detector (ARP probe/reply)
- Cross-Router SNMP ARP MAC Resolver, Safe SNMP Printer-MIB Supplies/Page Counters & SMB2 Signing/Share Risk Audit
- Declarative Zero-Code-Execution JSON Discovery Plugin SDK (`plugin_sdk.py`) + CLI & Web Hub `/api/span` & `/api/plugins`
"""

from __future__ import annotations

import io
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout

from netscan import cli, storage
from netscan.models import HostRecord
from netscan.passive_ot import (
    LiveSpanMonitor,
    PROMISCUOUS_TEST_DST_MAC,
    build_promiscuous_arp_probe,
    classify_promiscuous_arp_reply,
)
from netscan.plugin_sdk import (
    apply_plugins_to_host,
    get_plugins_dir,
    load_plugins,
    save_sample_plugin,
    validate_plugin_schema,
)
from netscan.sysadmin_pro import (
    OID_IP_NET_TO_MEDIA_PHYS,
    OID_PRT_LIFE_COUNT,
    OID_PRT_SERIAL,
    OID_PRT_SUPPLY_DESCR,
    OID_PRT_SUPPLY_LEVEL,
    OID_PRT_SUPPLY_MAX,
    apply_cross_router_macs,
    evaluate_smb_share_risks,
    parse_printer_mib_supplies,
    parse_snmp_arp_table,
    probe_smb2_signing_posture,
)
from netscan.web_server import WebAgentState, create_web_server
from tests.test_wave10_v18 import _build_eth_vlan_ipv4_tcp, _build_synthetic_tls_client_hello


class TestWave11V19(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_dir = storage.CONFIG_DIR
        self._orig_portable = storage.PORTABLE_MODE

    def tearDown(self) -> None:
        storage._apply_config_dir(self._orig_dir)
        storage.PORTABLE_MODE = self._orig_portable

    def test_portable_usb_mode_redirects_all_storage_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = storage.enable_portable_mode(tmp)
            self.assertTrue(storage.is_portable_mode())
            self.assertEqual(data_dir, os.path.join(os.path.abspath(tmp), "lanscan_data"))
            self.assertEqual(storage.CONFIG_DIR, data_dir)
            self.assertTrue(storage.SETTINGS_PATH.startswith(data_dir))
            self.assertTrue(storage.IP_HISTORY_PATH.startswith(data_dir))
            self.assertTrue(get_plugins_dir().startswith(data_dir))

    def test_live_span_monitor_and_promiscuous_arp_detector(self) -> None:
        events: list[dict] = []
        mon = LiveSpanMonitor("eth1", on_event=events.append)
        lin_opts = bytes([2, 4, 0x05, 0xB4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7])
        f_syn = _build_eth_vlan_ipv4_tcp(b"\x00\xaa\xbb\xcc\xdd\x01", "10.30.0.15", "10.30.0.1", 55000, 443, 64, 0x02, 64240, tcp_opts=lin_opts, vlan_id=30)
        f_tls = _build_eth_vlan_ipv4_tcp(b"\x00\xaa\xbb\xcc\xdd\x01", "10.30.0.15", "10.30.0.1", 55000, 443, 64, 0x18, 64240, payload=_build_synthetic_tls_client_hello("nas.home.lan"), vlan_id=30)
        mon.ingest_frame(f_syn)
        mon.ingest_frame(f_tls)
        st = mon.status_dict()
        self.assertEqual(st["packet_count"], 2)
        self.assertEqual(st["vlans"], [30])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "SPAN_NEW_VLAN")
        self.assertEqual(st["hosts"][0]["snis"], ["nas.home.lan"])

        # Promiscuous ARP probe & reply classifier
        probe = build_promiscuous_arp_probe(b"\x11\x22\x33\x44\x55\x66", "10.10.0.5", "10.10.0.99")
        self.assertEqual(probe[:6], PROMISCUOUS_TEST_DST_MAC)
        self.assertEqual(struct.unpack("!H", probe[12:14])[0], 0x0806)

        reply = (
            b"\x11\x22\x33\x44\x55\x66"
            + b"\xde\xad\xbe\xef\x00\x99"
            + struct.pack("!H", 0x0806)
            + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, b"\xde\xad\xbe\xef\x00\x99", socket.inet_aton("10.10.0.99"), b"\x11\x22\x33\x44\x55\x66", socket.inet_aton("10.10.0.5"))
        )
        hit = classify_promiscuous_arp_reply(reply, {"10.10.0.99"})
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["ip"], "10.10.0.99")
        self.assertEqual(hit["mac"], "de:ad:be:ef:00:99")

    def test_cross_router_arp_printer_mib_and_smb2_signing_audit(self) -> None:
        # 1) Cross-router SNMP ARP table parser & application
        arp_rows = [
            (f"{OID_IP_NET_TO_MEDIA_PHYS}.4.10.20.0.10", b"\xaa\xbb\xcc\x11\x22\x33"),
            (f"{OID_IP_NET_TO_MEDIA_PHYS}.4.10.20.0.11", "de:ad:be:ef:00:11"),
        ]
        parsed_arp = parse_snmp_arp_table(arp_rows)
        self.assertEqual(parsed_arp["10.20.0.10"], "aa:bb:cc:11:22:33")
        self.assertEqual(parsed_arp["10.20.0.11"], "de:ad:be:ef:00:11")
        hosts = [HostRecord(ip="10.20.0.10"), HostRecord(ip="10.20.0.11", mac="already:set:00:00:00:01")]
        filled = apply_cross_router_macs(hosts, parsed_arp, oui_lookup_fn=lambda m: "TestVendor")
        self.assertEqual(filled, 1)
        self.assertEqual(hosts[0].mac, "aa:bb:cc:11:22:33")
        self.assertEqual(hosts[0].vendor, "TestVendor")

        # 2) Safe SNMP Printer-MIB (RFC 3805) parser
        prt = parse_printer_mib_supplies(
            descr_rows=[(f"{OID_PRT_SUPPLY_DESCR}.1.1", "Black Toner"), (f"{OID_PRT_SUPPLY_DESCR}.1.2", "Cyan Toner")],
            max_rows=[(f"{OID_PRT_SUPPLY_MAX}.1.1", 1000), (f"{OID_PRT_SUPPLY_MAX}.1.2", 1000)],
            level_rows=[(f"{OID_PRT_SUPPLY_LEVEL}.1.1", 40), (f"{OID_PRT_SUPPLY_LEVEL}.1.2", 800)],
            life_rows=[(f"{OID_PRT_LIFE_COUNT}.1.1", 14250)],
            serial_rows=[(f"{OID_PRT_SERIAL}.1", "PRT-SN-9988")],
        )
        self.assertEqual(prt["serial_number"], "PRT-SN-9988")
        self.assertEqual(prt["page_count"], 14250)
        self.assertEqual(prt["supplies"][0]["pct"], 4)
        self.assertEqual(prt["supplies"][0]["status"], "critical")
        self.assertEqual(prt["supplies"][1]["pct"], 80)
        self.assertTrue(any("CRITICAL: Black Toner" in a for a in prt["alerts"]))

        # 3) SMB2 Signing loopback probe + writable share risk evaluation
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port_smb = srv.getsockname()[1]

        def _serve_smb() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.recv(512)
                # Build minimal SMB2 Negotiate Response with SecurityMode=0x01 (enabled, NOT required) and Dialect=0x0311 (SMB 3.1.1)
                hdr = b"\xfeSMB" + (b"\x00" * 60)
                neg_resp = struct.pack("<HHH", 65, 0x0001, 0x0311) + (b"\x00" * 20)
                body = hdr + neg_resp
                conn.sendall(struct.pack(">I", len(body)) + body)
            srv.close()

        t = threading.Thread(target=_serve_smb, daemon=True)
        t.start()
        posture = probe_smb2_signing_posture("127.0.0.1", port=port_smb, timeout=2.0)
        t.join(timeout=2.0)
        self.assertTrue(posture["smb2"])
        self.assertEqual(posture["dialect"], "SMB 3.1.1")
        self.assertFalse(posture["signing_required"])

        risks = evaluate_smb_share_risks(["IPC$", "Backups"], writable_shares=["Backups"], signing_required=False)
        self.assertTrue(any(r["severity"] == "high" and "Writable" in r["title"] for r in risks))
        self.assertTrue(any("signing is NOT required" in r["title"] for r in risks))

    def test_declarative_json_plugin_sdk_cli_and_web_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage.enable_portable_mode(tmp)
            pdir = get_plugins_dir()
            sample_path = save_sample_plugin(pdir)
            self.assertTrue(os.path.isfile(sample_path))
            # Sample is disabled by default -> 0 active plugins
            self.assertEqual(len(load_plugins(pdir)), 0)

            # Write an enabled valid declarative plugin
            valid_doc = {
                "id": "lab_oscilloscope",
                "name": "Lab Gear Pack",
                "version": "1.2",
                "enabled": True,
                "rules": [
                    {
                        "name": "Rigol Scope",
                        "match": {"ports_any": [80], "http_title_regex": "Rigol"},
                        "apply": {
                            "category": "iot_sensor",
                            "summary_tag": "LXI Oscilloscope",
                            "finding": {
                                "severity": "medium",
                                "title": "Unprotected lab oscilloscope",
                                "detail": "Rigol LXI UI reachable on LAN.",
                            },
                        },
                    }
                ],
            }
            ok, errs = validate_plugin_schema(valid_doc)
            self.assertTrue(ok, f"Unexpected schema errors: {errs}")
            ok_bad, _ = validate_plugin_schema({"id": "bad!", "rules": []})
            self.assertFalse(ok_bad)

            with open(os.path.join(pdir, "lab.json"), "w", encoding="utf-8") as f:
                json.dump(valid_doc, f)

            plugs = load_plugins(pdir)
            self.assertEqual(len(plugs), 1)

            h = HostRecord(ip="10.10.0.88", services=[{"port": 80, "http": {"title": "Rigol DS1054Z Web"}}])
            matched = apply_plugins_to_host(h, plugs)
            self.assertEqual(matched, ["Rigol Scope"])
            self.assertEqual(h.category, "iot_sensor")
            self.assertIn("LXI Oscilloscope", h.summary)
            self.assertEqual(h.risk_level, "medium")
            self.assertTrue(any("Unprotected lab oscilloscope" in x["title"] for x in h.security_findings))

            # CLI --list-plugins check
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.run_cli(cli.build_arg_parser().parse_args(["--list-plugins"]))
            self.assertEqual(rc, 0)
            cli_out = json.loads(buf.getvalue())
            self.assertEqual(cli_out["count"], 1)

            # Web Hub /api/span & /api/plugins check
            st_mgr = storage.StorageManager()
            agent = WebAgentState(storage=st_mgr, target_range="10.10.0.1", interval_sec=0)
            httpd = create_web_server(agent, host="127.0.0.1", port=0)
            port_w = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port_w}/api/plugins", timeout=3) as r1:
                    pj = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(pj["count"], 1)
                with urllib.request.urlopen(f"http://127.0.0.1:{port_w}/api/span", timeout=3) as r2:
                    sj = json.loads(r2.read().decode("utf-8"))
                self.assertIn("running", sj)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
