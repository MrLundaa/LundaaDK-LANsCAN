"""Unit tests for Wave 2 protocols, UPnP IGD port-forward auditor, DHCP fingerprinting, Watchdog, and Finding Suppression."""

from __future__ import annotations

import json
import struct
import unittest

from netscan.classifier import enrich_host_classification
from netscan.models import HostRecord, ServiceInfo
from netscan.probes_wave2 import (
    check_wave2_security_probes,
    decode_apple_model,
    fingerprint_dhcp_options,
    kasa_xor_encrypt,
    parse_artnet_poll_reply,
    parse_kasa_sysinfo,
    parse_upnp_port_mapping_xml,
)
from netscan.security import analyze_network_health, evaluate_host_security
from netscan.watchdog import evaluate_watchdog_alerts


class TestWave2AndSysadminFeatures(unittest.TestCase):
    def test_apple_model_decoder_and_mdns_enrichment(self) -> None:
        self.assertIn("MacBook Pro", decode_apple_model("Mac15,6"))
        self.assertIn("Apple TV 4K", decode_apple_model("AppleTV14,1"))
        self.assertIn("HomePod mini", decode_apple_model("AudioAccessory5,1"))

        mac = HostRecord(
            ip="10.10.0.100",
            vendor="Apple, Inc.",
            mdns={"hostnames": ["macbook.local"], "services": [{"name": "macbook", "type": "_device-info._tcp", "port": "0", "kv": {"model": "Mac15,6"}}]},
        )
        enrich_host_classification(mac, gateway_ip="10.10.0.1")
        self.assertIn("MacBook Pro", mac.summary)

    def test_kasa_xor_and_artnet_parsers(self) -> None:
        payload = json.dumps({
            "system": {
                "get_sysinfo": {
                    "alias": "Desk Lamp",
                    "model": "HS105(US)",
                    "dev_name": "Smart Wi-Fi Plug Mini",
                    "sw_ver": "1.5.6 Build 191114",
                    "mac": "50:C7:BF:11:22:33",
                }
            }
        }).encode("utf-8")
        enc = kasa_xor_encrypt(payload)
        parsed = parse_kasa_sysinfo(enc)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["name"], "Desk Lamp")
        self.assertIn("HS105", parsed["model"])
        self.assertEqual(parsed["mac"], "50:c7:bf:11:22:33")

        # Synthetic Art-Net ArtPollReply
        art = bytearray(210)
        art[0:8] = b"Art-Net\x00"
        struct.pack_into("<H", art, 8, 0x2100)
        art[26:35] = b"StageDMX1"
        art[44:62] = b"Enttec ODE Mk3 DMX"
        art[201:207] = bytes.fromhex("0050c2112233")
        ap = parse_artnet_poll_reply(bytes(art))
        self.assertIsNotNone(ap)
        self.assertEqual(ap["name"], "StageDMX1")
        self.assertEqual(ap["mac"], "00:50:c2:11:22:33")

    def test_upnp_port_forward_xml_and_security_audit(self) -> None:
        xml = b"""<?xml version="1.0"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
          <s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
            <NewExternalPort>3389</NewExternalPort>
            <NewProtocol>TCP</NewProtocol>
            <NewInternalPort>3389</NewInternalPort>
            <NewInternalClient>10.10.0.50</NewInternalClient>
            <NewEnabled>1</NewEnabled>
            <NewPortMappingDescription>Remote Desktop</NewPortMappingDescription>
            <NewLeaseDuration>0</NewLeaseDuration>
          </u:GetGenericPortMappingEntryResponse></s:Body>
        </s:Envelope>"""
        fwd = parse_upnp_port_mapping_xml(xml)
        self.assertIsNotNone(fwd)
        self.assertEqual(fwd["external_port"], 3389)
        self.assertEqual(fwd["internal_client"], "10.10.0.50")

        h = HostRecord(ip="10.10.0.50", upnp_forwards=[fwd])
        enrich_host_classification(h, gateway_ip="10.10.0.1")
        evaluate_host_security(h, gateway_ip="10.10.0.1")
        self.assertIn("WAN Forwarded", h.summary)
        self.assertEqual(h.risk_level, "high")
        self.assertTrue(any("UPnP" in f["title"] for f in h.security_findings))

        health = analyze_network_health([h])
        self.assertEqual(len(health["upnp_forwards"]), 1)

    def test_authorized_finding_suppression_and_dhcp_fingerprinting(self) -> None:
        er6 = HostRecord(
            ip="10.10.0.9",
            mac="74:ac:b9:ed:9d:e5",
            vendor="Ubiquiti Networks Inc.",
            alive_probe=False,
            port_states={"open": 0, "closed": 0, "filtered": 197},
        )
        enrich_host_classification(er6, gateway_ip="10.10.0.1")
        evaluate_host_security(er6, gateway_ip="10.10.0.1")
        self.assertEqual(er6.risk_level, "medium")
        title = er6.security_findings[0]["title"]

        # Suppressing the authorized sandbox router finding clears its risk cleanly
        evaluate_host_security(
            er6,
            gateway_ip="10.10.0.1",
            suppressed_keys={(er6.mac.lower(), title.lower())},
        )
        self.assertEqual(er6.risk_level, "clean")
        self.assertEqual(len(er6.security_findings), 0)
        self.assertEqual(len(er6.suppressed_findings), 1)

        # Passive DHCP Option 55/60 fingerprinting
        self.assertIn("Windows", fingerprint_dhcp_options("MSFT 5.0"))
        self.assertIn("Android 14", fingerprint_dhcp_options("android-dhcp-14"))
        self.assertIn("Apple", fingerprint_dhcp_options("", [1, 121, 3, 6, 15, 119]))

    def test_cisco_smart_install_ot_proav_and_watchdog_alerts(self) -> None:
        # Cisco Smart Install :4786 -> CRITICAL
        f = check_wave2_security_probes("10.10.0.12", {4786})
        self.assertTrue(any(x["severity"] == "critical" and "Smart Install" in x["title"] for x in f))

        # Pro AV (Dante/NDI) -> audio_av, Siemens S7 OT -> power_iot
        dante = HostRecord(
            ip="10.10.0.130",
            mdns={"services": [{"name": "Mixer", "type": "_netaudio-arc._udp", "port": "4440", "kv": {}}]},
        )
        enrich_host_classification(dante, gateway_ip="10.10.0.1")
        self.assertEqual(dante.category, "audio_av")
        self.assertIn("Dante", dante.summary)

        plc = HostRecord(ip="10.10.0.131", services=[ServiceInfo(port=102)])
        enrich_host_classification(plc, gateway_ip="10.10.0.1")
        self.assertEqual(plc.category, "power_iot")
        self.assertIn("Siemens S7", plc.summary)

        # Watchdog detects new unknown device + MAC change
        prev = [HostRecord(ip="10.10.0.10", mac="aa:bb:cc:dd:ee:01", best_name="srv1")]
        curr = [
            HostRecord(ip="10.10.0.10", mac="aa:bb:cc:dd:ee:99", best_name="srv1"),
            HostRecord(ip="10.10.0.250", mac="de:ad:be:ef:00:01", best_name="rogue-box"),
        ]
        alerts = evaluate_watchdog_alerts(curr, prev)
        self.assertTrue(any("MAC changed" in a["title"] for a in alerts))
        self.assertTrue(any("New device joined" in a["title"] for a in alerts))

    def test_ui_modules_import_cleanly(self) -> None:
        # Guard against runtime UI ImportErrors (py_compile only checks syntax)
        import importlib
        import importlib.util
        if importlib.util.find_spec("PySide6") is None:
            self.skipTest("PySide6 not installed in this environment")
        for mod in (
            "netscan.ui.main_window",
            "netscan.ui.topology_dialog",
            "netscan.ui.health_dashboard",
            "netscan.ui.host_detail",
        ):
            self.assertIsNotNone(importlib.import_module(mod))


if __name__ == "__main__":
    unittest.main()
