"""Unit tests for context-aware security risk scoring, plain-English explanations, and network health."""

from __future__ import annotations

import unittest

from netscan.classifier import enrich_host_classification
from netscan.models import HostRecord, ServiceInfo
from netscan.security import analyze_network_health, classify_firewall_posture, evaluate_host_security


class TestSecurityEvaluation(unittest.TestCase):
    def _assert_all_findings_explained(self, host: HostRecord) -> None:
        self.assertTrue(host.security_findings, "Expected at least one security finding")
        for f in host.security_findings:
            self.assertTrue(f.get("explanation"), f"Missing explanation on {f}")
            self.assertTrue(f.get("impact"), f"Missing impact on {f}")
            self.assertTrue(f.get("recommendation"), f"Missing recommendation on {f}")

    def test_denon_avr_port_23_and_expired_self_signed_cert_are_low(self) -> None:
        host = HostRecord(
            ip="10.10.0.52",
            vendor="D&M Holdings Inc.",
            smart_device={"type": "Denon AVR", "name": "Denon AVR-X3800H"},
            services=[
                ServiceInfo(port=23),
                ServiceInfo(
                    port=10443,
                    tls={
                        "cn": "Denon AVR",
                        "issuer": "Denon AVR",
                        "days_left": -120,
                        "not_after": "2025-01-01",
                        "self_signed": True,
                        "tls_version": "TLSv1.2",
                    },
                ),
            ],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        evaluate_host_security(host)

        self.assertEqual(host.category, "audio_av")
        self.assertEqual(host.risk_level, "low")
        self.assertEqual(len(host.security_findings), 2)
        self.assertTrue(all(f["severity"] == "low" for f in host.security_findings))
        self._assert_all_findings_explained(host)

    def test_generic_telnet_is_high_risk(self) -> None:
        host = HostRecord(
            ip="10.10.0.15",
            vendor="Super Micro Computer, Inc.",
            services=[ServiceInfo(port=23)],
        )
        enrich_host_classification(host, gateway_ip="10.10.0.1")
        evaluate_host_security(host)

        self.assertEqual(host.risk_level, "high")
        self.assertEqual(host.security_findings[0]["port"], 23)
        self._assert_all_findings_explained(host)

    def test_tls_severity_by_device_context(self) -> None:
        # Expired self-signed cert on server -> medium
        srv_self = HostRecord(
            ip="10.10.0.11",
            category="server",
            services=[
                ServiceInfo(
                    port=443,
                    tls={"cn": "pve.lan", "days_left": -10, "self_signed": True, "tls_version": "TLSv1.3"},
                )
            ],
        )
        evaluate_host_security(srv_self)
        self.assertEqual(srv_self.risk_level, "medium")
        self._assert_all_findings_explained(srv_self)

        # Expired CA-signed cert on server -> high
        srv_ca = HostRecord(
            ip="10.10.0.12",
            category="server",
            services=[
                ServiceInfo(
                    port=443,
                    tls={"cn": "app.example.com", "days_left": -3, "self_signed": False, "tls_version": "TLSv1.3"},
                )
            ],
        )
        evaluate_host_security(srv_ca)
        self.assertEqual(srv_ca.risk_level, "high")

        # Deprecated TLSv1.0 on IoT printer -> medium; on server -> high
        iot_tls = HostRecord(
            ip="10.10.0.80",
            category="printer",
            services=[ServiceInfo(port=443, tls={"cn": "printer", "days_left": 200, "self_signed": True, "tls_version": "TLSv1.0"})],
        )
        evaluate_host_security(iot_tls)
        self.assertEqual(iot_tls.risk_level, "medium")

        srv_tls = HostRecord(
            ip="10.10.0.13",
            category="server",
            services=[ServiceInfo(port=443, tls={"cn": "srv", "days_left": 200, "self_signed": False, "tls_version": "TLSv1.0"})],
        )
        evaluate_host_security(srv_tls)
        self.assertEqual(srv_tls.risk_level, "high")

    def test_rogue_dhcp_and_unauth_etcd_are_critical(self) -> None:
        host = HostRecord(
            ip="10.10.0.200",
            dhcp_server_info={"total_dhcp_servers": 2, "offered_ip": "10.10.0.99", "router": "10.10.0.200"},
            db_info=[{"engine": "etcd", "version": "3.5", "port": 2379, "unauth": True}],
        )
        evaluate_host_security(host)
        self.assertEqual(host.risk_level, "critical")
        self.assertGreaterEqual(host.risk_score, 80)
        self._assert_all_findings_explained(host)

    def test_firewall_posture_and_network_health_aggregation(self) -> None:
        h1 = HostRecord(
            ip="10.10.0.1",
            mac="aa:bb:cc:dd:ee:01",
            best_name="gateway",
            port_states={"open": 2, "closed": 0, "filtered": 100},
            services=[ServiceInfo(port=443, tls={"cn": "gw.lan", "days_left": 12, "self_signed": False, "tls_version": "TLSv1.3"})],
        )
        h2 = HostRecord(
            ip="10.10.0.2",
            mac="aa:bb:cc:dd:ee:01",
            best_name="dup-node",
            ptr={"10.10.0.5": ["a.lan"], "10.10.0.6": ["b.lan"]},
            dns_mismatch=True,
        )
        self.assertIn("Active Firewall", classify_firewall_posture(h1))
        evaluate_host_security(h1)
        evaluate_host_security(h2)

        health = analyze_network_health([h1, h2], dns_domain="lan")
        self.assertEqual(health["total_online"], 2)
        self.assertEqual(len(health["certs"]), 1)
        self.assertEqual(len(health["dup_macs"]), 1)
        self.assertEqual(len(health["mismatches"]), 1)
        self.assertIn("gateway.lan", health["dns_fix_hosts"])
        self.assertIn("host-record=gateway.lan,10.10.0.1", health["dns_fix_dnsmasq"])
        self.assertIn("domain: gateway.lan", health["dns_fix_adguard"])


if __name__ == "__main__":
    unittest.main()
