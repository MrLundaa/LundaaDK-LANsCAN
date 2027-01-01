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

    def test_hardware_implant_and_kali_vs_kalico_false_positive(self) -> None:
        # Hak5 WiFi Pineapple -> HIGH finding
        pineapple = HostRecord(
            ip="10.10.0.211",
            best_name="Pineapple-Mark7",
            services=[ServiceInfo(port=1471, http={"title": "WiFi Pineapple Enterprise"})],
        )
        evaluate_host_security(pineapple)
        self.assertEqual(pineapple.risk_level, "high")
        self.assertTrue(any("pentest tool" in f["title"].lower() for f in pineapple.security_findings))
        self._assert_all_findings_explained(pineapple)

        # Kali Linux host -> HIGH finding
        kali_host = HostRecord(ip="10.10.0.212", best_name="kali.lan")
        evaluate_host_security(kali_host)
        self.assertEqual(kali_host.risk_level, "high")
        self.assertTrue(any("pentest tool" in f["title"].lower() for f in kali_host.security_findings))

        # Kalico 3D printer firmware must NOT trigger Kali Linux false positive
        kalico_printer = HostRecord(
            ip="10.10.0.90",
            best_name="flashforge-ad5m",
            services=[ServiceInfo(port=80, http={"title": "Mainsail (Kalico)"})],
        )
        evaluate_host_security(kalico_printer)
        self.assertFalse(any("pentest tool" in f["title"].lower() for f in kalico_printer.security_findings))

    def test_backdoor_c2_mitm_and_tr069_findings(self) -> None:
        # Cobalt Strike Team Server port + C2 cert -> CRITICAL
        c2_host = HostRecord(
            ip="10.10.0.213",
            services=[
                ServiceInfo(port=50050),
                ServiceInfo(
                    port=443,
                    tls={
                        "cn": "Major Cobalt Strike",
                        "issuer": "Major Cobalt Strike",
                        "days_left": 100,
                        "self_signed": True,
                        "tls_version": "TLSv1.3",
                    },
                ),
            ],
        )
        evaluate_host_security(c2_host)
        self.assertEqual(c2_host.risk_level, "critical")
        self.assertTrue(any("50050" in f["title"] and f["severity"] == "medium" for f in c2_host.security_findings))
        self.assertTrue(any("Cobalt Strike" in f["detail"] for f in c2_host.security_findings))
        self.assertTrue(any("offensive/C2 TLS" in f["title"] for f in c2_host.security_findings))
        self._assert_all_findings_explained(c2_host)

        # MITM proxy cert + Mirai alt-telnet + TR-069 + generic :4444 -> HIGH
        mitm_host = HostRecord(
            ip="10.10.0.214",
            services=[
                ServiceInfo(port=2323),
                ServiceInfo(port=4444),
                ServiceInfo(port=7547),
                ServiceInfo(
                    port=8080,
                    tls={
                        "cn": "mitmproxy",
                        "issuer": "mitmproxy",
                        "days_left": 180,
                        "self_signed": True,
                        "tls_version": "TLSv1.3",
                    },
                ),
            ],
        )
        evaluate_host_security(mitm_host)
        self.assertEqual(mitm_host.risk_level, "high")
        titles = " | ".join(f["title"] for f in mitm_host.security_findings)
        self.assertIn("MITM proxy", titles)
        self.assertIn("2323", titles)
        self.assertIn("4444", titles)
        self.assertIn("TR-069", titles)
        self._assert_all_findings_explained(mitm_host)

        # Selenium on :4444 should NOT be flagged as suspicious backdoor listener
        selenium_host = HostRecord(
            ip="10.10.0.215",
            services=[ServiceInfo(port=4444, http={"title": "Selenium Grid"})],
        )
        evaluate_host_security(selenium_host)
        self.assertFalse(any("4444" in f["title"] for f in selenium_host.security_findings))

    def test_rogue_dns_and_stealth_guest_detection(self) -> None:
        # Unconfigured DNS server -> MEDIUM
        rogue_dns = HostRecord(
            ip="10.10.0.220",
            services=[ServiceInfo(port=53)],
        )
        evaluate_host_security(rogue_dns, gateway_ip="10.10.0.1", known_dns_servers={"10.10.0.5", "10.10.0.6"})
        self.assertEqual(rogue_dns.risk_level, "medium")
        self.assertTrue(any("Unconfigured DNS" in f["title"] for f in rogue_dns.security_findings))
        self._assert_all_findings_explained(rogue_dns)

        # Authorized DNS server -> NO rogue DNS finding
        auth_dns = HostRecord(
            ip="10.10.0.5",
            services=[ServiceInfo(port=53)],
        )
        evaluate_host_security(auth_dns, gateway_ip="10.10.0.1", known_dns_servers={"10.10.0.5", "10.10.0.6"})
        self.assertFalse(any("Unconfigured DNS" in f["title"] for f in auth_dns.security_findings))

        # Stealth / unidentified guest with randomized MAC -> LOW
        stealth = HostRecord(
            ip="10.10.0.221",
            mac="02:aa:bb:cc:dd:ee",
            vendor="Randomized / Private MAC",
            category="unknown",
        )
        evaluate_host_security(stealth)
        self.assertEqual(stealth.risk_level, "low")
        self.assertTrue(any("Stealth" in f["title"] for f in stealth.security_findings))
        self._assert_all_findings_explained(stealth)

    def test_secondary_wan_router_and_stealth_drop_all_host(self) -> None:
        # Secondary WAN-side router (e.g., EdgeRouter 6P on 10.10.0.9) -> router_gw + MEDIUM Shadow Network / NAT
        er6 = HostRecord(
            ip="10.10.0.9",
            mac="74:ac:b9:ed:9d:e5",
            vendor="Ubiquiti Networks Inc.",
            alive_probe=False,
            port_states={"open": 0, "closed": 0, "filtered": 197},
        )
        enrich_host_classification(er6, gateway_ip="10.10.0.1")
        evaluate_host_security(er6, gateway_ip="10.10.0.1")
        self.assertEqual(er6.category, "router_gw")
        self.assertEqual(er6.best_name, "Ubiquiti Router / Firewall (WAN)")
        self.assertIn("Downstream NAT Router", er6.summary)
        self.assertEqual(er6.risk_level, "medium")
        self.assertTrue(any("WAN-facing firewall" in f["title"] for f in er6.security_findings))
        self._assert_all_findings_explained(er6)

        # Primary gateway itself must NOT trigger secondary-router warning
        primary_gw = HostRecord(
            ip="10.10.0.1",
            mac="aa:bb:cc:dd:ee:01",
            vendor="Ubiquiti Networks Inc.",
            alive_probe=True,
        )
        enrich_host_classification(primary_gw, gateway_ip="10.10.0.1")
        evaluate_host_security(primary_gw, gateway_ip="10.10.0.1")
        self.assertEqual(primary_gw.category, "router_gw")
        self.assertFalse(any("Secondary" in f["title"] for f in primary_gw.security_findings))

        # Generic non-router stealth drop-all host -> LOW Stealth / Filtered Host
        stealth_box = HostRecord(
            ip="10.10.0.88",
            mac="00:11:22:33:44:55",
            vendor="Unknown Corp",
            alive_probe=False,
            port_states={"open": 0, "closed": 0, "filtered": 190},
        )
        enrich_host_classification(stealth_box, gateway_ip="10.10.0.1")
        evaluate_host_security(stealth_box, gateway_ip="10.10.0.1")
        self.assertEqual(stealth_box.risk_level, "low")
        self.assertTrue(any("Stealth drop-all" in f["title"] for f in stealth_box.security_findings))
        self._assert_all_findings_explained(stealth_box)


if __name__ == "__main__":
    unittest.main()
