"""Shared Debian/Ubuntu SSH banner EOL & regreSSHion (CVE-2024-6387) regression tests."""

from __future__ import annotations

import datetime
import unittest

from netscan.cve_engine import assess_openssh_regresshion, evaluate_offline_cves
from netscan.eol_engine import evaluate_eol_and_packages, evaluate_host_lifecycle
from netscan.models import HostRecord, ServiceInfo
from netscan.security import evaluate_host_security


class TestDebianAndSshDetection(unittest.TestCase):
    REF_TODAY = datetime.date(2027, 1, 1)

    def test_shared_banner_matrix_across_cve_eol_and_security(self) -> None:
        # Shared cross-platform matrix (Android + Desktop):
        # (banner, expected_eol_substring_or_None, expected_regresshion_severity_or_None)
        matrix = [
            ("SSH-2.0-OpenSSH_10.0p2 Debian-7", None, None),
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", None, None),
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2", None, "medium"),
            ("SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2", "Debian 10", None),
            ("SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3", "Debian 11", None),
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", None, None),
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", None, "medium"),
            ("SSH-2.0-OpenSSH_9.6p1", None, "high"),
            # Real-world banners without the "Debian"/"Ubuntu" word (seen on a Debian 12 LAN host).
            ("SSH-2.0-OpenSSH_9.2p1 -2+deb12u10", None, None),
            ("SSH-2.0-OpenSSH_9.2p1 -2+deb12u2", None, "medium"),
            ("SSH-2.0-OpenSSH_8.9p1 -3ubuntu0.10", None, None),
            ("SSH-2.0-OpenSSH_8.9p1 -3ubuntu0.6", None, "medium"),
            ("SSH-2.0-OpenSSH_9.6p1 vendor-build-1", None, "high"),
        ]

        for banner, exp_eol, exp_reg_sev in matrix:
            with self.subTest(banner=banner):
                host = HostRecord(
                    ip="192.168.1.50",
                    best_name="ssh-host",
                    services=[ServiceInfo(port=22, banner=banner)],
                )

                # 1) Direct CVE engine check
                cves = evaluate_offline_cves(host)
                reg_hits = [f for f in cves if "CVE-2024-6387" in f["title"]]
                if exp_reg_sev is None:
                    self.assertEqual(reg_hits, [], f"Unexpected regreSSHion hit for {banner}: {reg_hits}")
                else:
                    self.assertEqual(len(reg_hits), 1, f"Expected 1 regreSSHion hit for {banner}: {cves}")
                    self.assertEqual(reg_hits[0]["severity"], exp_reg_sev)
                    if exp_reg_sev == "medium":
                        self.assertIn("verify patch level", reg_hits[0]["title"].lower())

                ssh_eol_hits = [f for f in cves if "end-of-life linux distribution" in f["title"].lower()]
                if exp_eol is None:
                    self.assertEqual(ssh_eol_hits, [], f"False-positive SSH EOL for {banner}: {ssh_eol_hits}")
                else:
                    self.assertEqual(len(ssh_eol_hits), 1, f"Missing SSH EOL for {banner}: {cves}")

                # 2) Direct EOL engine check
                lifecycle = evaluate_host_lifecycle(host, today=self.REF_TODAY)
                eol_products = [h["product"] for h in lifecycle["eol_hits"]]
                if exp_eol is None:
                    self.assertEqual(eol_products, [], f"False-positive lifecycle EOL for {banner}: {eol_products}")
                else:
                    self.assertTrue(
                        any(exp_eol in p for p in eol_products),
                        f"Expected {exp_eol!r} in {eol_products} for {banner}",
                    )
                    self.assertTrue(
                        any(h["status"] == "eol_expired" for h in lifecycle["eol_hits"] if exp_eol in h["product"]),
                        f"Expected eol_expired for {exp_eol} on {self.REF_TODAY}",
                    )

                # 3) Full host security pipeline (deduplicated)
                evaluate_host_security(host, gateway_ip="192.168.1.1")
                sec_reg = [f for f in host.security_findings if "CVE-2024-6387" in f["title"]]
                if exp_reg_sev is None:
                    self.assertEqual(sec_reg, [])
                else:
                    self.assertEqual(len(sec_reg), 1)
                    self.assertEqual(sec_reg[0]["severity"], exp_reg_sev)

                sec_eol = [f for f in host.security_findings if "end-of-life" in f["title"].lower()]
                if exp_eol is None:
                    self.assertEqual(sec_eol, [], f"Unexpected EOL finding for {banner}: {sec_eol}")
                else:
                    self.assertEqual(len(sec_eol), 1, f"Expected single deduplicated EOL finding: {sec_eol}")
                    self.assertIn(exp_eol, sec_eol[0]["title"])

    def test_additional_ubuntu_and_debian_backport_boundaries(self) -> None:
        # Fixed builds -> None
        for fixed in (
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10",
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.14",
            "SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3.6",
            "SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3.9",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.3",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8",
            "SSH-2.0-OpenSSH_8.4p1",
            "SSH-2.0-OpenSSH_9.8p1",
        ):
            self.assertIsNone(assess_openssh_regresshion(fixed), f"Expected fixed/unaffected for {fixed}")

        # Unpatched/unverified distro builds in range -> medium
        for unverified in (
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2",
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.9",
            "SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3.5",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.2",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
            "SSH-2.0-OpenSSH_8.5p1 Debian-1",
        ):
            res = assess_openssh_regresshion(unverified)
            self.assertIsNotNone(res, f"Expected medium finding for {unverified}")
            assert res is not None
            self.assertEqual(res[0], "medium", f"Expected medium for {unverified}, got {res}")

        # Non-distro banners in range -> high
        for raw_in_range in ("SSH-2.0-OpenSSH_8.5p1", "SSH-2.0-OpenSSH_9.7p1", "SSH-2.0-OpenSSH_9.6p1"):
            res = assess_openssh_regresshion(raw_in_range)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(res[0], "high", f"Expected high for {raw_in_range}, got {res}")

    def test_debian_package_revisions_never_trigger_eol_but_explicit_text_does(self) -> None:
        # Package revisions after hyphen must NEVER trigger Debian EOL
        for rev_banner in (
            "SSH-2.0-OpenSSH_10.0p2 Debian-5",
            "SSH-2.0-OpenSSH_10.0p2 Debian-7",
            "SSH-2.0-OpenSSH_10.0p2 Debian-9",
            "SSH-2.0-OpenSSH_10.0p2 Debian-10",
            "SSH-2.0-OpenSSH_10.0p2 Debian-11",
            "Debian 12 Bookworm",
            "Debian 13 Trixie",
            "Debian/12",
        ):
            res = evaluate_eol_and_packages(rev_banner, today=self.REF_TODAY)
            self.assertEqual(res["eol_hits"], [], f"False-positive Debian EOL on {rev_banner!r}: {res['eol_hits']}")

        # Explicit space/slash text and +debNu suffixes DO trigger EOL
        for text, expected in (
            ("Debian 9", "Debian 9"),
            ("Debian/9", "Debian 9"),
            ("Debian stretch", "Debian 9"),
            ("Debian GNU/Linux 10 (buster)", "Debian 10"),
            ("Debian/10", "Debian 10"),
            ("Debian 11", "Debian 11"),
            ("Debian/11", "Debian 11"),
            ("Debian bullseye", "Debian 11"),
            ("OpenSSH_7.4p1 Debian-10+deb9u7", "Debian 9"),
            ("OpenSSH_6.7p1 Debian-5+deb8u8", "Debian 8"),
        ):
            res = evaluate_eol_and_packages(text, today=self.REF_TODAY)
            self.assertTrue(
                any(expected in h["product"] for h in res["eol_hits"]),
                f"Expected {expected!r} EOL for {text!r}, got {res['eol_hits']}",
            )

        # Debian 11 EOL date boundary (2026-08-31)
        before_eol = evaluate_eol_and_packages("Debian 11", today=datetime.date(2026, 8, 1))
        self.assertEqual(before_eol["eol_hits"][0]["status"], "eol_soon")
        after_eol = evaluate_eol_and_packages("Debian 11", today=datetime.date(2026, 9, 1))
        self.assertEqual(after_eol["eol_hits"][0]["status"], "eol_expired")

    def test_deep_package_inventory_respects_backport_fixes(self) -> None:
        fixed = evaluate_eol_and_packages(
            "Debian 12",
            packages=["openssh-server=1:9.2p1-2+deb12u3", "openssh-server=1:8.9p1-3ubuntu0.10"],
            today=self.REF_TODAY,
        )
        self.assertEqual(fixed["package_cves"], [])

        unverified = evaluate_eol_and_packages(
            "Debian 12",
            packages=["openssh-server=1:9.2p1-2+deb12u2"],
            today=self.REF_TODAY,
        )
        self.assertEqual(len(unverified["package_cves"]), 1)
        self.assertEqual(unverified["package_cves"][0]["severity"], "medium")

        non_distro = evaluate_eol_and_packages(
            "Linux",
            packages=["openssh-server=1:9.6p1-3"],
            today=self.REF_TODAY,
        )
        self.assertEqual(len(non_distro["package_cves"]), 1)
        self.assertEqual(non_distro["package_cves"][0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
