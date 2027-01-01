"""Focused regression tests for desktop hardening parity & mode-aware baselines."""

from __future__ import annotations

import datetime
import os
import stat
import unittest

from tests import isolated_storage

from netscan.engine import NetworkScanner
from netscan.eol_engine import evaluate_eol_and_packages, evaluate_host_lifecycle
from netscan.exporters import build_executive_html
from netscan.models import HostRecord, ScanConfig, ServiceInfo
from netscan.security import evaluate_host_security
from netscan.snmp_portmap import _encode_int, _encode_oid, _encode_seq, _encode_str
from netscan.snmp_telemetry import (
    _parse_snmpv3_response,
    compute_usm_auth_digest,
    explore_snmp_oid,
    query_switch_front_panel,
    verify_usm_auth_digest,
)
from netscan.spy_check import analyze_hidden_cameras
from netscan.storage import StorageManager
from netscan.watchdog import (
    build_watchdog_snapshot,
    evaluate_watchdog_alerts,
    send_webhook_alert,
    validate_remote_http_url,
)
from netscan.web_server import push_sync_snapshot


def _build_signed_v3_response(
    oid: str,
    value: int,
    *,
    msg_id: int,
    engine_id: bytes,
    boots: int,
    etime: int,
    username: str,
    auth_pass: str,
    auth_proto: str = "SHA256",
    flags: bytes = b"\x01",
) -> bytes:
    """Build an authenticated SNMPv3 GetResponse packet for unit testing strict verification."""
    mac_len = 24 if auth_proto.upper() == "SHA256" else 12
    header = _encode_seq(
        0x30,
        _encode_int(msg_id) + _encode_int(65507) + _encode_seq(0x04, flags) + _encode_int(3),
    )
    varbind = _encode_seq(0x30, _encode_oid(oid) + _encode_int(value))
    pdu = _encode_seq(0xA2, _encode_int(msg_id) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, varbind))
    scoped = _encode_seq(0x30, _encode_seq(0x04, engine_id) + _encode_str("") + pdu)

    def _pack(digest: bytes) -> bytes:
        usm = _encode_seq(
            0x30,
            _encode_seq(0x04, engine_id)
            + _encode_int(boots)
            + _encode_int(etime)
            + _encode_str(username)
            + _encode_seq(0x04, digest)
            + _encode_str(""),
        )
        return _encode_seq(0x30, _encode_int(3) + header + _encode_seq(0x04, usm) + scoped)

    placeholder = b"\x00" * mac_len if auth_pass else b""
    raw = _pack(placeholder)
    if not auth_pass:
        return raw
    idx = raw.index(placeholder)
    digest = compute_usm_auth_digest(raw, idx, mac_len, engine_id, auth_pass, auth_proto=auth_proto)
    return _pack(digest)


class DesktopHardeningRegressionTests(unittest.TestCase):

    def test_storage_exact_network_isolation_and_settings_permissions(self) -> None:
        with isolated_storage() as tmpdir:
            st = StorageManager()
            st.save_settings()
            settings_path = os.path.join(tmpdir, "settings.json")
            if os.name == "posix":
                mode = stat.S_IMODE(os.stat(settings_path).st_mode)
                self.assertEqual(mode, 0o600)

            h_home = HostRecord(ip="192.168.1.10", mac="aa:bb:cc:00:00:01", best_name="home-nas")
            h_office = HostRecord(ip="192.168.1.10", mac="aa:bb:cc:00:00:02", best_name="office-srv")
            st.save_network_baseline("192.168.1.1-192.168.1.254", "192.168.1.1", [h_home], scan_mode="full")

            # Same subnet with a DIFFERENT gateway must NOT return the first network's baseline
            self.assertIsNone(st.get_network_baseline("192.168.1.1-192.168.1.254", "192.168.1.254"))
            found = st.get_network_baseline("192.168.1.1-192.168.1.254", "192.168.1.1")
            self.assertIsNotNone(found)
            assert found is not None
            self.assertEqual(found[0]["scan_mode"], "full")

            # Scoped IP history must not report false conflict across distinct gateways
            st.record_ip_history([h_home], target_range="192.168.1.0/24", gateway_ip="192.168.1.1")
            conflicts = st.record_ip_history([h_office], target_range="192.168.1.0/24", gateway_ip="192.168.1.254")
            self.assertEqual(conflicts, [])
            self.assertEqual(len(st.get_ip_history("192.168.1.10", target_range="192.168.1.0/24", gateway_ip="192.168.1.1")), 1)
            self.assertEqual(len(st.get_ip_history("192.168.1.10", target_range="192.168.1.0/24", gateway_ip="192.168.1.254")), 1)

    def test_mode_aware_compute_diff_prevents_misleading_changes_and_accepts_include_offline(self) -> None:
        with isolated_storage():
            st = StorageManager()
            base_web = HostRecord(
                ip="10.10.0.10",
                mac="aa:bb:cc:11:22:33",
                best_name="nas",
                services=[ServiceInfo(port=22), ServiceInfo(port=445), ServiceInfo(port=8006)],
                risk_level="high",
            )
            base_stealth = HostRecord(
                ip="10.10.0.20",
                mac="aa:bb:cc:11:22:44",
                best_name="phone",
                services=[ServiceInfo(port=62078)],
                risk_level="clean",
            )

            # 1) FULL baseline -> QUICK scan: no false -ports changes (and include_offline=True works for web_server.py!)
            quick_curr = [
                HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="nas", services=[], risk_level="clean"),
                HostRecord(ip="10.10.0.20", mac="aa:bb:cc:11:22:44", best_name="phone", services=[], risk_level="clean"),
            ]
            diff_q = st.compute_diff(quick_curr, [base_web, base_stealth], include_offline=True, current_mode="quick", baseline_mode="full")
            self.assertTrue(all(h.diff_status == "online" for h in diff_q))

            # 2) FULL baseline -> OT-Safe scan: non-OT ports (:445,:8006), skipped-naming fallback name, AND unseen stealth host NOT flagged
            ot_curr = [
                HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="Proxmox VM / LXC", services=[ServiceInfo(port=22)], risk_level="clean"),
            ]
            diff_ot = st.compute_diff(ot_curr, [base_web, base_stealth], include_offline=True, current_mode="ot_safe", baseline_mode="full")
            self.assertEqual(len(diff_ot), 1)
            self.assertEqual(diff_ot[0].diff_status, "online")

            # 3) QUICK baseline -> FULL scan: opening ports & finding risk must NOT trigger false +ports / Risk escalated
            quick_base = [HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="nas", services=[], risk_level="clean")]
            full_curr = [
                HostRecord(
                    ip="10.10.0.10",
                    mac="aa:bb:cc:11:22:33",
                    best_name="nas",
                    services=[ServiceInfo(port=22), ServiceInfo(port=445)],
                    risk_level="high",
                )
            ]
            diff_qf = st.compute_diff(full_curr, quick_base, include_offline=True, current_mode="full", baseline_mode="quick")
            self.assertEqual(diff_qf[0].diff_status, "online")

            # 4) DEEP baseline (has ephemeral port 53317) -> FULL scan (only scans curated ports): no false -ports 53317
            deep_base = [
                HostRecord(
                    ip="10.10.0.10",
                    mac="aa:bb:cc:11:22:33",
                    best_name="nas",
                    services=[ServiceInfo(port=22), ServiceInfo(port=53317)],
                    risk_level="clean",
                )
            ]
            full_same = [HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="nas", services=[ServiceInfo(port=22)], risk_level="clean")]
            diff_df = st.compute_diff(full_same, deep_base, include_offline=True, current_mode="full", baseline_mode="deep")
            self.assertEqual(diff_df[0].diff_status, "online")

            # 5) Real change within comparable scope (e.g. OT port 502 newly opens in OT-Safe) IS still caught
            ot_changed = [
                HostRecord(
                    ip="10.10.0.10",
                    mac="aa:bb:cc:11:22:33",
                    best_name="nas",
                    services=[ServiceInfo(port=22), ServiceInfo(port=502)],
                    risk_level="clean",
                )
            ]
            diff_real = st.compute_diff(ot_changed, [base_web], include_offline=True, current_mode="ot_safe", baseline_mode="full")
            self.assertEqual(diff_real[0].diff_status, "changed")
            self.assertIn("+ports 502", diff_real[0].diff_details)

            # 6) Intermediate live update (`include_offline=False, compare_ports=False`) skips port & offline noise
            mid = st.compute_diff(
                [HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="nas", services=[])],
                [base_web, base_stealth],
                include_offline=False,
                compare_ports=False,
            )
            self.assertEqual(len(mid), 1)
            self.assertEqual(mid[0].diff_status, "online")

            # 7) Legacy pre-v2.0.11 baseline (empty scan_mode="") -> OT-Safe scan still suppresses false diffs
            diff_legacy_ot = st.compute_diff(ot_curr, [base_web, base_stealth], include_offline=True, current_mode="ot_safe", baseline_mode="")
            self.assertEqual(len(diff_legacy_ot), 1)
            self.assertEqual(diff_legacy_ot[0].diff_status, "online")

    def test_lan_discovery_scope_handles_slash25_and_local_slash24_on_slash16(self) -> None:
        from netscan.network_env import parse_target_ips

        # Full /25 local subnet must allow LAN multicast discovery in 'full' mode
        cfg_25 = ScanConfig(target_range="10.10.0.0/25", local_ip="10.10.0.10", prefixlen=25, mode="full")
        self.assertTrue(NetworkScanner._should_allow_lan_discovery(cfg_25, set(parse_target_ips("10.10.0.0/25"))))

        # Local /24 on a /16 interface must also allow LAN discovery in 'full' mode
        cfg_16_24 = ScanConfig(target_range="10.10.0.0/24", local_ip="10.10.0.10", prefixlen=16, mode="full")
        self.assertTrue(NetworkScanner._should_allow_lan_discovery(cfg_16_24, set(parse_target_ips("10.10.0.0/24"))))

        # Single host and OT-Safe must NOT allow LAN-wide multicast discovery
        cfg_single = ScanConfig(target_range="10.10.0.5", local_ip="10.10.0.10", prefixlen=24, mode="full")
        self.assertFalse(NetworkScanner._should_allow_lan_discovery(cfg_single, {"10.10.0.5"}))
        cfg_ot = ScanConfig(target_range="10.10.0.0/24", local_ip="10.10.0.10", prefixlen=24, mode="ot_safe")
        self.assertFalse(NetworkScanner._should_allow_lan_discovery(cfg_ot, set(parse_target_ips("10.10.0.0/24"))))

    def test_ot_safe_target_cap_and_chunked_port_scan_cancel(self) -> None:
        scanner = NetworkScanner()
        cfg = ScanConfig(target_range="10.10.0.0/20", mode="ot_safe")
        with self.assertRaises(ValueError):
            scanner.run_scan(cfg)

        scanner.cancel()
        res, states = scanner._python_port_scan(["127.0.0.1"], list(range(1, 2000)), max_workers=8)
        self.assertEqual(res["127.0.0.1"], [])
        self.assertEqual(states["127.0.0.1"]["open"], 0)

    def test_snmpv3_strict_response_authentication_and_no_v2c_fallback(self) -> None:
        eid = b"\x80\x00\x1f\x88\x01\x02\x03\x04"
        pkt = _build_signed_v3_response(
            "1.3.6.1.2.1.1.3.0",
            42,
            msg_id=21,
            engine_id=eid,
            boots=3,
            etime=500,
            username="netops",
            auth_pass="TopSecretAuth123",
            auth_proto="SHA256",
        )
        parsed = _parse_snmpv3_response(
            pkt,
            auth_proto="SHA256",
            auth_password="TopSecretAuth123",
            expected_msg_id=21,
            expected_user="netops",
            expected_engine_id=eid,
            expected_boots=3,
            expected_time=510,
            strict=True,
        )
        self.assertEqual(parsed, [("1.3.6.1.2.1.1.3.0", 42)])

        # Tampering with a single byte must fail strict authentication
        tampered = bytearray(pkt)
        tampered[-1] ^= 0x01
        with self.assertRaises(PermissionError):
            _parse_snmpv3_response(
                bytes(tampered),
                auth_proto="SHA256",
                auth_password="TopSecretAuth123",
                expected_msg_id=21,
                expected_user="netops",
                expected_engine_id=eid,
                expected_boots=3,
                expected_time=510,
                strict=True,
            )

        # Missing auth flag downgrade must raise PermissionError
        unauth_pkt = _build_signed_v3_response(
            "1.3.6.1.2.1.1.3.0",
            42,
            msg_id=21,
            engine_id=eid,
            boots=3,
            etime=500,
            username="netops",
            auth_pass="",
            flags=b"\x00",
        )
        with self.assertRaises(PermissionError):
            _parse_snmpv3_response(
                unauth_pkt,
                auth_proto="SHA256",
                auth_password="TopSecretAuth123",
                expected_msg_id=21,
                expected_user="netops",
                expected_engine_id=eid,
                expected_boots=3,
                expected_time=500,
                strict=True,
            )

        # SNMPv3 with blank username must refuse v2c fallback; v2c with blank community must fail
        with self.assertRaises(ValueError):
            explore_snmp_oid("127.0.0.1", "1.3.6.1.2.1.1", snmp_version="3", v3_user="")
        with self.assertRaises(ValueError):
            explore_snmp_oid("127.0.0.1", "1.3.6.1.2.1.1", snmp_version="2c", community="")
        fp_err = query_switch_front_panel("127.0.0.1", snmp_version="3", v3_user="")
        self.assertTrue(fp_err["error"])

        # Direct digest helper roundtrip
        msg = b"\x30\x12\x04\x0c" + (b"\x00" * 12) + b"\x05\x06\x07\x08"
        dig = compute_usm_auth_digest(msg, 4, 12, eid, "MySwitchSecret", "SHA1")
        signed = msg[:4] + dig + msg[16:]
        self.assertTrue(verify_usm_auth_digest(signed, 4, dig, eid, "MySwitchSecret", "SHA1"))
        self.assertFalse(verify_usm_auth_digest(signed[:-1] + bytes([signed[-1] ^ 1]), 4, dig, eid, "MySwitchSecret", "SHA1"))

    def test_transport_policy_and_watchdog_deduplication(self) -> None:
        self.assertIsNone(validate_remote_http_url("http://10.10.0.10:8765"))
        self.assertIsNone(validate_remote_http_url("http://100.64.1.5:8765"))
        self.assertIsNone(validate_remote_http_url("https://hub.example.com/webhook"))
        self.assertIsNotNone(validate_remote_http_url("http://hub.example.com/webhook"))
        self.assertIsNotNone(validate_remote_http_url("http://user:pass@10.10.0.10:8765"))

        ok_wh, _ = send_webhook_alert("http://hooks.example.com/notify", "T", ["line"])
        self.assertFalse(ok_wh)
        ok_sync, _ = push_sync_snapshot("http://hub.example.com:8765", "site", "10.0.0.0/24", "10.0.0.1", [])
        self.assertFalse(ok_sync)

        h = HostRecord(
            ip="10.10.0.50",
            mac="aa:bb:cc:dd:ee:01",
            security_findings=[{"severity": "high", "category": "Exposure", "title": "Unauth Redis", "detail": "6379"}],
        )
        first = evaluate_watchdog_alerts([h], previous_hosts=None, report_new_hosts=False)
        self.assertEqual(len(first), 1)
        snap = build_watchdog_snapshot([h])
        second = evaluate_watchdog_alerts([h], previous_hosts=[h], previous_snapshot=snap)
        self.assertEqual(second, [])

        with isolated_storage():
            st = StorageManager()
            st.save_watchdog_snapshot("10.10.0.0/24", "10.10.0.1", snap)
            loaded = st.get_watchdog_snapshot("10.10.0.0/24", "10.10.0.1")
            self.assertEqual(loaded["findings"], snap["findings"])

    def test_eol_ltsc_split_win8_spycheck_and_unverified_ports(self) -> None:
        ref = datetime.date(2026, 12, 31)
        ltsc = evaluate_host_lifecycle(HostRecord(ip="10.10.0.21", os_guess="Windows 10 Enterprise LTSC 2021 (Build 19044)"), today=ref)
        self.assertEqual(ltsc["grade"], "A")
        self.assertEqual(ltsc["findings"], [])

        win8 = evaluate_eol_and_packages("Windows 8 Pro", today=ref)
        self.assertEqual(win8["eol_hits"][0]["product"], "Windows 8")
        self.assertEqual(win8["eol_hits"][0]["eol_date"], "2016-01-12")
        self.assertEqual(win8["grade"], "B")

        two_eol = evaluate_eol_and_packages("Windows 7 Ubuntu 18.04", today=ref)
        self.assertEqual(two_eol["grade"], "C")

        # Unverified RTSP port alone -> REVIEW RECOMMENDED (medium), not CAMERA DETECTED (high)
        rep = analyze_hidden_cameras([HostRecord(ip="10.10.0.45", services=[ServiceInfo(port=8554)])])
        self.assertEqual(rep["verdict"], "REVIEW RECOMMENDED")
        self.assertEqual(rep["high"], [])
        self.assertEqual(len(rep["medium"]), 1)

        # Unverified :4444 / :50050 alone -> medium
        p_host = HostRecord(ip="10.10.0.99", services=[ServiceInfo(port=4444), ServiceInfo(port=50050)])
        evaluate_host_security(p_host)
        self.assertEqual(p_host.risk_level, "medium")

        # Executive HTML includes aria-label on SVG
        html = build_executive_html([HostRecord(ip="10.10.0.10", best_name="pc")], target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
        self.assertIn('role="img" aria-label="Logical LAN topology"', html)

    def test_speedtest_server_accepts_comma_decimal_dn_duration(self) -> None:
        import socket
        from netscan.speedtest import LanSpeedTestServer

        srv = LanSpeedTestServer(bind_host="127.0.0.1", port=0)
        port = srv.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.settimeout(3.0)
                s.sendall(b"DN 1,0\n")
                data = s.recv(65536)
                self.assertGreater(len(data), 0)
        finally:
            srv.stop()

    def test_qt_ipam_candidates_switch_validation_and_ot_safe_ui(self) -> None:
        from PySide6.QtWidgets import QApplication, QLineEdit
        from netscan.ui.ipam_dialog import IpamDialog
        from netscan.ui.switch_panel_dialog import SwitchPanelDialog

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with isolated_storage():
            st = StorageManager()
            h = HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="pc")
            # Partial scan range 10.10.0.10-10.10.0.12 -> .11 is candidate, .50 is NOT scanned
            dlg = IpamDialog(
                hosts=[h],
                target_range="10.10.0.10-10.10.0.12",
                storage=st,
                gateway_ip="10.10.0.1",
                last_scan_target_range="10.10.0.10-10.10.0.12",
            )
            self.assertEqual(dlg._suggested_ip, "10.10.0.11")
            dlg.offset_spin.setValue(50)
            # Wraps around to scanned candidate .11 instead of unscanned .50!
            self.assertEqual(dlg._suggested_ip, "10.10.0.11")
            dlg.close()

            sw = SwitchPanelDialog(hosts=[h])
            self.assertEqual(sw.comm_edit.echoMode(), QLineEdit.Password)
            self.assertEqual(sw.comm_edit.text(), "")
            self.assertTrue(sw._validate_credentials())
            sw.ver_combo.setCurrentIndex(1)  # SNMPv3
            self.assertIn("username", sw._validate_credentials().lower())
            sw.v3_user.setText("netops")
            sw.v3_priv.setText("privonly")
            self.assertIn("authentication", sw._validate_credentials().lower())
            sw.close()

    def test_snmpv3_rejects_truncated_hmac_and_unencrypted_priv_scoped_pdu(self) -> None:
        from netscan.snmp_telemetry import (
            _encode_int,
            _encode_oid,
            _encode_seq,
            _encode_str,
            _parse_snmpv3_response,
            compute_usm_auth_digest,
            verify_usm_auth_digest,
        )

        eng = b"\x80\x00\x1f\x88\x80\x11\x22\x33\x44"
        vb = _encode_seq(0x30, _encode_oid("1.3.6.1.2.1.1.1.0") + _encode_str("Switch"))
        pdu = _encode_seq(0xA2, _encode_int(7) + _encode_int(0) + _encode_int(0) + _encode_seq(0x30, vb))
        scoped_plain = _encode_seq(0x30, _encode_seq(0x04, eng) + _encode_str("") + pdu)

        # 1) Truncated 1-byte authParams must be rejected (cannot brute-force 1/256!)
        hdr_auth = _encode_seq(0x30, _encode_int(7) + _encode_int(65507) + _encode_seq(0x04, b"\x01") + _encode_int(3))
        usm_short = _encode_seq(
            0x30,
            _encode_seq(0x04, eng) + _encode_int(1) + _encode_int(100) + _encode_str("netops") + _encode_seq(0x04, b"\x00") + _encode_seq(0x04, b""),
        )
        msg_short = _encode_seq(0x30, _encode_int(3) + hdr_auth + _encode_seq(0x04, usm_short) + scoped_plain)
        with self.assertRaises(ValueError):
            compute_usm_auth_digest(msg_short, msg_short.index(b"\x04\x01\x00") + 2, 1, eng, "AuthPass123", "SHA256")
        self.assertFalse(
            verify_usm_auth_digest(msg_short, msg_short.index(b"\x04\x01\x00") + 2, b"\x00", eng, "AuthPass123", "SHA256")
        )
        with self.assertRaises(PermissionError):
            _parse_snmpv3_response(
                msg_short,
                auth_password="AuthPass123",
                auth_proto="SHA256",
                expected_msg_id=7,
                expected_user="netops",
                expected_engine_id=eng,
                expected_boots=1,
                expected_time=100,
                strict=True,
            )

        # 2) Valid 24-byte SHA-256 HMAC with privFlag=1 (0x03) but plaintext ScopedPDU (tag 0x30) must fail under priv_password
        hdr_priv = _encode_seq(0x30, _encode_int(8) + _encode_int(65507) + _encode_seq(0x04, b"\x03") + _encode_int(3))
        placeholder = b"\x00" * 24
        usm_priv = _encode_seq(
            0x30,
            _encode_seq(0x04, eng) + _encode_int(1) + _encode_int(100) + _encode_str("netops") + _encode_seq(0x04, placeholder) + _encode_seq(0x04, b"\x01" * 8),
        )
        raw_priv_plain = _encode_seq(0x30, _encode_int(3) + hdr_priv + _encode_seq(0x04, usm_priv) + scoped_plain)
        auth_off = raw_priv_plain.index(placeholder)
        digest = compute_usm_auth_digest(raw_priv_plain, auth_off, 24, eng, "AuthPass123", "SHA256")
        signed_priv_plain = raw_priv_plain[:auth_off] + digest + raw_priv_plain[auth_off + 24 :]
        with self.assertRaises(PermissionError):
            _parse_snmpv3_response(
                signed_priv_plain,
                priv_password="PrivPass123",
                auth_password="AuthPass123",
                auth_proto="SHA256",
                expected_msg_id=8,
                expected_user="netops",
                expected_engine_id=eng,
                expected_boots=1,
                expected_time=100,
                strict=True,
            )

    def test_gateway_scoped_uptime_timeline_web_and_mcp_lookup(self) -> None:
        from PySide6.QtWidgets import QApplication
        from netscan.mcp_server import _load_latest_hosts
        from netscan.prometheus_exporter import render_prometheus_metrics
        from netscan.ui.timeline_dialog import TimelineDialog
        from netscan.web_server import WebAgentState, build_web_dashboard_html

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with isolated_storage():
            st = StorageManager()
            h = HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="pc-lab")
            st.save_network_baseline("10.10.0.0/24", "10.10.0.1", [h], scan_mode="full")
            st.record_uptime_sample("10.10.0.0/24", [h], gateway_ip="10.10.0.1")

            # TimelineDialog with gateway_ip sees 100.0% uptime
            td = TimelineDialog(storage=st, target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
            self.assertEqual(td.up_table.rowCount(), 1)
            self.assertEqual(td.up_table.item(0, 1).text(), "100.0%")
            td.close()

            # Web dashboard HTML & Prometheus metrics resolve gateway-scoped uptime
            ws = WebAgentState(storage=st, target_range="10.10.0.0/24", mode="quick", interval_sec=0)
            ws.storage = st
            ws.resolved_target = "10.10.0.0/24"
            ws.gateway_ip = "10.10.0.1"
            ws.hosts = [h]
            dash_html = build_web_dashboard_html(ws)
            self.assertIn("<td>100%</td>", dash_html)
            prom = render_prometheus_metrics(
                hosts=[h],
                target_range=ws.resolved_target,
                uptimes=st.get_host_uptime_map(ws.resolved_target, gateway_ip=ws.gateway_ip),
            )
            self.assertIn('lanscan_host_uptime_pct{ip="10.10.0.10"', prom)

            # MCP _load_latest_hosts finds baseline saved with a gateway IP
            loaded = _load_latest_hosts(st, "10.10.0.0/24")
            self.assertEqual([x.ip for x in loaded], ["10.10.0.10"])

    def test_desktop_watch_mode_respects_snooze_and_snapshot_dedup(self) -> None:
        from unittest import mock
        from PySide6.QtWidgets import QApplication
        from netscan.ui.main_window import MainWindow
        from netscan.watchdog import build_watchdog_snapshot

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with isolated_storage():
            st = StorageManager()
            st.set_watchdog_config(5, "http://127.0.0.1:9999/hook")
            st.snooze_host_alerts("10.10.0.99", 60)

            base = [HostRecord(ip="10.10.0.10", mac="aa:bb:cc:00:00:10", best_name="pc")]
            snoozed_new = HostRecord(
                ip="10.10.0.99",
                mac="aa:bb:cc:00:00:99",
                best_name="temp-box",
                diff_status="new",
                diff_details="Newly joined",
            )

            # Lightweight dummy object using MainWindow._notify_watch_changes directly
            dummy = mock.Mock()
            dummy.storage = st
            dummy.baseline_hosts = base
            dummy._last_alert_fingerprint = ""
            dummy._tray_icon = None

            with mock.patch("netscan.ui.main_window.send_desktop_notification") as m_desk, \
                 mock.patch("netscan.ui.main_window.send_webhook_alert") as m_hook:
                # 1) Snoozed new host -> neither desktop alert nor webhook fires
                MainWindow._notify_watch_changes(dummy, "10.10.0.0/24", base + [snoozed_new], gateway_ip="10.10.0.1")
                m_desk.assert_not_called()
                m_hook.assert_not_called()

                # 2) Unsnoozed host already present in persisted prev_snap -> neither fires even after restart
                seen_new = HostRecord(
                    ip="10.10.0.88",
                    mac="aa:bb:cc:00:00:88",
                    best_name="already-seen",
                    diff_status="new",
                    diff_details="Newly joined",
                )
                st.save_watchdog_snapshot("10.10.0.0/24", "10.10.0.1", build_watchdog_snapshot(base + [seen_new]))
                dummy._last_alert_fingerprint = ""
                MainWindow._notify_watch_changes(dummy, "10.10.0.0/24", base + [seen_new], gateway_ip="10.10.0.1")
                m_desk.assert_not_called()
                m_hook.assert_not_called()


if __name__ == "__main__":
    unittest.main()
