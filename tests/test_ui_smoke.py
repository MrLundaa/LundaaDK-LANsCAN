"""Full Desktop Qt6 UI Instantiation Smoke Test & Live Wiring Verification.

Ensures EVERY Desktop Qt6 dialog/window instantiates cleanly without missing imports or
constructor mismatches under QT_QPA_PLATFORM=offscreen, and verifies live EOL wiring
in `security.py` + MCP `get_eol_report` / `list_plugins`.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from netscan import storage
from netscan.eol_engine import evaluate_host_lifecycle
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord, ServiceInfo
from netscan.security import evaluate_host_security


class TestUiSmokeAndLiveWiring(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_dir = storage.CONFIG_DIR
        self._orig_portable = storage.PORTABLE_MODE
        self._tmp = tempfile.TemporaryDirectory()
        storage.enable_portable_mode(self._tmp.name)

    def tearDown(self) -> None:
        storage._apply_config_dir(self._orig_dir)
        storage.PORTABLE_MODE = self._orig_portable
        self._tmp.cleanup()

    def test_all_desktop_dialogs_instantiate_cleanly(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")

        app = QApplication.instance() or QApplication([])
        st = storage.StorageManager()
        hosts = [
            HostRecord(ip="10.10.0.1", best_name="gateway", category="router_gw"),
            HostRecord(ip="10.10.0.10", best_name="win10-box", os_guess="Windows 10 Build 19045", category="workstation"),
        ]

        from unittest.mock import patch
        from netscan.ui import wifi_dialog
        from netscan.ui.colors_dialog import ColorsDialog
        from netscan.ui.enterprise_dialog import EnterpriseMonitorDialog
        from netscan.ui.heatmap_dialog import WifiHeatmapDialog
        from netscan.ui.history_dialog import HistoryDialog
        from netscan.ui.ipam_dialog import IpamDialog
        from netscan.ui.manual_dialog import UserManualDialog, _MANUAL_SECTIONS, load_user_manual_markdown
        from netscan.ui.spy_check_dialog import SpyCheckDialog
        from netscan.ui.switch_panel_dialog import SwitchPanelDialog
        from netscan.ui.timeline_dialog import TimelineDialog
        from netscan.ui.toolbox_dialog import ToolboxDialog
        from netscan.ui.topology_dialog import TopologyDialog
        from netscan.ui.wifi_dialog import WifiAnalyzerDialog
        from netscan.ui.workers import wait_detached_workers

        cat_colors = st.get_colors().get("categories", {})
        with patch.object(
            wifi_dialog,
            "scan_wifi_neighbors",
            return_value={"aps": [], "alerts": [], "count_24": 0, "count_5": 0, "count_6": 0, "best_channel_24": 1, "best_channel_5": 36},
        ):
            dialogs = [
                ColorsDialog(st.get_colors(), "subtle", 32, None, custom_categories=[]),
                EnterpriseMonitorDialog(hosts, st),
                WifiHeatmapDialog(),
                HistoryDialog(st, ""),
                IpamDialog(hosts, "10.10.0.0/24", storage=st),
                UserManualDialog(),
                SpyCheckDialog(hosts),
                SwitchPanelDialog(hosts),
                TimelineDialog(st, "10.10.0.0/24"),
                ToolboxDialog(hosts=hosts, gateway_ip="10.10.0.1", dns_servers=["10.10.0.1"], target_cidr="10.10.0.0/24"),
                TopologyDialog(hosts=hosts, gateway_ip="10.10.0.1", category_colors=cat_colors, storage=st, target_range="10.10.0.0/24"),
                WifiAnalyzerDialog(),
            ]
            for dlg in dialogs:
                dlg.done(0)
                dlg.close()
                dlg.deleteLater()
            app.processEvents()
            wait_detached_workers(3000)

        # Verify every Desktop manual sidebar anchor resolves in docs/USER_MANUAL.md
        md = load_user_manual_markdown()
        for label, anchor in _MANUAL_SECTIONS:
            self.assertIn(anchor, md, f"Broken manual sidebar anchor: {label} -> {anchor}")

    def test_live_eol_wired_into_security_and_mcp(self) -> None:
        h = HostRecord(ip="10.10.0.10", best_name="win10-legacy", os_guess="Windows 10 Build 19045")
        evaluate_host_security(h, gateway_ip="10.10.0.1")
        self.assertTrue(
            any("End-of-Life software detected" in str(f.get("title", "")) for f in h.security_findings),
            "Expected live security evaluation to include offline EOL finding",
        )
        self.assertIn(h.risk_level, ("high", "critical"))

        st = storage.StorageManager()
        st.save_network_baseline("10.10.0.0/24", "10.10.0.1", [h])

        r_eol = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_eol_report", "arguments": {}}}, storage=st)
        assert r_eol is not None
        eol_payload = json.loads(r_eol["result"]["content"][0]["text"])
        self.assertEqual(len(eol_payload), 1)
        self.assertEqual(eol_payload[0]["grade"], "B")

        r_plug = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_plugins", "arguments": {}}}, storage=st)
        assert r_plug is not None
        plug_payload = json.loads(r_plug["result"]["content"][0]["text"])
        self.assertEqual(plug_payload["count"], 0)

    def test_fingerprint_host_services_and_ast_no_undefined_names(self) -> None:
        import ast
        import builtins
        from unittest.mock import patch
        from netscan import engine

        # 1) Direct smoke call of _fingerprint_host_services in both 'full' and 'ot_safe' modes
        scanner = engine.NetworkScanner()
        host = HostRecord(ip="127.0.0.1", alive_probe=True, best_name="localhost")
        with (
            patch.object(engine, "probe_game_servers_udp", return_value=None),
            patch.object(engine, "probe_iot_and_ai_http", return_value=None),
            patch.object(engine, "probe_enip_list_identity", return_value=None),
            patch.object(engine, "probe_bacnet_whois", return_value=None),
            patch.object(engine, "check_unauth_services", return_value=[]),
            patch.object(engine, "check_wave2_security_probes", return_value=[]),
        ):
            scanner._fingerprint_host_services(host, [], gateway_ip="127.0.0.1", mode="full")
            scanner._fingerprint_host_services(host, [], gateway_ip="127.0.0.1", mode="ot_safe")

        # 2) AST static check across every Python module in netscan/ for undefined variable names
        builtin_names = set(dir(builtins)) | {"__file__", "__name__", "__annotations__"}
        pkg_root = os.path.dirname(engine.__file__)
        undefined_hits: list[str] = []

        def _collect_local_defs(node: ast.AST) -> set[str]:
            names: set[str] = set()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs):
                    names.add(a.arg)
                if node.args.vararg:
                    names.add(node.args.vararg.arg)
                if node.args.kwarg:
                    names.add(node.args.kwarg.arg)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(child.name)
                elif isinstance(child, ast.Import):
                    for al in child.names:
                        names.add(al.asname or al.name.split(".")[0])
                elif isinstance(child, ast.ImportFrom):
                    for al in child.names:
                        if al.name != "*":
                            names.add(al.asname or al.name)
                elif not isinstance(child, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                    for sub in ast.walk(child):
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            names.add(sub.name)
                        elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                            names.add(sub.id)
                        elif isinstance(sub, ast.ExceptHandler) and sub.name:
                            names.add(sub.name)
                        elif isinstance(sub, ast.Import):
                            for al in sub.names:
                                names.add(al.asname or al.name.split(".")[0])
                        elif isinstance(sub, ast.ImportFrom):
                            for al in sub.names:
                                if al.name != "*":
                                    names.add(al.asname or al.name)
            return names

        for root, _, files in os.walk(pkg_root):
            for fn in sorted(files):
                if not fn.endswith(".py"):
                    continue
                fpath = os.path.join(root, fn)
                with open(fpath, "r", encoding="utf-8") as f:
                    tree = ast.parse(f.read(), filename=fpath)

                def _walk_scope(scope_node: ast.AST, outer: set[str]) -> None:
                    avail = outer | _collect_local_defs(scope_node)

                    def _visit(n: ast.AST, cur: set[str]) -> None:
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            for d in n.decorator_list:
                                _visit(d, cur)
                            for d in n.args.defaults + [x for x in n.args.kw_defaults if x]:
                                _visit(d, cur)
                            _walk_scope(n, cur)
                            return
                        if isinstance(n, ast.ClassDef):
                            for b in n.bases:
                                _visit(b, cur)
                            for d in n.decorator_list:
                                _visit(d, cur)
                            _walk_scope(n, cur)
                            return
                        if isinstance(n, ast.Lambda):
                            ln = {a.arg for a in (n.args.posonlyargs + n.args.args + n.args.kwonlyargs)}
                            if n.args.vararg:
                                ln.add(n.args.vararg.arg)
                            if n.args.kwarg:
                                ln.add(n.args.kwarg.arg)
                            _visit(n.body, cur | ln)
                            return
                        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                            ca = set(cur)
                            for g in n.generators:
                                _visit(g.iter, ca)
                                for sub in ast.walk(g.target):
                                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                                        ca.add(sub.id)
                                for ifc in g.ifs:
                                    _visit(ifc, ca)
                            if isinstance(n, ast.DictComp):
                                _visit(n.key, ca)
                                _visit(n.value, ca)
                            else:
                                _visit(n.elt, ca)
                            return
                        if isinstance(n, ast.ExceptHandler):
                            extra = {n.name} if n.name else set()
                            if n.type:
                                _visit(n.type, cur)
                            for st_n in n.body:
                                _visit(st_n, cur | extra)
                            return
                        if isinstance(n, ast.AnnAssign):
                            if n.value:
                                _visit(n.value, cur)
                            return
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                            if n.id not in cur and n.id not in builtin_names:
                                undefined_hits.append(f"{os.path.relpath(fpath, pkg_root)}:{n.lineno}: {n.id}")
                            return
                        for ch in ast.iter_child_nodes(n):
                            _visit(ch, cur)

                    for ch in ast.iter_child_nodes(scope_node):
                        if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)) and ch in (scope_node.args, scope_node.returns):
                            continue
                        _visit(ch, avail)

                _walk_scope(tree, set())

        self.assertEqual(undefined_hits, [], f"Undefined names found in netscan/: {undefined_hits}")

    def test_hardening_atomic_storage_eol_dedup_headers_and_zero_ghost_chips(self) -> None:
        import datetime
        import threading
        import urllib.request
        from netscan.web_server import WebAgentState, create_web_server

        # 1) Atomic JSON persistence leaves zero stray .tmp.* files
        st = storage.StorageManager()
        st.settings["theme"] = "dark"
        st.save_settings()
        h_ok = HostRecord(ip="10.10.0.5", best_name="nas", mac="00:11:32:aa:bb:cc")
        st.save_network_baseline("10.10.0.0/24", "10.10.0.1", [h_ok])
        st.set_host_annotation(h_ok, "Home NAS", "Trusted", category_override="storage")
        st.record_uptime_sample("10.10.0.0/24", [h_ok])
        st.record_ip_history([h_ok])
        st.save_scan_snapshot("10.10.0.0/24", "full", 1.2, [h_ok], ["10.10.0.1"])
        stray_tmps = [
            os.path.join(r, fn)
            for r, _, fs in os.walk(self._tmp.name)
            for fn in fs
            if ".tmp." in fn
        ]
        self.assertEqual(stray_tmps, [], f"Stray atomic temp files left behind: {stray_tmps}")

        # 2) EOL false-positive immunity on friendly device names (buster-iphone, focal-speaker)
        ref = datetime.date(2026, 12, 31)
        for friendly in ("buster-iphone", "focal-speaker", "stretch-band", "jammy-jam"):
            h_fp = HostRecord(ip="10.10.0.20", best_name=friendly)
            res = evaluate_host_lifecycle(h_fp, today=ref)
            self.assertEqual(res["grade"], "A", f"False-positive EOL on hostname '{friendly}': {res}")
            self.assertEqual(res["findings"], [])

        # 3) Live ServiceInfo banner EOL detection + CVE/EOL/TLS/SMB deduplication (no double penalties)
        h_deb10 = HostRecord(
            ip="10.10.0.22",
            best_name="old-debian",
            services=[
                ServiceInfo(port=22, banner="SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2"),
                ServiceInfo(port=443, tls={"tls_version": "TLSv1.0", "days_left": 90, "self_signed": False}),
            ],
            smb={"smbv1": True, "dialect": "NT LM 0.12"},
        )
        evaluate_host_security(h_deb10, gateway_ip="10.10.0.1")
        titles = [f["title"] for f in h_deb10.security_findings]
        # Debian 10 specific EOL present; generic SSH EOL banner deduplicated
        self.assertTrue(any("Debian 10 (Buster)" in t for t in titles), f"Expected Debian 10 EOL from ServiceInfo: {titles}")
        self.assertFalse(any("End-of-Life Linux distribution banner detected via SSH" in t for t in titles), f"Duplicate SSH EOL not deduplicated: {titles}")
        # Deprecated TLS counted once on port 443
        tls_hits = [f for f in h_deb10.security_findings if "tls" in f["title"].lower() and "deprecated" in f["title"].lower()]
        self.assertEqual(len(tls_hits), 1, f"Duplicate deprecated TLS findings: {tls_hits}")
        # SMBv1 counted once (upgraded to CISA KEV)
        smb_hits = [f for f in h_deb10.security_findings if "smbv1" in f["title"].lower()]
        self.assertEqual(len(smb_hits), 1, f"Duplicate SMBv1 findings: {smb_hits}")
        self.assertEqual(smb_hits[0]["severity"], "critical")

        # 4) Web Hub 2.0 RBAC session TTL, 0600 permissions & security headers
        from netscan.web_rbac import RbacManager
        rbac_chk = RbacManager(
            users_path=os.path.join(self._tmp.name, "rbac_users.json"),
            audit_path=os.path.join(self._tmp.name, "rbac_audit.json"),
        )
        self.assertTrue(rbac_chk.add_user("secadmin", "StrongPass!99", "admin"))
        if os.name == "posix":
            mode = os.stat(rbac_chk.users_path).st_mode & 0o777
            self.assertEqual(mode, 0o600, f"Expected 0600 permissions on web_users.json, got {oct(mode)}")
        cookie = rbac_chk.issue_session_cookie("secadmin", "admin")
        self.assertIsNotNone(rbac_chk.verify_session_cookie(cookie, max_age_sec=3600))
        self.assertIsNone(rbac_chk.verify_session_cookie(cookie, max_age_sec=-1))

        # 4b) 24/7 Collector memory bounds (NetFlow/sFlow & Live SPAN never leak RAM unboundedly)
        from netscan.flow_collector import FlowTopTalkersCollector
        from netscan.passive_ot import LiveSpanMonitor

        fc = FlowTopTalkersCollector(netflow_port=0, sflow_port=0)
        fc.MAX_HOSTS = 20
        fc.MAX_CONVERSATIONS = 20
        fc.ingest_flows([
            {"src_ip": f"10.0.{i // 250}.{i % 250 + 1}", "dst_ip": "1.1.1.1", "dst_port": 443, "proto": "TCP", "bytes": (i + 1) * 100, "packets": 1}
            for i in range(45)
        ])
        self.assertLessEqual(len(fc._host_bytes), fc.MAX_HOSTS)
        self.assertLessEqual(len(fc._conversations), fc.MAX_CONVERSATIONS)
        # Highest-traffic host must be preserved after pruning
        top = fc.get_top_talkers(1)
        self.assertEqual(top[0]["ip"], "1.1.1.1")

        span = LiveSpanMonitor(interface="")
        self.assertEqual(span.MAX_HOSTS, 4096)

        # Web Hub 2.0 emits hardening HTTP response headers on HTML, JSON, and Prometheus /metrics
        agent = WebAgentState(storage=st, target_range="10.10.0.0/24", interval_sec=0)
        agent.hosts = [h_ok]
        httpd = create_web_server(agent, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            for ep in ("/", "/api/status", "/metrics"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{ep}", timeout=3) as resp:
                    _ = resp.read()
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff", f"Missing nosniff on {ep}")
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "SAMEORIGIN", f"Missing X-Frame-Options on {ep}")
                    self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer", f"Missing Referrer-Policy on {ep}")
                    self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy") or "", f"Missing CSP on {ep}")
        finally:
            httpd.shutdown()
            httpd.server_close()

        # 5) MainWindow category chip rebuild leaves ZERO orphaned ghost QPushButtons
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtWidgets import QApplication, QPushButton
            from netscan.ui.main_window import MainWindow
        except ImportError:
            self.skipTest("PySide6 not installed")
        app = QApplication.instance() or QApplication([])
        win = MainWindow()
        try:
            win._rebuild_category_chips()
            win._rebuild_category_chips()
            app.processEvents()
            layout_widgets = {
                win.chips_flow.itemAt(i).widget()
                for i in range(win.chips_flow.count())
                if win.chips_flow.itemAt(i).widget() is not None
            }
            child_buttons = win.chips_container.findChildren(QPushButton)
            orphans = [b for b in child_buttons if b not in layout_widgets]
            self.assertEqual(orphans, [], f"Orphaned ghost QPushButtons in chips_container: {orphans}")
        finally:
            win.close()
            win.deleteLater()
            app.processEvents()


if __name__ == "__main__":
    unittest.main()
