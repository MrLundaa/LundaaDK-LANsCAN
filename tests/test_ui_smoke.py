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
from netscan.mcp_server import handle_mcp_request
from netscan.models import HostRecord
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

        cat_colors = st.get_colors().get("categories", {})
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
            dlg.close()
            dlg.deleteLater()
        app.processEvents()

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
        self.assertEqual(eol_payload[0]["grade"], "D")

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


if __name__ == "__main__":
    unittest.main()
