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


if __name__ == "__main__":
    unittest.main()
