"""Desktop UI design-system, WCAG AA contrast, scaling, keyboard & accessibility tests."""

from __future__ import annotations

import unittest

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from netscan.models import DEFAULT_COLORS, HostRecord, ServiceInfo
from netscan.storage import StorageManager
from netscan.ui.color_utils import contrast_text, ensure_text_contrast, wcag_contrast_ratio
from netscan.ui.theme import (
    DARK_TOKENS,
    LIGHT_TOKENS,
    get_theme_stylesheet,
    get_theme_tokens,
    set_active_theme_mode,
)
from tests import isolated_storage


class TestDesktopUiDesignAndAccessibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        set_active_theme_mode("dark")

    def test_wcag_aa_contrast_across_all_theme_tokens_and_arbitrary_colors(self) -> None:
        # 1) All semantic text/status pairs in Dark and Light tokens must pass WCAG AA (>= 4.5:1)
        for tokens in (DARK_TOKENS, LIGHT_TOKENS):
            text_pairs = [
                ("text_primary on canvas", tokens.text_primary, tokens.canvas),
                ("text_primary on surface", tokens.text_primary, tokens.surface),
                ("text_secondary on surface", tokens.text_secondary, tokens.surface),
                ("text_muted on surface", tokens.text_muted, tokens.surface),
                ("on_primary on primary", tokens.on_primary, tokens.primary),
                ("accent on surface", tokens.accent, tokens.surface),
                ("ok_fg on ok_bg", tokens.ok_fg, tokens.ok_bg),
                ("info_fg on info_bg", tokens.info_fg, tokens.info_bg),
                ("warn_fg on warn_bg", tokens.warn_fg, tokens.warn_bg),
                ("danger_fg on danger_bg", tokens.danger_fg, tokens.danger_bg),
                ("neutral_fg on neutral_bg", tokens.neutral_fg, tokens.neutral_bg),
            ]
            for name, fg, bg in text_pairs:
                ratio = wcag_contrast_ratio(fg, bg)
                self.assertGreaterEqual(
                    ratio,
                    4.5,
                    f"{tokens.mode} token pair {name} ({fg} on {bg}) failed WCAG AA: {ratio:.2f}:1",
                )
            # Focus ring must achieve at least 3.0:1 against surface
            focus_ratio = wcag_contrast_ratio(tokens.focus_ring, tokens.surface)
            self.assertGreaterEqual(focus_ratio, 3.0, f"{tokens.mode} focus_ring contrast too low: {focus_ratio:.2f}:1")

        # 2) Every built-in category/risk/status/discovery color + edge-case arbitrary custom colors >= 4.5:1
        sample_hexes = [
            "#22c55e", "#f59e0b", "#38bdf8", "#0ea5e9", "#ffff00", "#00ff00",
            "#ff00ff", "#777777", "#808080", "#999999", "#000000", "#ffffff",
            "#e11d48", "#84cc16", "#facc15", "#06b6d4",
        ]
        for section in DEFAULT_COLORS.values():
            sample_hexes.extend(section.values())
        for hx in sample_hexes:
            fg = contrast_text(hx)
            ratio = wcag_contrast_ratio(fg, hx)
            self.assertGreaterEqual(ratio, 4.5, f"contrast_text({hx}) -> {fg} only {ratio:.2f}:1")

        # 3) ensure_text_contrast guarantees >= 4.5:1 on both dark and light surfaces
        for bg in (DARK_TOKENS.surface, LIGHT_TOKENS.surface):
            for hx in ("#22c55e", "#facc15", "#38bdf8", "#64748b", "#ec4899"):
                adj = ensure_text_contrast(hx, bg, min_ratio=4.5)
                self.assertGreaterEqual(wcag_contrast_ratio(adj, bg), 4.5)

    def test_theme_stylesheets_include_focus_rings_and_resolve_system_mode(self) -> None:
        for mode in ("dark", "light", "system"):
            qss = get_theme_stylesheet(mode)
            self.assertTrue(qss.strip(), f"Expected non-empty stylesheet for mode={mode}")
            self.assertIn("QPushButton:focus", qss)
            self.assertIn("QTableView:focus", qss)
            self.assertIn("QCheckBox:focus", qss)
            self.assertIn("QTabBar::tab:focus", qss)

    def test_main_window_responsive_overflow_safe_shortcuts_and_empty_states(self) -> None:
        from netscan.ui.main_window import MainWindow

        with isolated_storage():
            st_init = StorageManager()
            st_init.settings["disclaimer_accepted_version"] = 1
            st_init.settings["check_updates_on_startup"] = False
            st_init.save_settings()
            win = MainWindow()
            win._disclaimer_timer.stop()
            win._startup_update_timer.stop()
            win.show()
            QApplication.processEvents()
            try:
                # 1) No global shortcut may accidentally trigger scan/stop (no F5, Ctrl+R, or Esc)
                bound_seqs = {sc.key().toString().lower() for sc in getattr(win, "_shortcuts", [])}
                for forbidden in ("f5", "ctrl+r", "esc", "escape"):
                    self.assertNotIn(forbidden, bound_seqs)
                self.assertIn("ctrl+f", bound_seqs)
                self.assertIn("ctrl+t", bound_seqs)
                self.assertIn("ctrl+i", bound_seqs)

                # 2) Empty scan state guidance is visible before first scan
                self.assertTrue(win.table_empty_banner.isVisible())
                self.assertIn("No hosts scanned yet", win.table_empty_lbl.text())

                # 3) Narrow window stacks scan bar and overflows header buttons into 'More ▾'
                win.resize(820, 680)
                QApplication.processEvents()
                win._relayout_scan_bar()
                win.nav_action_bar.update_overflow()
                self.assertTrue(win._scan_stacked)
                self.assertTrue(win.nav_action_bar.more_btn.isVisible())

                # 4) Enlarged OS font (18pt) at 960px also uses overflow cleanly without clipping
                prev_font = QFont(self.app.font())
                try:
                    big_font = QFont(prev_font)
                    big_font.setPointSize(18)
                    self.app.setFont(big_font)
                    win.resize(960, 700)
                    QApplication.processEvents()
                    win.nav_action_bar.update_overflow()
                    self.assertTrue(win.nav_action_bar.more_btn.isVisible())
                finally:
                    self.app.setFont(prev_font)

                # 5) Wide window expands all essential buttons inline
                win.resize(1560, 820)
                QApplication.processEvents()
                win.nav_action_bar.update_overflow()
                win._relayout_scan_bar()
                self.assertFalse(win.nav_action_bar.more_btn.isVisible())

                # 5) Theme switching Dark -> Light -> System updates tokens cleanly
                win._on_cycle_theme()  # light
                self.assertEqual(get_theme_tokens().mode, "light")
                win._on_cycle_theme()  # system
                self.assertIn(get_theme_tokens().mode, ("dark", "light"))
                win._on_cycle_theme()  # dark
                self.assertEqual(get_theme_tokens().mode, "dark")

                # 6) Populate large synthetic network (120 hosts) + long name + zero-match filter reset
                hosts = [
                    HostRecord(
                        ip=f"10.10.0.{i}",
                        mac=f"aa:bb:cc:00:00:{i:02x}",
                        best_name=f"very-long-production-kubernetes-worker-node-hostname-{i}.corp.local",
                        category="server" if i % 3 == 0 else ("router_gw" if i == 1 else "workstation"),
                        risk_level="high" if i == 5 else "clean",
                        services=[ServiceInfo(port=443), ServiceInfo(port=22)],
                    )
                    for i in range(1, 121)
                ]
                win.hosts = hosts
                win.table_model.set_hosts(hosts)
                win._refresh_all_views()
                self.assertFalse(win.table_empty_banner.isVisible())

                win.search_edit.setText("nonexistent-device-xyz")
                QApplication.processEvents()
                self.assertTrue(win.table_empty_banner.isVisible())
                self.assertTrue(win.reset_filters_btn.isVisible())
                win._on_reset_filters()
                QApplication.processEvents()
                self.assertFalse(win.table_empty_banner.isVisible())
                self.assertEqual(win.proxy_model.rowCount(), 120)
            finally:
                win.close()

    def test_ipam_non_color_state_markers_and_readable_octets_at_large_font(self) -> None:
        from netscan.ui.ipam_dialog import IpamDialog

        with isolated_storage():
            set_active_theme_mode("light")
            st = StorageManager()
            hosts = [
                HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:10", best_name="router", category="router_gw"),
                HostRecord(ip="10.10.0.11", mac="aa:bb:cc:11:22:11", best_name="nas", category="storage", diff_status="offline"),
                HostRecord(ip="10.10.0.12", mac="aa:bb:cc:11:22:12", best_name="cam", category="camera_sec", risk_level="high"),
            ]
            dlg = IpamDialog(
                hosts=hosts,
                target_range="10.10.0.10-10.10.0.15",
                storage=st,
                gateway_ip="10.10.0.1",
                last_scan_target_range="10.10.0.10-10.10.0.15",
            )
            big_f = QFont(dlg.font())
            big_f.setPointSize(16)
            dlg.setFont(big_f)
            dlg._render_grid()
            try:
                # Inspect specific grid cells by octet index (0..255)
                cell_online = dlg.grid_layout.itemAt(10).widget()
                cell_offline = dlg.grid_layout.itemAt(11).widget()
                cell_risk = dlg.grid_layout.itemAt(12).widget()
                cell_noreply = dlg.grid_layout.itemAt(13).widget()
                cell_notscanned = dlg.grid_layout.itemAt(200).widget()

                self.assertIn("●", cell_online.text())
                self.assertIn("OFF", cell_offline.text())
                self.assertIn("⚠", cell_risk.text())
                self.assertIn("—", cell_noreply.text())
                self.assertIn("×", cell_notscanned.text())
                self.assertGreaterEqual(cell_notscanned.minimumWidth(), 62)
                self.assertIn("No response", cell_noreply.accessibleName())
            finally:
                dlg.close()

    def test_topology_accessible_list_sync_pill_labels_and_zoom_controls(self) -> None:
        from netscan.ui.topology_dialog import TopologyDialog, _EdgeLabelItem

        with isolated_storage():
            set_active_theme_mode("light")
            st = StorageManager()
            hosts = [
                HostRecord(ip="10.10.0.1", mac="aa:bb:cc:00:00:01", best_name="UDM-Pro", category="router_gw"),
                HostRecord(ip="10.10.0.2", mac="aa:bb:cc:00:00:02", best_name="Core-Switch", category="switch_ap"),
                HostRecord(
                    ip="10.10.0.20",
                    mac="aa:bb:cc:00:00:20",
                    best_name="Pixel-9-Pro",
                    category="mobile",
                    upstream_switch_ip="10.10.0.2",
                    upstream_port_name="Port 4",
                ),
            ]
            dlg = TopologyDialog(hosts=hosts, gateway_ip="10.10.0.1", storage=st, target_range="10.10.0.0/24")
            dlg.show()
            QApplication.processEvents()
            try:
                self.assertTrue(dlg._initial_fit_done)
                self.assertEqual(dlg.node_list.count(), 3)
                # Edge label uses opaque pill backdrop drawn above edge lines
                pill_labels = [lbl for _, _, line, lbl in dlg._edge_records if isinstance(lbl, _EdgeLabelItem)]
                self.assertTrue(pill_labels)
                for _, _, line, lbl in dlg._edge_records:
                    if lbl is not None:
                        self.assertGreater(lbl.zValue(), line.zValue())
                # Selecting in accessible list selects matching canvas node
                dlg.node_list.setCurrentRow(2)
                QApplication.processEvents()
                self.assertTrue(dlg._node_items["10.10.0.20"].isSelected())
            finally:
                dlg.close()

    def test_timeline_human_labels_limit_notice_and_new_event_safe_undo(self) -> None:
        from netscan.ui.timeline_dialog import TIMELINE_DISPLAY_LIMIT, TimelineDialog

        with isolated_storage():
            st = StorageManager()
            # Seed 320 events (> TIMELINE_DISPLAY_LIMIT of 300)
            seeded = [
                {
                    "timestamp": f"2027-01-01T10:{i // 60:02d}:{i % 60:02d}",
                    "network": "10.10.0.0/24",
                    "event_type": "HOST_JOINED" if i % 2 == 0 else "MAC_CHANGED",
                    "severity": "medium",
                    "ip": f"10.10.0.{(i % 200) + 1}",
                    "mac": f"aa:bb:cc:00:{i // 256:02x}:{i % 256:02x}",
                    "name": f"host-{i}",
                    "detail": f"Event #{i}",
                }
                for i in range(320)
            ]
            st._save_timeline(seeded)

            dlg = TimelineDialog(storage=st, target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
            try:
                self.assertEqual(dlg.ev_table.rowCount(), TIMELINE_DISPLAY_LIMIT)
                self.assertIn("300 of 320", dlg.limit_lbl.text())
                # Human-readable labels instead of raw enum codes
                first_lbl = dlg.ev_table.item(0, 1).text()
                self.assertIn(first_lbl, ("Device Joined", "MAC Address Changed"))

                # Simulate Clear -> New Event Arrives -> Undo Clear (must NOT lose new event!)
                dlg._undo_snapshot = st.get_timeline_events(limit=1000)
                st.clear_timeline_events()
                self.assertEqual(st.count_timeline_events(), 0)

                st.append_custom_timeline_event(
                    event_type="IP_CONFLICT",
                    severity="critical",
                    ip="10.10.0.99",
                    name="conflict-box",
                    detail="Arrived after clear",
                )
                self.assertEqual(st.count_timeline_events(), 1)

                dlg._undo_clear_events()
                self.assertEqual(st.count_timeline_events(), 321)
                newest = st.get_timeline_events(limit=1)[0]
                self.assertEqual(newest["detail"], "Arrived after clear")
            finally:
                dlg.close()

    def test_health_tabs_scope_notices_and_enterprise_sidebar_navigation(self) -> None:
        from netscan.ui.enterprise_dialog import EnterpriseMonitorDialog
        from netscan.ui.health_dashboard import HealthDashboardWidget
        from netscan.ui.spy_check_dialog import SpyCheckDialog

        with isolated_storage():
            st = StorageManager()
            h = HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="pc-clean")

            # 1) HealthDashboard tab index fix + scope disclosure
            hd = HealthDashboardWidget(st.get_colors)
            hd.update_data([h])
            self.assertIn("DNS Health", hd.tabs.tabText(3))
            self.assertIn("UPnP WAN Forwards", hd.tabs.tabText(4))
            self.assertIn("does not guarantee", hd.finding_explain_box.toPlainText().lower())
            hd.close()

            # 2) SpyCheckDialog explicit physical-inspection limitation
            spy = SpyCheckDialog(hosts=[h], local_ip="10.10.0.10", gateway_ip="10.10.0.1")
            self.assertIn("cannot detect", spy.scope_lbl.text().lower())
            spy.close()

            # 3) EnterpriseMonitorDialog grouped sidebar replaces overflowing 12 horizontal tabs
            ent = EnterpriseMonitorDialog(hosts=[h], storage=st)
            try:
                self.assertEqual(ent.tabs.count(), 12)
                ent.tabs.search_edit.setText("NetFlow")
                QApplication.processEvents()
                selectable = [
                    ent.tabs.nav_list.item(i).text().strip()
                    for i in range(ent.tabs.nav_list.count())
                    if isinstance(ent.tabs.nav_list.item(i).data(256), int) and ent.tabs.nav_list.item(i).data(256) >= 0
                ]
                self.assertEqual(selectable, ["NetFlow / sFlow Talkers"])
                # Filtering out the active page auto-selects the first matching item and syncs QStackedWidget
                self.assertEqual(ent.tabs.nav_list.currentItem().text().strip(), "NetFlow / sFlow Talkers")
                self.assertEqual(ent.tabs.currentIndex(), ent.tabs.nav_list.currentItem().data(256))
            finally:
                ent.close()

    def test_review_regressions_update_skip_timeline_double_clear_contrast_and_focus(self) -> None:
        from unittest.mock import patch

        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QMessageBox

        from netscan.ui.host_detail import HostDetailPanel
        from netscan.ui.main_window import HostTableModel, MainWindow
        from netscan.ui.switch_panel_dialog import SwitchPanelDialog
        from netscan.ui.timeline_dialog import TimelineDialog

        with isolated_storage():
            st = StorageManager()
            st.settings["disclaimer_accepted_version"] = 1
            st.settings["check_updates_on_startup"] = False
            st.save_settings()

            # 1) P0: Skip This Version in _show_update_dialog must not raise AttributeError on removed update_btn
            win = MainWindow()
            win._disclaimer_timer.stop()
            win._startup_update_timer.stop()
            try:
                win._latest_update_info = {
                    "latest_version": "9.9.9",
                    "release_url": "https://example.invalid/release",
                    "notes": "Test update",
                }
                win.update_action.setText("Update Available (v9.9.9)...")
                win.help_btn.setText("Help ▾ (Update)")

                class _FakeMsgBox:
                    class Icon:
                        Information = QMessageBox.Icon.Information

                    class ButtonRole:
                        AcceptRole = QMessageBox.ButtonRole.AcceptRole
                        ActionRole = QMessageBox.ButtonRole.ActionRole
                        DestructiveRole = QMessageBox.ButtonRole.DestructiveRole
                        RejectRole = QMessageBox.ButtonRole.RejectRole

                    def __init__(self, _parent=None) -> None:
                        self._buttons: dict[str, object] = {}

                    def setWindowTitle(self, _t: str) -> None:
                        pass

                    def setIcon(self, _i) -> None:
                        pass

                    def setText(self, _t: str) -> None:
                        pass

                    def setInformativeText(self, _t: str) -> None:
                        pass

                    def addButton(self, label: str, _role):
                        btn = object()
                        self._buttons[label] = btn
                        return btn

                    def exec(self) -> int:
                        return 0

                    def clickedButton(self):
                        return self._buttons["Skip This Version"]

                with patch("netscan.ui.main_window.QMessageBox", _FakeMsgBox):
                    win._show_update_dialog()

                self.assertEqual(win.storage.settings.get("skipped_update_version"), "9.9.9")
                self.assertEqual(win.update_action.text(), "Check for Updates...")
                self.assertEqual(win.help_btn.text(), "Help ▾")

                # 2) P2: Switching Dark -> Light updates HealthDashboard cached pill colors
                host_ok = HostRecord(ip="10.10.0.10", mac="aa:bb:cc:11:22:33", best_name="clean-box")
                win.hosts = [host_ok]
                win.table_model.set_hosts([host_ok])
                win._refresh_all_views()
                self.assertEqual(get_theme_tokens().mode, "dark")
                dark_fg = win.health_dashboard.fw_table.item(0, 6).foreground().color().name().lower()
                self.assertEqual(dark_fg, DARK_TOKENS.ok_fg.lower())
                win._on_cycle_theme()  # -> light
                self.assertEqual(get_theme_tokens().mode, "light")
                light_fg = win.health_dashboard.fw_table.item(0, 6).foreground().color().name().lower()
                self.assertEqual(light_fg, LIGHT_TOKENS.ok_fg.lower())
            finally:
                win.close()

            # 3) P1: Timeline double-clear preserves earlier undo snapshot, skips corrupted entries, and caps restore count
            st.append_custom_timeline_event(
                event_type="HOST_JOINED", severity="info", ip="10.10.0.1", name="a", detail="batch-1-a"
            )
            st.append_custom_timeline_event(
                event_type="HOST_JOINED", severity="info", ip="10.10.0.2", name="b", detail="batch-1-b"
            )
            dlg = TimelineDialog(storage=st, target_range="10.10.0.0/24", gateway_ip="10.10.0.1")
            try:
                # 1st Clear
                dlg._snapshot_and_clear_for_undo()
                self.assertEqual(st.count_timeline_events(), 0)
                # New event arrives, then 2nd Clear before Undo
                st.append_custom_timeline_event(
                    event_type="ISP_OUTAGE", severity="critical", ip="", name="WAN", detail="batch-2-isp"
                )
                dlg._snapshot_and_clear_for_undo()
                self.assertEqual(st.count_timeline_events(), 0)
                # Undo must restore ALL 3 events across both clears
                dlg._undo_clear_events()
                restored_details = {e["detail"] for e in st.get_timeline_events(limit=50)}
                self.assertEqual(restored_details, {"batch-1-a", "batch-1-b", "batch-2-isp"})
                # ISP & Service event types present in filter dropdown
                combo_types = [dlg.type_combo.itemData(i) for i in range(dlg.type_combo.count())]
                for needed in ("ISP_OUTAGE", "ISP_RECOVERED", "SERVICE_DOWN", "SERVICE_UP"):
                    self.assertIn(needed, combo_types)
            finally:
                dlg.close()

            # Corrupt non-dict entry resilience + 1000-entry restore cap accuracy
            st._save_timeline(["corrupt-string-entry", {"timestamp": "2027-01-01T10:00:00", "event_type": "HOST_JOINED", "detail": "ok"}])
            self.assertEqual(st.count_timeline_events(), 1)
            self.assertEqual(len(st.get_timeline_events(limit=10)), 1)

            st.clear_timeline_events()
            oversized = [
                {"timestamp": f"2027-01-01T{i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}", "event_type": "HOST_JOINED", "detail": f"ev-{i}"}
                for i in range(1005)
            ]
            returned_total = st.restore_timeline_events(oversized)
            self.assertEqual(returned_total, 1000)
            self.assertEqual(st.count_timeline_events(), 1000)

            # 4) P2: HostTableModel offline foreground achieves >= 4.5:1 in both themes & custom label font scales
            offline_host = HostRecord(
                ip="10.10.0.50", mac="aa:bb:cc:00:00:50", best_name="offline-srv", custom_label="Prod DB", diff_status="offline"
            )
            model = HostTableModel(st.get_colors, lambda: ("subtle", 24))
            model.set_hosts([offline_host])
            idx0 = model.index(0, 0)
            for mode, surface_hex in (("dark", DARK_TOKENS.surface), ("light", LIGHT_TOKENS.surface)):
                set_active_theme_mode(mode)
                fg_brush = model.data(idx0, Qt.ItemDataRole.ForegroundRole)
                ratio = wcag_contrast_ratio(fg_brush.color().name(), surface_hex)
                self.assertGreaterEqual(ratio, 4.5, f"Offline row contrast failed in {mode}: {ratio:.2f}:1")

            prev_font = QFont(self.app.font())
            try:
                big_font = QFont(prev_font)
                big_font.setPointSize(16)
                self.app.setFont(big_font)
                lbl_font = model.data(model.index(0, 1), Qt.ItemDataRole.FontRole)
                self.assertIsNotNone(lbl_font)
                self.assertGreaterEqual(lbl_font.pointSize(), 16)
                self.assertTrue(lbl_font.bold())
            finally:
                self.app.setFont(prev_font)

            # 5) P2: Focus rings present on HostDetailPanel pills and SwitchPanelDialog port buttons
            panel = HostDetailPanel(st.get_colors)
            panel.set_host(offline_host)
            self.assertIn("QPushButton:focus", panel.risk_pill.styleSheet())
            self.assertIn("QPushButton:focus", panel.cat_pill.styleSheet())
            panel.close()

            sw = HostRecord(ip="10.10.0.2", mac="aa:bb:cc:00:00:02", best_name="Core-SW", category="switch_ap")
            sw_dlg = SwitchPanelDialog(hosts=[sw], initial_switch_ip="10.10.0.2")
            try:
                sw_dlg._on_done({
                    "switch_ip": "10.10.0.2",
                    "summary": "1/1 ports up",
                    "ports": [
                        {
                            "name": "Gi0/1",
                            "descr": "GigabitEthernet0/1",
                            "up": True,
                            "admin_down": False,
                            "speed_label": "1G",
                            "poe_active": True,
                            "poe_status": "delivering",
                            "poe_watts": 7.5,
                            "poe_class": "Class 3",
                            "in_mb": 12.0,
                            "out_mb": 34.0,
                            "connected_hosts": [],
                        }
                    ],
                })
                self.assertEqual(sw_dlg.port_grid.count(), 1)
                port_btn = sw_dlg.port_grid.itemAt(0).widget()
                self.assertIn("QPushButton:focus", port_btn.styleSheet())
                self.assertIn("Gi0/1", port_btn.accessibleName())
            finally:
                sw_dlg.close()


if __name__ == "__main__":
    unittest.main()
