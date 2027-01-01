"""Chronological Network Event Timeline & Per-Host Uptime History Dialog (PySide6)."""

from __future__ import annotations

import json
from typing import Any, Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..storage import StorageManager
from .theme import get_theme_tokens

EVENT_TYPE_LABELS: dict[str, str] = {
    "ALL": "All Events",
    "HOST_JOINED": "Device Joined",
    "HOST_OFFLINE": "Device Went Offline",
    "MAC_CHANGED": "MAC Address Changed",
    "PORTS_CHANGED": "Open Ports Changed",
    "RISK_ESCALATED": "Risk Level Escalated",
    "HOST_CHANGED": "Host Details Changed",
    "IP_CONFLICT": "IP Address Conflict",
    "ISP_OUTAGE": "ISP Outage",
    "ISP_RECOVERED": "ISP Recovered",
    "SERVICE_DOWN": "Service Down",
    "SERVICE_UP": "Service Recovered",
}

TIMELINE_DISPLAY_LIMIT = 300


def format_event_type_label(raw_type: str) -> str:
    code = (raw_type or "").strip().upper()
    if code in EVENT_TYPE_LABELS:
        return EVENT_TYPE_LABELS[code]
    return code.replace("_", " ").title() if code else "Event"


class TimelineDialog(QDialog):
    """Searchable chronological log of joins, departures, MAC/port changes, risk escalations + Uptime %."""

    def __init__(
        self,
        storage: StorageManager,
        target_range: str = "",
        gateway_ip: str = "",
        on_select_host: Callable[[str], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Network Event Timeline & Uptime History")
        self.resize(1000, 660)
        self._storage = storage
        self._target_range = target_range
        self._gateway_ip = gateway_ip
        self._on_select = on_select_host
        self._undo_snapshot: list[dict[str, Any]] = []

        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        layout.addWidget(tabs, 1)

        # Tab 1: Event Timeline
        ev_tab = QWidget()
        ev_lay = QVBoxLayout(ev_tab)
        bar = QHBoxLayout()
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter events by IP, MAC, hostname, or detail...")
        self.filter_edit.setAccessibleName("Filter timeline events")
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self._reload_events)
        self.type_combo = QComboBox()
        self.type_combo.setAccessibleName("Filter by event type")
        for code in (
            "ALL",
            "HOST_JOINED",
            "HOST_OFFLINE",
            "MAC_CHANGED",
            "PORTS_CHANGED",
            "RISK_ESCALATED",
            "HOST_CHANGED",
            "IP_CONFLICT",
            "ISP_OUTAGE",
            "ISP_RECOVERED",
            "SERVICE_DOWN",
            "SERVICE_UP",
        ):
            self.type_combo.addItem(format_event_type_label(code), code)
        self.type_combo.currentIndexChanged.connect(self._reload_events)
        btn_exp = QPushButton("Export JSON")
        btn_exp.clicked.connect(self._export_events)
        btn_clr = QPushButton("Clear Timeline")
        btn_clr.setProperty("btnVariant", "danger")
        btn_clr.clicked.connect(self._clear_events)
        bar.addWidget(self.filter_edit, 1)
        bar.addWidget(self.type_combo)
        bar.addWidget(btn_exp)
        bar.addWidget(btn_clr)
        ev_lay.addLayout(bar)

        # Safe Undo Clear banner (preserves any new events recorded after clearing)
        self.undo_banner = QFrame()
        self.undo_banner.setProperty("bannerTone", "warn")
        self.undo_banner.setVisible(False)
        ub_lay = QHBoxLayout(self.undo_banner)
        ub_lay.setContentsMargins(10, 6, 10, 6)
        self.undo_lbl = QLabel("")
        self.undo_lbl.setWordWrap(True)
        self.undo_btn = QPushButton("Undo Clear")
        self.undo_btn.setProperty("btnVariant", "primary")
        self.undo_btn.clicked.connect(self._undo_clear_events)
        ub_lay.addWidget(self.undo_lbl, 1)
        ub_lay.addWidget(self.undo_btn)
        ev_lay.addWidget(self.undo_banner)

        # Result count & limit explanation banner
        self.limit_lbl = QLabel("")
        self.limit_lbl.setWordWrap(True)
        self.limit_lbl.setObjectName("infoBanner")
        ev_lay.addWidget(self.limit_lbl)

        self.ev_table = QTableWidget(0, 5)
        self.ev_table.setHorizontalHeaderLabels(["Timestamp", "Event", "IP Address", "Host Name", "Details"])
        self.ev_table.setAccessibleName("Network Event Timeline Table")
        ev_hdr = self.ev_table.horizontalHeader()
        for col in range(4):
            ev_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        ev_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.ev_table.verticalHeader().setVisible(False)
        self.ev_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ev_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ev_table.setAlternatingRowColors(True)
        self.ev_table.doubleClicked.connect(self._on_ev_dbl)
        ev_lay.addWidget(self.ev_table, 1)
        tabs.addTab(ev_tab, "Chronological Events")

        # Tab 2: Per-Host Uptime %
        up_tab = QWidget()
        up_lay = QVBoxLayout(up_tab)
        up_lay.addWidget(QLabel(f"<b>Observed Host Uptime %</b> for <code>{target_range or 'LAN'}</code> across recorded scans:"))
        self.up_table = QTableWidget(0, 2)
        self.up_table.setHorizontalHeaderLabels(["Host Identifier (MAC / IP)", "Uptime %"])
        self.up_table.setAccessibleName("Host Uptime Table")
        self.up_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.up_table.verticalHeader().setVisible(False)
        self.up_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.up_table.setAlternatingRowColors(True)
        up_lay.addWidget(self.up_table, 1)
        tabs.addTab(up_tab, "Host Uptime %")

        foot = QHBoxLayout()
        foot.addStretch(1)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        foot.addWidget(btn_close)
        layout.addLayout(foot)

        self._reload_events()
        self._load_uptime()

    def _reload_events(self) -> None:
        tokens = get_theme_tokens()
        hf = self.filter_edit.text()
        et_code = str(self.type_combo.currentData() or "ALL")
        total_matching = self._storage.count_timeline_events(host_filter=hf, event_type=et_code)
        events = self._storage.get_timeline_events(
            limit=TIMELINE_DISPLAY_LIMIT,
            host_filter=hf,
            event_type=et_code,
        )
        if total_matching == 0:
            self.limit_lbl.setText(
                "No recorded timeline events match the current filter. Events appear automatically as scans detect joins, departures, or changes."
            )
        elif total_matching > len(events):
            self.limit_lbl.setText(
                f"<b>Showing newest {len(events)} of {total_matching} matching event(s)</b> "
                f"(display capped at {TIMELINE_DISPLAY_LIMIT} for responsiveness — refine your filter or click Export JSON to view all)."
            )
        else:
            self.limit_lbl.setText(f"Showing <b>{len(events)}</b> of <b>{total_matching}</b> recorded event(s).")

        sev_colors = {
            "critical": tokens.danger_fg,
            "high": tokens.danger_fg,
            "medium": tokens.warn_fg,
            "low": tokens.info_fg,
        }
        self.ev_table.setRowCount(len(events))
        for i, ev in enumerate(events):
            self.ev_table.setItem(i, 0, QTableWidgetItem(str(ev.get("timestamp", ""))))
            raw_code = str(ev.get("event_type", ""))
            et_it = QTableWidgetItem(format_event_type_label(raw_code))
            et_it.setToolTip(f"Event code: {raw_code}")
            et_it.setForeground(QColor(sev_colors.get(str(ev.get("severity", "low")).lower(), tokens.text_primary)))
            self.ev_table.setItem(i, 1, et_it)
            ip_it = QTableWidgetItem(str(ev.get("ip", "")))
            ip_it.setData(Qt.ItemDataRole.UserRole, str(ev.get("ip", "")))
            self.ev_table.setItem(i, 2, ip_it)
            self.ev_table.setItem(i, 3, QTableWidgetItem(str(ev.get("name", ""))))
            self.ev_table.setItem(i, 4, QTableWidgetItem(str(ev.get("detail", ""))))

    def _load_uptime(self) -> None:
        tokens = get_theme_tokens()
        umap = self._storage.get_host_uptime_map(self._target_range, gateway_ip=self._gateway_ip)
        items = sorted(umap.items(), key=lambda kv: (-kv[1], kv[0]))
        self.up_table.setRowCount(len(items))
        for i, (hid, pct) in enumerate(items):
            self.up_table.setItem(i, 0, QTableWidgetItem(hid))
            pit = QTableWidgetItem(f"{pct:.1f}%")
            pit.setForeground(QColor(tokens.ok_fg if pct >= 90 else (tokens.warn_fg if pct >= 50 else tokens.danger_fg)))
            self.up_table.setItem(i, 1, pit)

    def _on_ev_dbl(self, idx) -> None:
        it = self.ev_table.item(idx.row(), 2)
        if it and self._on_select:
            ip = it.data(Qt.ItemDataRole.UserRole)
            if ip:
                self._on_select(str(ip))
                self.accept()

    def _export_events(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Event Timeline", "lanscan-timeline.json", "JSON (*.json)")
        if not path:
            return
        events = self._storage.get_timeline_events(limit=1000)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(events, f, indent=2, ensure_ascii=False)

    def _snapshot_and_clear_for_undo(self) -> int:
        """Accumulate currently stored events into _undo_snapshot and clear storage."""
        newly_cleared = self._storage.get_timeline_events(limit=1000)
        seen: set[tuple[str, str, str, str, str]] = set()
        combined: list[dict[str, Any]] = []
        for ev in list(newly_cleared) + list(self._undo_snapshot):
            if not isinstance(ev, dict):
                continue
            key = (
                str(ev.get("timestamp", "")),
                str(ev.get("event_type", "")).upper(),
                str(ev.get("ip", "")),
                str(ev.get("mac", "")),
                str(ev.get("detail", "")),
            )
            if key in seen:
                continue
            seen.add(key)
            combined.append(ev)
        combined.sort(key=lambda e: str(e.get("timestamp", "")), reverse=True)
        self._undo_snapshot = combined[:1000]
        self._storage.clear_timeline_events()
        self.undo_lbl.setText(
            f"Cleared timeline ({len(self._undo_snapshot)} event(s) available to restore). "
            "New events continue recording; Undo merges safely."
        )
        self.undo_banner.setVisible(bool(self._undo_snapshot))
        self._reload_events()
        return len(self._undo_snapshot)

    def _clear_events(self) -> None:
        total = self._storage.count_timeline_events()
        if total == 0:
            return
        res = QMessageBox.question(
            self,
            "Clear Timeline",
            f"Clear all {total} recorded chronological timeline event(s)?\n\n"
            "You can click Undo Clear in this dialog to restore them without losing any newly recorded events.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if res == QMessageBox.StandardButton.Yes:
            self._snapshot_and_clear_for_undo()

    def _undo_clear_events(self) -> None:
        if not self._undo_snapshot:
            return
        self._storage.restore_timeline_events(self._undo_snapshot)
        self._undo_snapshot = []
        self.undo_banner.setVisible(False)
        self._reload_events()
