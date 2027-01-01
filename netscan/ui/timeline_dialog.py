"""Chronological Network Event Timeline & Per-Host Uptime History Dialog (PySide6)."""

from __future__ import annotations

import json
from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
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
        self.resize(980, 640)
        self._storage = storage
        self._target_range = target_range
        self._gateway_ip = gateway_ip
        self._on_select = on_select_host

        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        layout.addWidget(tabs, 1)

        # Tab 1: Event Timeline
        ev_tab = QWidget()
        ev_lay = QVBoxLayout(ev_tab)
        bar = QHBoxLayout()
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter events by IP, MAC, hostname, or detail...")
        self.filter_edit.textChanged.connect(self._reload_events)
        self.type_combo = QComboBox()
        for t in ("ALL", "HOST_JOINED", "HOST_OFFLINE", "MAC_CHANGED", "PORTS_CHANGED", "RISK_ESCALATED", "HOST_CHANGED"):
            self.type_combo.addItem(t)
        self.type_combo.currentIndexChanged.connect(self._reload_events)
        btn_exp = QPushButton("Export JSON")
        btn_exp.clicked.connect(self._export_events)
        btn_clr = QPushButton("Clear Timeline")
        btn_clr.clicked.connect(self._clear_events)
        bar.addWidget(self.filter_edit, 1)
        bar.addWidget(self.type_combo)
        bar.addWidget(btn_exp)
        bar.addWidget(btn_clr)
        ev_lay.addLayout(bar)

        self.ev_table = QTableWidget(0, 5)
        self.ev_table.setHorizontalHeaderLabels(["Timestamp", "Event", "IP Address", "Host Name", "Details"])
        self.ev_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.ev_table.verticalHeader().setVisible(False)
        self.ev_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ev_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ev_table.doubleClicked.connect(self._on_ev_dbl)
        ev_lay.addWidget(self.ev_table, 1)
        tabs.addTab(ev_tab, "Chronological Events")

        # Tab 2: Per-Host Uptime %
        up_tab = QWidget()
        up_lay = QVBoxLayout(up_tab)
        up_lay.addWidget(QLabel(f"<b>Observed Host Uptime %</b> for <code>{target_range or 'LAN'}</code> across recorded scans:"))
        self.up_table = QTableWidget(0, 2)
        self.up_table.setHorizontalHeaderLabels(["Host Identifier (MAC / IP)", "Uptime %"])
        self.up_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.up_table.verticalHeader().setVisible(False)
        self.up_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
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
        events = self._storage.get_timeline_events(
            limit=300,
            host_filter=self.filter_edit.text(),
            event_type=self.type_combo.currentText(),
        )
        sev_colors = {"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#38bdf8"}
        self.ev_table.setRowCount(len(events))
        for i, ev in enumerate(events):
            self.ev_table.setItem(i, 0, QTableWidgetItem(str(ev.get("timestamp", ""))))
            et_it = QTableWidgetItem(str(ev.get("event_type", "")))
            et_it.setForeground(QColor(sev_colors.get(str(ev.get("severity", "low")), "#94a3b8")))
            self.ev_table.setItem(i, 1, et_it)
            ip_it = QTableWidgetItem(str(ev.get("ip", "")))
            ip_it.setData(Qt.UserRole, str(ev.get("ip", "")))
            self.ev_table.setItem(i, 2, ip_it)
            self.ev_table.setItem(i, 3, QTableWidgetItem(str(ev.get("name", ""))))
            self.ev_table.setItem(i, 4, QTableWidgetItem(str(ev.get("detail", ""))))

    def _load_uptime(self) -> None:
        umap = self._storage.get_host_uptime_map(self._target_range, gateway_ip=self._gateway_ip)
        items = sorted(umap.items(), key=lambda kv: (-kv[1], kv[0]))
        self.up_table.setRowCount(len(items))
        for i, (hid, pct) in enumerate(items):
            self.up_table.setItem(i, 0, QTableWidgetItem(hid))
            pit = QTableWidgetItem(f"{pct:.1f}%")
            pit.setForeground(QColor("#22c55e" if pct >= 90 else ("#f59e0b" if pct >= 50 else "#ef4444")))
            self.up_table.setItem(i, 1, pit)

    def _on_ev_dbl(self, idx) -> None:
        it = self.ev_table.item(idx.row(), 2)
        if it and self._on_select:
            ip = it.data(Qt.UserRole)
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

    def _clear_events(self) -> None:
        res = QMessageBox.question(self, "Clear Timeline", "Clear all recorded chronological timeline events?")
        if res == QMessageBox.StandardButton.Yes:
            self._storage.clear_timeline_events()
            self._reload_events()
