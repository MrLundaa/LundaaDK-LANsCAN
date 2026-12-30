"""Visual Managed Switch Front-Panel Dialog (SNMPv2c & SNMPv3 USM + PoE Telemetry)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QVBoxLayout,
    QWidget,
)

from ..models import HostRecord
from ..snmp_telemetry import query_switch_front_panel


class _SwitchQueryWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict[str, Any]) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        res = query_switch_front_panel(**self._kwargs)
        self.done.emit(res)


class SwitchPanelDialog(QDialog):
    """Visual Front-Panel Switch Faceplate with per-port Link LED, Speed, PoE Watts & Connected Host."""

    def __init__(
        self,
        hosts: list[HostRecord],
        initial_switch_ip: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Visual Switch Front-Panel (SNMPv2c / SNMPv3 & PoE)")
        self.resize(1040, 680)
        self._hosts = list(hosts)
        self._worker: _SwitchQueryWorker | None = None

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Controls Row 1: Switch selector + SNMP version + Auth
        row1 = QHBoxLayout()
        row1.addWidget(QLabel("<b>Switch IP:</b>"))
        self.sw_combo = QComboBox()
        self.sw_combo.setEditable(True)
        switches = [h for h in self._hosts if h.category in ("switch_ap", "router_gw") or h.snmp]
        for sw in switches:
            self.sw_combo.addItem(f"{sw.ip} — {sw.display_name()[:24]}", sw.ip)
        if initial_switch_ip:
            idx = self.sw_combo.findData(initial_switch_ip)
            if idx >= 0:
                self.sw_combo.setCurrentIndex(idx)
            else:
                self.sw_combo.setEditText(initial_switch_ip)
        row1.addWidget(self.sw_combo, 2)

        row1.addWidget(QLabel("SNMP:"))
        self.ver_combo = QComboBox()
        self.ver_combo.addItem("v2c", "2c")
        self.ver_combo.addItem("v3 (USM)", "3")
        self.ver_combo.currentIndexChanged.connect(self._on_ver_changed)
        row1.addWidget(self.ver_combo)

        self.comm_edit = QLineEdit("public")
        self.comm_edit.setPlaceholderText("Community (v2c)")
        row1.addWidget(self.comm_edit, 1)

        self.v3_user = QLineEdit()
        self.v3_user.setPlaceholderText("SNMPv3 Username")
        self.v3_user.setVisible(False)
        row1.addWidget(self.v3_user, 1)

        self.v3_pass = QLineEdit()
        self.v3_pass.setPlaceholderText("Auth Pass (optional)")
        self.v3_pass.setEchoMode(QLineEdit.Password)
        self.v3_pass.setVisible(False)
        row1.addWidget(self.v3_pass, 1)

        self.v3_proto = QComboBox()
        self.v3_proto.addItems(["SHA256", "SHA1", "MD5"])
        self.v3_proto.setVisible(False)
        row1.addWidget(self.v3_proto)

        self.query_btn = QPushButton("Query Switch")
        self.query_btn.clicked.connect(self._run_query)
        row1.addWidget(self.query_btn)
        layout.addLayout(row1)

        self.summary_lbl = QLabel("Select a managed switch and click <b>Query Switch</b> to render live physical port LEDs, speeds, PoE status, and connected devices.")
        self.summary_lbl.setStyleSheet("padding: 6px 10px; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px;")
        layout.addWidget(self.summary_lbl)

        # Visual Chassis Faceplate (scroll area with RJ45/SFP port blocks!)
        face_frame = QFrame()
        face_frame.setStyleSheet("QFrame { background: #0b1120; border: 2px solid #334155; border-radius: 10px; }")
        ff_lay = QVBoxLayout(face_frame)
        self.port_scroll = QScrollArea()
        self.port_scroll.setWidgetResizable(True)
        self.port_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.port_scroll.setMinimumHeight(210)
        self.port_holder = QWidget()
        self.port_grid = QGridLayout(self.port_holder)
        self.port_grid.setSpacing(6)
        self.port_scroll.setWidget(self.port_holder)
        ff_lay.addWidget(self.port_scroll)
        layout.addWidget(face_frame)

        # Detailed Port Table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Port", "Link", "Speed", "PoE", "RX / TX (MB)", "Description", "Connected Host(s)"])
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table, 1)

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.7;'>Legend: 🟢 Green = Link UP · ⚡ Amber Bolt = Delivering PoE · ⬛ Slate = Link DOWN / Admin Disabled</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

    def _on_ver_changed(self) -> None:
        is_v3 = self.ver_combo.currentData() == "3"
        self.comm_edit.setVisible(not is_v3)
        self.v3_user.setVisible(is_v3)
        self.v3_pass.setVisible(is_v3)
        self.v3_proto.setVisible(is_v3)

    def _run_query(self) -> None:
        idx = self.sw_combo.currentIndex()
        data = self.sw_combo.itemData(idx) if idx >= 0 and self.sw_combo.currentText() == self.sw_combo.itemText(idx) else None
        sw_ip = str(data or self.sw_combo.currentText()).split()[0].strip()
        if not sw_ip:
            return
        self.query_btn.setEnabled(False)
        self.query_btn.setText("Querying...")
        self.summary_lbl.setText(f"Querying {sw_ip} via SNMP{self.ver_combo.currentData()}...")
        kwargs = {
            "switch_ip": sw_ip,
            "hosts": self._hosts,
            "snmp_version": str(self.ver_combo.currentData() or "2c"),
            "community": self.comm_edit.text().strip() or "public",
            "v3_user": self.v3_user.text().strip(),
            "v3_auth_pass": self.v3_pass.text(),
            "v3_auth_proto": self.v3_proto.currentText(),
        }
        self._worker = _SwitchQueryWorker(kwargs)
        self._worker.done.connect(self._on_done)
        self._worker.start()

    def _on_done(self, res: dict[str, Any]) -> None:
        self.query_btn.setEnabled(True)
        self.query_btn.setText("Query Switch")
        ports = res.get("ports") or []
        if res.get("error"):
            self.summary_lbl.setText(f"<span style='color:#f59e0b;'>{res.get('summary', res['error'])}</span>")
        else:
            self.summary_lbl.setText(f"<b>{res['switch_ip']}</b> &nbsp;|&nbsp; {res.get('summary', '')}")

        # Rebuild visual RJ45/SFP faceplate (2 rows of 12/24 like a real rack switch!)
        while self.port_grid.count():
            it = self.port_grid.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

        mono = QFont("Monospace", 8)
        mono.setBold(True)
        for i, p in enumerate(ports[:64]):
            row = i % 2  # Odd ports top row, even ports bottom row (real switch faceplate layout!)
            col = i // 2
            up = bool(p["up"])
            poe = bool(p["poe_active"])
            bg = "#0f2e1f" if up else "#111827"
            border = "#f59e0b" if poe else ("#22c55e" if up else "#334155")
            led = "🟢" if up else ("⛔" if p["admin_down"] else "⚫")
            bolt = "⚡" if poe else ""
            spd = p["speed_label"] if up else "DOWN"
            btn = QPushButton(f"{led}{bolt}\n{p['name'][:8]}\n{spd}")
            btn.setFont(mono)
            btn.setMinimumSize(68, 62)
            btn.setStyleSheet(
                f"QPushButton {{ background: {bg}; color: {'#f8fafc' if up else '#64748b'}; border: 2px solid {border}; border-radius: 6px; font-size: 9px; }}"
            )
            poe_tip = f"\nPoE: {p['poe_status']} {p['poe_watts']}W {p['poe_class']}" if poe else ""
            conn_tip = "\nConnected: " + ", ".join(p["connected_hosts"]) if p["connected_hosts"] else ""
            btn.setToolTip(f"{p['name']} ({p['descr']})\nStatus: {'UP' if up else 'DOWN'} · Speed: {spd}{poe_tip}{conn_tip}")
            self.port_grid.addWidget(btn, row, col)

        self.table.setRowCount(len(ports))
        for i, p in enumerate(ports):
            self.table.setItem(i, 0, QTableWidgetItem(p["name"]))
            self.table.setItem(i, 1, QTableWidgetItem("UP" if p["up"] else ("ADMIN DOWN" if p["admin_down"] else "DOWN")))
            self.table.setItem(i, 2, QTableWidgetItem(p["speed_label"]))
            poe_s = (f"{p['poe_watts']}W" if p.get("poe_watts") else p.get("poe_class") or p.get("poe_status")) if p["poe_active"] else "—"
            self.table.setItem(i, 3, QTableWidgetItem(poe_s))
            self.table.setItem(i, 4, QTableWidgetItem(f"{p['in_mb']} / {p['out_mb']}"))
            self.table.setItem(i, 5, QTableWidgetItem(p["descr"]))
            self.table.setItem(i, 6, QTableWidgetItem(", ".join(p["connected_hosts"]) or "—"))
