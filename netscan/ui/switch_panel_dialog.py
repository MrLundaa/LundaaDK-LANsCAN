"""Visual Managed Switch Front-Panel Dialog (SNMPv2c & SNMPv3 USM + PoE Telemetry)."""

from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import QThread, Signal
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
    QTabWidget,
    QHeaderView,
    QVBoxLayout,
    QWidget,
)

from ..models import HostRecord
from ..snmp_telemetry import (
    SNMP_OID_PRESETS,
    explore_snmp_oid,
    query_switch_front_panel,
    query_switch_hardware_health,
)
from .theme import get_theme_tokens
from .workers import cleanup_qthread as _cleanup_qthread


class _SwitchQueryWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict[str, Any]) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            res = query_switch_front_panel(**self._kwargs)
            if not res.get("error"):
                hw_kwargs = {k: v for k, v in self._kwargs.items() if k != "hosts"}
                res["hardware"] = query_switch_hardware_health(**hw_kwargs)
        except Exception as exc:
            res = {
                "switch_ip": str(self._kwargs.get("switch_ip") or ""),
                "ports": [],
                "summary": str(exc),
                "error": str(exc),
            }
        self.done.emit(res)


class _OidWalkWorker(QThread):
    done = Signal(list, str)

    def __init__(self, kwargs: dict[str, Any]) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            self.done.emit(explore_snmp_oid(**self._kwargs), "")
        except Exception as exc:
            self.done.emit([], str(exc))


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
        self._oid_worker: _OidWalkWorker | None = None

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

        self.comm_edit = QLineEdit()
        self.comm_edit.setPlaceholderText("Community (v2c, avoid public)")
        self.comm_edit.setEchoMode(QLineEdit.Password)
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

        self.v3_priv = QLineEdit()
        self.v3_priv.setPlaceholderText("AES-128 Priv Pass (authPriv)")
        self.v3_priv.setEchoMode(QLineEdit.Password)
        self.v3_priv.setVisible(False)
        row1.addWidget(self.v3_priv, 1)

        self.query_btn = QPushButton("Query Switch")
        self.query_btn.setProperty("btnVariant", "primary")
        self.query_btn.clicked.connect(self._run_query)
        row1.addWidget(self.query_btn)

        self.guide_btn = QPushButton("Setup Guide ▸")
        self.guide_btn.setCheckable(True)
        self.guide_btn.setChecked(False)
        self.guide_btn.toggled.connect(self._toggle_guide)
        row1.addWidget(self.guide_btn)
        layout.addLayout(row1)

        tokens = get_theme_tokens()
        # Collapsible Switch SNMP Setup Guide (collapsed by default so primary controls stay prominent)
        self.guide_frame = QFrame()
        self.guide_frame.setObjectName("infoBanner")
        self.guide_frame.setVisible(False)
        gf_lay = QVBoxLayout(self.guide_frame)
        gf_lay.setContentsMargins(12, 8, 12, 8)
        guide_lbl = QLabel(
            f"<b style='color:{tokens.accent};'>First-Time Setup — How to Enable SNMP on Your Managed Switch (Read-Only):</b><br>"
            "• <b>Ubiquiti UniFi:</b> UniFi Network → <i>Settings → System → Advanced → SNMP</i> → Enable SNMPv1/v2c or SNMPv3, then Apply.<br>"
            "• <b>TP-Link Omada / JetStream:</b> <i>Settings → Services → SNMP</i> (or Switch Web UI → <i>SNMP → SNMP Config</i>) → Enable SNMPv2c/v3 read-only.<br>"
            "• <b>Netgear Smart / Managed:</b> Switch Web UI → <i>System → SNMP → SNMP Configuration</i> → Enable &amp; add Read-Only community.<br>"
            "• <b>Cisco / Aruba / HP:</b> CLI: <code>snmp-server community &lt;ro-string&gt; RO</code> (or configure an SNMPv3 USM SHA256/AES128 user).<br>"
            "• <b>MikroTik RouterOS:</b> WinBox/WebFig → <i>IP → SNMP</i> → check <b>Enabled</b> (UDP port 161 reachable from your LAN).<br>"
            f"<span style='color:{tokens.text_muted};'>Note: Unmanaged (dumb) switches do not have an IP address or SNMP and cannot report individual ports.</span>"
        )
        guide_lbl.setWordWrap(True)
        gf_lay.addWidget(guide_lbl)
        layout.addWidget(self.guide_frame)

        self.summary_lbl = QLabel("Select a managed switch, enter SNMPv2c/v3 credentials, and click <b>Query Switch</b> (click <b>Setup Guide ▸</b> if SNMP is not enabled yet).")
        self.summary_lbl.setWordWrap(True)
        self.summary_lbl.setObjectName("infoBanner")
        layout.addWidget(self.summary_lbl)

        tabs = QTabWidget()
        layout.addWidget(tabs, 1)

        # ---- Tab 1: Visual Front-Panel & Ports ----
        panel_tab = QWidget()
        pt_lay = QVBoxLayout(panel_tab)
        face_frame = QFrame()
        face_frame.setStyleSheet(
            f"QFrame {{ background: {tokens.canvas}; border: 2px solid {tokens.border_strong}; border-radius: 10px; }}"
        )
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
        pt_lay.addWidget(face_frame)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Port", "Link", "Speed", "PoE", "RX / TX (MB)", "Description", "Connected Host(s)"])
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        pt_lay.addWidget(self.table, 1)
        tabs.addTab(panel_tab, "Front-Panel & PoE Ports")

        # ---- Tab 2: Hardware Health & Interactive SNMP OID Explorer ----
        hw_tab = QWidget()
        hw_lay = QVBoxLayout(hw_tab)
        self.hw_summary_lbl = QLabel("Hardware Health (CPU %, Temp °C, Fans, PSU, SFP Optical dBm) populates automatically when you query a switch.")
        self.hw_summary_lbl.setObjectName("infoBanner")
        hw_lay.addWidget(self.hw_summary_lbl)

        self.sensor_table = QTableWidget(0, 4)
        self.sensor_table.setHorizontalHeaderLabels(["Sensor", "Category", "Reading", "Status"])
        self.sensor_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.sensor_table.verticalHeader().setVisible(False)
        self.sensor_table.setMaximumHeight(180)
        hw_lay.addWidget(self.sensor_table)

        oid_row = QHBoxLayout()
        oid_row.addWidget(QLabel("<b>Interactive OID Walker:</b>"))
        self.oid_preset = QComboBox()
        for lbl, oid_str in SNMP_OID_PRESETS:
            self.oid_preset.addItem(f"{lbl} ({oid_str})", oid_str)
        self.oid_preset.currentIndexChanged.connect(lambda: self.oid_edit.setText(str(self.oid_preset.currentData() or "")))
        oid_row.addWidget(self.oid_preset, 2)

        self.oid_edit = QLineEdit(SNMP_OID_PRESETS[0][1])
        self.oid_edit.setPlaceholderText("Root OID e.g. 1.3.6.1.2.1.1")
        oid_row.addWidget(self.oid_edit, 2)

        self.oid_walk_btn = QPushButton("Walk OID Subtree")
        self.oid_walk_btn.clicked.connect(self._run_oid_walk)
        oid_row.addWidget(self.oid_walk_btn)
        hw_lay.addLayout(oid_row)

        self.oid_table = QTableWidget(0, 3)
        self.oid_table.setHorizontalHeaderLabels(["OID", "Type", "Value"])
        self.oid_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.oid_table.verticalHeader().setVisible(False)
        hw_lay.addWidget(self.oid_table, 1)
        tabs.addTab(hw_tab, "Hardware Health & OID Explorer")

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.7;'>Legend: 🟢 Green = Link UP · ⚡ Amber Bolt = Delivering PoE · ⬛ Slate = Link DOWN / Admin Disabled</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

    def done(self, result: int) -> None:
        _cleanup_qthread(self._worker)
        _cleanup_qthread(self._oid_worker)
        super().done(result)

    def _toggle_guide(self, checked: bool) -> None:
        self.guide_frame.setVisible(checked)
        self.guide_btn.setText("Setup Guide ▾" if checked else "Setup Guide ▸")

    def _on_ver_changed(self) -> None:
        is_v3 = self.ver_combo.currentData() == "3"
        self.comm_edit.setVisible(not is_v3)
        self.v3_user.setVisible(is_v3)
        self.v3_pass.setVisible(is_v3)
        self.v3_proto.setVisible(is_v3)
        self.v3_priv.setVisible(is_v3)

    def _current_switch_ip(self) -> str:
        idx = self.sw_combo.currentIndex()
        data = self.sw_combo.itemData(idx) if idx >= 0 and self.sw_combo.currentText() == self.sw_combo.itemText(idx) else None
        return str(data or self.sw_combo.currentText()).split()[0].strip()

    def _validate_credentials(self) -> str:
        is_v3 = self.ver_combo.currentData() == "3"
        if is_v3:
            if not self.v3_user.text().strip():
                return "Enter an SNMPv3 username (refusing to fall back to SNMPv2c)."
            if self.v3_priv.text() and not self.v3_pass.text():
                return "SNMPv3 privacy requires an authentication password."
        elif not self.comm_edit.text().strip():
            return "Enter the SNMPv2c community string."
        return ""

    def _run_query(self) -> None:
        sw_ip = self._current_switch_ip()
        if not sw_ip:
            return
        cred_err = self._validate_credentials()
        if cred_err:
            tokens = get_theme_tokens()
            self.summary_lbl.setText(f"<span style='color:{tokens.warn_fg};'>{html.escape(cred_err)}</span>")
            return
        self.query_btn.setEnabled(False)
        self.query_btn.setText("Querying...")
        self.summary_lbl.setText(f"Querying {html.escape(sw_ip)} via SNMP{html.escape(str(self.ver_combo.currentData() or ''))}...")
        kwargs = {
            "switch_ip": sw_ip,
            "hosts": self._hosts,
            "snmp_version": str(self.ver_combo.currentData() or "2c"),
            "community": self.comm_edit.text().strip(),
            "v3_user": self.v3_user.text().strip(),
            "v3_auth_pass": self.v3_pass.text(),
            "v3_auth_proto": self.v3_proto.currentText(),
            "v3_priv_pass": self.v3_priv.text(),
        }
        self._worker = _SwitchQueryWorker(kwargs)
        self._worker.done.connect(self._on_done)
        self._worker.start()

    def _run_oid_walk(self) -> None:
        sw_ip = self._current_switch_ip()
        root_oid = self.oid_edit.text().strip()
        if not sw_ip or not root_oid:
            return
        cred_err = self._validate_credentials()
        if cred_err:
            tokens = get_theme_tokens()
            self.hw_summary_lbl.setText(f"<span style='color:{tokens.warn_fg};'>{html.escape(cred_err)}</span>")
            return
        self.oid_walk_btn.setEnabled(False)
        self.oid_walk_btn.setText("Walking...")
        kwargs = {
            "ip": sw_ip,
            "root_oid": root_oid,
            "snmp_version": str(self.ver_combo.currentData() or "2c"),
            "community": self.comm_edit.text().strip(),
            "v3_user": self.v3_user.text().strip(),
            "v3_auth_pass": self.v3_pass.text(),
            "v3_auth_proto": self.v3_proto.currentText(),
            "v3_priv_pass": self.v3_priv.text(),
        }
        self._oid_worker = _OidWalkWorker(kwargs)
        self._oid_worker.done.connect(self._on_oid_done)
        self._oid_worker.start()

    def _on_oid_done(self, rows: list[dict[str, str]], error: str = "") -> None:
        self.oid_walk_btn.setEnabled(True)
        self.oid_walk_btn.setText("Walk OID Subtree")
        if error:
            tokens = get_theme_tokens()
            self.hw_summary_lbl.setText(f"<span style='color:{tokens.warn_fg};'>SNMP Walk Error: {html.escape(str(error))}</span>")
        self.oid_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.oid_table.setItem(i, 0, QTableWidgetItem(str(r.get("oid", ""))))
            self.oid_table.setItem(i, 1, QTableWidgetItem(str(r.get("type", ""))))
            self.oid_table.setItem(i, 2, QTableWidgetItem(str(r.get("value", ""))))

    def _on_done(self, res: dict[str, Any]) -> None:
        tokens = get_theme_tokens()
        self.query_btn.setEnabled(True)
        self.query_btn.setText("Query Switch")
        ports = res.get("ports") or []
        if res.get("error"):
            self.summary_lbl.setText(f"<span style='color:{tokens.warn_fg};'>{html.escape(str(res.get('summary', res['error'])))}</span>")
        else:
            self.summary_lbl.setText(f"<b>{html.escape(str(res['switch_ip']))}</b> &nbsp;|&nbsp; {html.escape(str(res.get('summary', '')))}")
            if ports:
                self.guide_btn.setChecked(False)

        # Rebuild visual RJ45/SFP faceplate (2 rows of 12/24 like a real rack switch!)
        while self.port_grid.count():
            it = self.port_grid.takeAt(0)
            if it.widget():
                w = it.widget()
                w.hide()
                w.setParent(None)
                w.deleteLater()

        base_pt = self.font().pointSize() if self.font().pointSize() > 0 else 10
        mono = QFont("Monospace")
        mono.setPointSize(max(9, base_pt - 1))
        mono.setStyleHint(QFont.StyleHint.TypeWriter)
        mono.setBold(True)
        for i, p in enumerate(ports[:64]):
            row = i % 2  # Odd ports top row, even ports bottom row (real switch faceplate layout!)
            col = i // 2
            up = bool(p["up"])
            poe = bool(p["poe_active"])
            bg = tokens.ok_bg if up else tokens.neutral_bg
            fg = tokens.ok_fg if up else tokens.neutral_fg
            border = tokens.warn_border if poe else (tokens.ok_border if up else tokens.neutral_border)
            led = "🟢" if up else ("⛔" if p["admin_down"] else "⚫")
            bolt = "⚡" if poe else ""
            spd = p["speed_label"] if up else "DOWN"
            btn = QPushButton(f"{led}{bolt}\n{p['name'][:8]}\n{spd}")
            btn.setFont(mono)
            btn.setMinimumSize(74, 66)
            btn.setAccessibleName(f"Port {p['name']}, {'UP' if up else 'DOWN'}, {spd}")
            btn.setStyleSheet(
                f"QPushButton {{ background: {bg}; color: {fg}; border: 2px solid {border}; border-radius: 6px; padding: 3px; }}"
                f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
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

        hw = res.get("hardware") or {}
        if hw:
            self.hw_summary_lbl.setText(f"<b>{res.get('switch_ip', '')} Hardware Health:</b> {hw.get('summary', '')}")
            sensors = hw.get("sensors") or []
            self.sensor_table.setRowCount(len(sensors))
            for i, s in enumerate(sensors):
                self.sensor_table.setItem(i, 0, QTableWidgetItem(str(s.get("name", ""))))
                self.sensor_table.setItem(i, 1, QTableWidgetItem(str(s.get("category", ""))))
                self.sensor_table.setItem(i, 2, QTableWidgetItem(str(s.get("display", ""))))
                self.sensor_table.setItem(i, 3, QTableWidgetItem("OK" if s.get("ok") else "FAULT"))
