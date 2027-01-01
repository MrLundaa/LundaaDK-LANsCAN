"""Smart right-hand Host Inspector panel with quick actions, security findings, custom notes, and protocol details."""

from __future__ import annotations

import html
import sys

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QAction, QColor, QFont
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLayout,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..models import CATEGORIES, CATEGORY_LABELS, DISCOVERY_LABELS, HostRecord
from ..security import RISK_LEVEL_GUIDE
from .color_utils import contrast_text, pill_stylesheet
from .theme import get_theme_tokens


class FlowLayout(QLayout):
    """Simple wrapping flow layout for color-coded discovery evidence pills."""

    def __init__(self, parent=None, margin: int = 0, spacing: int = 5) -> None:
        super().__init__(parent)
        self._items = []
        self._spacing = spacing
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int):
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def takeAt(self, index: int):
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self._do_layout(width, test_only=True)

    def setGeometry(self, rect) -> None:
        super().setGeometry(rect)
        self._do_layout(rect.width(), test_only=False, origin=(rect.x(), rect.y()))

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        from PySide6.QtCore import QSize
        w = 0
        h = 0
        for it in self._items:
            s = it.minimumSize()
            w = max(w, s.width())
            h = max(h, s.height())
        m = self.contentsMargins()
        return QSize(w + m.left() + m.right(), h + m.top() + m.bottom())

    def _do_layout(self, width: int, test_only: bool, origin: tuple[int, int] = (0, 0)) -> int:
        from PySide6.QtCore import QPoint, QRect
        m = self.contentsMargins()
        x = origin[0] + m.left()
        y = origin[1] + m.top()
        line_h = 0
        right_edge = origin[0] + width - m.right()

        for it in self._items:
            sz = it.sizeHint()
            next_x = x + sz.width() + self._spacing
            if next_x - self._spacing > right_edge and line_h > 0:
                x = origin[0] + m.left()
                y += line_h + self._spacing
                next_x = x + sz.width() + self._spacing
                line_h = 0
            if not test_only:
                it.setGeometry(QRect(QPoint(x, y), sz))
            x = next_x
            line_h = max(line_h, sz.height())
        return (y - origin[1]) + line_h + m.bottom()


class HostDetailPanel(QWidget):
    """Rich detail, security & action inspector for the currently selected host."""

    open_url_requested = Signal(str)
    ssh_requested = Signal(object)
    ssh_inspect_requested = Signal(object)
    win_inspect_requested = Signal(object)
    remote_power_requested = Signal(object)
    config_backup_requested = Signal(object)
    switch_panel_requested = Signal(object)
    custom_action_requested = Signal(object)
    rdp_requested = Signal(object)
    vnc_requested = Signal(object)
    smb_requested = Signal(object)
    sftp_requested = Signal(object)
    ping_requested = Signal(object)
    ping_diag_requested = Signal(object)
    wol_requested = Signal(object)
    deep_scan_requested = Signal(object)
    security_audit_requested = Signal(object)
    copy_text_requested = Signal(str, str)
    annotation_saved = Signal(object, str, str, str)
    category_quick_changed = Signal(object, str)
    manage_categories_requested = Signal()
    finding_suppressed_changed = Signal(object, str, bool)  # (host, title, suppress)

    def __init__(self, get_colors_fn, parent=None, get_all_categories_fn=None, get_category_label_fn=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn
        self._get_all_categories = get_all_categories_fn or (lambda: list(CATEGORIES))
        self._get_category_label = get_category_label_fn or (lambda k: CATEGORY_LABELS.get(k, k))
        self._host: HostRecord | None = None
        self._build_ui()
        self.clear()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(self.scroll)

        self.content = QWidget()
        self.vbox = QVBoxLayout(self.content)
        self.vbox.setContentsMargins(10, 8, 10, 10)
        self.vbox.setSpacing(10)
        self.scroll.setWidget(self.content)

        self.empty_label = QLabel(
            "Select a host in the table to inspect open ports, security findings, DNS records, and quick actions.\n"
            "Tip: Use arrow keys in the host table or press Ctrl+F to filter."
        )
        self.empty_label.setObjectName("mutedCaption")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.empty_label.setContentsMargins(18, 28, 18, 28)
        self.vbox.addWidget(self.empty_label)

        self.body = QWidget()
        body_lay = QVBoxLayout(self.body)
        body_lay.setContentsMargins(0, 0, 0, 0)
        body_lay.setSpacing(10)
        self.vbox.addWidget(self.body)

        # 1) Header Card
        self.header_card = QFrame()
        self.header_card.setObjectName("hostDetailHeaderCard")
        self.header_card.setFrameShape(QFrame.Shape.StyledPanel)
        hc_lay = QVBoxLayout(self.header_card)
        hc_lay.setContentsMargins(10, 10, 10, 10)
        hc_lay.setSpacing(6)

        self.name_label = QLabel()
        f = QFont(self.font())
        base_pt = f.pointSize() if f.pointSize() > 0 else 10
        f.setPointSize(max(12, int(round(base_pt * 1.2))))
        f.setBold(True)
        self.name_label.setFont(f)
        self.name_label.setWordWrap(True)
        self.name_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hc_lay.addWidget(self.name_label)

        badge_row = QHBoxLayout()
        badge_row.setContentsMargins(0, 0, 0, 0)
        badge_row.setSpacing(6)
        self.risk_pill = QPushButton()
        self.risk_pill.setFlat(True)
        self.risk_pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self.risk_pill.setToolTip("Click to view security findings & explanations")
        self.risk_pill.clicked.connect(self.focus_security_tab)
        badge_row.addWidget(self.risk_pill)

        self.status_pill = QLabel()
        self.status_pill.setVisible(False)
        badge_row.addWidget(self.status_pill)
        badge_row.addStretch(1)
        hc_lay.addLayout(badge_row)

        meta_grid = QGridLayout()
        meta_grid.setVerticalSpacing(4)
        meta_grid.setHorizontalSpacing(8)
        self.ip_val = QLabel()
        self.ip_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.mac_val = QLabel()
        self.mac_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.vendor_val = QLabel()
        self.vendor_val.setWordWrap(True)
        self.vendor_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.os_val = QLabel()
        self.os_val.setWordWrap(True)
        self.fw_val = QLabel()
        self.fw_val.setWordWrap(True)
        self.swport_lbl = QLabel("<b>Switch Port:</b>")
        self.swport_val = QLabel()
        self.swport_val.setWordWrap(True)
        self.swport_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.cat_pill = QPushButton()
        self.cat_pill.setFlat(True)
        self.cat_pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cat_pill.setToolTip("Click to change this device's category or create a custom category")
        self.cat_pill.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.cat_pill.clicked.connect(self._on_cat_pill_clicked)

        meta_grid.addWidget(QLabel("<b>IP / RTT:</b>"), 0, 0)
        meta_grid.addWidget(self.ip_val, 0, 1)
        meta_grid.addWidget(QLabel("<b>MAC:</b>"), 1, 0)
        meta_grid.addWidget(self.mac_val, 1, 1)
        meta_grid.addWidget(QLabel("<b>Vendor:</b>"), 2, 0)
        meta_grid.addWidget(self.vendor_val, 2, 1)
        meta_grid.addWidget(QLabel("<b>OS:</b>"), 3, 0)
        meta_grid.addWidget(self.os_val, 3, 1)
        meta_grid.addWidget(QLabel("<b>Firewall:</b>"), 4, 0)
        meta_grid.addWidget(self.fw_val, 4, 1)
        meta_grid.addWidget(self.swport_lbl, 5, 0)
        meta_grid.addWidget(self.swport_val, 5, 1)
        meta_grid.addWidget(QLabel("<b>Category:</b>"), 6, 0)
        meta_grid.addWidget(self.cat_pill, 6, 1, Qt.AlignmentFlag.AlignLeft)
        meta_grid.setColumnStretch(1, 1)
        hc_lay.addLayout(meta_grid)

        self.game_banner = QLabel()
        self.game_banner.setWordWrap(True)
        self.game_banner.setVisible(False)
        hc_lay.addWidget(self.game_banner)

        self.diff_banner = QLabel()
        self.diff_banner.setWordWrap(True)
        self.diff_banner.setVisible(False)
        hc_lay.addWidget(self.diff_banner)

        body_lay.addWidget(self.header_card)

        # 2) Quick Action Buttons (Grouped: Connect · Inspect & Audit · Utilities & Admin)
        actions_frame = QFrame()
        actions_frame.setFrameShape(QFrame.Shape.StyledPanel)
        act_outer = QVBoxLayout(actions_frame)
        act_outer.setContentsMargins(8, 8, 8, 8)
        act_outer.setSpacing(6)

        conn_box = QGroupBox("Connect")
        conn_grid = QGridLayout(conn_box)
        conn_grid.setContentsMargins(6, 6, 6, 6)
        conn_grid.setSpacing(6)

        insp_box = QGroupBox("Inspect && Audit")
        insp_grid = QGridLayout(insp_box)
        insp_grid.setContentsMargins(6, 6, 6, 6)
        insp_grid.setSpacing(6)

        admin_box = QGroupBox("Utilities && Admin")
        admin_grid = QGridLayout(admin_box)
        admin_grid.setContentsMargins(6, 6, 6, 6)
        admin_grid.setSpacing(6)

        self.web_btn = QPushButton("Open Web UI")
        self.web_btn.clicked.connect(self._on_web_clicked)
        self.ssh_btn = QPushButton("SSH (Terminal)" if sys.platform == "win32" else "SSH (Konsole)")
        self.ssh_btn.clicked.connect(lambda: self._host and self.ssh_requested.emit(self._host))
        self.ping_btn = QPushButton("Ping (5×)")
        self.ping_btn.setToolTip("Run live 5-packet ICMP Ping diagnostics inline (right-click host for continuous terminal ping)")
        self.ping_btn.clicked.connect(lambda: self._host and self.ping_diag_requested.emit(self._host))
        self.wol_btn = QPushButton("Wake-on-LAN")
        self.wol_btn.setToolTip("Broadcast a Wake-on-LAN magic packet (UDP :9) to this device's MAC address")
        self.wol_btn.clicked.connect(lambda: self._host and self.wol_requested.emit(self._host))
        self.deep_btn = QPushButton("Deep Scan (1–65535)")
        self.deep_btn.clicked.connect(lambda: self._host and self.deep_scan_requested.emit(self._host))
        self.audit_btn = QPushButton("Security Audit (NSE)")
        self.audit_btn.clicked.connect(lambda: self._host and self.security_audit_requested.emit(self._host))
        self.copy_ip_btn = QPushButton("Copy IP")
        self.copy_ip_btn.clicked.connect(lambda: self._host and self.copy_text_requested.emit(self._host.ip, "IP"))
        self.copy_mac_btn = QPushButton("Copy MAC")
        self.copy_mac_btn.clicked.connect(lambda: self._host and self.copy_text_requested.emit(self._host.mac, "MAC"))

        self.rdp_btn = QPushButton("Open RDP (:3389)")
        self.rdp_btn.setToolTip("Launch native Remote Desktop client (mstsc / remmina / xfreerdp / krdc)")
        self.rdp_btn.clicked.connect(lambda: self._host and self.rdp_requested.emit(self._host))
        self.vnc_btn = QPushButton("Open VNC (:5900)")
        self.vnc_btn.setToolTip("Launch native VNC viewer (vncviewer / krdc / remmina / Screen Sharing)")
        self.vnc_btn.clicked.connect(lambda: self._host and self.vnc_requested.emit(self._host))
        self.smb_btn = QPushButton("Browse SMB Shares")
        self.smb_btn.setToolTip("Open smb:// or \\\\IP file shares in your OS file manager")
        self.smb_btn.clicked.connect(lambda: self._host and self.smb_requested.emit(self._host))
        self.sftp_btn = QPushButton("Open SFTP")
        self.sftp_btn.setToolTip("Open sftp:// in your OS file manager or FileZilla")
        self.sftp_btn.clicked.connect(lambda: self._host and self.sftp_requested.emit(self._host))
        self.ssh_inspect_btn = QPushButton("SSH Inspect (Linux/macOS)")
        self.ssh_inspect_btn.setToolTip("Opt-in read-only SSH inspection using your existing SSH keys (OS, CPU, RAM, Disk, Docker)")
        self.ssh_inspect_btn.clicked.connect(lambda: self._host and self.ssh_inspect_requested.emit(self._host))
        self.win_inspect_btn = QPushButton("WinRM / PS Inspect (Win)")
        self.win_inspect_btn.setToolTip("Opt-in read-only Windows PowerShell/WinRM or OpenSSH inspection (OS, User, Disk, BitLocker)")
        self.win_inspect_btn.clicked.connect(lambda: self._host and self.win_inspect_requested.emit(self._host))
        self.switch_panel_btn = QPushButton("Switch Front-Panel")
        self.switch_panel_btn.setToolTip("Open live Visual Switch Front-Panel (SNMPv2c/v3 AES + PoE + Hardware Health & OID Explorer)")
        self.switch_panel_btn.clicked.connect(lambda: self._host and self.switch_panel_requested.emit(self._host))
        self.remote_power_btn = QPushButton("Remote Reboot / Shutdown...")
        self.remote_power_btn.setToolTip("Double-confirmed authorized remote reboot or shutdown (Linux SSH / Windows)")
        self.remote_power_btn.clicked.connect(lambda: self._host and self.remote_power_requested.emit(self._host))
        self.cfg_backup_btn = QPushButton("Backup Config / Drift Diff")
        self.cfg_backup_btn.setToolTip("Opt-in SSH config backup (MikroTik/Cisco/EdgeOS/OPNsense/Linux) with line-by-line drift diff")
        self.cfg_backup_btn.clicked.connect(lambda: self._host and self.config_backup_requested.emit(self._host))
        self.custom_act_btn = QPushButton("Run Custom Action...")
        self.custom_act_btn.setToolTip("Run a custom shell command template ({ip}, {mac}, {hostname}) in terminal")
        self.custom_act_btn.clicked.connect(lambda: self._host and self.custom_action_requested.emit(self._host))

        conn_grid.addWidget(self.web_btn, 0, 0)
        conn_grid.addWidget(self.ssh_btn, 0, 1)
        conn_grid.addWidget(self.rdp_btn, 1, 0)
        conn_grid.addWidget(self.vnc_btn, 1, 1)
        conn_grid.addWidget(self.smb_btn, 2, 0)
        conn_grid.addWidget(self.sftp_btn, 2, 1)

        insp_grid.addWidget(self.ping_btn, 0, 0)
        insp_grid.addWidget(self.deep_btn, 0, 1)
        insp_grid.addWidget(self.audit_btn, 1, 0)
        insp_grid.addWidget(self.switch_panel_btn, 1, 1)
        insp_grid.addWidget(self.ssh_inspect_btn, 2, 0)
        insp_grid.addWidget(self.win_inspect_btn, 2, 1)

        admin_grid.addWidget(self.wol_btn, 0, 0)
        admin_grid.addWidget(self.cfg_backup_btn, 0, 1)
        admin_grid.addWidget(self.copy_ip_btn, 1, 0)
        admin_grid.addWidget(self.copy_mac_btn, 1, 1)
        admin_grid.addWidget(self.remote_power_btn, 2, 0)
        admin_grid.addWidget(self.custom_act_btn, 2, 1)

        act_outer.addWidget(conn_box)
        act_outer.addWidget(insp_box)
        act_outer.addWidget(admin_box)
        body_lay.addWidget(actions_frame)

        self.ping_result_banner = QLabel()
        self.ping_result_banner.setWordWrap(True)
        self.ping_result_banner.setVisible(False)
        self.ping_result_banner.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        body_lay.addWidget(self.ping_result_banner)

        # 3) Discovery Evidence Badges + DNS Warning
        disc_box = QFrame()
        disc_box.setFrameShape(QFrame.Shape.StyledPanel)
        disc_lay = QVBoxLayout(disc_box)
        disc_lay.setContentsMargins(8, 8, 8, 8)
        disc_lay.setSpacing(6)
        disc_lay.addWidget(QLabel("<b>Discovery Sources</b>"))

        self.pills_container = QWidget()
        self.pills_flow = FlowLayout(self.pills_container, margin=0, spacing=5)
        disc_lay.addWidget(self.pills_container)

        self.dns_warn = QLabel()
        self.dns_warn.setWordWrap(True)
        self.dns_warn.setVisible(False)
        disc_lay.addWidget(self.dns_warn)
        body_lay.addWidget(disc_box)

        # 4) Tabs: Ports | Security | Protocol Details | Label & Notes
        self.tabs = QTabWidget()

        # Tab A: Open Ports & Services (TCP + UDP)
        ports_tab = QWidget()
        pt_lay = QVBoxLayout(ports_tab)
        pt_lay.setContentsMargins(4, 6, 4, 4)
        self.ports_table = QTableWidget(0, 3)
        self.ports_table.setHorizontalHeaderLabels(["Port", "Service", "Details / Title / Cert"])
        self.ports_table.verticalHeader().setVisible(False)
        self.ports_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ports_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ports_table.setAlternatingRowColors(True)
        self.ports_table.setMinimumHeight(180)
        ph = self.ports_table.horizontalHeader()
        ph.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        ph.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        ph.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.ports_table.doubleClicked.connect(self._on_port_double_clicked)
        pt_lay.addWidget(self.ports_table)
        pt_lay.addWidget(QLabel("<small style='opacity:0.7'>Tip: Double-click an HTTP/HTTPS port to open it in your browser.</small>"))
        self.tabs.addTab(ports_tab, "Ports")

        # Tab B: Security Findings & Plain-English Explanations
        sec_tab = QWidget()
        sec_lay = QVBoxLayout(sec_tab)
        sec_lay.setContentsMargins(4, 6, 4, 4)
        sec_lay.setSpacing(6)

        self.sec_summary_lbl = QLabel()
        self.sec_summary_lbl.setWordWrap(True)
        sec_lay.addWidget(self.sec_summary_lbl)

        self.sec_table = QTableWidget(0, 3)
        self.sec_table.setHorizontalHeaderLabels(["Severity", "Port", "Finding"])
        self.sec_table.verticalHeader().setVisible(False)
        self.sec_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.sec_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.sec_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.sec_table.setAlternatingRowColors(True)
        self.sec_table.setMinimumHeight(110)
        self.sec_table.setMaximumHeight(175)
        sh = self.sec_table.horizontalHeader()
        sh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        sh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        sh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.sec_table.itemSelectionChanged.connect(self._on_security_finding_selected)
        sec_lay.addWidget(self.sec_table)

        self.sec_explain_box = QTextBrowser()
        self.sec_explain_box.setOpenExternalLinks(False)
        self.sec_explain_box.setMinimumHeight(150)
        self.sec_explain_box.setFrameShape(QFrame.Shape.StyledPanel)
        sec_lay.addWidget(self.sec_explain_box, 1)

        sec_act_row = QHBoxLayout()
        self.btn_suppress_finding = QPushButton("✓ Authorize / Suppress Selected")
        self.btn_suppress_finding.setToolTip("Mark this finding as intentionally authorized on this device so it no longer raises risk alerts")
        self.btn_suppress_finding.clicked.connect(self._on_suppress_selected_finding)
        self.btn_restore_suppressed = QPushButton("Restore Authorized (0)")
        self.btn_restore_suppressed.setVisible(False)
        self.btn_restore_suppressed.clicked.connect(self._on_restore_suppressed_finding)
        sec_act_row.addWidget(self.btn_suppress_finding)
        sec_act_row.addWidget(self.btn_restore_suppressed)
        sec_act_row.addStretch(1)
        sec_lay.addLayout(sec_act_row)
        self.tabs.addTab(sec_tab, "Security")

        # Tab C: Protocol Details
        proto_tab = QWidget()
        pr_lay = QVBoxLayout(proto_tab)
        pr_lay.setContentsMargins(4, 6, 4, 4)
        self.proto_text = QPlainTextEdit()
        self.proto_text.setReadOnly(True)
        self.proto_text.setMinimumHeight(190)
        mono = QFont("Monospace", 9)
        mono.setStyleHint(QFont.StyleHint.TypeWriter)
        self.proto_text.setFont(mono)
        pr_lay.addWidget(self.proto_text)
        self.tabs.addTab(proto_tab, "Protocols")

        # Tab D: Custom Label, Category Override & Notes
        notes_tab = QWidget()
        nt_lay = QVBoxLayout(notes_tab)
        nt_lay.setContentsMargins(6, 8, 6, 6)
        nt_lay.setSpacing(6)

        nt_lay.addWidget(QLabel("Custom Name / Label:"))
        self.label_edit = QLineEdit()
        self.label_edit.setPlaceholderText("e.g. Living Room Switch, Media Server...")
        nt_lay.addWidget(self.label_edit)

        nt_lay.addWidget(QLabel("Category Override:"))
        cat_ov_row = QHBoxLayout()
        self.cat_combo = QComboBox()
        self._refresh_category_combo()
        cat_ov_row.addWidget(self.cat_combo, 1)
        self.manage_cats_btn = QPushButton("+ Custom...")
        self.manage_cats_btn.setToolTip("Create or manage custom categories")
        self.manage_cats_btn.clicked.connect(self.manage_categories_requested.emit)
        cat_ov_row.addWidget(self.manage_cats_btn)
        nt_lay.addLayout(cat_ov_row)

        nt_lay.addWidget(QLabel("Notes:"))
        self.notes_edit = QPlainTextEdit()
        self.notes_edit.setPlaceholderText("Add notes, location, rack slot, VM ID...")
        self.notes_edit.setMaximumHeight(110)
        nt_lay.addWidget(self.notes_edit)

        save_row = QHBoxLayout()
        self.save_note_btn = QPushButton("Save Label && Notes")
        self.save_note_btn.clicked.connect(self._on_save_notes)
        self.saved_feedback = QLabel()
        save_row.addWidget(self.save_note_btn)
        save_row.addWidget(self.saved_feedback, 1)
        nt_lay.addLayout(save_row)
        nt_lay.addStretch()

        self.tabs.addTab(notes_tab, "Notes")
        body_lay.addWidget(self.tabs, 1)
        self.vbox.addStretch()

    def clear(self) -> None:
        self._host = None
        self.empty_label.setVisible(True)
        self.body.setVisible(False)

    def set_busy(self, deep_busy: bool = False, audit_busy: bool = False) -> None:
        self._deep_busy = bool(deep_busy)
        self._audit_busy = bool(audit_busy)
        active = self._host is not None and self._host.diff_status != "offline"
        self.deep_btn.setEnabled(active and not self._deep_busy and not self._audit_busy)
        self.deep_btn.setText("Deep Scanning..." if self._deep_busy else "Deep Scan (1–65535)")
        self.audit_btn.setEnabled(active and not self._deep_busy and not self._audit_busy)
        self.audit_btn.setText("Auditing (NSE)..." if self._audit_busy else "Security Audit (NSE)")

    def set_ping_busy(self, busy: bool) -> None:
        self.ping_btn.setEnabled(not busy)
        self.ping_btn.setText("Pinging (5×)..." if busy else "Ping (5×)")

    def show_ping_result(self, ip: str, summary: str, ok: bool) -> None:
        if not self._host or self._host.ip != ip:
            return
        accent = "#22c55e" if ok else "#ef4444"
        self.ping_result_banner.setText(f"<b>Ping ({ip}):</b> {html.escape(summary)}")
        self.ping_result_banner.setStyleSheet(pill_stylesheet(accent, subtle=True))
        self.ping_result_banner.setVisible(True)

    def focus_notes_tab(self) -> None:
        self.tabs.setCurrentIndex(3)
        self.label_edit.setFocus()

    def focus_security_tab(self) -> None:
        self.tabs.setCurrentIndex(1)

    def set_host(self, host: HostRecord | None) -> None:
        if host is None:
            self.clear()
            return
        self._host = host
        self.empty_label.setVisible(False)
        self.body.setVisible(True)
        self.saved_feedback.setText("")

        colors = self._get_colors()
        cat_hex = colors["categories"].get(host.category, "#6b7280")
        risk_colors = colors.get("risk", {})

        self.header_card.setStyleSheet(f"QFrame#hostDetailHeaderCard {{ border-left: 5px solid {cat_hex}; }}")

        title = host.display_name()
        if host.custom_label and host.best_name and host.custom_label != host.best_name:
            self.name_label.setText(f"{title}<br><small style='opacity:0.7'>Detected: {host.best_name}</small>")
        else:
            self.name_label.setText(title)

        # Risk pill
        tokens = get_theme_tokens()
        rk_hex = risk_colors.get(host.risk_level, "#22c55e")
        if host.risk_level == "clean":
            self.risk_pill.setText("✓ CLEAN")
            self.risk_pill.setStyleSheet(
                f"QPushButton {{ background-color: {tokens.ok_bg}; color: {tokens.ok_fg}; "
                f"border: 1px solid {tokens.ok_border}; border-radius: 8px; padding: 3px 9px; font-weight: 700; }}"
                f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
            )
        else:
            sym = {"low": "•", "medium": "▲", "high": "▲", "critical": "✖"}.get(host.risk_level, "▲")
            self.risk_pill.setText(f"{sym} RISK: {host.risk_level.upper()}")
            self.risk_pill.setStyleSheet(
                f"QPushButton {{ {pill_stylesheet(rk_hex, subtle=False)} }}"
                f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
            )
        rk_guide = RISK_LEVEL_GUIDE.get(host.risk_level, "")
        self.risk_pill.setToolTip(f"{rk_guide}\n\nClick to view detailed explanations in the Security tab." if rk_guide else "Click to view Security tab")

        rtt_part = f"   ({host.rtt_ms:.1f} ms" + (f", TTL {host.ttl})" if host.ttl else ")") if host.rtt_ms is not None else ""
        self.ip_val.setText(f"<code>{host.ip}</code>{rtt_part}")
        self.mac_val.setText(f"<code>{host.mac or '—'}</code>")
        self.vendor_val.setText(host.vendor or "—")
        os_txt = f"{host.os_guess} ({host.os_accuracy}%)" if host.os_accuracy else (host.os_guess or "—")
        self.os_val.setText(os_txt)
        self.fw_val.setText(host.firewall_status or "—")

        cat_lbl = self._get_category_label(host.category).replace("&", "&&")
        is_manual = bool(host.category_override)
        self.cat_pill.setText(f"{cat_lbl} ▾" if not is_manual else f"{cat_lbl} (Manual) ▾")
        self.cat_pill.setStyleSheet(
            f"QPushButton {{ {pill_stylesheet(cat_hex, subtle=False)} }}"
            f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
        )

        if host.diff_status in ("new", "changed", "offline"):
            st_hex = colors["status"].get(host.diff_status, "#6b7280")
            self.status_pill.setText(host.diff_status.upper())
            self.status_pill.setStyleSheet(pill_stylesheet(st_hex, subtle=False))
            self.status_pill.setVisible(True)
            if host.diff_details:
                self.diff_banner.setText(f"<b>Change:</b> {host.diff_details}")
                self.diff_banner.setStyleSheet(pill_stylesheet(st_hex, subtle=True))
                self.diff_banner.setVisible(True)
            else:
                self.diff_banner.setVisible(False)
        else:
            self.status_pill.setVisible(False)
            self.diff_banner.setVisible(False)

        # Dedicated Game Server Banner (visible sysadmin / shadow-IT callout)
        gs = host.game_server or {}
        gs_type_l = str(gs.get("type", "")).lower()
        if gs and "teamspeak" not in gs_type_l:
            srv_list = gs.get("servers") or []
            if len(srv_list) > 1:
                gs_desc = " · ".join(
                    f"{x.get('game', 'Game')} (:{x.get('port', '')})" for x in srv_list[:5]
                )
            else:
                gs_desc = str(gs.get("game") or gs.get("name") or "Dedicated Game Server")
                if gs.get("port"):
                    gs_desc += f" (:{gs['port']})"
                if gs.get("players"):
                    gs_desc += f" · {gs['players']} players"
            gs_hex = colors["categories"].get("game_server", "#d946ef")
            self.game_banner.setText(f"🎮 GAME SERVER DETECTED — {gs_desc}")
            self.game_banner.setStyleSheet(pill_stylesheet(gs_hex, subtle=True))
            self.game_banner.setVisible(True)
        else:
            self.game_banner.setVisible(False)

        # Quick Action states (with explicit disabled reasons)
        urls = host.web_urls()
        self.web_btn.setMenu(None)
        if not urls:
            self.web_btn.setEnabled(False)
            self.web_btn.setText("No Web UI")
            self.web_btn.setToolTip("Disabled: no HTTP or HTTPS web ports were detected on this host.")
        elif len(urls) == 1:
            self.web_btn.setEnabled(True)
            self.web_btn.setText("Open Web UI")
            self.web_btn.setToolTip(urls[0][1])
        else:
            self.web_btn.setEnabled(True)
            self.web_btn.setText(f"Web UIs ({len(urls)})")
            menu = QMenu(self.web_btn)
            for lbl, url in urls:
                act = QAction(f"{lbl}  ({url})", menu)
                act.triggered.connect(lambda _=False, u=url: self.open_url_requested.emit(u))
                menu.addAction(act)
            self.web_btn.setMenu(menu)

        online = host.diff_status != "offline"
        has_sw = bool(host.switch_port)
        self.swport_lbl.setVisible(has_sw)
        self.swport_val.setVisible(has_sw)
        self.swport_val.setText(f"<span style='color:{tokens.ok_fg};'><b>{html.escape(host.switch_port)}</b></span>" if has_sw else "")

        self.ssh_btn.setEnabled(online)
        self.ssh_btn.setText(f"SSH (:{host.ssh_port()})" if host.has_ssh() else "SSH (Try :22)")
        self.ssh_btn.setToolTip("Open SSH session in terminal" if online else "Disabled: host is currently offline.")
        self.rdp_btn.setVisible(host.has_rdp())
        self.rdp_btn.setEnabled(online and host.has_rdp())
        self.vnc_btn.setVisible(host.has_vnc())
        self.vnc_btn.setEnabled(online and host.has_vnc())
        if host.has_vnc():
            self.vnc_btn.setText(f"Open VNC (:{host.vnc_port()})")
        self.smb_btn.setVisible(host.has_smb())
        self.smb_btn.setEnabled(online and host.has_smb())
        self.sftp_btn.setVisible(host.has_sftp())
        self.sftp_btn.setEnabled(online and host.has_sftp())
        self.ssh_inspect_btn.setVisible(host.has_ssh())
        self.ssh_inspect_btn.setEnabled(online and host.has_ssh())
        is_sw = host.category in ("switch_ap", "router_gw") or host.snmp is not None
        self.switch_panel_btn.setVisible(is_sw)
        self.switch_panel_btn.setEnabled(online and is_sw)
        self.custom_act_btn.setEnabled(online)
        self.ping_btn.setEnabled(True)
        self.ping_btn.setText("Ping (5×)")
        self.wol_btn.setEnabled(bool(host.mac))
        self.wol_btn.setToolTip(
            "Broadcast a Wake-on-LAN magic packet (UDP :9) to this device's MAC address"
            if host.mac else "Disabled: no MAC address was observed for this host."
        )
        busy_any = bool(getattr(self, "_deep_busy", False) or getattr(self, "_audit_busy", False))
        self.deep_btn.setEnabled(online and not busy_any)
        self.deep_btn.setToolTip(
            "Scan all 65,535 TCP ports on this host"
            if online else "Disabled: host is currently offline."
        )
        self.audit_btn.setEnabled(online and not busy_any)
        self.audit_btn.setToolTip(
            "Run Nmap NSE security audit scripts against this host"
            if online else "Disabled: host is currently offline."
        )
        self.copy_mac_btn.setEnabled(bool(host.mac))
        self.copy_mac_btn.setToolTip("Copy MAC address" if host.mac else "Disabled: no MAC address observed for this host.")
        self.ping_result_banner.setVisible(False)

        # Discovery Pills
        while self.pills_flow.count():
            item = self.pills_flow.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()

        tags = host.discovery_tags or ["arp_only"]
        for tag in tags:
            t_hex = colors["discoveries"].get(tag, "#6b7280")
            lbl = QLabel(DISCOVERY_LABELS.get(tag, tag))
            lbl.setStyleSheet(pill_stylesheet(t_hex, subtle=False))
            self.pills_flow.addWidget(lbl)

        if host.dns_mismatch:
            warn_hex = colors["discoveries"].get("dns_mismatch", "#fb923c")
            self.dns_warn.setText("⚠ Reverse DNS mismatch detected across your local DNS servers.")
            self.dns_warn.setStyleSheet(pill_stylesheet(warn_hex, subtle=True))
            self.dns_warn.setVisible(True)
        else:
            self.dns_warn.setVisible(False)

        # Ports Table (TCP + UDP)
        all_svcs = host.all_services()
        self.ports_table.setRowCount(len(all_svcs))
        for r, s in enumerate(all_svcs):
            p_lbl = f"{s.port}/{s.proto}" if s.proto == "udp" else str(s.port)
            p_item = QTableWidgetItem(p_lbl)
            p_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            svc_name = s.nmap_svc or (s.http.get("scheme", "") if s.http else "")
            s_item = QTableWidgetItem(svc_name)

            details: list[str] = []
            url_for_row = ""
            if s.http:
                scheme = s.http.get("scheme", "http")
                default_p = (scheme == "http" and s.port == 80) or (scheme == "https" and s.port == 443)
                url_for_row = f"{scheme}://{host.ip}" if default_p else f"{scheme}://{host.ip}:{s.port}"
                if s.http.get("hints"):
                    details.append(f"[{', '.join(s.http['hints'])}]")
                if s.http.get("title"):
                    details.append(f"Title: {s.http['title']}")
                if s.http.get("server"):
                    details.append(f"Server: {s.http['server']}")
                if s.http.get("location"):
                    details.append(f"→ {s.http['location']}")
            if s.tls:
                cn = s.tls.get("cn", "")
                dl = s.tls.get("days_left")
                ver = s.tls.get("tls_version", "")
                if cn:
                    details.append(f"TLS CN={cn}")
                if isinstance(dl, int):
                    details.append(f"EXPIRED {abs(dl)}d" if dl < 0 else f"exp {dl}d")
                if ver:
                    details.append(ver)
            if s.banner:
                details.append(s.banner)

            d_item = QTableWidgetItem(" | ".join(details) if details else "open")
            d_item.setToolTip("\n".join(details))
            p_item.setData(Qt.ItemDataRole.UserRole, url_for_row)

            self.ports_table.setItem(r, 0, p_item)
            self.ports_table.setItem(r, 1, s_item)
            self.ports_table.setItem(r, 2, d_item)

        self.tabs.setTabText(0, f"Ports ({len(all_svcs)})")

        # Security Findings Table + Plain-English Explanation Inspector
        findings = host.security_findings or []
        self._current_findings = findings
        rk_guide = RISK_LEVEL_GUIDE.get(host.risk_level, "")
        if findings:
            self.sec_summary_lbl.setText(
                f"<small><b>Host Risk: {host.risk_level.upper()}</b> — {html.escape(rk_guide)} "
                f"<i>Select a finding below for details.</i></small>"
            )
        else:
            self.sec_summary_lbl.setText(
                f"<small><b>Host Risk: CLEAN</b> — {html.escape(RISK_LEVEL_GUIDE['clean'])}</small>"
            )

        self.sec_table.setRowCount(len(findings))
        for r, f_item in enumerate(findings):
            sev = f_item.get("severity", "info")
            sev_it = QTableWidgetItem(sev.upper())
            sev_it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            s_hex = risk_colors.get(sev, "#6b7280")
            sev_it.setBackground(QColor(s_hex))
            sev_it.setForeground(QColor(contrast_text(s_hex)))
            port_s = str(f_item["port"]) if f_item.get("port") else "—"
            title_s = f_item.get("title", "")
            d_it = QTableWidgetItem(title_s)
            d_it.setToolTip(f"{title_s}\n{f_item.get('explanation') or f_item.get('detail', '')}")
            self.sec_table.setItem(r, 0, sev_it)
            self.sec_table.setItem(r, 1, QTableWidgetItem(port_s))
            self.sec_table.setItem(r, 2, d_it)
        self.sec_table.resizeRowsToContents()
        self.tabs.setTabText(1, f"Security ({len(findings)})")
        sup_cnt = len(host.suppressed_findings or [])
        self.btn_suppress_finding.setEnabled(bool(findings))
        self.btn_restore_suppressed.setVisible(sup_cnt > 0)
        self.btn_restore_suppressed.setText(f"Restore Authorized ({sup_cnt})")
        if findings:
            self.sec_table.selectRow(0)
            self._render_finding_explanation(findings[0])
        else:
            self.sec_explain_box.setHtml(
                "<p><b>No findings detected in current scan scope.</b></p>"
                "<p>This reflects only the ports and checks covered by the last scan mode and does not guarantee "
                "the device is free of vulnerabilities or compromise.</p>"
                "<p><small>Tip: Run <b>Security Audit (NSE)</b> or <b>Deep Scan (1–65535)</b> for deeper inspection.</small></p>"
            )

        # Protocol Details
        self.proto_text.setPlainText(self._format_protocol_details(host))

        # Annotations
        self.label_edit.setText(host.custom_label)
        self.notes_edit.setPlainText(host.notes)
        self._refresh_category_combo(selected_key=host.category_override)

    def _refresh_category_combo(self, selected_key: str = "") -> None:
        self.cat_combo.blockSignals(True)
        self.cat_combo.clear()
        self.cat_combo.addItem("Auto-detect", "")
        for key, lbl in self._get_all_categories():
            self.cat_combo.addItem(lbl, key)
        idx = self.cat_combo.findData(selected_key or "")
        self.cat_combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.cat_combo.blockSignals(False)

    def _on_cat_pill_clicked(self) -> None:
        if not self._host:
            return
        menu = QMenu(self.cat_pill)
        auto_lbl = self._get_category_label(self._host.auto_category) if self._host.auto_category else "Auto"
        auto_act = menu.addAction(f"Auto-detect ({auto_lbl})")
        auto_act.setCheckable(True)
        auto_act.setChecked(not bool(self._host.category_override))
        auto_act.triggered.connect(lambda: self._host and self.category_quick_changed.emit(self._host, ""))
        menu.addSeparator()
        for key, lbl in self._get_all_categories():
            act = menu.addAction(lbl)
            act.setCheckable(True)
            act.setChecked(self._host.category_override == key)
            act.triggered.connect(lambda _=False, k=key: self._host and self.category_quick_changed.emit(self._host, k))
        menu.addSeparator()
        menu.addAction("+ Manage Custom Categories...", self.manage_categories_requested.emit)
        menu.exec(self.cat_pill.mapToGlobal(self.cat_pill.rect().bottomLeft()))

    def _on_suppress_selected_finding(self) -> None:
        if not self._host:
            return
        findings = getattr(self, "_current_findings", [])
        rows = self.sec_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(findings):
            title = str(findings[idx].get("title") or "").strip()
            if title:
                self.finding_suppressed_changed.emit(self._host, title, True)

    def _on_restore_suppressed_finding(self) -> None:
        if not self._host or not self._host.suppressed_findings:
            return
        menu = QMenu(self.btn_restore_suppressed)
        for sf in self._host.suppressed_findings:
            t = str(sf.get("title") or "").strip()
            if t:
                menu.addAction(f"Restore: {t}", lambda _=False, title=t: self._host and self.finding_suppressed_changed.emit(self._host, title, False))
        menu.exec(self.btn_restore_suppressed.mapToGlobal(self.btn_restore_suppressed.rect().bottomLeft()))

    def _on_security_finding_selected(self) -> None:
        findings = getattr(self, "_current_findings", [])
        rows = self.sec_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(findings):
            self._render_finding_explanation(findings[idx])

    def _render_finding_explanation(self, f_item: dict) -> None:
        colors = self._get_colors()
        risk_colors = colors.get("risk", {})
        sev = f_item.get("severity", "info")
        s_hex = risk_colors.get(sev, "#6b7280")
        fg = contrast_text(s_hex)
        port_txt = f" · Port {f_item['port']}" if f_item.get("port") else ""
        cat_txt = html.escape(f_item.get("category", "Security"))
        title_txt = html.escape(f_item.get("title", ""))
        detail_txt = html.escape(f_item.get("detail", ""))
        explain_txt = html.escape(f_item.get("explanation") or f_item.get("detail", ""))
        impact_txt = html.escape(f_item.get("impact", ""))
        rec_txt = html.escape(f_item.get("recommendation", ""))

        parts = [
            f"<div style='margin-bottom:6px;'>"
            f"<span style='background:{s_hex}; color:{fg}; padding:2px 7px; border-radius:4px; font-weight:bold;'>{sev.upper()}</span> "
            f"<b>{title_txt}</b><br>"
            f"<span style='opacity:0.75; font-size:9pt;'>{cat_txt}{port_txt}</span>"
            f"</div>",
        ]
        if detail_txt:
            parts.append(f"<p style='margin:4px 0;'><b>Observed:</b> {detail_txt}</p>")
        if explain_txt and explain_txt != detail_txt:
            parts.append(f"<p style='margin:6px 0;'><b>What is going on:</b><br>{explain_txt}</p>")
        if impact_txt:
            parts.append(f"<p style='margin:6px 0;'><b>Why it matters:</b><br>{impact_txt}</p>")
        if rec_txt:
            parts.append(f"<p style='margin:6px 0;'><b>What to do:</b><br>{rec_txt}</p>")
        self.sec_explain_box.setHtml("".join(parts))

    def _on_web_clicked(self) -> None:
        if not self._host:
            return
        urls = self._host.web_urls()
        if len(urls) == 1:
            self.open_url_requested.emit(urls[0][1])

    def _on_port_double_clicked(self, index) -> None:
        row = index.row()
        item = self.ports_table.item(row, 0)
        if item:
            url = item.data(Qt.ItemDataRole.UserRole)
            if url:
                self.open_url_requested.emit(url)

    def _on_save_notes(self) -> None:
        if not self._host:
            return
        lbl = self.label_edit.text()
        notes = self.notes_edit.toPlainText()
        cat_ov = self.cat_combo.currentData() or ""
        self.annotation_saved.emit(self._host, lbl, notes, cat_ov)
        self.saved_feedback.setText("Saved!")

    @staticmethod
    def _format_protocol_details(h: HostRecord) -> str:
        lines: list[str] = [
            f"Probe: {h.probe_method or 'none'}  |  ARP: {h.arp_state or '—'}  |  Deep: {'Yes' if h.deep_scanned else 'No'}  |  NSE Audited: {'Yes' if h.audited else 'No'}",
            "",
        ]
        if h.ipv6_addrs:
            lines.append("[IPv6 Addresses]")
            for a in h.ipv6_addrs:
                lines.append(f"  {a}")
            lines.append("")
        if h.ptr:
            lines.append("[Reverse DNS / PTR]")
            for k, vals in h.ptr.items():
                lines.append(f"  {k}: {', '.join(vals)}")
            lines.append("")
        if h.snmp:
            lines.append("[SNMP (UDP 161)]")
            for k, v in h.snmp.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.ipp:
            lines.append("[IPP Printer (:631)]")
            for k, v in h.ipp.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.smb:
            lines.append("[SMB / Samba (:445)]")
            for k, v in h.smb.items():
                if v:
                    lines.append(f"  {k}: {v}")
            lines.append("")
        if h.nfs_exports:
            lines.append("[NFS Exports (:2049)]")
            for e in h.nfs_exports:
                lines.append(f"  {e}")
            lines.append("")
        if h.rsync_modules:
            lines.append("[rsync Anonymous Modules (:873)]")
            for m in h.rsync_modules:
                lines.append(f"  {m}")
            lines.append("")
        if h.wsdd:
            lines.append("[WS-Discovery / ONVIF (UDP 3702)]")
            for k, v in h.wsdd.items():
                if v:
                    lines.append(f"  {k}: {v}")
            lines.append("")
        if h.mndp:
            lines.append("[MikroTik MNDP (UDP 5678)]")
            for k, v in h.mndp.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.smart_device:
            lines.append(f"[Smart Device / Appliance ({h.smart_device.get('type', '')})]")
            for k, v in h.smart_device.items():
                if v and k != "type":
                    lines.append(f"  {k}: {v}")
            lines.append("")
        if h.game_server:
            lines.append(f"[Game / Voice Server ({h.game_server.get('type', '')})]")
            for k, v in h.game_server.items():
                if v and k != "type":
                    lines.append(f"  {k}: {v}")
            lines.append("")
        if h.db_info:
            lines.append("[Databases & Caches]")
            for d in h.db_info:
                lines.append(f"  {d.get('engine')} :{d.get('port')} {d.get('version', '')} {'[UNAUTH!]' if d.get('unauth') else ''}".strip())
            lines.append("")
        if h.rtsp_sip:
            lines.append("[RTSP / VoIP SIP]")
            for k, v in h.rtsp_sip.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.dns_version or h.ntp_info:
            lines.append("[DNS / NTP Server Info]")
            if h.dns_version:
                lines.append(f"  version.bind: {h.dns_version}")
            if h.ntp_info:
                lines.append(f"  NTP stratum {h.ntp_info.get('stratum')} (ref: {h.ntp_info.get('refid')})")
            lines.append("")
        if h.dhcp_server_info:
            lines.append("[DHCP Server Detected (UDP 67)]")
            for k, v in h.dhcp_server_info.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.lldp_info:
            lines.append("[LLDP / CDP Layer-2 Switch Neighbor]")
            for l_it in h.lldp_info:
                lines.append(f"  {l_it}")
            lines.append("")
        if h.avahi or h.mdns:
            lines.append("[mDNS / Avahi]")
            if h.avahi:
                lines.append(f"  avahi-resolve: {h.avahi}")
            for hn in h.mdns.get("hostnames", []):
                lines.append(f"  hostname: {hn}")
            for svc in h.mdns.get("services", []):
                lines.append(f"  • {svc.get('name')} ({svc.get('type')}:{svc.get('port')})")
                kv = svc.get("kv") or {}
                if kv:
                    kv_s = ", ".join(f"{k}={v}" for k, v in list(kv.items())[:8])
                    lines.append(f"      {kv_s}")
            lines.append("")
        if h.cast:
            lines.append("[Google Cast (:8008)]")
            for k, v in h.cast.items():
                if v:
                    lines.append(f"  {k}: {v}")
            lines.append("")
        if h.ubnt:
            lines.append("[Ubiquiti Discovery (UDP 10001)]")
            for k, v in h.ubnt.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.cockpit:
            lines.append("[Cockpit (:9090)]")
            for k, v in h.cockpit.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.klipper:
            lines.append("[Klipper / Moonraker]")
            for k, v in h.klipper.items():
                lines.append(f"  {k}: {v}")
            lines.append("")
        if h.netbios:
            lines.append(f"[NetBIOS]\n  {', '.join(h.netbios)}\n")
        if h.ssdp:
            lines.append("[SSDP / UPnP]")
            for fn in h.ssdp.get("friendly", []):
                lines.append(f"  device: {fn}")
            for srv in h.ssdp.get("servers", []):
                lines.append(f"  server: {srv}")
            lines.append("")
        if h.nse_scripts:
            lines.append("[Nmap NSE Audit Output]")
            for sid, out in h.nse_scripts.items():
                lines.append(f"  --- {sid} ---")
                for ln in out.splitlines()[:12]:
                    lines.append(f"    {ln}")
            lines.append("")
        return "\n".join(lines).strip()
