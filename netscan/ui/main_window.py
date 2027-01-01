"""Main PySide6 window for LANsCAN — multi-layer LAN discovery, color-coded inventory, and security auditing."""

from __future__ import annotations

import datetime
import ipaddress
import os
import shutil
import subprocess
import sys
import threading
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSize, QSortFilterProxyModel, Qt, QTimer, QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QFont, QFontMetrics, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QStatusBar,
    QSystemTrayIcon,
    QTableView,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __author__, __author_url__, __copyright__, __license__, __repo_url__, __sponsor_url__, __version__
from ..exporters import export_csv, export_executive_html, export_json, export_markdown
from ..models import CATEGORY_LABELS, DISCOVERY_LABELS, RISK_ORDER, HostRecord, NetworkInterfaceInfo, ScanConfig
from ..network_env import LARGE_SUBNET_THRESHOLD, MAX_TARGET_HOSTS, count_target_ips, detect_interfaces, local_slash24_range
from ..security import evaluate_host_security
from ..config_backup import DEVICE_CONFIG_PROFILES, backup_device_config_ssh
from ..passive_sensor import PassiveTrafficSensor
from ..ssh_inspector import (
    format_custom_command,
    inspect_host_via_ssh,
    inspect_host_windows,
    parse_ip_list_file,
    remote_power_action,
)
from ..storage import StorageManager
from ..tools import launch_rdp, launch_sftp, launch_smb, launch_vnc, send_desktop_notification, send_wake_on_lan
from ..watchdog import (
    build_watchdog_snapshot,
    evaluate_watchdog_alerts,
    is_host_snoozed,
    is_in_quiet_hours,
    send_webhook_alert,
    validate_remote_http_url,
)
from .color_utils import (
    AccentIPDelegate,
    CategoryPillDelegate,
    RiskBadgeDelegate,
    StatusBadgeDelegate,
    blend_colors,
    contrast_text,
    ensure_text_contrast,
    qcolor_with_alpha,
)
from .colors_dialog import ColorsDialog
from .health_dashboard import HealthDashboardWidget
from .history_dialog import HistoryDialog
from .host_detail import FlowLayout, HostDetailPanel
from .icons import get_action_icon, get_brand_logo_pixmap, get_category_icon
from .ipam_dialog import IpamDialog
from .spy_check_dialog import SpyCheckDialog
from .switch_panel_dialog import SwitchPanelDialog
from .theme import get_theme_stylesheet, get_theme_tokens, resolve_theme_mode, set_active_theme_mode
from .timeline_dialog import TimelineDialog
from .toolbox_dialog import ToolboxDialog
from .topology_dialog import TopologyDialog
from .enterprise_dialog import EnterpriseMonitorDialog
from .heatmap_dialog import WifiHeatmapDialog
from .manual_dialog import UserManualDialog
from .wifi_dialog import WifiAnalyzerDialog
from .workers import DeepScanWorker, FullScanWorker, PingWorker, SecurityAuditWorker, UpdateCheckWorker, wait_detached_workers


COLUMNS = [
    "IP Address",
    "Name / Label",
    "Category",
    "RTT",
    "Ports & Services",
    "Risk",
    "Status",
]


class HostTableModel(QAbstractTableModel):
    def __init__(self, get_colors_fn, get_tint_fn, parent=None, get_category_label_fn=None) -> None:
        super().__init__(parent)
        self._hosts: list[HostRecord] = []
        self._get_colors = get_colors_fn
        self._get_tint = get_tint_fn
        self._get_category_label = get_category_label_fn or (lambda k: CATEGORY_LABELS.get(k, k))

    def set_hosts(self, hosts: list[HostRecord]) -> None:
        self.beginResetModel()
        self._hosts = list(hosts)
        self.endResetModel()

    def host_at(self, row: int) -> HostRecord | None:
        if 0 <= row < len(self._hosts):
            return self._hosts[row]
        return None

    def update_host(self, updated: HostRecord) -> None:
        for idx, h in enumerate(self._hosts):
            if h.ip == updated.ip:
                self._hosts[idx] = updated
                self.dataChanged.emit(self.index(idx, 0), self.index(idx, len(COLUMNS) - 1))
                return

    def refresh_visuals(self) -> None:
        if self._hosts:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._hosts) - 1, len(COLUMNS) - 1))

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._hosts)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self._hosts)):
            return None
        h = self._hosts[index.row()]
        col = index.column()

        if role == Qt.ItemDataRole.UserRole:
            if col == 0:
                try:
                    return int(ipaddress.IPv4Address(h.ip))
                except ValueError:
                    return 0
            if col == 3:
                return h.rtt_ms if h.rtt_ms is not None else 999999.0
            if col == 4:
                return len(h.services) + len(h.udp_services)
            if col == 5:
                return (RISK_ORDER.get(h.risk_level, 0), h.risk_score)
            return str(self.data(index, Qt.ItemDataRole.DisplayRole) or "").lower()
        if role == Qt.ItemDataRole.UserRole + 1:
            return h.category
        if role == Qt.ItemDataRole.UserRole + 2:
            return h.diff_status
        if role == Qt.ItemDataRole.UserRole + 3:
            return h.discovery_tags
        if role == Qt.ItemDataRole.UserRole + 4:
            return h
        if role == Qt.ItemDataRole.UserRole + 5:
            return h.risk_level

        if role == Qt.ItemDataRole.BackgroundRole:
            mode, alpha = self._get_tint()
            if mode == "subtle" and alpha > 0:
                colors = self._get_colors()
                if h.diff_status in ("new", "changed", "offline"):
                    hex_c = colors["status"].get(h.diff_status, "#6b7280")
                    return QBrush(qcolor_with_alpha(hex_c, min(95, alpha + 12)))
                hex_c = colors["categories"].get(h.category, "#6b7280")
                return QBrush(qcolor_with_alpha(hex_c, alpha))
            return None

        if role == Qt.ItemDataRole.FontRole:
            if col == 1 and h.custom_label:
                app = QApplication.instance()
                f = QFont(app.font() if app is not None else QFont())
                f.setBold(True)
                return f

        if role == Qt.ItemDataRole.ForegroundRole and h.diff_status == "offline":
            return QBrush(QColor(get_theme_tokens().text_muted))

        if role == Qt.ItemDataRole.TextAlignmentRole and col == 3:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter

        if role == Qt.ItemDataRole.ToolTipRole:
            if col == 1:
                parts = [h.display_name()]
                if h.vendor:
                    parts.append(f"Vendor: {h.vendor}")
                if h.mac:
                    parts.append(f"MAC: {h.mac}")
                if h.discovery_tags:
                    parts.append("Via: " + ", ".join(DISCOVERY_LABELS.get(t, t) for t in h.discovery_tags))
                if h.notes:
                    parts.append(f"Notes: {h.notes}")
                return "\n".join(parts)
            if col == 4:
                ports_s = ", ".join(str(p) for p in h.open_ports_list()) or "None"
                return f"Open ports: {ports_s}\nVendor: {h.vendor or '—'}\nOS: {h.os_guess or '—'}\nFirewall: {h.firewall_status or '—'}\n{h.summary}"
            if col == 5 and h.security_findings:
                lines = []
                for f in h.security_findings[:6]:
                    line = f"[{f['severity'].upper()}] {f['title']}"
                    exp = f.get("explanation") or f.get("detail", "")
                    if exp:
                        line += f"\n   {exp[:140]}{'…' if len(exp) > 140 else ''}"
                    lines.append(line)
                lines.append("\nSelect host → Security tab for full explanation & recommendations.")
                return "\n".join(lines)
            if col == 6 and h.diff_details:
                return h.diff_details
            return None

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return h.ip
            if col == 1:
                name = h.display_name()
                return f"{name}  📝" if h.notes else name
            if col == 2:
                return self._get_category_label(h.category)
            if col == 3:
                return f"{h.rtt_ms:.2f}ms" if h.rtt_ms is not None else "—"
            if col == 4:
                ports = h.open_ports_list()
                p_str = ", ".join(str(p) for p in ports[:5])
                if len(ports) > 5:
                    p_str += f" (+{len(ports) - 5})"
                if p_str and h.summary:
                    return f"[{p_str}]  {h.summary}"
                if h.summary:
                    return h.summary
                if p_str:
                    return f"[{p_str}]"
                return h.vendor or "—"
            if col == 5:
                return h.risk_level
            if col == 6:
                return h.diff_status
        return None


class HostFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None, get_category_label_fn=None) -> None:
        super().__init__(parent)
        self._get_category_label = get_category_label_fn or (lambda k: CATEGORY_LABELS.get(k, k))
        self.search_text = ""
        self.category_filter = "all"
        self.only_web = False
        self.only_ssh = False
        self.only_risks = False
        self.only_dns_mismatch = False
        self.only_changes = False
        self.show_offline = True

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        lv = self.sourceModel().data(left, Qt.ItemDataRole.UserRole)
        rv = self.sourceModel().data(right, Qt.ItemDataRole.UserRole)
        try:
            return lv < rv
        except TypeError:
            return str(lv) < str(rv)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        idx = self.sourceModel().index(source_row, 0, source_parent)
        h: HostRecord | None = self.sourceModel().data(idx, Qt.ItemDataRole.UserRole + 4)
        if h is None:
            return False

        if not self.show_offline and h.diff_status == "offline":
            return False
        if self.category_filter != "all" and h.category != self.category_filter:
            return False
        if self.only_web and not h.web_urls():
            return False
        if self.only_ssh and not h.has_ssh():
            return False
        if self.only_risks and h.risk_level == "clean":
            return False
        if self.only_dns_mismatch and not h.dns_mismatch:
            return False
        if self.only_changes and h.diff_status == "online":
            return False

        if self.search_text:
            q = self.search_text.lower()
            ports_s = " ".join(str(p) for p in h.open_ports_list())
            ptrs_s = " ".join(v for vals in h.ptr.values() for v in vals)
            sec_s = " ".join(f.get("title", "") for f in h.security_findings)
            blob = " ".join([
                h.ip, h.display_name(), h.best_name, h.custom_label,
                h.vendor, h.mac, h.os_guess, h.firewall_status, h.summary, h.notes, h.avahi,
                " ".join(h.netbios), ptrs_s, ports_s, sec_s, h.risk_level,
                " ".join(h.discovery_tags), self._get_category_label(h.category), h.category,
            ]).lower()
            if q not in blob:
                return False
        return True


class _ResponsiveActionBar(QWidget):
    """Horizontal action bar that gracefully moves overflowing buttons into a 'More ▾' menu."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._items: list[tuple[QPushButton | QToolButton, str]] = []
        self._lay = QHBoxLayout(self)
        self._lay.setContentsMargins(0, 0, 0, 0)
        self._lay.setSpacing(6)
        self._lay.addStretch(1)

        self.more_btn = QToolButton(self)
        self.more_btn.setText("More ▾")
        self.more_btn.setAccessibleName("More navigation actions")
        self.more_btn.setToolTip("Show additional navigation actions that do not fit at the current window width")
        self.more_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._more_menu = QMenu(self.more_btn)
        self.more_btn.setMenu(self._more_menu)
        self.more_btn.setVisible(False)
        self._lay.addWidget(self.more_btn)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(84)

    def minimumSizeHint(self) -> QSize:
        mh = max(self.more_btn.sizeHint().height(), 28)
        mw = max(self.more_btn.sizeHint().width(), 76)
        return QSize(mw, mh)

    def sizeHint(self) -> QSize:
        if not self._items:
            return self.minimumSizeHint()
        sp = self._lay.spacing()
        w = sum(max(b.sizeHint().width(), b.minimumSizeHint().width()) for b, _ in self._items) + sp * max(0, len(self._items) - 1)
        h = max((b.sizeHint().height() for b, _ in self._items), default=28)
        return QSize(w, h)

    def add_button(self, btn: QPushButton | QToolButton, overflow_label: str = "") -> None:
        btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)
        self._items.append((btn, overflow_label or btn.text().replace(" ▾", "").strip()))
        self._lay.insertWidget(self._lay.count() - 1, btn)
        self.update_overflow()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.update_overflow()

    def update_overflow(self) -> None:
        avail = self.width()
        if avail <= 0 or not self._items:
            return
        spacing = self._lay.spacing()
        widths = [max(b.sizeHint().width(), b.minimumSizeHint().width()) for b, _ in self._items]
        total_all = sum(widths) + spacing * max(0, len(widths) - 1)
        if total_all <= avail:
            for b, _ in self._items:
                b.setVisible(True)
            self.more_btn.setVisible(False)
            self._more_menu.clear()
            return

        more_w = max(self.more_btn.sizeHint().width(), 72) + spacing
        budget = max(0, avail - more_w)
        used = 0
        overflow: list[tuple[QPushButton | QToolButton, str]] = []
        for (b, label), w in zip(self._items, widths):
            need = w + (spacing if used > 0 else 0)
            if used + need <= budget:
                b.setVisible(True)
                used += need
            else:
                b.setVisible(False)
                overflow.append((b, label))

        self._more_menu.clear()
        for b, label in overflow:
            sub = b.menu() if hasattr(b, "menu") else None
            if sub is not None:
                sub.setTitle(label)
                self._more_menu.addMenu(sub)
            else:
                act = self._more_menu.addAction(b.icon(), label)
                act.setEnabled(b.isEnabled())
                act.triggered.connect(b.click)
        self.more_btn.setVisible(bool(overflow))


class MainWindow(QMainWindow):
    def __init__(self, icon_path: str = "") -> None:
        super().__init__()
        from ..storage import is_portable_mode
        portable_tag = " [Portable USB]" if is_portable_mode() else ""
        self.setWindowTitle(f"{__app_name__} v{__version__}{portable_tag} — Smart Network Scanner & Security Auditor")
        self.resize(1480, 860)
        if icon_path and os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

        self.storage = StorageManager()
        self.interfaces: list[NetworkInterfaceInfo] = detect_interfaces()
        self.hosts: list[HostRecord] = []
        self.baseline_hosts: list[HostRecord] = []
        self.baseline_id: str | None = None
        self.last_scan_info: str = ""

        self._scan_worker: FullScanWorker | None = None
        self._deep_worker: DeepScanWorker | None = None
        self._audit_worker: SecurityAuditWorker | None = None
        self._ping_worker: PingWorker | None = None
        self._update_worker: UpdateCheckWorker | None = None
        self._latest_update_info: dict | None = None
        self._update_retry_used: bool = False
        self._update_periodic_timer = QTimer(self)
        self._update_periodic_timer.timeout.connect(self._on_periodic_update_check)
        self._cat_buttons: dict[str, QPushButton] = {}
        self._show_all_categories = False
        self._active_network_meta: dict | None = None
        self._icon_path = icon_path
        self._watch_interval_min: int = 0
        self._last_alert_fingerprint: str = ""
        self._watch_timer = QTimer(self)
        self._watch_timer.timeout.connect(self._on_watch_tick)
        self._tray_icon: QSystemTrayIcon | None = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self._tray_icon = QSystemTrayIcon(self)
            if icon_path and os.path.exists(icon_path):
                self._tray_icon.setIcon(QIcon(icon_path))
            self._tray_icon.setToolTip(f"{__app_name__} v{__version__}")

        self._build_ui()
        self._install_shortcuts()
        self._apply_ui_theme()
        app_inst = QApplication.instance()
        if app_inst is not None and hasattr(app_inst, "styleHints"):
            hints = app_inst.styleHints()
            if hints is not None and hasattr(hints, "colorSchemeChanged"):
                try:
                    hints.colorSchemeChanged.connect(lambda *_: self._on_system_color_scheme_changed())
                except Exception:
                    pass
        self._populate_interfaces()
        self._load_initial_snapshot()
        self._refresh_all_views()
        self._disclaimer_timer = QTimer(self)
        self._disclaimer_timer.setSingleShot(True)
        self._disclaimer_timer.timeout.connect(self._show_authorized_use_disclaimer)
        self._startup_update_timer = QTimer(self)
        self._startup_update_timer.setSingleShot(True)
        self._startup_update_timer.timeout.connect(lambda: self._start_update_check(manual=False))
        if int(self.storage.settings.get("disclaimer_accepted_version", 0) or 0) < 1:
            self._disclaimer_timer.start(150)
        if self.storage.settings.get("check_updates_on_startup", True):
            self._startup_update_timer.start(2000)
            self._update_periodic_timer.start(4 * 60 * 60 * 1000)  # Re-check every 4 hours while running

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(10, 8, 10, 6)
        root.setSpacing(8)

        # ---- Unified Responsive 2-Row Top Command Header Card (DPI & Font-Scale Adaptive) ----
        ICO_SZ = QSize(15, 15)

        def _style_top_btn(btn: QPushButton | QToolButton) -> None:
            btn.setIconSize(ICO_SZ)
            btn.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)

        header_card = QFrame()
        header_card.setObjectName("topHeaderCard")
        header_lay = QVBoxLayout(header_card)
        header_lay.setContentsMargins(12, 8, 12, 8)
        header_lay.setSpacing(8)

        # ---- Header Row 1: Brand Identity + Responsive Overflow Action Bar ----
        nav_bar = QHBoxLayout()
        nav_bar.setContentsMargins(0, 0, 0, 0)
        nav_bar.setSpacing(10)

        brand_box = QHBoxLayout()
        brand_box.setContentsMargins(0, 0, 0, 0)
        brand_box.setSpacing(10)

        self.brand_emblem = QLabel()
        self.brand_emblem.setStyleSheet("background: transparent;")
        self.brand_emblem.setFixedSize(40, 40)
        self.brand_emblem.setPixmap(get_brand_logo_pixmap(40, light=False))
        self.brand_emblem.setToolTip(f"{__app_name__} v{__version__} — Network Discovery & Security Suite")
        brand_box.addWidget(self.brand_emblem, 0, Qt.AlignmentFlag.AlignVCenter)

        brand_text_col = QVBoxLayout()
        brand_text_col.setContentsMargins(0, 0, 0, 0)
        brand_text_col.setSpacing(1)

        brand_title_row = QHBoxLayout()
        brand_title_row.setContentsMargins(0, 0, 0, 0)
        brand_title_row.setSpacing(8)

        base_pt = max(9, self.font().pointSize() if self.font().pointSize() > 0 else 10)
        self.brand_title = QLabel()
        self.brand_title.setObjectName("brandTitle")
        bt_font = QFont(self.font())
        bt_font.setPointSize(max(14, int(round(base_pt * 1.55))))
        bt_font.setBold(True)
        self.brand_title.setFont(bt_font)
        self.brand_title.setTextFormat(Qt.TextFormat.RichText)
        self.brand_title.setText("LAN<span style='color:#38bdf8;'>sCAN</span>")
        brand_title_row.addWidget(self.brand_title, 0, Qt.AlignmentFlag.AlignVCenter)

        ver_badge = QLabel(f"v{__version__}")
        ver_badge.setObjectName("brandVersionPill")
        brand_title_row.addWidget(ver_badge, 0, Qt.AlignmentFlag.AlignVCenter)

        from ..storage import is_portable_mode
        if is_portable_mode():
            port_badge = QLabel("Portable USB")
            port_badge.setProperty("bannerTone", "success")
            brand_title_row.addWidget(port_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        brand_title_row.addStretch(1)
        brand_text_col.addLayout(brand_title_row)

        self.brand_subtitle = QLabel("Network Discovery & Security Suite")
        self.brand_subtitle.setObjectName("brandSubtitle")
        brand_text_col.addWidget(self.brand_subtitle)

        brand_box.addLayout(brand_text_col)
        nav_bar.addLayout(brand_box)

        self.nav_action_bar = _ResponsiveActionBar(header_card)

        self.topo_btn = QPushButton("Topology")
        self.topo_btn.setAccessibleName("Open Network Topology Map")
        self.topo_btn.setToolTip("Open interactive visual LAN topology map (Ctrl+T)")
        self.topo_btn.clicked.connect(self._on_open_topology)
        _style_top_btn(self.topo_btn)
        self.nav_action_bar.add_button(self.topo_btn, "Topology")

        self.tools_btn = QToolButton()
        self.tools_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.tools_btn.setText("Tools ▾")
        self.tools_btn.setAccessibleName("Open Network Tools Menu")
        self.tools_btn.setToolTip("IPAM Grid, Switch Front-Panel, Wi-Fi Analyzer & Heatmap, Enterprise Monitor, Toolbox & Spy Check")
        self.tools_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        _style_top_btn(self.tools_btn)
        tools_menu = QMenu(self.tools_btn)
        sec_map = tools_menu.addAction("Mapping & Inventory")
        sec_map.setEnabled(False)
        tools_menu.addAction("Visual /24 IPAM Utilization Grid...\tCtrl+I", self._on_open_ipam)
        tools_menu.addAction("Interactive Network Topology Map...\tCtrl+T", self._on_open_topology)
        tools_menu.addAction("Visual Switch Front-Panel (SNMPv2c/v3 & PoE)...", lambda: self._on_open_switch_panel(""))
        tools_menu.addSeparator()
        sec_mon = tools_menu.addAction("Monitoring & History")
        sec_mon.setEnabled(False)
        tools_menu.addAction("Network Event Timeline & Uptime History...", self._on_open_timeline)
        self.passive_sensor_action = tools_menu.addAction("Start Real-Time Passive Traffic Sensor (Zero-Packet)")
        self.passive_sensor_action.triggered.connect(self._on_toggle_passive_sensor)
        tools_menu.addSeparator()
        sec_diag = tools_menu.addAction("Diagnostics & Wireless")
        sec_diag.setEnabled(False)
        tools_menu.addAction("Sysadmin Diagnostic Toolbox (DNS / Trace / WHOIS / Subnet / Jitter / Speed)...", self._on_open_toolbox)
        tools_menu.addAction("Wi-Fi 2.4 / 5 / 6 GHz Channel & Evil-Twin Analyzer...", self._on_open_wifi_analyzer)
        tools_menu.addAction("2D Wi-Fi Floorplan Signal Heatmap Painter...", self._on_open_wifi_heatmap)
        tools_menu.addSeparator()
        sec_sec = tools_menu.addAction("Security & Enterprise")
        sec_sec.setEnabled(False)
        tools_menu.addAction("Travel / Hidden Camera & BLE Tracker Check...", self._on_open_spy_check)
        tools_menu.addAction("Enterprise Monitor (Proxmox / MQTT / KEV / Quarantine / Syslog / NetFlow)...", self._on_open_enterprise_monitor)
        tools_menu.addAction("Import Target IPs from File (.txt / .csv)...", self._on_import_ip_list)
        self.tools_btn.setMenu(tools_menu)
        self.nav_action_bar.add_button(self.tools_btn, "Tools")

        self.history_btn = QPushButton("History")
        self.history_btn.setAccessibleName("Open Scan History and Baselines")
        self.history_btn.setToolTip("Browse saved scan snapshots and compare network changes over time")
        self.history_btn.clicked.connect(self._on_open_history)
        _style_top_btn(self.history_btn)
        self.nav_action_bar.add_button(self.history_btn, "History")

        self.export_btn = QToolButton()
        self.export_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.export_btn.setText("Export ▾")
        self.export_btn.setAccessibleName("Export Scan Results Menu")
        self.export_btn.setToolTip("Export scan results as Executive HTML/PDF, Markdown, CSV, or JSON (Ctrl+Shift+E)")
        self.export_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        _style_top_btn(self.export_btn)
        self._export_menu = QMenu(self.export_btn)
        self._export_menu.addAction("Export Executive HTML / PDF Audit Report (.html)", lambda: self._on_export("html"))
        self._export_menu.addSeparator()
        self._export_menu.addAction("Export Markdown Report (.md)", lambda: self._on_export("md"))
        self._export_menu.addAction("Export CSV Spreadsheet (.csv)", lambda: self._on_export("csv"))
        self._export_menu.addAction("Export Full JSON (.json)", lambda: self._on_export("json"))
        self.export_btn.setMenu(self._export_menu)
        self.nav_action_bar.add_button(self.export_btn, "Export")

        self.colors_btn = QPushButton("Colors")
        self.colors_btn.setAccessibleName("Customize Category and Risk Colors")
        self.colors_btn.setToolTip("Customize colors for device categories, discovery protocols, risk levels, and diff badges")
        self.colors_btn.clicked.connect(self._on_open_colors)
        _style_top_btn(self.colors_btn)
        self.nav_action_bar.add_button(self.colors_btn, "Colors")

        self.theme_btn = QPushButton("Theme")
        self.theme_btn.setIconSize(QSize(16, 16))
        self.theme_btn.setAccessibleName("Switch Color Theme")
        self.theme_btn.setToolTip("Switch LANsCAN Theme: Dark (Signature) / Light / System")
        self.theme_btn.clicked.connect(self._on_cycle_theme)
        self.nav_action_bar.add_button(self.theme_btn, "Switch Theme")

        self.help_btn = QToolButton()
        self.help_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.help_btn.setText("Help ▾")
        self.help_btn.setAccessibleName("Help, Manual, Updates, About, and Support Menu")
        self.help_btn.setToolTip("User Manual (F1), Check for Updates, About LANsCAN, and Support")
        self.help_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        _style_top_btn(self.help_btn)
        help_menu = QMenu(self.help_btn)
        help_key = QKeySequence(QKeySequence.StandardKey.HelpContents).toString(QKeySequence.SequenceFormat.NativeText)
        help_menu.addAction(f"User Manual & Setup Guides...\t{help_key}" if help_key else "User Manual & Setup Guides...", self._on_open_manual)
        self.update_action = help_menu.addAction("Check for Updates...", lambda: self._start_update_check(manual=True))
        help_menu.addSeparator()
        help_menu.addAction(f"About {__app_name__} v{__version__}...", self._on_about)
        help_menu.addAction(get_action_icon("heart", "#ec4899", 14), "Support LANsCAN (GitHub Sponsors)...", self._on_support)
        self.help_btn.setMenu(help_menu)
        self.nav_action_bar.add_button(self.help_btn, "Help")

        nav_bar.addWidget(self.nav_action_bar, 1)
        header_lay.addLayout(nav_bar)

        row_div = QFrame()
        row_div.setObjectName("topRowDivider")
        header_lay.addWidget(row_div)

        # ---- Header Row 2: Adaptive Scan Controls (splits cleanly into 2 sub-rows on narrow/large-font screens) ----
        self._scan_grid = QGridLayout()
        self._scan_grid.setContentsMargins(0, 0, 0, 0)
        self._scan_grid.setHorizontalSpacing(8)
        self._scan_grid.setVerticalSpacing(6)

        self._scan_scope_group = QWidget()
        self._scan_scope_group.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._scan_scope_group.setMinimumWidth(280)
        scope_lay = QHBoxLayout(self._scan_scope_group)
        scope_lay.setContentsMargins(0, 0, 0, 0)
        scope_lay.setSpacing(6)

        lbl_iface = QLabel("Interface")
        lbl_iface.setObjectName("topFieldLabel")
        scope_lay.addWidget(lbl_iface)

        self.iface_combo = QComboBox()
        self.iface_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.iface_combo.setMinimumContentsLength(12)
        self.iface_combo.setMinimumWidth(110)
        self.iface_combo.setAccessibleName("Network Interface")
        lbl_iface.setBuddy(self.iface_combo)
        self.iface_combo.currentIndexChanged.connect(self._on_iface_changed)
        scope_lay.addWidget(self.iface_combo)

        lbl_target = QLabel("Target")
        lbl_target.setObjectName("topFieldLabel")
        scope_lay.addWidget(lbl_target)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("192.168.1.1-192.168.1.254 or 192.168.1.0/24")
        self.target_edit.setMinimumWidth(130)
        self.target_edit.setAccessibleName("Scan Target IP Range or CIDR")
        lbl_target.setBuddy(self.target_edit)
        self.target_edit.returnPressed.connect(self._on_scan_clicked)
        self.target_edit.textChanged.connect(self._update_large_subnet_banner)
        scope_lay.addWidget(self.target_edit, 1)

        self.profiles_btn = QToolButton()
        self.profiles_btn.setText("Profiles ▾")
        self.profiles_btn.setAccessibleName("Saved Subnet Profiles")
        self.profiles_btn.setToolTip("Save or switch between Subnet / VLAN scan profiles")
        self.profiles_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        _style_top_btn(self.profiles_btn)
        self._profiles_menu = QMenu(self.profiles_btn)
        self.profiles_btn.setMenu(self._profiles_menu)
        self._rebuild_profiles_menu()
        scope_lay.addWidget(self.profiles_btn)

        self._scan_action_group = QWidget()
        self._scan_action_group.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._scan_action_group.setMinimumWidth(280)
        act_lay = QHBoxLayout(self._scan_action_group)
        act_lay.setContentsMargins(0, 0, 0, 0)
        act_lay.setSpacing(6)

        lbl_mode = QLabel("Mode")
        lbl_mode.setObjectName("topFieldLabel")
        act_lay.addWidget(lbl_mode)

        self.mode_combo = QComboBox()
        self.mode_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.mode_combo.setMinimumContentsLength(14)
        self.mode_combo.setMinimumWidth(130)
        self.mode_combo.setAccessibleName("Scan Mode")
        lbl_mode.setBuddy(self.mode_combo)
        self.mode_combo.addItem("Full Smart Scan", "full")
        self.mode_combo.addItem("Quick Discovery (Fast)", "quick")
        self.mode_combo.addItem("OT-Safe (Low-Impact / Fragile PLCs & IoT)", "ot_safe")
        self.mode_combo.addItem("Aggressive (Root: ARP+SYN+OS+UDP+DHCP/LLDP)", "aggressive")
        self.mode_combo.addItem("Security Audit (NSE + Risk)", "audit")
        self.mode_combo.addItem("Deep Scan (All 1–65535)", "deep")
        saved_mode = self.storage.settings.get("last_scan_mode", "full")
        mi = self.mode_combo.findData(saved_mode)
        if mi >= 0:
            self.mode_combo.setCurrentIndex(mi)
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        act_lay.addWidget(self.mode_combo, 1)

        self.priv_chk = QCheckBox("Root (pkexec)")
        self.priv_chk.setToolTip("Use pkexec elevation once for Layer-2 ARP, TCP SYN, OS fingerprinting, UDP, Rogue DHCP & LLDP/CDP (disabled in OT-Safe mode)")
        self.priv_chk.setChecked(saved_mode == "aggressive")
        self.priv_chk.setEnabled(saved_mode != "ot_safe")
        if sys.platform == "win32":
            self.priv_chk.setVisible(False)
        act_lay.addWidget(self.priv_chk)

        self.scan_btn = QPushButton("Scan Network")
        self.scan_btn.setProperty("btnVariant", "primary")
        self.scan_btn.setAccessibleName("Start or Stop Network Scan")
        self.scan_btn.setIcon(get_action_icon("radar", "#ffffff", 15))
        _style_top_btn(self.scan_btn)
        self.scan_btn.clicked.connect(self._on_scan_clicked)
        act_lay.addWidget(self.scan_btn)

        self.watch_btn = QToolButton()
        self.watch_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.watch_btn.setText("Watch: Off ▾")
        self.watch_btn.setAccessibleName("Watch Mode Schedule and Alerts")
        self.watch_btn.setToolTip("Auto-rescan on a schedule and send desktop notifications when new or changed devices appear")
        self.watch_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        _style_top_btn(self.watch_btn)
        watch_menu = QMenu(self.watch_btn)
        for mins, lbl in ((0, "Off"), (2, "Every 2 min"), (5, "Every 5 min"), (15, "Every 15 min"), (30, "Every 30 min")):
            watch_menu.addAction(lbl, lambda _=False, m=mins: self._set_watch_interval(m))
        watch_menu.addSeparator()
        watch_menu.addAction("Configure Webhook Alerts (Discord / Slack / ntfy)...", self._on_configure_webhook)
        self.watch_btn.setMenu(watch_menu)
        act_lay.addWidget(self.watch_btn)

        self._scan_stacked: bool | None = None
        self._relayout_scan_bar()
        header_lay.addLayout(self._scan_grid)
        root.addWidget(header_card)

        # ---- Update Available Notification Banner (hidden until a newer GitHub Release is found) ----
        self.update_banner = QFrame()
        self.update_banner.setProperty("bannerTone", "info")
        self.update_banner.setVisible(False)
        ub_lay = QHBoxLayout(self.update_banner)
        ub_lay.setContentsMargins(10, 5, 10, 5)
        ub_lay.setSpacing(8)
        self.update_banner_lbl = QLabel("")
        self.update_banner_lbl.setWordWrap(True)
        ub_lay.addWidget(self.update_banner_lbl, 1)
        ub_details_btn = QPushButton("View & Download")
        ub_details_btn.setProperty("btnVariant", "primary")
        ub_details_btn.clicked.connect(self._show_update_dialog)
        ub_dismiss_btn = QPushButton("Dismiss")
        ub_dismiss_btn.clicked.connect(lambda: self.update_banner.setVisible(False))
        ub_lay.addWidget(ub_details_btn)
        ub_lay.addWidget(ub_dismiss_btn)
        root.addWidget(self.update_banner)

        # ---- Large Subnet Helper Banner (shown automatically for >1,024 hosts, e.g. /16 255.255.0.0) ----
        self.large_subnet_banner = QFrame()
        self.large_subnet_banner.setProperty("bannerTone", "warn")
        self.large_subnet_banner.setVisible(False)
        ls_lay = QHBoxLayout(self.large_subnet_banner)
        ls_lay.setContentsMargins(10, 5, 10, 5)
        ls_lay.setSpacing(8)
        self.large_subnet_lbl = QLabel("")
        self.large_subnet_lbl.setWordWrap(True)
        ls_lay.addWidget(self.large_subnet_lbl, 1)
        self.btn_switch_local24 = QPushButton("Switch to Local /24 (254 hosts)")
        self.btn_switch_local24.clicked.connect(self._on_switch_to_local_24)
        ls_lay.addWidget(self.btn_switch_local24)
        root.addWidget(self.large_subnet_banner)

        # ---- Row 2: Live Progress Bar ----
        self.progress_frame = QFrame()
        self.progress_frame.setVisible(False)
        pf_lay = QHBoxLayout(self.progress_frame)
        pf_lay.setContentsMargins(0, 0, 0, 0)
        pf_lay.setSpacing(10)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setMinimumWidth(180)
        self.progress_bar.setMaximumWidth(260)
        self.progress_label = QLabel("")
        self.progress_label.setWordWrap(True)
        self.host_task_cancel_btn = QPushButton("Stop Task")
        self.host_task_cancel_btn.setProperty("btnVariant", "danger")
        self.host_task_cancel_btn.setVisible(False)
        self.host_task_cancel_btn.clicked.connect(self._cancel_host_task)
        pf_lay.addWidget(self.progress_bar)
        pf_lay.addWidget(self.progress_label, 1)
        pf_lay.addWidget(self.host_task_cancel_btn)
        root.addWidget(self.progress_frame)

        # ---- Main Workspace Tabs: Hosts | Health & Security Dashboard ----
        self.main_tabs = QTabWidget()

        # Tab 1: Hosts Explorer
        hosts_tab = QWidget()
        ht_lay = QVBoxLayout(hosts_tab)
        ht_lay.setContentsMargins(4, 6, 4, 4)
        ht_lay.setSpacing(7)

        # Category Filter Chips (smart wrapping flow layout for 19 built-in + custom categories)
        self.chips_container = QWidget()
        self.chips_flow = FlowLayout(self.chips_container, margin=0, spacing=5)
        ht_lay.addWidget(self.chips_container)
        self._rebuild_category_chips()

        # Search + Wrapping Quick Toggles + Reset Filters
        search_bar = QHBoxLayout()
        search_bar.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter by IP, hostname, label, vendor, MAC, OS, port, service, security finding, or notes... (Ctrl+F)")
        self.search_edit.setAccessibleName("Filter Hosts")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._on_filter_changed)
        search_bar.addWidget(self.search_edit, 1)

        self.reset_filters_btn = QPushButton("Reset Filters")
        self.reset_filters_btn.setProperty("btnVariant", "subtle")
        self.reset_filters_btn.setVisible(False)
        self.reset_filters_btn.clicked.connect(self._on_reset_filters)
        search_bar.addWidget(self.reset_filters_btn)
        ht_lay.addLayout(search_bar)

        toggles_wrap = QWidget()
        toggles_flow = FlowLayout(toggles_wrap, margin=0, spacing=8)
        self.chk_web = QCheckBox("Web UI")
        self.chk_web.toggled.connect(self._on_filter_changed)
        self.chk_ssh = QCheckBox("SSH")
        self.chk_ssh.toggled.connect(self._on_filter_changed)
        self.chk_risks = QCheckBox("Security Risks")
        self.chk_risks.toggled.connect(self._on_filter_changed)
        self.chk_dns_warn = QCheckBox("DNS Mismatch")
        self.chk_dns_warn.toggled.connect(self._on_filter_changed)
        self.chk_changes = QCheckBox("New / Changed")
        self.chk_changes.toggled.connect(self._on_filter_changed)
        self.chk_offline = QCheckBox("Show Offline")
        self.chk_offline.setChecked(bool(self.storage.settings.get("show_offline_hosts", True)))
        self.chk_offline.toggled.connect(self._on_offline_toggled)

        for chk in (self.chk_web, self.chk_ssh, self.chk_risks, self.chk_dns_warn, self.chk_changes, self.chk_offline):
            toggles_flow.addWidget(chk)
        ht_lay.addWidget(toggles_wrap)

        # Network Memory & Change Monitor Banner
        self.change_banner = QFrame()
        self.change_banner.setProperty("bannerTone", "info")
        self.change_banner.setVisible(False)
        cb_lay = QHBoxLayout(self.change_banner)
        cb_lay.setContentsMargins(10, 5, 10, 5)
        cb_lay.setSpacing(8)
        self.change_banner_label = QLabel("")
        self.change_banner_label.setWordWrap(True)
        cb_lay.addWidget(self.change_banner_label, 1)
        self.btn_filter_changes = QPushButton("Show Changes Only")
        self.btn_filter_changes.setCheckable(True)
        self.btn_filter_changes.clicked.connect(self._on_banner_filter_changes)
        self.btn_accept_baseline = QPushButton("Accept as New Baseline")
        self.btn_accept_baseline.setToolTip("Mark all current devices and port states as the trusted baseline for this network")
        self.btn_accept_baseline.clicked.connect(self._on_accept_network_baseline)
        cb_lay.addWidget(self.btn_filter_changes)
        cb_lay.addWidget(self.btn_accept_baseline)
        ht_lay.addWidget(self.change_banner)

        # Empty-scan / zero-filter-match guidance banner
        self.table_empty_banner = QFrame()
        self.table_empty_banner.setProperty("bannerTone", "info")
        self.table_empty_banner.setVisible(False)
        eb_lay = QHBoxLayout(self.table_empty_banner)
        eb_lay.setContentsMargins(10, 6, 10, 6)
        eb_lay.setSpacing(8)
        self.table_empty_lbl = QLabel("")
        self.table_empty_lbl.setWordWrap(True)
        eb_lay.addWidget(self.table_empty_lbl, 1)
        self.table_empty_reset_btn = QPushButton("Reset Filters")
        self.table_empty_reset_btn.setVisible(False)
        self.table_empty_reset_btn.clicked.connect(self._on_reset_filters)
        eb_lay.addWidget(self.table_empty_reset_btn)
        ht_lay.addWidget(self.table_empty_banner)

        # Main Splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.table_model = HostTableModel(
            get_colors_fn=self.storage.get_colors,
            get_tint_fn=lambda: (
                self.storage.settings.get("row_tint_mode", "subtle"),
                int(self.storage.settings.get("row_tint_alpha", 32)),
            ),
            parent=self,
            get_category_label_fn=self.storage.get_category_label,
        )
        self.proxy_model = HostFilterProxy(self, get_category_label_fn=self.storage.get_category_label)
        self.proxy_model.setSourceModel(self.table_model)

        self.table = QTableView()
        self.table.setModel(self.proxy_model)
        self.table.setAccessibleName("Discovered Network Hosts Table")
        self.table.setAccessibleDescription("List of discovered LAN hosts with IP, name, category, latency, open ports, security risk, and baseline status.")
        # Scalable desktop typography honoring OS DPI and font preferences
        tbl_font = QFont(self.font())
        if tbl_font.pointSize() > 0:
            tbl_font.setPointSize(max(9, tbl_font.pointSize()))
        self.table.setFont(tbl_font)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(False)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        row_h = max(30, QFontMetrics(tbl_font).height() + 12)
        self.table.verticalHeader().setDefaultSectionSize(row_h)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_table_context_menu)
        self.table.doubleClicked.connect(self._on_table_double_click)
        self.table.selectionModel().currentRowChanged.connect(self._on_row_selected)

        # Custom color-coded delegates
        self.table.setItemDelegateForColumn(
            0,
            AccentIPDelegate(
                self.storage.get_colors,
                lambda: self.storage.settings.get("row_tint_mode", "subtle"),
                self.table,
            ),
        )
        self.table.setItemDelegateForColumn(
            2,
            CategoryPillDelegate(
                self.storage.get_colors,
                self.table,
                get_short_label_fn=self.storage.get_category_short_label,
            ),
        )
        self.table.setItemDelegateForColumn(5, RiskBadgeDelegate(self.storage.get_colors, self.table))
        self.table.setItemDelegateForColumn(6, StatusBadgeDelegate(self.storage.get_colors, self.table))

        hdr = self.table.horizontalHeader()
        hdr.setFont(tbl_font)
        hdr.setStretchLastSection(False)
        hdr.setSectionsMovable(False)

        # Compute DPI/font-aware column widths for fixed columns
        mono_bold = QFont("Monospace")
        if tbl_font.pointSize() > 0:
            mono_bold.setPointSize(tbl_font.pointSize())
        mono_bold.setStyleHint(QFont.StyleHint.TypeWriter)
        mono_bold.setBold(True)
        badge_font = QFont(tbl_font)
        if badge_font.pointSize() > 0:
            badge_font.setPointSize(max(9, badge_font.pointSize() - 1))
        badge_font.setBold(True)

        hdr_fm = QFontMetrics(hdr.font())
        ip_w = max(QFontMetrics(mono_bold).horizontalAdvance("888.888.888.888") + 30, hdr_fm.horizontalAdvance("IP Address") + 26)
        cat_w = max(
            QFontMetrics(badge_font).horizontalAdvance(lbl) + 46
            for lbl in ("Network", "Servers & VMs", "Storage & NAS", "Smart Home", "IoT & Printers", "Workstations")
        )
        rtt_w = max(QFontMetrics(tbl_font).horizontalAdvance("888.88ms") + 18, hdr_fm.horizontalAdvance("RTT") + 22)
        risk_w = max(QFontMetrics(badge_font).horizontalAdvance("✓ CLEAN") + 24, QFontMetrics(badge_font).horizontalAdvance("✖ CRIT") + 24, hdr_fm.horizontalAdvance("Risk") + 22)
        status_w = max(
            QFontMetrics(badge_font).horizontalAdvance("○ OFFLINE") + 24,
            QFontMetrics(badge_font).horizontalAdvance("● Online") + 24,
            hdr_fm.horizontalAdvance("Status") + 22,
        )

        for col, width in ((0, ip_w), (2, cat_w), (3, rtt_w), (5, risk_w), (6, status_w)):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self.table.setColumnWidth(col, width)

        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._fixed_cols_sum = ip_w + cat_w + rtt_w + risk_w + status_w

        splitter.addWidget(self.table)

        self.detail_panel = HostDetailPanel(
            self.storage.get_colors,
            self,
            get_all_categories_fn=self.storage.get_all_categories,
            get_category_label_fn=self.storage.get_category_label,
        )
        self.detail_panel.setMinimumWidth(300)
        self.detail_panel.open_url_requested.connect(self._open_url)
        self.detail_panel.ssh_requested.connect(self._launch_ssh)
        self.detail_panel.ssh_inspect_requested.connect(self._on_ssh_inspect_host)
        self.detail_panel.win_inspect_requested.connect(self._on_win_inspect_host)
        self.detail_panel.remote_power_requested.connect(self._on_remote_power_host)
        self.detail_panel.config_backup_requested.connect(self._on_config_backup_host)
        self.detail_panel.switch_panel_requested.connect(lambda h: self._on_open_switch_panel(h.ip))
        self.detail_panel.custom_action_requested.connect(self._on_custom_action_host)
        self.detail_panel.rdp_requested.connect(self._launch_rdp)
        self.detail_panel.vnc_requested.connect(self._launch_vnc)
        self.detail_panel.smb_requested.connect(self._launch_smb)
        self.detail_panel.sftp_requested.connect(self._launch_sftp)
        self.detail_panel.ping_requested.connect(self._launch_ping)
        self.detail_panel.ping_diag_requested.connect(self._start_ping_diagnostics)
        self.detail_panel.wol_requested.connect(self._send_wol)
        self.detail_panel.deep_scan_requested.connect(self._start_deep_scan)
        self.detail_panel.security_audit_requested.connect(self._start_security_audit)
        self.detail_panel.copy_text_requested.connect(self._copy_to_clipboard)
        self.detail_panel.annotation_saved.connect(self._on_annotation_saved)
        self.detail_panel.category_quick_changed.connect(self._on_quick_category_change)
        self.detail_panel.manage_categories_requested.connect(lambda: self._on_open_colors(start_tab=1))
        self.detail_panel.finding_suppressed_changed.connect(self._on_finding_suppressed_changed)
        splitter.addWidget(self.detail_panel)

        splitter.setSizes([960, 420])
        splitter.splitterMoved.connect(lambda *_: self._fit_ports_column())
        ht_lay.addWidget(splitter, 1)

        self.main_tabs.addTab(hosts_tab, get_action_icon("lan", "#38bdf8", 15), "Hosts (0)")

        # Tab 2: Health & Security Dashboard
        self.health_dashboard = HealthDashboardWidget(self.storage.get_colors, self)
        self.health_dashboard.jump_to_host_requested.connect(self._jump_to_host)
        self.health_dashboard.jump_to_host_security_requested.connect(lambda ip: self._jump_to_host(ip, focus_security=True))
        self.main_tabs.addTab(self.health_dashboard, get_action_icon("security", "#38bdf8", 15), "Health && Security")

        root.addWidget(self.main_tabs, 1)

        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_left = QLabel("Ready.")
        self.status_right = QLabel("")
        self.status_bar.addWidget(self.status_left, 1)
        self.status_ver = QLabel(f"v{__version__}  ·  by {__author__}")
        self.status_ver.setStyleSheet("opacity: 0.75; padding-right: 6px;")
        self.status_bar.addPermanentWidget(self.status_right)
        self.status_bar.addPermanentWidget(self.status_ver)

    # ------------------------------------------------------------------
    # Interface Setup & Initial Load
    # ------------------------------------------------------------------
    def _populate_interfaces(self) -> None:
        self.iface_combo.clear()
        if not self.interfaces:
            self.iface_combo.addItem("Manual", None)
            self.target_edit.setText("192.168.1.1-192.168.1.254")
            return
        for info in self.interfaces:
            self.iface_combo.addItem(f"{info.name} ({info.ip}/{info.prefixlen})", info)
        self._on_iface_changed(0)

    def _on_iface_changed(self, idx: int) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.itemData(idx)
        if info:
            self.target_edit.setText(info.range_str)
            dns_s = ", ".join(info.dns_servers) if info.dns_servers else "system"
            self.status_right.setText(f"GW: {info.gateway or '—'}  |  DNS: {dns_s}")

    def _on_mode_changed(self) -> None:
        mode = self.mode_combo.currentData()
        if mode == "aggressive":
            self.priv_chk.setChecked(True)
            self.priv_chk.setEnabled(True)
        elif mode == "ot_safe":
            self.priv_chk.setChecked(False)
            self.priv_chk.setEnabled(False)
        else:
            self.priv_chk.setEnabled(True)

    def _load_initial_snapshot(self) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        target = self.target_edit.text().strip()
        gw = info.gateway if info else ""
        remembered = self.storage.get_network_baseline(target, gw) if target else None
        if remembered:
            meta, hosts = remembered
            self._active_network_meta = meta
            self.hosts = hosts
            self.baseline_hosts = list(hosts)
            self.baseline_id = meta.get("id")
            self.table_model.set_hosts(self.hosts)
            ts = str(meta.get("last_updated", "")).replace("T", " ")
            self.last_scan_info = f"Remembered network ({ts}, {len(hosts)} hosts)"
            self._update_change_banner()
            return
        loaded = self.storage.load_latest_snapshot()
        if not loaded:
            self.status_left.setText("Click 'Scan Network' to discover devices on your LAN.")
            return
        meta, hosts = loaded
        self.hosts = hosts
        self.baseline_hosts = list(hosts)
        self.baseline_id = meta.get("id")
        self.table_model.set_hosts(self.hosts)
        ts = meta.get("timestamp", "").replace("T", " ")
        self.last_scan_info = f"Loaded last scan ({ts}, {len(hosts)} hosts)"

    def _show_authorized_use_disclaimer(self) -> None:
        """One-time first-launch Authorized Use & Defensive Ethics acknowledgment."""
        if not self.isVisible():
            return
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle(f"{__app_name__} — Authorized Use Notice")
        box.setTextFormat(Qt.TextFormat.RichText)
        box.setText(
            f"<h3>Welcome to {__app_name__} v{__version__}</h3>"
            "<p><b>LANsCAN</b> is a defensive network visibility, inventory, and security auditing tool "
            "built for system administrators and homelab owners.</p>"
            "<p>Before using LANsCAN, please acknowledge and agree to the following:</p>"
            "<ul>"
            "<li><b>Authorized Networks Only:</b> You will only scan networks, subnets, and devices that you own "
            "or have explicit written permission to administer or audit.</li>"
            "<li><b>Defensive Purpose:</b> This tool is intended for network control, troubleshooting, "
            "spotting unauthorized guests or shadow-IT services, and hardening your own LAN — never for unauthorized access.</li>"
            "<li><b>100% Local & Private:</b> All scanning runs locally on your machine with zero telemetry.</li>"
            "<li><b>Your Responsibility:</b> You are solely responsible for complying with applicable laws and organizational IT policies.</li>"
            "</ul>"
        )
        agree_btn = box.addButton("I Understand && Agree (Authorized Use Only)", QMessageBox.ButtonRole.AcceptRole)
        decline_btn = box.addButton("Decline && Exit", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(agree_btn)
        box.exec()
        try:
            clicked = box.clickedButton()
        except RuntimeError:
            return
        if clicked == agree_btn:
            self.storage.settings["disclaimer_accepted_version"] = 1
            self.storage.save_settings()
        else:
            QApplication.quit()

    def _current_dns_domain(self) -> str:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        return info.dns_domain if info else ""

    def _update_large_subnet_banner(self) -> None:
        target = self.target_edit.text().strip()
        cnt = count_target_ips(target)
        if cnt > LARGE_SUBNET_THRESHOLD:
            info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
            has_local24 = bool(info and local_slash24_range(info.ip))
            self.btn_switch_local24.setVisible(has_local24)
            if cnt > MAX_TARGET_HOSTS:
                self.large_subnet_lbl.setText(
                    f"<b>Oversized target ({cnt:,} hosts):</b> Maximum supported LAN scan is /16 ({MAX_TARGET_HOSTS:,} addresses). "
                    "Narrow the range or switch to your local /24."
                )
            else:
                self.large_subnet_lbl.setText(
                    f"<b>Large subnet ({cnt:,} hosts):</b> Turbo chunked discovery will run automatically "
                    "(passive discovery + local /24 prioritized first, streaming live results)."
                )
            self.large_subnet_banner.setVisible(True)
        else:
            self.large_subnet_banner.setVisible(False)

    def _on_switch_to_local_24(self) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        if not info:
            return
        r24 = local_slash24_range(info.ip)
        if r24:
            self.target_edit.setText(r24)

    def _install_shortcuts(self) -> None:
        """Install conflict-free, platform-native desktop shortcuts (never starting/stopping scans accidentally)."""
        self._shortcuts: list[QShortcut] = []

        def _bind(seq, slot) -> None:
            sc = QShortcut(QKeySequence(seq), self)
            sc.setContext(Qt.ShortcutContext.WindowShortcut)
            sc.activated.connect(slot)
            self._shortcuts.append(sc)

        _bind(QKeySequence.StandardKey.Find, self._focus_search_filter)
        _bind("Ctrl+L", self._focus_target_input)
        _bind("Ctrl+1", lambda: self.main_tabs.setCurrentIndex(0))
        _bind("Ctrl+2", lambda: self.main_tabs.setCurrentIndex(1))
        _bind("Ctrl+T", self._on_open_topology)
        _bind("Ctrl+I", self._on_open_ipam)
        _bind("Ctrl+Shift+E", self._open_export_menu)
        _bind(QKeySequence.StandardKey.HelpContents, self._on_open_manual)

    def _focus_search_filter(self) -> None:
        self.main_tabs.setCurrentIndex(0)
        self.search_edit.setFocus()
        self.search_edit.selectAll()

    def _focus_target_input(self) -> None:
        self.target_edit.setFocus()
        self.target_edit.selectAll()

    def _open_export_menu(self) -> None:
        if self.export_btn.isVisible():
            self.export_btn.showMenu()
        elif self.nav_action_bar.more_btn.isVisible():
            self._export_menu.exec(self.nav_action_bar.more_btn.mapToGlobal(self.nav_action_bar.more_btn.rect().bottomLeft()))
        else:
            self._export_menu.exec(self.mapToGlobal(self.rect().topRight()))

    def _relayout_scan_bar(self) -> None:
        """Place Scan Scope & Scan Action groups side-by-side when wide, or stacked on narrow/large-font windows."""
        need = self._scan_scope_group.sizeHint().width() + self._scan_action_group.sizeHint().width() + 40
        avail = max(self.width(), 0)
        stack = avail > 0 and avail < max(1080, need)
        if stack == self._scan_stacked:
            return
        self._scan_stacked = stack
        self._scan_grid.removeWidget(self._scan_scope_group)
        self._scan_grid.removeWidget(self._scan_action_group)
        if stack:
            self._scan_grid.addWidget(self._scan_scope_group, 0, 0)
            self._scan_grid.addWidget(self._scan_action_group, 1, 0)
            self._scan_grid.setColumnStretch(0, 1)
            self._scan_grid.setColumnStretch(1, 0)
        else:
            self._scan_grid.addWidget(self._scan_scope_group, 0, 0)
            self._scan_grid.addWidget(self._scan_action_group, 0, 1)
            self._scan_grid.setColumnStretch(0, 3)
            self._scan_grid.setColumnStretch(1, 2)

    def _on_system_color_scheme_changed(self) -> None:
        if str(self.storage.settings.get("ui_theme") or "dark").strip().lower() == "system":
            self._apply_ui_theme()

    def _refresh_all_views(self) -> None:
        self._refresh_category_chips()
        self._fit_ports_column()
        self.health_dashboard.update_data(self.hosts, dns_domain=self._current_dns_domain())
        online_cnt = sum(1 for h in self.hosts if h.diff_status != "offline")
        risk_cnt = sum(1 for h in self.hosts if h.diff_status != "offline" and h.risk_level in ("medium", "high", "critical"))
        self.main_tabs.setTabText(0, f"Hosts ({online_cnt})")
        self.main_tabs.setTabText(1, f"Health && Security ({risk_cnt} alerts)" if risk_cnt else "Health && Security")
        self._update_change_banner()
        self._update_empty_state_banner()

    def _fit_ports_column(self) -> None:
        """Fit Name/Label to its content while leaving comfortable room for Ports & Services."""
        vw = self.table.viewport().width()
        if vw <= 0:
            return
        remaining = max(240, vw - self._fixed_cols_sum)
        content_name_w = self.table.sizeHintForColumn(1) + 18
        max_name_w = max(160, int(remaining * 0.42))
        name_w = max(140, min(content_name_w, max_name_w))
        self.table.setColumnWidth(1, name_w)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "nav_action_bar"):
            self.nav_action_bar.update_overflow()
        if hasattr(self, "_scan_grid"):
            self._relayout_scan_bar()
        self._fit_ports_column()

    # ------------------------------------------------------------------
    # Scanning, Deep Scan & Single-Host Security Audit
    # ------------------------------------------------------------------
    def _on_scan_clicked(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.cancel()
            self.progress_label.setText("Stopping scan...")
            return

        target = self.target_edit.text().strip()
        if not target:
            QMessageBox.warning(self, "Target Required", "Please enter an IP range or CIDR subnet.")
            return

        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        mode = self.mode_combo.currentData()
        self.storage.settings["last_scan_mode"] = mode
        self.storage.save_settings()

        # Load per-network remembered baseline automatically for this target subnet + gateway
        gw = info.gateway if info else ""
        remembered = self.storage.get_network_baseline(target, gw)
        if remembered:
            self._active_network_meta, self.baseline_hosts = remembered
            self.baseline_id = self._active_network_meta.get("id")
        else:
            self._active_network_meta = None
            self.baseline_hosts = []
            self.baseline_id = None

        cfg = ScanConfig(
            target_range=target,
            interface=info.name if info else "",
            local_ip=info.ip if info else "",
            local_mac=info.mac if info else "",
            local_hostname=info.local_hostname if info else "",
            gateway_ip=info.gateway if info else "",
            prefixlen=info.prefixlen if info else 24,
            dns_servers=list(info.dns_servers) if info else [],
            dns_domain=info.dns_domain if info else "",
            mode=mode,
            privileged=(self.priv_chk.isChecked() and mode != "ot_safe"),
        )
        self._active_scan_mode = mode
        self._active_scan_target = target
        self._set_scan_inputs_enabled(False)

        self.progress_frame.setVisible(True)
        self.host_task_cancel_btn.setVisible(False)
        self.progress_bar.setValue(2)
        self.progress_label.setText("Starting network scan...")
        self.scan_btn.setText("Stop Scan")
        self.scan_btn.setProperty("btnVariant", "danger")
        self.scan_btn.style().unpolish(self.scan_btn)
        self.scan_btn.style().polish(self.scan_btn)

        self._scan_worker = FullScanWorker(cfg, self)
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.hosts_updated.connect(self._on_scan_hosts_intermediate)
        self._scan_worker.finished_scan.connect(self._on_scan_finished)
        self._scan_worker.error.connect(self._on_scan_error)
        self._scan_worker.start()

    def _set_scan_inputs_enabled(self, enabled: bool) -> None:
        self.target_edit.setEnabled(enabled)
        self.iface_combo.setEnabled(enabled)
        self.mode_combo.setEnabled(enabled)
        self.profiles_btn.setEnabled(enabled)
        self.priv_chk.setEnabled(enabled and self.mode_combo.currentData() != "ot_safe")

    def _reset_scan_button(self) -> None:
        self._set_scan_inputs_enabled(True)
        self.scan_btn.setText("Scan Network")
        self.scan_btn.setProperty("btnVariant", "primary")
        self.scan_btn.style().unpolish(self.scan_btn)
        self.scan_btn.style().polish(self.scan_btn)

    def _on_scan_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setValue(pct)
        self.progress_label.setText(msg)

    def _on_scan_hosts_intermediate(self, hosts: list[HostRecord]) -> None:
        self.storage.apply_annotations(hosts)
        if self.baseline_hosts:
            base_mode = str((self._active_network_meta or {}).get("scan_mode") or "")
            hosts = self.storage.compute_diff(
                hosts,
                self.baseline_hosts,
                include_offline=False,
                current_mode=getattr(self, "_active_scan_mode", ""),
                baseline_mode=base_mode,
                compare_ports=False,
            )
        selected_ip = self._selected_host_ip()
        self.hosts = hosts
        self.table_model.set_hosts(self.hosts)
        self._refresh_all_views()
        self._reselect_ip(selected_ip)

    def _on_scan_finished(self, hosts: list[HostRecord], duration: float, cancelled: bool) -> None:
        self._reset_scan_button()
        self.progress_frame.setVisible(False)
        if cancelled:
            self.status_left.setText(f"Scan cancelled after {duration:.1f}s.")
            return

        self.storage.apply_annotations(hosts)
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        dns_srvs = info.dns_servers if info else []
        target = getattr(self, "_active_scan_target", "") or self.target_edit.text().strip()
        scan_mode = getattr(self, "_active_scan_mode", "") or str(self.mode_combo.currentData() or "full")
        self._last_scan_target_range = target
        gw = info.gateway if info else ""
        suppressed = self.storage.get_suppressed_finding_keys()
        if suppressed:
            for h in hosts:
                evaluate_host_security(
                    h,
                    extra_findings=list(h.security_findings) + list(h.suppressed_findings),
                    gateway_ip=gw,
                    known_dns_servers=set(dns_srvs),
                    suppressed_keys=suppressed,
                )

        prev_baseline = self.baseline_hosts
        base_mode = str((self._active_network_meta or {}).get("scan_mode") or "")
        snap_id = self.storage.save_scan_snapshot(
            target_range=target,
            mode=scan_mode,
            duration_sec=duration,
            hosts=hosts,
            dns_servers=dns_srvs,
        )

        if prev_baseline:
            hosts = self.storage.compute_diff(
                hosts,
                prev_baseline,
                include_offline=True,
                current_mode=scan_mode,
                baseline_mode=base_mode,
            )
            self.storage.record_timeline_events(target, hosts, prev_baseline, gateway_ip=gw)
            has_changes = any(h.diff_status in ("new", "changed", "offline") for h in hosts)
            if not has_changes:
                self.storage.touch_network_scan_time(target, gw)
                self._last_alert_fingerprint = ""
            elif self._watch_interval_min > 0:
                self._notify_watch_changes(target, hosts, gateway_ip=gw)
        elif hosts:
            # First time scanning this network -> remember it as the baseline automatically!
            self._active_network_meta = self.storage.save_network_baseline(target, gw, hosts, scan_mode=scan_mode)
            self.baseline_hosts = list(hosts)
            self.baseline_id = self._active_network_meta.get("id") or snap_id

        self.storage.record_uptime_sample(target, hosts, gateway_ip=gw)
        net_id = self.storage.make_network_id(target, gw) or target
        for cf in self.storage.record_ip_history(hosts, target_range=target, gateway_ip=gw):
            self.storage.append_custom_timeline_event(
                event_type="IP_CONFLICT",
                severity="critical",
                ip=cf["ip"],
                name=cf["ip"],
                detail=cf["detail"],
                network=net_id,
            )

        selected_ip = self._selected_host_ip()
        self.hosts = hosts
        self.table_model.set_hosts(self.hosts)
        self._refresh_all_views()
        self._reselect_ip(selected_ip)
        self.last_scan_info = f"Scan finished in {duration:.1f}s"
        self._update_status_summary()

    def _on_scan_error(self, err: str) -> None:
        self._reset_scan_button()
        self.progress_frame.setVisible(False)
        QMessageBox.critical(self, "Scan Error", f"Scan failed:\n{err}")

    def _cancel_host_task(self) -> None:
        if self._deep_worker and self._deep_worker.isRunning():
            self._deep_worker.cancel()
            self.progress_label.setText("Stopping deep scan...")
        if self._audit_worker and self._audit_worker.isRunning():
            self._audit_worker.cancel()
            self.progress_label.setText("Stopping security audit...")

    def _start_deep_scan(self, host: HostRecord) -> None:
        if (self._deep_worker and self._deep_worker.isRunning()) or (self._audit_worker and self._audit_worker.isRunning()):
            QMessageBox.information(self, "Busy", "A host task is already running.")
            return
        self.progress_frame.setVisible(True)
        self.host_task_cancel_btn.setVisible(True)
        self.host_task_cancel_btn.setText("Stop Deep Scan")
        self.progress_bar.setValue(5)
        self.progress_label.setText(f"Starting deep scan on {host.ip}...")
        self.detail_panel.set_busy(deep_busy=True)

        self._deep_worker = DeepScanWorker(host, port_range="1-65535", parent=self)
        self._deep_worker.progress.connect(self._on_scan_progress)
        self._deep_worker.finished_host.connect(self._on_single_host_done)
        self._deep_worker.error.connect(self._on_single_host_error)
        self._deep_worker.start()

    def _start_security_audit(self, host: HostRecord) -> None:
        if (self._deep_worker and self._deep_worker.isRunning()) or (self._audit_worker and self._audit_worker.isRunning()):
            QMessageBox.information(self, "Busy", "A host task is already running.")
            return
        self.progress_frame.setVisible(True)
        self.host_task_cancel_btn.setVisible(True)
        self.host_task_cancel_btn.setText("Stop Audit")
        self.progress_bar.setValue(5)
        self.progress_label.setText(f"Starting NSE Security & Vulnerability Audit on {host.ip}...")
        self.detail_panel.set_busy(audit_busy=True)

        self._audit_worker = SecurityAuditWorker(host, parent=self)
        self._audit_worker.progress.connect(self._on_scan_progress)
        self._audit_worker.finished_host.connect(self._on_single_host_done)
        self._audit_worker.error.connect(self._on_single_host_error)
        self._audit_worker.start()

    def _on_single_host_done(self, updated: HostRecord, cancelled: bool) -> None:
        self.host_task_cancel_btn.setVisible(False)
        self.progress_frame.setVisible(False)
        self.detail_panel.set_busy(False, False)
        if cancelled:
            self.status_left.setText("Host task cancelled.")
            return
        self.storage.apply_annotations([updated])
        for i, h in enumerate(self.hosts):
            if h.ip == updated.ip:
                updated.diff_status = h.diff_status
                updated.diff_details = h.diff_details
                self.hosts[i] = updated
                break
        self.table_model.update_host(updated)
        self._refresh_all_views()
        if self._selected_host_ip() == updated.ip:
            self.detail_panel.set_host(updated)
        self.status_left.setText(
            f"Updated {updated.ip} — {len(updated.services)} open port(s), Risk: {updated.risk_level.upper()}."
        )

    def _on_single_host_error(self, err: str) -> None:
        self.host_task_cancel_btn.setVisible(False)
        self.progress_frame.setVisible(False)
        self.detail_panel.set_busy(False, False)
        QMessageBox.warning(self, "Host Task Error", err)

    # ------------------------------------------------------------------
    # Filtering, Category Chips & Color Customization
    # ------------------------------------------------------------------
    def _apply_ui_theme(self) -> None:
        mode = str(self.storage.settings.get("ui_theme") or "dark").strip().lower()
        resolved = set_active_theme_mode(mode)
        tokens = get_theme_tokens(resolved)
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(get_theme_stylesheet(mode))
        ico_col = tokens.accent
        is_light = resolved == "light"
        if hasattr(self, "brand_emblem"):
            self.brand_emblem.setPixmap(get_brand_logo_pixmap(40, light=is_light))
        if hasattr(self, "brand_title"):
            self.brand_title.setText(f"LAN<span style='color:{tokens.accent};'>sCAN</span>")
        for attr, icon_name in (
            ("topo_btn", "topology"),
            ("tools_btn", "tools"),
            ("history_btn", "history"),
            ("export_btn", "export"),
            ("colors_btn", "palette"),
            ("help_btn", "manual"),
            ("watch_btn", "watch"),
        ):
            btn = getattr(self, attr, None)
            if btn is not None:
                btn.setIcon(get_action_icon(icon_name, ico_col, 15))
        if hasattr(self, "theme_btn"):
            if mode == "dark":
                self.theme_btn.setIcon(get_action_icon("theme_dark", tokens.accent, 16))
                self.theme_btn.setText("Dark")
                self.theme_btn.setToolTip("Theme: Dark (Signature) — click for Light")
            elif mode == "light":
                self.theme_btn.setIcon(get_action_icon("theme_light", tokens.accent, 16))
                self.theme_btn.setText("Light")
                self.theme_btn.setToolTip("Theme: Light — click for System")
            else:
                self.theme_btn.setIcon(get_action_icon("palette", tokens.accent, 16))
                self.theme_btn.setText(f"System ({resolved.title()})")
                self.theme_btn.setToolTip(f"Theme: System (currently {resolved.title()}) — click for Dark")
        if hasattr(self, "main_tabs"):
            self.main_tabs.setTabIcon(0, get_action_icon("lan", tokens.accent, 15))
            self.main_tabs.setTabIcon(1, get_action_icon("security", tokens.accent, 15))
        if hasattr(self, "_cat_buttons"):
            if "all" in self._cat_buttons:
                self._cat_buttons["all"].setIcon(get_action_icon("lan", tokens.accent, 13))
            self._style_category_chips()
        if hasattr(self, "watch_btn") and self._watch_interval_min > 0:
            self.watch_btn.setStyleSheet(
                f"QToolButton {{ background-color: {tokens.ok_bg}; color: {tokens.ok_fg}; "
                f"border: 1px solid {tokens.ok_border}; font-weight: 700; border-radius: 7px; padding: 5px 11px; }}"
                f"QToolButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
            )
        if hasattr(self, "change_banner"):
            self._update_change_banner()
        if hasattr(self, "table"):
            self.table.viewport().update()
        if hasattr(self, "detail_panel") and self.detail_panel._host is not None:
            self.detail_panel.set_host(self.detail_panel._host)
        if hasattr(self, "health_dashboard"):
            self.health_dashboard.update_data(self.hosts, dns_domain=self._current_dns_domain())
        if hasattr(self, "nav_action_bar"):
            self.nav_action_bar.update_overflow()

    def _on_cycle_theme(self) -> None:
        cur = str(self.storage.settings.get("ui_theme") or "dark").strip().lower()
        nxt = {"dark": "light", "light": "system"}.get(cur, "dark")
        self.storage.settings["ui_theme"] = nxt
        self.storage.save_settings()
        self._apply_ui_theme()

    def _select_category(self, cat_key: str) -> None:
        self.proxy_model.category_filter = cat_key
        for k, btn in self._cat_buttons.items():
            btn.setChecked(k == cat_key)
        self._style_category_chips()
        self.proxy_model.invalidateFilter()
        self._update_status_summary()

    def _toggle_show_all_categories(self) -> None:
        self._show_all_categories = not self._show_all_categories
        self._refresh_category_chips()

    def _rebuild_category_chips(self) -> None:
        while self.chips_flow.count():
            item = self.chips_flow.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._cat_buttons.clear()

        online = [h for h in self.hosts if h.diff_status != "offline"]
        all_cats = self.storage.get_all_categories()
        custom_ids = {c["id"] for c in self.storage.get_custom_categories()}
        counts: dict[str, int] = {}
        for h in online:
            counts[h.category] = counts.get(h.category, 0) + 1

        active = self.proxy_model.category_filter if hasattr(self, "proxy_model") else "all"
        if active != "all" and active not in {k for k, _ in all_cats}:
            active = "all"
            if hasattr(self, "proxy_model"):
                self.proxy_model.category_filter = "all"

        tokens = get_theme_tokens()
        all_btn = QPushButton(f"All ({len(online)})")
        all_btn.setIcon(get_action_icon("lan", tokens.accent, 13))
        all_btn.setCheckable(True)
        all_btn.setChecked(active == "all")
        all_btn.clicked.connect(lambda: self._select_category("all"))
        self._cat_buttons["all"] = all_btn
        self.chips_flow.addWidget(all_btn)

        cat_colors = self.storage.get_colors().get("categories", {})
        hidden_empty = 0
        for key, label in all_cats:
            cnt = counts.get(key, 0)
            show = self._show_all_categories or cnt > 0 or key in custom_ids or active == key
            if not show:
                hidden_empty += 1
                continue
            short = self.storage.get_category_short_label(key).replace("&", "&&")
            btn = QPushButton(f"{short} ({cnt})")
            btn.setIcon(get_category_icon(key, cat_colors.get(key, "#6b7280"), 14))
            btn.setCheckable(True)
            btn.setChecked(active == key)
            btn.setToolTip(label)
            btn.clicked.connect(lambda _=False, k=key: self._select_category(k))
            self._cat_buttons[key] = btn
            self.chips_flow.addWidget(btn)

        if hidden_empty > 0 or self._show_all_categories:
            more_btn = QPushButton("Hide Empty" if self._show_all_categories else f"+{hidden_empty} More")
            more_btn.setStyleSheet(
                f"QPushButton {{ background-color: {tokens.surface_elevated}; color: {tokens.text_secondary}; "
                f"border-radius: 12px; padding: 4px 10px; border: 1px dashed {tokens.border_strong}; }}"
                f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
            )
            more_btn.clicked.connect(self._toggle_show_all_categories)
            self.chips_flow.addWidget(more_btn)

        manage_btn = QPushButton("+ Categories")
        manage_btn.setToolTip("Create or customize device categories and colors")
        manage_btn.setStyleSheet(
            f"QPushButton {{ background-color: {tokens.accent_bg}; color: {tokens.accent}; "
            f"border-radius: 12px; padding: 4px 10px; border: 1px solid {tokens.accent_border}; font-weight: 600; }}"
            f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
        )
        manage_btn.clicked.connect(lambda: self._on_open_colors(start_tab=1))
        self.chips_flow.addWidget(manage_btn)

        self._style_category_chips()

    def _refresh_category_chips(self) -> None:
        self._rebuild_category_chips()
        self._update_status_summary()

    def _style_category_chips(self) -> None:
        colors = self.storage.get_colors()["categories"]
        tokens = get_theme_tokens()
        active = self.proxy_model.category_filter if hasattr(self, "proxy_model") else "all"

        all_btn = self._cat_buttons.get("all")
        if all_btn:
            if active == "all":
                all_btn.setStyleSheet(
                    f"QPushButton {{ background-color: {tokens.primary}; color: {tokens.on_primary}; font-weight: 700; "
                    f"border-radius: 12px; padding: 4px 11px; border: 1px solid {tokens.primary}; }}"
                    f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                )
            else:
                all_btn.setStyleSheet(
                    f"QPushButton {{ background-color: {tokens.surface_elevated}; color: {tokens.text_primary}; "
                    f"border-radius: 12px; padding: 4px 11px; border: 1px solid {tokens.border}; }}"
                    f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                )

        for key, btn in self._cat_buttons.items():
            if key == "all":
                continue
            hex_c = colors.get(key, "#6b7280")
            if active == key:
                fg = contrast_text(hex_c)
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {hex_c}; color: {fg}; font-weight: 700; "
                    f"border-radius: 12px; padding: 4px 11px; border: 1px solid {hex_c}; }}"
                    f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                )
            else:
                fill = blend_colors(hex_c, tokens.surface, 0.20 if tokens.mode == "dark" else 0.14)
                fg = contrast_text(fill.name())
                border = ensure_text_contrast(hex_c, tokens.surface, min_ratio=3.0)
                hover_fill = blend_colors(hex_c, tokens.surface, 0.34 if tokens.mode == "dark" else 0.24)
                hover_fg = contrast_text(hover_fill.name())
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {fill.name()}; color: {fg}; "
                    f"border: 1px solid {border}; border-radius: 12px; padding: 4px 11px; font-weight: 600; }}"
                    f"QPushButton:hover {{ background-color: {hover_fill.name()}; color: {hover_fg}; }}"
                    f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                )

    def _on_banner_filter_changes(self, checked: bool) -> None:
        self.chk_changes.setChecked(checked)

    def _on_accept_network_baseline(self) -> None:
        target = self.target_edit.text().strip()
        if not target or not self.hosts:
            return
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        active_hosts = [h for h in self.hosts if h.diff_status != "offline"]
        for h in active_hosts:
            h.diff_status = "online"
            h.diff_details = ""
        cur_mode = getattr(self, "_active_scan_mode", "") or str(self.mode_combo.currentData() or "full")
        self._active_network_meta = self.storage.save_network_baseline(target, gw, active_hosts, scan_mode=cur_mode)
        self.baseline_hosts = list(active_hosts)
        self.baseline_id = self._active_network_meta.get("id")
        self.hosts = active_hosts
        self.chk_changes.setChecked(False)
        self.table_model.set_hosts(self.hosts)
        self._refresh_all_views()
        self.status_bar.showMessage(f"Updated trusted baseline for {target} ({len(active_hosts)} hosts).", 4000)

    def _update_change_banner(self) -> None:
        if not hasattr(self, "change_banner"):
            return
        new_c = sum(1 for h in self.hosts if h.diff_status == "new")
        chg_c = sum(1 for h in self.hosts if h.diff_status == "changed")
        off_c = sum(1 for h in self.hosts if h.diff_status == "offline")
        total_changes = new_c + chg_c + off_c
        meta = self._active_network_meta
        remembered_cnt = len(self.storage.list_remembered_networks())

        if total_changes > 0:
            parts = []
            if new_c:
                parts.append(f"<b>+{new_c} NEW</b>")
            if chg_c:
                parts.append(f"<b>Δ {chg_c} CHANGED</b>")
            if off_c:
                parts.append(f"<b>○ {off_c} OFFLINE</b>")
            net_lbl = meta.get("name") if meta else self.target_edit.text().strip()
            since = str(meta.get("last_updated", "")).replace("T", " ") if meta else "baseline"
            tone = "warn" if (chg_c or off_c) else "success"
            self.change_banner.setProperty("bannerTone", tone)
            self.change_banner.style().unpolish(self.change_banner)
            self.change_banner.style().polish(self.change_banner)
            self.change_banner_label.setText(
                f"<b>Network Changes Detected ({net_lbl}):</b>  {' · '.join(parts)}  "
                f"(compared to {since})"
            )
            self.btn_filter_changes.setVisible(True)
            self.btn_filter_changes.blockSignals(True)
            self.btn_filter_changes.setChecked(self.chk_changes.isChecked())
            self.btn_filter_changes.blockSignals(False)
            self.btn_accept_baseline.setVisible(True)
            self.change_banner.setVisible(True)
        elif meta and self.hosts:
            net_lbl = meta.get("name") or meta.get("target_range", "")
            since = str(meta.get("last_updated", "")).replace("T", " ")
            self.change_banner.setProperty("bannerTone", "success")
            self.change_banner.style().unpolish(self.change_banner)
            self.change_banner.style().polish(self.change_banner)
            self.change_banner_label.setText(
                f"<b>Remembered Network ({net_lbl}):</b> No sudden changes detected · "
                f"baseline saved {since} ({remembered_cnt} network(s) remembered)"
            )
            self.btn_filter_changes.setVisible(False)
            self.btn_accept_baseline.setVisible(False)
            self.change_banner.setVisible(True)
        else:
            self.change_banner.setVisible(False)

    def _has_active_filters(self) -> bool:
        return bool(
            self.search_edit.text().strip()
            or self.proxy_model.category_filter != "all"
            or self.chk_web.isChecked()
            or self.chk_ssh.isChecked()
            or self.chk_risks.isChecked()
            or self.chk_dns_warn.isChecked()
            or self.chk_changes.isChecked()
        )

    def _on_reset_filters(self) -> None:
        self.search_edit.clear()
        for chk in (self.chk_web, self.chk_ssh, self.chk_risks, self.chk_dns_warn, self.chk_changes):
            chk.blockSignals(True)
            chk.setChecked(False)
            chk.blockSignals(False)
        self.proxy_model.category_filter = "all"
        for k, btn in self._cat_buttons.items():
            btn.setChecked(k == "all")
        self._style_category_chips()
        self._on_filter_changed()

    def _update_empty_state_banner(self) -> None:
        if not hasattr(self, "table_empty_banner"):
            return
        has_filters = self._has_active_filters()
        if hasattr(self, "reset_filters_btn"):
            self.reset_filters_btn.setVisible(has_filters)
        shown = self.proxy_model.rowCount()
        if not self.hosts:
            self.table_empty_lbl.setText(
                "<b>No hosts scanned yet.</b> Verify your Interface, Target range, and Scan Mode above, then click <b>Scan Network</b>."
            )
            self.table_empty_reset_btn.setVisible(False)
            self.table_empty_banner.setVisible(True)
        elif shown == 0 and has_filters:
            self.table_empty_lbl.setText(
                f"<b>No hosts match your current filters</b> ({len(self.hosts)} host(s) hidden). Adjust search terms or reset filters."
            )
            self.table_empty_reset_btn.setVisible(True)
            self.table_empty_banner.setVisible(True)
        else:
            self.table_empty_banner.setVisible(False)

    def _on_filter_changed(self) -> None:
        self.proxy_model.search_text = self.search_edit.text().strip()
        self.proxy_model.only_web = self.chk_web.isChecked()
        self.proxy_model.only_ssh = self.chk_ssh.isChecked()
        self.proxy_model.only_risks = self.chk_risks.isChecked()
        self.proxy_model.only_dns_mismatch = self.chk_dns_warn.isChecked()
        self.proxy_model.only_changes = self.chk_changes.isChecked()
        if hasattr(self, "btn_filter_changes"):
            self.btn_filter_changes.blockSignals(True)
            self.btn_filter_changes.setChecked(self.chk_changes.isChecked())
            self.btn_filter_changes.blockSignals(False)
        self.proxy_model.invalidateFilter()
        self._update_empty_state_banner()
        self._update_status_summary()

    def _on_offline_toggled(self, checked: bool) -> None:
        self.storage.settings["show_offline_hosts"] = checked
        self.storage.save_settings()
        self.proxy_model.show_offline = checked
        self.proxy_model.invalidateFilter()
        self._update_status_summary()

    def _on_support(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle(f"Support {__app_name__}")
        box.setIcon(QMessageBox.Icon.Information)
        box.setText(f"<h3>♥ Support {__app_name__}</h3>")
        box.setInformativeText(
            f"<p><b>{__app_name__}</b> is 100% free, open-source (GPLv3), ad-free, and telemetry-free — "
            "with every feature unlocked forever.</p>"
            f"<p>If {__app_name__} saved you time mapping or auditing your network, you can show your appreciation "
            f"and support ongoing development by <b>{__author__}</b> directly on GitHub:</p>"
        )
        sponsor_btn = box.addButton("♥ Sponsor on GitHub", QMessageBox.ButtonRole.AcceptRole)
        star_btn = box.addButton("★ Star on GitHub", QMessageBox.ButtonRole.ActionRole)
        box.addButton(QMessageBox.StandardButton.Close)
        box.exec()
        clicked = box.clickedButton()
        if clicked == sponsor_btn:
            self._open_url(__sponsor_url__)
        elif clicked == star_btn:
            self._open_url(__repo_url__)

    def _on_periodic_update_check(self) -> None:
        if not self.storage.settings.get("check_updates_on_startup", True):
            return
        if self._latest_update_info and self.update_banner.isVisible():
            return
        self._start_update_check(manual=False)

    def _start_update_check(self, manual: bool = False) -> None:
        if self._update_worker and self._update_worker.isRunning():
            return
        if manual:
            self.update_action.setEnabled(False)
            self.update_action.setText("Checking for Updates...")
            self.status_bar.showMessage("Checking GitHub Releases for updates...", 4000)
        self._update_worker = UpdateCheckWorker(__version__, manual=manual, parent=self)
        self._update_worker.update_checked.connect(self._on_update_checked)
        self._update_worker.check_failed.connect(self._on_update_check_failed)
        self._update_worker.start()

    def _on_update_checked(self, info: dict, manual: bool) -> None:
        self._update_retry_used = False
        self.update_action.setEnabled(True)
        self.update_action.setText("Check for Updates...")
        latest = info.get("latest_version", "")
        has_update = bool(info.get("has_update"))
        if has_update:
            self._latest_update_info = info
            skipped = str(self.storage.settings.get("skipped_update_version", ""))
            if manual or skipped != latest:
                asset_part = f" ({info['asset_name']})" if info.get("asset_name") else ""
                self.update_banner_lbl.setText(
                    f"<b>Update available: {__app_name__} v{latest}</b> — You are running v{__version__}.{asset_part}"
                )
                self.update_banner.setVisible(True)
                self.update_action.setText(f"Update Available: v{latest}...")
                self.help_btn.setText("Help • Update ▾")
                self.status_bar.showMessage(f"Update available: {__app_name__} v{latest}", 8000)
            if manual:
                self._show_update_dialog()
        elif manual:
            QMessageBox.information(
                self,
                "Up to Date",
                f"<b>{__app_name__} v{__version__}</b> is the latest version available on GitHub.",
            )

    def _on_update_check_failed(self, err: str, manual: bool) -> None:
        self.update_action.setEnabled(True)
        self.update_action.setText("Check for Updates...")
        if manual:
            QMessageBox.warning(
                self,
                "Update Check Failed",
                f"Could not reach GitHub Releases:\n{err}\n\nYou can check manually at:\n{__repo_url__}/releases",
            )
        elif not self._update_retry_used:
            self._update_retry_used = True
            self._startup_update_timer.start(15000)

    def _show_update_dialog(self) -> None:
        info = self._latest_update_info
        if not info:
            return
        latest = info.get("latest_version", "")
        notes = (info.get("notes") or "").strip()
        if len(notes) > 900:
            notes = notes[:900] + "\n…"
        box = QMessageBox(self)
        box.setWindowTitle(f"Update Available — {__app_name__} v{latest}")
        box.setIcon(QMessageBox.Icon.Information)
        box.setText(f"<h3>{__app_name__} v{latest} is available!</h3>")
        pub = f" (released {info['published_at']})" if info.get("published_at") else ""
        asset_note = f"<br><b>Recommended download:</b> <code>{info['asset_name']}</code>" if info.get("asset_name") else ""
        box.setInformativeText(
            f"<p>Installed version: <b>v{__version__}</b> → Latest: <b>v{latest}</b>{pub}{asset_note}</p>"
            + (f"<pre style='white-space: pre-wrap; font-size: 9pt;'>{notes}</pre>" if notes else "")
        )
        dl_btn = box.addButton(
            f"Download {info['asset_name']}" if info.get("asset_name") else "Open Release Page",
            QMessageBox.ButtonRole.AcceptRole,
        )
        rel_btn = box.addButton("View Release Notes", QMessageBox.ButtonRole.ActionRole)
        skip_btn = box.addButton("Skip This Version", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked == dl_btn:
            self._open_url(info.get("download_url") or info.get("release_url"))
        elif clicked == rel_btn:
            self._open_url(info.get("release_url"))
        elif clicked == skip_btn:
            self.storage.settings["skipped_update_version"] = latest
            self.storage.save_settings()
            self.update_banner.setVisible(False)
            self.update_action.setText("Check for Updates...")
            self.help_btn.setText("Help ▾")
            self.nav_action_bar.update_overflow()

    def _on_about(self) -> None:
        QMessageBox.about(
            self,
            f"About {__app_name__}",
            f"<h3>{__app_name__} v{__version__}</h3>"
            f"<p><b>Developed by:</b> {__author__} — "
            f"<a href='{__author_url__}'>{__author_url__}</a></p>"
            "<p>Multi-layer local network scanner, service fingerprinter, and security auditor.</p>"
            f"<p>{__copyright__}<br>"
            f"<b>License:</b> GNU General Public License v3.0 or later (<code>{__license__}</code>)<br>"
            "This program comes with <b>ABSOLUTELY NO WARRANTY</b>. You are welcome to redistribute "
            "it under the terms of the GNU GPLv3.</p>"
            "<p><b>Third-Party Notices:</b> Built with PySide6 / Qt for Python (LGPL-3.0-only). "
            "Optional external CLI tools (nmap, arp-scan, avahi, dig, samba, openssl, pkexec) are "
            "invoked as separate OS processes and are not bundled.</p>"
            "<p><b>Authorized Use Only:</b> Only scan networks and hosts you own or have explicit "
            "permission to test.</p>"
            f"<p><b>Repository:</b> <a href='{__repo_url__}'>{__repo_url__}</a><br>"
            f"<b>Support Development:</b> <a href='{__sponsor_url__}'>{__sponsor_url__}</a></p>",
        )

    def _on_open_colors(self, start_tab: int = 0) -> None:
        dlg = ColorsDialog(
            self.storage.get_colors(),
            self.storage.settings.get("row_tint_mode", "subtle"),
            int(self.storage.settings.get("row_tint_alpha", 32)),
            self,
            custom_categories=self.storage.get_custom_categories(),
            start_tab=start_tab,
        )
        if dlg.exec():
            colors, mode, alpha = dlg.result_values()
            custom_cats, deleted_ids = dlg.result_custom_categories()
            for did in deleted_ids:
                self.storage.delete_custom_category(did)
            self.storage.set_custom_categories(custom_cats)
            self.storage.set_colors(colors, mode, alpha)
            self.storage.apply_annotations(self.hosts)
            self._refresh_category_chips()
            self.table_model.refresh_visuals()
            self.table.viewport().update()
            self._refresh_selected_detail()
            self.health_dashboard.update_data(self.hosts, dns_domain=self._current_dns_domain())

    # ------------------------------------------------------------------
    # History & Diff
    # ------------------------------------------------------------------
    def _on_open_history(self) -> None:
        dlg = HistoryDialog(self.storage, self.baseline_id, self)
        if not dlg.exec():
            return
        if dlg.selected_action == "load":
            loaded = self.storage.load_snapshot(dlg.selected_snap_id)
            if loaded:
                meta, hosts = loaded
                self.hosts = hosts
                self.table_model.set_hosts(self.hosts)
                self._refresh_all_views()
                ts = meta.get("timestamp", "").replace("T", " ")
                self.last_scan_info = f"Viewing snapshot {ts}"
                self._update_status_summary()
        elif dlg.selected_action == "baseline":
            loaded = self.storage.load_snapshot(dlg.selected_snap_id)
            if loaded:
                meta, base_hosts = loaded
                self.baseline_hosts = base_hosts
                self.baseline_id = dlg.selected_snap_id
                online_curr = [h for h in self.hosts if h.diff_status != "offline"]
                self.hosts = self.storage.compute_diff(online_curr, self.baseline_hosts)
                self.table_model.set_hosts(self.hosts)
                self._refresh_all_views()
                ts = meta.get("timestamp", "").replace("T", " ")
                self.last_scan_info = f"Diffing against {ts}"
                self._update_status_summary()
        elif dlg.selected_action == "clear_baseline":
            self.baseline_hosts = []
            self.baseline_id = None
            self.hosts = [h for h in self.hosts if h.diff_status != "offline"]
            for h in self.hosts:
                h.diff_status = "online"
                h.diff_details = ""
            self.table_model.set_hosts(self.hosts)
            self._refresh_all_views()
            self.last_scan_info = "Diff baseline cleared"
            self._update_status_summary()

    # ------------------------------------------------------------------
    # Selection, Jump, Context Menu & Quick Actions
    # ------------------------------------------------------------------
    def _jump_to_host(self, ip: str, focus_security: bool = False) -> None:
        self.main_tabs.setCurrentIndex(0)
        self._select_category("all")
        self.search_edit.clear()
        self.chk_web.setChecked(False)
        self.chk_ssh.setChecked(False)
        self.chk_risks.setChecked(False)
        self.chk_dns_warn.setChecked(False)
        self.chk_changes.setChecked(False)
        self._reselect_ip(ip)
        if focus_security:
            self.detail_panel.focus_security_tab()

    def _selected_host(self) -> HostRecord | None:
        idx = self.table.currentIndex()
        if not idx.isValid():
            return None
        src_idx = self.proxy_model.mapToSource(idx)
        return self.table_model.host_at(src_idx.row())

    def _selected_host_ip(self) -> str:
        h = self._selected_host()
        return h.ip if h else ""

    def _reselect_ip(self, ip: str) -> None:
        if not ip:
            return
        for r in range(self.proxy_model.rowCount()):
            idx = self.proxy_model.index(r, 0)
            if self.proxy_model.data(idx, Qt.ItemDataRole.DisplayRole) == ip:
                self.table.selectRow(r)
                self.table.scrollTo(idx)
                self._refresh_selected_detail()
                return

    def _on_row_selected(self, current: QModelIndex, _prev: QModelIndex) -> None:
        if not current.isValid():
            self.detail_panel.clear()
            return
        src = self.proxy_model.mapToSource(current)
        self.detail_panel.set_host(self.table_model.host_at(src.row()))

    def _refresh_selected_detail(self) -> None:
        self.detail_panel.set_host(self._selected_host())

    def _on_table_double_click(self, index: QModelIndex) -> None:
        src = self.proxy_model.mapToSource(index)
        h = self.table_model.host_at(src.row())
        if not h:
            return
        urls = h.web_urls()
        if urls:
            self._open_url(urls[0][1])

    def _on_table_context_menu(self, pos) -> None:
        idx = self.table.indexAt(pos)
        if not idx.isValid():
            return
        self.table.selectRow(idx.row())
        h = self._selected_host()
        if not h:
            return

        menu = QMenu(self)

        urls = h.web_urls()
        if len(urls) == 1:
            act = menu.addAction(f"Open Web UI ({urls[0][1]})")
            act.triggered.connect(lambda: self._open_url(urls[0][1]))
        elif len(urls) > 1:
            sub = menu.addMenu("Open Web UI")
            for lbl, url in urls:
                a = sub.addAction(f"{lbl}  ({url})")
                a.triggered.connect(lambda _=False, u=url: self._open_url(u))

        menu.addAction(f"SSH in Konsole (:{h.ssh_port()})", lambda: self._launch_ssh(h))
        menu.addAction("Ping Diagnostics (5× Inline)", lambda: self._start_ping_diagnostics(h))
        menu.addAction("Continuous Ping (Terminal)", lambda: self._launch_ping(h))
        if h.mac:
            menu.addAction(f"Wake-on-LAN ({h.mac})", lambda: self._send_wol(h))
        menu.addSeparator()

        deep_act = menu.addAction("Deep Scan This Host (All 1–65535)")
        deep_act.setEnabled(h.diff_status != "offline")
        deep_act.triggered.connect(lambda: self._start_deep_scan(h))

        audit_act = menu.addAction("Security Audit This Host (NSE + Vulns)")
        audit_act.setEnabled(h.diff_status != "offline")
        audit_act.triggered.connect(lambda: self._start_security_audit(h))

        cat_menu = menu.addMenu("Set Category")
        auto_lbl = self.storage.get_category_label(h.auto_category) if h.auto_category else "Auto"
        auto_act = cat_menu.addAction(f"Auto-detect ({auto_lbl})")
        auto_act.setCheckable(True)
        auto_act.setChecked(not bool(h.category_override))
        auto_act.triggered.connect(lambda: self._on_quick_category_change(h, ""))
        cat_menu.addSeparator()
        for ckey, clbl in self.storage.get_all_categories():
            cact = cat_menu.addAction(clbl)
            cact.setCheckable(True)
            cact.setChecked(h.category_override == ckey)
            cact.triggered.connect(lambda _=False, k=ckey: self._on_quick_category_change(h, k))
        cat_menu.addSeparator()
        cat_menu.addAction("+ Manage Custom Categories...", lambda: self._on_open_colors(start_tab=1))

        menu.addAction("Edit Custom Label / Notes", self.detail_panel.focus_notes_tab)
        menu.addSeparator()

        menu.addAction(f"Copy IP ({h.ip})", lambda: self._copy_to_clipboard(h.ip, "IP"))
        if h.mac:
            menu.addAction(f"Copy MAC ({h.mac})", lambda: self._copy_to_clipboard(h.mac, "MAC"))
        menu.addAction(f"Copy Name ({h.display_name()})", lambda: self._copy_to_clipboard(h.display_name(), "Name"))

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _open_url(self, url: str) -> None:
        QDesktopServices.openUrl(QUrl(url))

    def _launch_ssh(self, host: HostRecord) -> None:
        default_user = self.storage.settings.get("default_ssh_user", "")
        user, ok = QInputDialog.getText(
            self,
            f"SSH to {host.ip}",
            f"SSH username for {host.display_name()} ({host.ip}):\n(Leave blank to use default SSH config/user)",
            text=default_user,
        )
        if not ok:
            return
        user = user.strip()
        if user != default_user:
            self.storage.settings["default_ssh_user"] = user
            self.storage.save_settings()

        target = f"{user}@{host.ip}" if user else host.ip
        port = host.ssh_port()
        ssh_cmd = ["ssh"] + (["-p", str(port)] if port != 22 else []) + [target]
        self._run_in_terminal(ssh_cmd)

    def _launch_ping(self, host: HostRecord) -> None:
        if sys.platform == "win32":
            self._run_in_terminal(["ping", "-t", host.ip])
        else:
            self._run_in_terminal(["ping", host.ip])

    def _start_ping_diagnostics(self, host: HostRecord) -> None:
        if self._ping_worker and self._ping_worker.isRunning():
            return
        self.detail_panel.set_ping_busy(True)
        self.status_bar.showMessage(f"Running 5× Ping diagnostics on {host.ip}...", 4000)
        self._ping_worker = PingWorker(host.ip, count=5, parent=self)
        self._ping_worker.finished_ping.connect(self._on_ping_diagnostics_done)
        self._ping_worker.start()

    def _on_ping_diagnostics_done(self, result: dict) -> None:
        self.detail_panel.set_ping_busy(False)
        ip = str(result.get("ip", ""))
        summary = str(result.get("summary", ""))
        ok = int(result.get("received", 0)) > 0
        self.detail_panel.show_ping_result(ip, summary, ok)
        self.status_bar.showMessage(f"Ping {ip}: {summary}", 6000)

    def _send_wol(self, host: HostRecord) -> None:
        if not host.mac:
            QMessageBox.information(self, "Wake-on-LAN", f"No MAC address recorded for {host.ip}.")
            return
        try:
            norm = send_wake_on_lan(host.mac)
            self.status_bar.showMessage(f"Sent Wake-on-LAN magic packet to {host.display_name()} ({norm})", 5000)
        except Exception as e:
            QMessageBox.warning(self, "Wake-on-LAN Failed", str(e))

    # ------------------------------------------------------------------
    # Subnet / VLAN Profiles & Watch Auto-Rescan Mode
    # ------------------------------------------------------------------
    def _rebuild_profiles_menu(self) -> None:
        self._profiles_menu.clear()
        profs = self.storage.get_subnet_profiles()
        if profs:
            for p in profs:
                lbl = f"{p['name']}  ({p['target_range']})"
                self._profiles_menu.addAction(lbl, lambda _=False, prof=p: self._apply_subnet_profile(prof))
            self._profiles_menu.addSeparator()
        else:
            empty_act = self._profiles_menu.addAction("No saved VLAN / Subnet profiles yet")
            empty_act.setEnabled(False)
            self._profiles_menu.addSeparator()

        self._profiles_menu.addAction("+ Save Current Target as Profile...", self._on_save_subnet_profile)
        if profs:
            del_menu = self._profiles_menu.addMenu("Delete Profile")
            for p in profs:
                del_menu.addAction(p["name"], lambda _=False, pid=p["id"]: self._on_delete_subnet_profile(pid))

    def _apply_subnet_profile(self, prof: dict[str, str]) -> None:
        self.target_edit.setText(prof.get("target_range", ""))
        mode = prof.get("mode", "full")
        mi = self.mode_combo.findData(mode)
        if mi >= 0:
            self.mode_combo.setCurrentIndex(mi)
        gw = prof.get("gateway_ip", "")
        remembered = self.storage.get_network_baseline(prof.get("target_range", ""), gw)
        if remembered:
            meta, hosts = remembered
            self._active_network_meta = meta
            self.hosts = hosts
            self.baseline_hosts = list(hosts)
            self.baseline_id = meta.get("id")
            self.table_model.set_hosts(self.hosts)
            self._refresh_all_views()
        self.status_bar.showMessage(f"Loaded profile '{prof['name']}' ({prof['target_range']})", 4000)

    def _on_save_subnet_profile(self) -> None:
        target = self.target_edit.text().strip()
        if not target:
            QMessageBox.warning(self, "Target Required", "Enter a target IP range or CIDR first.")
            return
        name, ok = QInputDialog.getText(
            self,
            "Save Subnet / VLAN Profile",
            f"Profile name for {target}:",
            text=target,
        )
        if not ok or not name.strip():
            return
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        mode = self.mode_combo.currentData() or "full"
        self.storage.add_subnet_profile(name.strip(), target, gateway_ip=gw, mode=mode)
        self._rebuild_profiles_menu()
        self.status_bar.showMessage(f"Saved subnet profile '{name.strip()}' ({target})", 4000)

    def _on_delete_subnet_profile(self, pid: str) -> None:
        self.storage.delete_subnet_profile(pid)
        self._rebuild_profiles_menu()
        self.status_bar.showMessage("Deleted subnet profile.", 3000)

    def _set_watch_interval(self, minutes: int) -> None:
        self._watch_interval_min = max(0, int(minutes))
        self.storage.settings["watch_interval_min"] = self._watch_interval_min
        self.storage.save_settings()
        if self._watch_interval_min > 0:
            tokens = get_theme_tokens()
            self._watch_timer.start(self._watch_interval_min * 60 * 1000)
            self.watch_btn.setText(f"● Watch: {self._watch_interval_min}m ▾")
            self.watch_btn.setStyleSheet(
                f"QToolButton {{ background-color: {tokens.ok_bg}; color: {tokens.ok_fg}; "
                f"border: 1px solid {tokens.ok_border}; font-weight: 700; border-radius: 7px; padding: 5px 11px; }}"
                f"QToolButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
            )
            if self._tray_icon:
                self._tray_icon.show()
            self.status_bar.showMessage(
                f"Watch Mode active: rescanning every {self._watch_interval_min} min with desktop alerts.",
                5000,
            )
        else:
            self._watch_timer.stop()
            self.watch_btn.setText("Watch: Off ▾")
            self.watch_btn.setStyleSheet("")
            if self._tray_icon:
                self._tray_icon.hide()
            self.status_bar.showMessage("Watch Mode disabled.", 3000)

    def _on_watch_tick(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            return
        if self.target_edit.text().strip():
            self._on_scan_clicked()

    def _notify_watch_changes(self, target: str, hosts: list[HostRecord], gateway_ip: str = "") -> None:
        mcfg = self.storage.get_maintenance_config()
        in_quiet = bool(mcfg.get("quiet_enabled")) and is_in_quiet_hours(
            str(mcfg.get("quiet_start") or ""),
            str(mcfg.get("quiet_end") or ""),
        )
        if in_quiet:
            return

        snoozed = mcfg.get("snoozed_hosts")
        prev_snap = self.storage.get_watchdog_snapshot(target, gateway_ip)
        seen_hosts = {str(x).lower() for x in (prev_snap or {}).get("hosts", []) if x}
        wd_alerts = evaluate_watchdog_alerts(
            hosts,
            self.baseline_hosts,
            snoozed_hosts=snoozed,
            quiet_enabled=False,
            previous_snapshot=prev_snap,
            report_new_hosts=bool(self.baseline_hosts),
        )

        unsnoozed = [h for h in hosts if not is_host_snoozed(h.ip, h.mac, snoozed)]
        new_hosts = [
            h for h in unsnoozed
            if h.diff_status == "new" and (h.mac or h.ip).strip().lower() not in seen_hosts
        ]
        chg_hosts = [h for h in unsnoozed if h.diff_status == "changed"]
        off_hosts = [h for h in unsnoozed if h.diff_status == "offline"]

        changed_rows = [
            f"{h.ip}:{h.diff_status}:{h.diff_details}"
            for h in (new_hosts + chg_hosts + off_hosts)
        ] + [f"alert:{a['severity']}:{a['title']}" for a in wd_alerts]
        fp = "|".join(sorted(set(changed_rows)))
        title = f"LANsCAN Watch Alert — {target}"

        if fp and fp != self._last_alert_fingerprint:
            self._last_alert_fingerprint = fp
            parts = []
            if new_hosts:
                parts.append(f"{len(new_hosts)} NEW ({', '.join(h.ip for h in new_hosts[:3])})")
            if chg_hosts:
                parts.append(f"{len(chg_hosts)} CHANGED")
            if off_hosts:
                parts.append(f"{len(off_hosts)} OFFLINE")
            if not parts and wd_alerts:
                parts.append(f"{len(wd_alerts)} security alert(s)")
            body = " · ".join(parts)
            notified = False
            if self._tray_icon and self._tray_icon.supportsMessages():
                try:
                    self._tray_icon.show()
                    self._tray_icon.showMessage(title, body, QSystemTrayIcon.MessageIcon.Warning, 8000)
                    notified = True
                except Exception:
                    notified = False
            if not notified:
                send_desktop_notification(title, body)

        wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
        if wh_url and wd_alerts:
            lines = [f"• {a['title']} ({a['detail']})" for a in wd_alerts[:12]]
            sev = "critical" if any(a["severity"] == "critical" for a in wd_alerts) else "high"
            threading.Thread(
                target=send_webhook_alert,
                args=(wh_url, title, lines, sev),
                daemon=True,
            ).start()
        self.storage.save_watchdog_snapshot(target, gateway_ip, build_watchdog_snapshot(hosts))

    def _on_open_topology(self) -> None:
        if not self.hosts:
            QMessageBox.information(self, "Topology Map", "Run a LAN scan first to populate the interactive topology map.")
            return
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        cat_colors = self.storage.get_colors().get("categories", {})
        dlg = TopologyDialog(
            hosts=self.hosts,
            gateway_ip=gw,
            category_colors=cat_colors,
            on_select_host=lambda ip: self._reselect_ip(ip),
            storage=self.storage,
            target_range=self.target_edit.text().strip(),
            parent=self,
        )
        dlg.exec()

    def _on_open_ipam(self) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        cat_colors = self.storage.get_colors().get("categories", {})
        dlg = IpamDialog(
            hosts=self.hosts,
            target_range=self.target_edit.text().strip(),
            category_colors=cat_colors,
            on_select_host=lambda ip: self._reselect_ip(ip),
            storage=self.storage,
            gateway_ip=gw,
            last_scan_target_range=getattr(self, "_last_scan_target_range", ""),
            parent=self,
        )
        dlg.exec()

    def _on_open_toolbox(self) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        dns_srvs = info.dns_servers if info else []
        cidr = info.network_cidr if info else "192.168.1.0/24"
        dlg = ToolboxDialog(
            hosts=self.hosts,
            gateway_ip=gw,
            dns_servers=dns_srvs,
            target_cidr=cidr,
            parent=self,
        )
        dlg.exec()

    def _on_open_spy_check(self) -> None:
        if not self.hosts:
            QMessageBox.information(self, "Hidden Camera Check", "Run a LAN scan first to audit devices for hidden cameras & covert IoT modules.")
            return
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        dlg = SpyCheckDialog(
            hosts=self.hosts,
            local_ip=info.ip if info else "",
            gateway_ip=info.gateway if info else "",
            on_select_host=lambda ip: self._reselect_ip(ip),
            parent=self,
        )
        dlg.exec()

    def _on_open_timeline(self) -> None:
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        dlg = TimelineDialog(
            storage=self.storage,
            target_range=self.target_edit.text().strip(),
            gateway_ip=gw,
            on_select_host=lambda ip: self._reselect_ip(ip),
            parent=self,
        )
        dlg.exec()

    def _on_open_switch_panel(self, initial_ip: str = "") -> None:
        dlg = SwitchPanelDialog(
            hosts=self.hosts,
            initial_switch_ip=initial_ip,
            parent=self,
        )
        dlg.exec()

    def _on_open_wifi_analyzer(self) -> None:
        dlg = WifiAnalyzerDialog(parent=self)
        dlg.exec()

    def _on_open_wifi_heatmap(self) -> None:
        dlg = WifiHeatmapDialog(parent=self)
        dlg.exec()

    def _on_open_enterprise_monitor(self) -> None:
        dlg = EnterpriseMonitorDialog(
            hosts=self.hosts,
            storage=self.storage,
            on_hosts_enriched=lambda: self.table_model.layoutChanged.emit(),
            parent=self,
        )
        dlg.exec()

    def _on_open_manual(self) -> None:
        dlg = UserManualDialog(parent=self)
        dlg.exec()

    def _on_config_backup_host(self, host: HostRecord) -> None:
        prof_keys = list(DEVICE_CONFIG_PROFILES.keys())
        labels = [DEVICE_CONFIG_PROFILES[k][0] for k in prof_keys]
        picked, ok = QInputDialog.getItem(
            self,
            f"Config Backup & Drift Diff — {host.ip}",
            f"Choose device profile for {host.display_name()} ({host.ip}:{host.ssh_port()}):",
            labels,
            0,
            False,
        )
        if not ok or not picked:
            return
        prof = prof_keys[labels.index(picked)]
        user, ok2 = QInputDialog.getText(
            self,
            "SSH Username (Key Auth)",
            f"SSH username for {host.ip} (uses ssh-agent keys, zero stored passwords):",
            text=os.environ.get("USER") or os.environ.get("USERNAME") or "admin",
        )
        if not ok2:
            return
        self.status_bar.showMessage(f"Backing up config from {host.ip} ({prof})...", 4000)
        QApplication.processEvents()
        res = backup_device_config_ssh(host.ip, profile=prof, username=user.strip(), port=host.ssh_port())
        if res.get("error"):
            QMessageBox.warning(self, "Config Backup Failed", str(res["error"]))
            return
        drift = (
            f"DRIFT DETECTED vs {res['previous_file']}:\n\n{res['diff'][:2500]}"
            if res.get("changed_from_previous")
            else ("No configuration drift since previous backup." if res.get("previous_file") else "Initial baseline snapshot saved.")
        )
        QMessageBox.information(
            self,
            f"Config Backup Saved — {host.ip}",
            f"Saved: {res['path']}\nSize : {res['bytes']:,} bytes ({res['lines']} lines)\n\n{drift}",
        )

    def _on_toggle_passive_sensor(self) -> None:
        sensor = getattr(self, "_passive_sensor", None)
        if sensor and sensor.running:
            sensor.stop()
            self._passive_sensor = None
            self.passive_sensor_action.setText("Start Real-Time Passive Traffic Sensor (Zero-Packet)")
            self.status_bar.showMessage("Passive Traffic Sensor stopped.", 4000)
            return
        net_lbl = self.target_edit.text().strip() or "LAN"

        def _on_ev(ev: dict[str, Any]) -> None:
            self.storage.append_custom_timeline_event(
                event_type=str(ev.get("event_type", "HOST_JOINED")),
                severity=str(ev.get("severity", "medium")),
                ip=str(ev.get("ip", "")),
                name=str(ev.get("name", "")),
                detail=str(ev.get("detail", "")),
                mac=str(ev.get("mac", "")),
                network=net_lbl,
            )

        sensor = PassiveTrafficSensor(network_label=net_lbl, known_hosts=self.hosts, on_event=_on_ev)
        sensor.start()
        self._passive_sensor = sensor
        self.passive_sensor_action.setText("Stop Real-Time Passive Traffic Sensor (ACTIVE)")
        self.status_bar.showMessage("Passive Traffic Sensor ACTIVE — watching ARP/mDNS/SSDP for instant arrivals.", 6000)

    def _on_win_inspect_host(self, host: HostRecord) -> None:
        user, ok = QInputDialog.getText(
            self,
            f"Opt-In Windows PowerShell / WinRM Inspection — {host.ip}",
            f"Optional username for {host.ip} (uses Kerberos/NTLM WinRM on Windows or ssh-agent OpenSSH — zero stored passwords):",
            text=os.environ.get("USER") or os.environ.get("USERNAME") or "",
        )
        if not ok:
            return
        self.status_bar.showMessage(f"Inspecting Windows host {host.ip}...", 4000)
        QApplication.processEvents()
        res = inspect_host_windows(host.ip, username=user.strip(), port=host.ssh_port())
        if res.get("error"):
            QMessageBox.warning(self, "Windows Inspection Failed", str(res["error"]))
            return
        body = (
            f"Target     : {res.get('target', host.ip)} ({res.get('transport', '')})\n"
            f"OS         : {res.get('os') or 'Unknown'}\n"
            f"Logged User: {res.get('logged_on_user') or '—'}\n"
            f"CPU        : {res.get('cpu') or '—'}\n"
            f"Memory     : {res.get('memory') or '—'}\n"
            f"System Disk: {res.get('system_disk') or '—'}\n"
            f"BitLocker  : {res.get('bitlocker') or 'Unknown'}\n"
            f"Uptime     : {res.get('uptime') or '—'}"
        )
        QMessageBox.information(self, f"Windows System Inventory — {host.display_name()} ({host.ip})", body)

    def _on_remote_power_host(self, host: HostRecord) -> None:
        act_choice, ok = QInputDialog.getItem(
            self,
            f"Authorized Remote Power Action — {host.ip}",
            f"Select power action for {host.display_name()} ({host.ip}):",
            ["Reboot (Linux SSH)", "Shutdown (Linux SSH)", "Reboot (Windows)", "Shutdown (Windows)"],
            0,
            False,
        )
        if not ok or not act_choice:
            return
        action = "reboot" if act_choice.startswith("Reboot") else "shutdown"
        os_kind = "windows" if "Windows" in act_choice else "linux"
        confirm_ip, ok2 = QInputDialog.getText(
            self,
            f"Confirm Remote {action.upper()}",
            f"Safety Check: Type the exact target IP ({host.ip}) to authorize remote {action.upper()}:",
        )
        if not ok2:
            return
        user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
        success, msg = remote_power_action(
            host.ip,
            action=action,
            target_os=os_kind,
            username=user,
            port=host.ssh_port(),
            confirm_ip=confirm_ip.strip(),
        )
        if success:
            QMessageBox.information(self, "Remote Power Action", msg)
        else:
            QMessageBox.warning(self, "Remote Power Action Failed", msg)

    def _on_import_ip_list(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Import Target IPs / CIDRs",
            os.path.expanduser("~"),
            "Text / CSV Files (*.txt *.csv);;All Files (*)",
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                targets = parse_ip_list_file(f.read())
            if not targets:
                QMessageBox.warning(self, "Import IP List", "No valid IPv4 addresses or CIDRs found in the selected file.")
                return
            self.target_edit.setText(", ".join(targets[:128]))
            self.status_bar.showMessage(f"Imported {len(targets)} target(s) from {os.path.basename(path)}", 5000)
        except Exception as e:
            QMessageBox.warning(self, "Import Failed", str(e))

    def _on_ssh_inspect_host(self, host: HostRecord) -> None:
        user, ok = QInputDialog.getText(
            self,
            f"Opt-In SSH Deep Inspection — {host.ip}",
            f"SSH username for {host.ip}:{host.ssh_port()} (uses your existing SSH keys / ssh-agent, zero stored passwords):",
            text=os.environ.get("USER") or os.environ.get("USERNAME") or "root",
        )
        if not ok:
            return
        self.status_bar.showMessage(f"Inspecting {host.ip} via SSH (BatchMode=yes)...", 4000)
        QApplication.processEvents()
        res = inspect_host_via_ssh(host.ip, username=user.strip(), port=host.ssh_port())
        if res.get("error"):
            QMessageBox.warning(self, "SSH Inspection Failed", str(res["error"]))
            return
        dockers = "\n  • ".join(res.get("docker_containers") or [])
        body = (
            f"Target   : {res.get('target', host.ip)}\n"
            f"OS       : {res.get('os') or 'Unknown'}\n"
            f"Kernel   : {res.get('kernel') or '—'}\n"
            f"Uptime   : {res.get('uptime') or '—'}\n"
            f"CPU      : {res.get('cpu_cores') or '?'} core(s) · Load: {res.get('load_avg') or '—'}\n"
            f"Memory   : {res.get('memory') or '—'}\n"
            f"Root Disk: {res.get('root_disk') or '—'}\n"
            f"Reboot?  : {'YES (reboot required!)' if res.get('reboot_required') else 'No'}\n"
            + (f"\nRunning Docker Containers:\n  • {dockers}" if dockers else "\nDocker: None detected")
        )
        QMessageBox.information(self, f"SSH System Inventory — {host.display_name()} ({host.ip})", body)

    def _on_custom_action_host(self, host: HostRecord) -> None:
        actions = self.storage.get_custom_actions()
        choices = [f"{a['name']}  —  {a['cmd']}" for a in actions] + ["+ Custom one-off command..."]
        picked, ok = QInputDialog.getItem(
            self,
            f"Run Custom Action on {host.ip}",
            "Choose a sysadmin command template ({ip}, {mac}, {hostname}, {ssh_port}):",
            choices,
            0,
            False,
        )
        if not ok or not picked:
            return
        if picked.startswith("+ Custom"):
            tmpl, ok2 = QInputDialog.getText(
                self,
                "Custom Command Template",
                "Command template (placeholders: {ip}, {mac}, {hostname}, {ssh_port}):",
                text="ping -c 4 {ip}",
            )
            if not ok2 or not tmpl.strip():
                return
            cmd_str = format_custom_command(tmpl.strip(), host)
        else:
            idx = choices.index(picked)
            cmd_str = format_custom_command(actions[idx]["cmd"], host)
        if sys.platform == "win32":
            self._run_in_terminal(["cmd", "/c", cmd_str])
        else:
            self._run_in_terminal(["sh", "-c", cmd_str])

    def _launch_rdp(self, host: HostRecord) -> None:
        ok, msg = launch_rdp(host.ip, 3389)
        if ok:
            self.status_bar.showMessage(msg, 5000)
        else:
            QMessageBox.information(self, "RDP Launcher", msg)

    def _launch_vnc(self, host: HostRecord) -> None:
        ok, msg = launch_vnc(host.ip, host.vnc_port())
        if ok:
            self.status_bar.showMessage(msg, 5000)
        else:
            QMessageBox.information(self, "VNC Launcher", msg)

    def _launch_smb(self, host: HostRecord) -> None:
        ok, msg = launch_smb(host.ip)
        if ok:
            self.status_bar.showMessage(msg, 5000)
        else:
            QMessageBox.information(self, "SMB Share Browser", msg)

    def _launch_sftp(self, host: HostRecord) -> None:
        ok, msg = launch_sftp(host.ip, host.ssh_port())
        if ok:
            self.status_bar.showMessage(msg, 5000)
        else:
            QMessageBox.information(self, "SFTP Launcher", msg)

    def _on_configure_webhook(self) -> None:
        cfg = self.storage.get_watchdog_config()
        url, ok = QInputDialog.getText(
            self,
            "Watchdog Webhook Alerts",
            "Webhook URL (Discord, Slack, ntfy.sh, Gotify, or generic JSON POST).\nLeave blank to disable webhook pushes:",
            text=cfg.get("webhook_url", ""),
        )
        if not ok:
            return
        clean_url = url.strip()
        if clean_url:
            url_err = validate_remote_http_url(clean_url, label="Webhook URL")
            if url_err:
                QMessageBox.warning(self, "Invalid Webhook URL", url_err)
                return
        self.storage.set_watchdog_config(cfg.get("interval_min", 0), clean_url, cfg.get("desktop_notify", True))
        if clean_url:
            res = QMessageBox.question(
                self,
                "Test Webhook",
                "Webhook URL saved. Send a test Watchdog notification right now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if res == QMessageBox.StandardButton.Yes:
                ok_send, msg = send_webhook_alert(
                    clean_url,
                    "LANsCAN Watchdog — Test Alert",
                    ["Webhook alerts are configured and working cleanly!"],
                    severity="medium",
                )
                if ok_send:
                    QMessageBox.information(self, "Webhook Test", f"Test alert delivered ({msg}).")
                else:
                    QMessageBox.warning(self, "Webhook Test Failed", f"Could not deliver test alert:\n{msg}")
        else:
            self.status_bar.showMessage("Watchdog webhook alerts disabled.", 3000)

    def _on_finding_suppressed_changed(self, host: HostRecord, title: str, suppress: bool) -> None:
        host_id = (host.mac or host.ip).strip().lower()
        if suppress:
            self.storage.suppress_finding(host_id, title)
            self.status_bar.showMessage(f"Authorized & suppressed finding on {host.ip}: {title}", 4000)
        else:
            self.storage.unsuppress_finding(host_id, title)
            self.status_bar.showMessage(f"Restored finding on {host.ip}: {title}", 4000)
        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        gw = info.gateway if info else ""
        dns_srvs = set(info.dns_servers) if info else set()
        evaluate_host_security(
            host,
            extra_findings=list(host.security_findings) + list(host.suppressed_findings),
            gateway_ip=gw,
            known_dns_servers=dns_srvs,
            suppressed_keys=self.storage.get_suppressed_finding_keys(),
        )
        self._refresh_all_views()
        self.detail_panel.set_host(host)

    def _run_in_terminal(self, cmd: list[str]) -> None:
        if sys.platform == "win32":
            if shutil.which("wt"):
                subprocess.Popen(["wt", "cmd", "/k"] + cmd)
            else:
                subprocess.Popen(["cmd", "/k"] + cmd, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010))
            return
        if sys.platform == "darwin":
            import shlex
            cmd_str = shlex.join(cmd).replace("\\", "\\\\").replace('"', '\\"')
            subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{cmd_str}"'])
            return
        if shutil.which("konsole"):
            subprocess.Popen(["konsole", "--hold", "-e"] + cmd)
        elif shutil.which("ptyxis"):
            subprocess.Popen(["ptyxis", "--"] + cmd)
        elif shutil.which("gnome-terminal"):
            subprocess.Popen(["gnome-terminal", "--"] + cmd)
        elif shutil.which("xfce4-terminal"):
            subprocess.Popen(["xfce4-terminal", "--hold", "-x"] + cmd)
        elif shutil.which("kitty"):
            subprocess.Popen(["kitty", "--hold"] + cmd)
        elif shutil.which("alacritty"):
            subprocess.Popen(["alacritty", "--hold", "-e"] + cmd)
        elif shutil.which("xterm"):
            subprocess.Popen(["xterm", "-hold", "-e"] + cmd)
        else:
            QMessageBox.warning(
                self,
                "Terminal Not Found",
                "Could not find a supported terminal emulator (konsole, ptyxis, gnome-terminal, xfce4-terminal, kitty, alacritty, or xterm) on PATH.",
            )

    def _copy_to_clipboard(self, text: str, label: str) -> None:
        QApplication.clipboard().setText(text)
        self.status_bar.showMessage(f"Copied {label}: {text}", 3000)

    def _on_annotation_saved(self, host: HostRecord, label: str, notes: str, cat_override: str) -> None:
        self.storage.set_host_annotation(host, label, notes, cat_override)
        self.table_model.update_host(host)
        self._refresh_all_views()
        self.detail_panel.set_host(host)
        self.status_bar.showMessage(f"Saved label/notes for {host.ip}", 3000)

    def _on_quick_category_change(self, host: HostRecord, cat_override: str) -> None:
        self.storage.set_host_annotation(host, host.custom_label, host.notes, cat_override)
        self.table_model.update_host(host)
        self._refresh_all_views()
        self.detail_panel.set_host(host)
        lbl = self.storage.get_category_label(host.category)
        mode_s = "Auto-detect" if not cat_override else "Custom override"
        self.status_bar.showMessage(f"Set {host.ip} category to {lbl} ({mode_s})", 3000)

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def _on_export(self, fmt: str) -> None:
        if not self.hosts:
            QMessageBox.information(self, "Nothing to Export", "Run a scan first before exporting.")
            return

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M")
        ext_map = {
            "html": ("Executive HTML / Print-to-PDF Report (*.html)", f"lanscan_audit_{ts}.html"),
            "md": ("Markdown Report (*.md)", f"lanscan_{ts}.md"),
            "csv": ("CSV Spreadsheet (*.csv)", f"lanscan_{ts}.csv"),
            "json": ("JSON Data (*.json)", f"lanscan_{ts}.json"),
        }
        flt, default_name = ext_map[fmt]
        default_dir = os.path.expanduser("~")
        path, _ = QFileDialog.getSaveFileName(self, "Export Scan Results", os.path.join(default_dir, default_name), flt)
        if not path:
            return

        visible_hosts: list[HostRecord] = []
        for r in range(self.proxy_model.rowCount()):
            src = self.proxy_model.mapToSource(self.proxy_model.index(r, 0))
            h = self.table_model.host_at(src.row())
            if h:
                visible_hosts.append(h)

        info: NetworkInterfaceInfo | None = self.iface_combo.currentData()
        dns_srvs = info.dns_servers if info else []
        try:
            all_cats = self.storage.get_all_categories()
            if fmt == "html":
                export_executive_html(
                    visible_hosts,
                    path,
                    target_range=self.target_edit.text().strip(),
                    gateway_ip=info.gateway if info else "",
                    dns_servers=dns_srvs,
                    dns_domain=info.dns_domain if info else "",
                    categories=all_cats,
                )
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))
            elif fmt == "md":
                export_markdown(visible_hosts, path, target_range=self.target_edit.text().strip(), dns_servers=dns_srvs, categories=all_cats)
            elif fmt == "csv":
                export_csv(visible_hosts, path, category_labels=dict(all_cats))
            elif fmt == "json":
                export_json(visible_hosts, path, meta={"target_range": self.target_edit.text().strip(), "dns_servers": dns_srvs})
            self.status_bar.showMessage(f"Exported {len(visible_hosts)} hosts to {path}", 5000)
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", str(e))

    # ------------------------------------------------------------------
    # Status Bar Summary & Clean Shutdown
    # ------------------------------------------------------------------
    def _update_status_summary(self) -> None:
        total_online = sum(1 for h in self.hosts if h.diff_status != "offline")
        new_cnt = sum(1 for h in self.hosts if h.diff_status == "new")
        off_cnt = sum(1 for h in self.hosts if h.diff_status == "offline")
        risk_cnt = sum(1 for h in self.hosts if h.risk_level in ("medium", "high", "critical") and h.diff_status != "offline")
        dns_cnt = sum(1 for h in self.hosts if h.dns_mismatch and h.diff_status != "offline")
        shown = self.proxy_model.rowCount()

        parts = [f"Showing {shown} of {len(self.hosts)} ({total_online} online)"]
        if risk_cnt:
            parts.append(f"⚠ {risk_cnt} security alerts")
        if new_cnt:
            parts.append(f"+{new_cnt} new")
        if off_cnt:
            parts.append(f"{off_cnt} offline")
        if dns_cnt:
            parts.append(f"{dns_cnt} DNS mismatch")
        if self.last_scan_info:
            parts.append(self.last_scan_info)
        self.status_left.setText("   •   ".join(parts))

    def closeEvent(self, event) -> None:
        self._disclaimer_timer.stop()
        self._startup_update_timer.stop()
        self._watch_timer.stop()
        self._update_periodic_timer.stop()
        if getattr(self, "_passive_sensor", None):
            try:
                self._passive_sensor.stop()
            except Exception:
                pass
        if self._tray_icon:
            self._tray_icon.hide()
        for w in (self._scan_worker, self._deep_worker, self._audit_worker, self._ping_worker, self._update_worker):
            if w and w.isRunning():
                if hasattr(w, "cancel"):
                    w.cancel()
                else:
                    w.quit()
                w.wait(2000)
        wait_detached_workers(2500)
        super().closeEvent(event)
