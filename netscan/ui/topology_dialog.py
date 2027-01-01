"""Interactive Editable Visual Network Topology Map (PySide6 QGraphicsView) for LANsCAN.

Features:
- Theme-aware Light & Dark canvas, high-contrast cards, and pill-backed edge labels
  (lines never cut across link label text)
- Drag-and-drop any device freely on the canvas (live-updating edge lines + saved per-network positions)
- Right-click any device (or use the accessible keyboard/screen-reader Hosts & Links side panel)
  to connect upstream to any discovered Switch / AP / Gateway, toggle Wired (LAN) vs. Wireless (Wi-Fi),
  edit the port label, or inspect host details
- Explicit Zoom controls (+ / 100% / - / Fit), proper post-layout initial fit, and PNG/Draw.io/Mermaid/Visio export
"""

from __future__ import annotations

import math
from typing import Any, Callable

from PySide6.QtCore import QPointF, QRectF, Qt, QThread, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPen, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QGraphicsEllipseItem,
    QGraphicsItem,
    QGraphicsLineItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..diagram_export import export_topology_drawio, export_topology_mermaid, export_topology_vsdx
from ..hypervisor_sync import apply_hypervisor_to_hosts, query_proxmox_cluster
from ..models import DEFAULT_COLORS, HostRecord
from ..snmp_portmap import map_hosts_to_switch_ports
from ..storage import StorageManager
from ..wifi_controller import apply_wifi_associations_to_hosts, fetch_mikrotik_wifi_associations, fetch_unifi_wifi_associations
from .color_utils import contrast_text, ensure_text_contrast
from .theme import ThemeTokens, get_theme_tokens
from .workers import cleanup_qthread as _cleanup_qthread


class _SnmpLinkWorker(QThread):
    done = Signal(int, str)

    def __init__(self, hosts: list[HostRecord], community: str) -> None:
        super().__init__()
        self._hosts = hosts
        self._community = community

    def run(self) -> None:
        try:
            mapped = map_hosts_to_switch_ports(self._hosts, community=self._community)
            self.done.emit(len(mapped), "")
        except Exception as e:
            self.done.emit(0, str(e))


class _ZoomGraphicsView(QGraphicsView):
    def __init__(self, scene: QGraphicsScene, tokens: ThemeTokens, parent=None) -> None:
        super().__init__(scene, parent)
        self.setRenderHints(
            QPainter.RenderHint.Antialiasing
            | QPainter.RenderHint.TextAntialiasing
            | QPainter.RenderHint.SmoothPixmapTransform
        )
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setBackgroundBrush(QBrush(QColor(tokens.canvas)))
        self.setAccessibleName("Network Topology Diagram Canvas")
        self.setAccessibleDescription(
            "Visual map of LAN hosts and links. Use the Hosts & Links list panel on the left for full keyboard and screen-reader navigation."
        )

    def wheelEvent(self, event) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else (1.0 / 1.15)
        self.scale(factor, factor)


class _EdgeLabelItem(QGraphicsRectItem):
    """Pill-backed edge label drawn above lines so edge strokes never obscure text."""

    def __init__(self, text: str, fg_hex: str, bg_hex: str, border_hex: str, base_pt: int) -> None:
        font = QFont("Monospace")
        font.setPointSize(max(8, base_pt - 1))
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        font.setBold(True)
        fm = QFontMetrics(font)
        tw = fm.horizontalAdvance(text)
        th = fm.height()
        w = tw + 12
        h = th + 4
        super().__init__(QRectF(-w / 2.0, -h / 2.0, w, h))
        self.setBrush(QBrush(QColor(bg_hex)))
        self.setPen(QPen(QColor(border_hex), 1.0))
        self.setZValue(0.5)

        lbl = QGraphicsSimpleTextItem(text, self)
        lbl.setFont(font)
        lbl.setBrush(QBrush(QColor(fg_hex)))
        lbl.setPos(-tw / 2.0, -th / 2.0)


class _HostNodeItem(QGraphicsRectItem):
    """Draggable, keyboard/list-syncable device card with WCAG-AA typography."""

    def __init__(
        self,
        host: HostRecord,
        w: float,
        h: float,
        cat_color: str,
        link_type: str,
        port_label: str,
        tokens: ThemeTokens,
        base_pt: int,
        on_moved: Callable[[str, QPointF], None],
        on_context_menu: Callable[[HostRecord, Any], None],
        on_selected: Callable[[str], None] | None = None,
        on_double_click: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(QRectF(-w / 2.0, -h / 2.0, w, h))
        self.host = host
        self._tokens = tokens
        self._on_moved = on_moved
        self._on_context_menu = on_context_menu
        self._on_selected = on_selected
        self._on_double_click = on_double_click
        self.setZValue(1.5)
        self.setFlags(
            QGraphicsItem.GraphicsItemFlag.ItemIsMovable
            | QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
            | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges
        )
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setAcceptHoverEvents(True)

        rect = self.rect()
        risk_col = DEFAULT_COLORS.get("risk", {}).get(host.risk_level, tokens.border_strong)
        self._normal_border = (
            ensure_text_contrast(risk_col, tokens.canvas, min_ratio=3.0)
            if host.risk_level in ("critical", "high", "medium")
            else ensure_text_contrast(cat_color, tokens.canvas, min_ratio=3.0)
        )
        self._normal_pen_w = 2.6 if host.risk_level in ("critical", "high") else 1.8
        self.setBrush(QBrush(QColor(tokens.surface_elevated if tokens.mode == "dark" else tokens.surface)))
        self.setPen(QPen(QColor(self._normal_border), self._normal_pen_w))

        bar = QGraphicsRectItem(QRectF(rect.x(), rect.y(), 6, rect.height()), self)
        bar.setBrush(QBrush(QColor(cat_color)))
        bar.setPen(QPen(Qt.PenStyle.NoPen))

        nf = QFont("Sans Serif")
        nf.setPointSize(max(9, base_pt))
        nf.setBold(True)
        nfm = QFontMetrics(nf)
        title_max_w = int(w - 64)
        name_txt = nfm.elidedText(host.display_name(), Qt.TextElideMode.ElideRight, max(60, title_max_w))
        name_lbl = QGraphicsSimpleTextItem(name_txt, self)
        name_lbl.setFont(nf)
        name_lbl.setBrush(QBrush(QColor(tokens.text_primary)))
        name_lbl.setPos(rect.x() + 12, rect.y() + 6)

        ipf = QFont("Monospace")
        ipf.setPointSize(max(8, base_pt - 1))
        ipf.setStyleHint(QFont.StyleHint.TypeWriter)
        ip_lbl = QGraphicsSimpleTextItem(host.ip, self)
        ip_lbl.setFont(ipf)
        ip_lbl.setBrush(QBrush(QColor(tokens.text_secondary)))
        ip_lbl.setPos(rect.x() + 12, rect.y() + 6 + nfm.height() + 2)

        sf = QFont("Sans Serif")
        sf.setPointSize(max(8, base_pt - 1))
        sfm = QFontMetrics(sf)
        raw_sub = host.summary or host.vendor or host.category
        sub_txt = sfm.elidedText(raw_sub, Qt.TextElideMode.ElideRight, int(w - 22))
        sub_lbl = QGraphicsSimpleTextItem(sub_txt, self)
        sub_lbl.setFont(sf)
        sub_lbl.setBrush(QBrush(QColor(tokens.text_muted)))
        sub_lbl.setPos(rect.x() + 12, rect.y() + 6 + nfm.height() + QFontMetrics(ipf).height() + 4)

        # Link badge (Wi-Fi / LAN) or Risk pill on top-right
        if host.risk_level in ("critical", "high", "medium") or host.upnp_forwards:
            rk_short = {"critical": "CRIT", "high": "HIGH", "medium": "MED"}.get(host.risk_level, host.risk_level.upper()[:4])
            badge_txt = "WAN!" if host.upnp_forwards and host.risk_level not in ("critical", "high") else rk_short
            badge_col = "#ef4444" if host.risk_level == "critical" else ("#f97316" if host.risk_level == "high" else "#f59e0b")
        elif link_type == "wifi":
            badge_txt = "WiFi"
            badge_col = "#9333ea"
        else:
            badge_txt = ""
            badge_col = ""

        if badge_txt:
            bf = QFont("Sans Serif")
            bf.setPointSize(max(8, base_pt - 2))
            bf.setBold(True)
            bfm = QFontMetrics(bf)
            bw = bfm.horizontalAdvance(badge_txt) + 10
            bh = bfm.height() + 4
            bx = rect.right() - bw - 6
            by = rect.y() + 6
            bg = QGraphicsRectItem(QRectF(bx, by, bw, bh), self)
            bg.setBrush(QBrush(QColor(badge_col)))
            bg.setPen(QPen(Qt.PenStyle.NoPen))
            bt = QGraphicsSimpleTextItem(badge_txt, self)
            bt.setFont(bf)
            bt.setBrush(QBrush(QColor(contrast_text(badge_col))))
            bt.setPos(bx + 5, by + 2)

        link_desc = "Wireless (Wi-Fi)" if link_type == "wifi" else ("VM / LXC Guest" if link_type == "vm" else "Wired (LAN)")
        self.setToolTip(
            f"{host.display_name()} ({host.ip})\n"
            f"Vendor: {host.vendor or 'Unknown'}\n"
            f"Connection: {link_desc}" + (f" · {port_label}" if port_label else "") + "\n"
            f"Summary: {host.summary or '-'}\n"
            f"Risk: {host.risk_level.upper()} ({len(host.security_findings)} finding(s))\n"
            "Tip: Drag to move · Right-click to assign Switch/AP & LAN/Wi-Fi · Double-click to inspect"
        )

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            self._on_moved(self.host.ip, value)
        elif change == QGraphicsItem.GraphicsItemChange.ItemSelectedHasChanged:
            if value:
                self.setPen(QPen(QColor(self._tokens.focus_ring), 3.2))
                self.setZValue(3.0)
                if self._on_selected:
                    self._on_selected(self.host.ip)
            else:
                self.setPen(QPen(QColor(self._normal_border), self._normal_pen_w))
                self.setZValue(1.5)
        return super().itemChange(change, value)

    def contextMenuEvent(self, event) -> None:
        self._on_context_menu(self.host, event.screenPos())
        event.accept()

    def mouseDoubleClickEvent(self, event) -> None:
        if self._on_double_click:
            self._on_double_click(self.host.ip)
        super().mouseDoubleClickEvent(event)


class TopologyDialog(QDialog):
    """Interactive editable visual network topology map with accessible keyboard list & Zoom controls."""

    def __init__(
        self,
        hosts: list[HostRecord],
        gateway_ip: str = "",
        category_colors: dict[str, str] | None = None,
        on_select_host: Callable[[str], None] | None = None,
        storage: StorageManager | None = None,
        target_range: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Interactive Network Topology Map (Editable)")
        self.resize(1260, 800)
        self._hosts = [h for h in hosts if h.diff_status != "offline"]
        self._gateway_ip = gateway_ip
        self._cat_colors = category_colors or {}
        self._on_select = on_select_host
        self._storage = storage
        self._net_key = f"{target_range}@{gateway_ip}".strip("@") or "default"
        self._overrides: dict[str, Any] = (
            self._storage.get_topology_overrides(self._net_key)
            if self._storage
            else {"links": {}, "positions": {}}
        )
        self._node_items: dict[str, _HostNodeItem] = {}
        self._edge_records: list[tuple[str, str, QGraphicsLineItem, _EdgeLabelItem | None]] = []
        self._snmp_worker: _SnmpLinkWorker | None = None
        self._initial_fit_done = False
        self._syncing_selection = False
        self._tokens = get_theme_tokens()

        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        # Toolbar Row 1: Summary & Integration Syncs
        top = QHBoxLayout()
        total_fwds = sum(len(h.upnp_forwards) for h in self._hosts)
        self.hdr_lbl = QLabel(
            f"<b>Interactive LAN Topology</b> — {len(self._hosts)} active host(s)"
            + (
                f"  |  <span style='color:{self._tokens.warn_fg};'><b>{total_fwds} UPnP WAN Forward(s)</b></span>"
                if total_fwds
                else ""
            )
        )
        top.addWidget(self.hdr_lbl, 1)

        self.snmp_btn = QPushButton("Auto-Link Switches (SNMP)")
        self.snmp_btn.setToolTip("Query SNMP Bridge FDB tables on managed switches to auto-wire devices to their physical switch ports")
        self.snmp_btn.clicked.connect(self._auto_link_snmp)
        top.addWidget(self.snmp_btn)

        self.hv_btn = QPushButton("Nest Proxmox VMs")
        self.hv_btn.setToolTip("Connect read-only to Proxmox VE API to auto-nest QEMU VMs & LXCs under their parent hypervisor host")
        self.hv_btn.clicked.connect(self._sync_proxmox_topology)
        top.addWidget(self.hv_btn)

        self.wifi_ctrl_btn = QPushButton("Auto-Link Wi-Fi APs")
        self.wifi_ctrl_btn.setToolTip("Query UniFi Controller or MikroTik REST API (read-only) to auto-wire wireless clients to their exact AP with SSID & RSSI")
        self.wifi_ctrl_btn.clicked.connect(self._sync_wifi_controller)
        top.addWidget(self.wifi_ctrl_btn)

        btn_export = QPushButton("Export Diagram ▾")
        exp_menu = QMenu(btn_export)
        exp_menu.addAction("PNG Image (.png)", self._export_png)
        exp_menu.addAction("Draw.io / diagrams.net (.drawio)", self._export_drawio)
        exp_menu.addAction("Mermaid Flowchart (.mmd)", self._export_mermaid)
        exp_menu.addAction("Microsoft Visio (.vsdx)", self._export_vsdx)
        btn_export.setMenu(exp_menu)
        top.addWidget(btn_export)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        top.addWidget(btn_close)
        layout.addLayout(top)

        # Toolbar Row 2: View, Zoom & Accessible Panel Controls
        view_bar = QHBoxLayout()
        self.toggle_list_btn = QPushButton("Hide Hosts && Links List")
        self.toggle_list_btn.setCheckable(True)
        self.toggle_list_btn.setChecked(True)
        self.toggle_list_btn.toggled.connect(self._toggle_side_list)
        view_bar.addWidget(self.toggle_list_btn)

        view_bar.addSpacing(8)
        self.zoom_out_btn = QPushButton("Zoom −")
        self.zoom_out_btn.setToolTip("Zoom out (Ctrl+-)")
        self.zoom_out_btn.clicked.connect(lambda: self.view.scale(1.0 / 1.2, 1.0 / 1.2))
        self.zoom_reset_btn = QPushButton("100%")
        self.zoom_reset_btn.setToolTip("Reset zoom to 100% (Ctrl+0)")
        self.zoom_reset_btn.clicked.connect(self._reset_zoom)
        self.zoom_in_btn = QPushButton("Zoom +")
        self.zoom_in_btn.setToolTip("Zoom in (Ctrl+=)")
        self.zoom_in_btn.clicked.connect(lambda: self.view.scale(1.2, 1.2))
        self.fit_btn = QPushButton("Fit to View")
        self.fit_btn.setToolTip("Fit entire topology into view (Ctrl+Shift+F)")
        self.fit_btn.clicked.connect(self._fit_view)
        btn_reset = QPushButton("Reset Positions")
        btn_reset.setToolTip("Snap all devices back to clean auto-layout (keeps your custom parent/LAN/Wi-Fi links)")
        btn_reset.clicked.connect(self._reset_positions)

        for b in (self.zoom_out_btn, self.zoom_reset_btn, self.zoom_in_btn, self.fit_btn, btn_reset):
            view_bar.addWidget(b)
        view_bar.addStretch(1)

        legend_lbl = QLabel(
            f"<span style='color:{self._tokens.wire_lan};'><b>━━ Wired LAN</b></span> &nbsp; "
            f"<span style='color:{self._tokens.wire_wifi};'><b>╌╌ Wireless Wi-Fi</b></span> &nbsp; "
            f"<span style='color:{self._tokens.wire_wan};'><b>╌╌ WAN / Shadow NAT</b></span>"
        )
        view_bar.addWidget(legend_lbl)
        layout.addLayout(view_bar)

        # Main Splitter: Accessible Hosts & Links Side Panel + Visual Canvas
        self.splitter = QSplitter(Qt.Orientation.Horizontal)

        self.side_panel = QWidget()
        side_lay = QVBoxLayout(self.side_panel)
        side_lay.setContentsMargins(0, 0, 4, 0)
        side_lay.setSpacing(6)
        side_lay.addWidget(QLabel("<b>Hosts &amp; Links (Keyboard / Screen-Reader View)</b>"))

        self.node_filter_edit = QLineEdit()
        self.node_filter_edit.setPlaceholderText("Filter nodes by name, IP, or link...")
        self.node_filter_edit.setAccessibleName("Filter topology nodes")
        self.node_filter_edit.setClearButtonEnabled(True)
        self.node_filter_edit.textChanged.connect(self._populate_accessible_list)
        side_lay.addWidget(self.node_filter_edit)

        self.node_list = QListWidget()
        self.node_list.setAccessibleName("Topology Hosts and Links List")
        self.node_list.setAccessibleDescription("Keyboard-navigable list of all devices and their upstream links. Press Enter to inspect a host.")
        self.node_list.currentItemChanged.connect(self._on_list_selection_changed)
        self.node_list.itemActivated.connect(self._on_list_item_activated)
        side_lay.addWidget(self.node_list, 1)

        side_btns = QHBoxLayout()
        self.list_edit_link_btn = QPushButton("Edit Link...")
        self.list_edit_link_btn.setEnabled(False)
        self.list_edit_link_btn.clicked.connect(self._on_list_edit_link)
        self.list_inspect_btn = QPushButton("Inspect Host")
        self.list_inspect_btn.setProperty("btnVariant", "primary")
        self.list_inspect_btn.setEnabled(False)
        self.list_inspect_btn.clicked.connect(self._on_list_inspect)
        side_btns.addWidget(self.list_edit_link_btn)
        side_btns.addWidget(self.list_inspect_btn)
        side_lay.addLayout(side_btns)

        self.side_panel.setMinimumWidth(260)
        self.side_panel.setMaximumWidth(400)
        self.splitter.addWidget(self.side_panel)

        self.scene = QGraphicsScene(self)
        self.view = _ZoomGraphicsView(self.scene, self._tokens, self)
        self.splitter.addWidget(self.view)
        self.splitter.setSizes([300, 940])
        layout.addWidget(self.splitter, 1)

        # Quick Help Strip
        tip_lbl = QLabel(
            f"<span style='color:{self._tokens.accent};'><b>How to navigate &amp; edit:</b></span> "
            "Drag any device to move · Right-click a card (or use <b>Edit Link...</b> in the side list) to set its Switch/AP and LAN/Wi-Fi link · "
            "Double-click or press <b>Enter</b> to inspect · <b>Ctrl+</b> / <b>Ctrl−</b> / <b>Ctrl+0</b> to zoom."
        )
        tip_lbl.setWordWrap(True)
        tip_lbl.setObjectName("infoBanner")
        layout.addWidget(tip_lbl)

        self._install_shortcuts()
        self._build_graph()
        self._populate_accessible_list()

    def _install_shortcuts(self) -> None:
        self._shortcuts: list[QShortcut] = []
        for seq, fn in (
            ("Ctrl+=", lambda: self.view.scale(1.2, 1.2)),
            ("Ctrl++", lambda: self.view.scale(1.2, 1.2)),
            ("Ctrl+-", lambda: self.view.scale(1.0 / 1.2, 1.0 / 1.2)),
            ("Ctrl+0", self._reset_zoom),
            ("Ctrl+Shift+F", self._fit_view),
        ):
            sc = QShortcut(QKeySequence(seq), self)
            sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            sc.activated.connect(fn)
            self._shortcuts.append(sc)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._initial_fit_done:
            self._initial_fit_done = True
            self._fit_view()

    def done(self, result: int) -> None:
        _cleanup_qthread(self._snmp_worker)
        super().done(result)

    def _toggle_side_list(self, checked: bool) -> None:
        self.side_panel.setVisible(checked)
        self.toggle_list_btn.setText("Hide Hosts && Links List" if checked else "Show Hosts && Links List")

    def _reset_zoom(self) -> None:
        self.view.resetTransform()

    def _save_overrides(self) -> None:
        if self._storage:
            self._storage.save_topology_overrides(self._net_key, self._overrides)

    def _fit_view(self) -> None:
        rect = self.scene.itemsBoundingRect()
        if rect.isValid() and rect.width() > 0 and rect.height() > 0:
            self.view.fitInView(rect.adjusted(-60, -60, 60, 60), Qt.AspectRatioMode.KeepAspectRatio)

    def _reset_positions(self) -> None:
        self._overrides["positions"] = {}
        self._save_overrides()
        self._build_graph()
        self._fit_view()

    def _populate_accessible_list(self) -> None:
        q = self.node_filter_edit.text().strip().lower()
        gw_host = self._find_gateway_host()
        gw_key = gw_host.ip if gw_host else "__GW__"
        self.node_list.blockSignals(True)
        self.node_list.clear()
        for h in self._hosts:
            if h is gw_host:
                link_s = "Primary Gateway → Internet / WAN"
            else:
                p_ip, ltype, plbl = self._resolve_link(h, gw_key)
                lkind = "Wi-Fi" if ltype == "wifi" else ("VM/LXC" if ltype == "vm" else "LAN")
                target_s = p_ip if p_ip != "__GW__" else (self._gateway_ip or "Gateway")
                link_s = f"{lkind} → {target_s}" + (f" ({plbl})" if plbl else "")
            risk_s = f" · [{h.risk_level.upper()}]" if h.risk_level != "clean" else ""
            text = f"{h.display_name()} ({h.ip})\n  {link_s}{risk_s}"
            if q and q not in text.lower():
                continue
            item = QListWidgetItem(text)
            item.setData(Qt.ItemDataRole.UserRole, h.ip)
            self.node_list.addItem(item)
        self.node_list.blockSignals(False)
        has_sel = self.node_list.currentItem() is not None
        self.list_edit_link_btn.setEnabled(has_sel)
        self.list_inspect_btn.setEnabled(has_sel and self._on_select is not None)

    def _on_list_selection_changed(self, current: QListWidgetItem | None, _prev) -> None:
        ip = current.data(Qt.ItemDataRole.UserRole) if current else ""
        self.list_edit_link_btn.setEnabled(bool(ip))
        self.list_inspect_btn.setEnabled(bool(ip) and self._on_select is not None)
        if not ip or self._syncing_selection:
            return
        self._syncing_selection = True
        try:
            self.scene.clearSelection()
            node = self._node_items.get(ip)
            if node is not None:
                node.setSelected(True)
                self.view.centerOn(node)
        finally:
            self._syncing_selection = False

    def _on_canvas_node_selected(self, ip: str) -> None:
        if self._syncing_selection:
            return
        self._syncing_selection = True
        try:
            for i in range(self.node_list.count()):
                it = self.node_list.item(i)
                if it and it.data(Qt.ItemDataRole.UserRole) == ip:
                    self.node_list.setCurrentItem(it)
                    self.list_edit_link_btn.setEnabled(True)
                    self.list_inspect_btn.setEnabled(self._on_select is not None)
                    break
        finally:
            self._syncing_selection = False

    def _selected_list_host(self) -> HostRecord | None:
        it = self.node_list.currentItem()
        if not it:
            return None
        ip = str(it.data(Qt.ItemDataRole.UserRole) or "")
        return next((h for h in self._hosts if h.ip == ip), None)

    def _on_list_item_activated(self, _item: QListWidgetItem) -> None:
        self._on_list_inspect()

    def _on_list_inspect(self) -> None:
        h = self._selected_list_host()
        if h and self._on_select:
            self._on_select(h.ip)
            self.accept()

    def _on_list_edit_link(self) -> None:
        h = self._selected_list_host()
        if h:
            pos = self.list_edit_link_btn.mapToGlobal(self.list_edit_link_btn.rect().bottomLeft())
            self._on_node_context_menu(h, pos)

    def _auto_link_snmp(self) -> None:
        comm, ok = QInputDialog.getText(
            self,
            "Auto-Link Switches via SNMP",
            "SNMPv2c read-only community string to query managed switches (UDP 161 Bridge-MIB FDB):",
            QLineEdit.EchoMode.Password,
            "",
        )
        if not ok or not comm.strip():
            return
        self.snmp_btn.setEnabled(False)
        self.snmp_btn.setText("Polling Switches...")
        self._snmp_worker = _SnmpLinkWorker(self._hosts, comm.strip())
        self._snmp_worker.done.connect(self._on_snmp_link_done)
        self._snmp_worker.start()

    def _on_snmp_link_done(self, count: int, err: str) -> None:
        self.snmp_btn.setEnabled(True)
        self.snmp_btn.setText("Auto-Link Switches (SNMP)")
        if err:
            QMessageBox.warning(self, "SNMP Auto-Link", f"SNMP query error: {err}")
            return
        self._build_graph()
        self._populate_accessible_list()
        self._fit_view()
        if count > 0:
            QMessageBox.information(self, "SNMP Auto-Link Complete", f"Mapped {count} device(s) to physical switch ports via SNMP Bridge FDB!")
        else:
            QMessageBox.information(
                self,
                "No SNMP Bridge Tables Found",
                "No switches returned SNMP Bridge MAC tables.\n\n"
                "Tip: Enable SNMP on your managed switch (see Tools → Switch Front-Panel Setup Guide), "
                "or right-click any device (or use Edit Link in the side list) to manually assign its Switch/AP and LAN/Wi-Fi link.",
            )

    def _export_png(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Topology Map", "lanscan-topology.png", "PNG Images (*.png)")
        if not path:
            return
        rect = self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30)
        pix = QPixmap(max(100, int(rect.width())), max(100, int(rect.height())))
        pix.fill(QColor(self._tokens.canvas))
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.scene.render(painter, QRectF(pix.rect()), rect)
        painter.end()
        pix.save(path, "PNG")

    def _export_drawio(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Draw.io Topology", "lanscan-topology.drawio", "Draw.io XML (*.drawio)")
        if not path:
            return
        xml = export_topology_drawio(self._hosts, gateway_ip=self._gateway_ip, overrides=self._overrides, category_colors=self._cat_colors)
        with open(path, "w", encoding="utf-8") as f:
            f.write(xml)
        QMessageBox.information(self, "Draw.io Exported", f"Saved editable diagrams.net topology to:\n{path}")

    def _export_mermaid(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Mermaid Flowchart", "lanscan-topology.mmd", "Mermaid (*.mmd *.md)")
        if not path:
            return
        mmd = export_topology_mermaid(self._hosts, gateway_ip=self._gateway_ip, overrides=self._overrides, category_colors=self._cat_colors)
        with open(path, "w", encoding="utf-8") as f:
            f.write(mmd)
        QMessageBox.information(self, "Mermaid Exported", f"Saved Mermaid topology flowchart to:\n{path}")

    def _export_vsdx(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Microsoft Visio Diagram", "lanscan-topology.vsdx", "Visio Drawing (*.vsdx)")
        if not path:
            return
        export_topology_vsdx(self._hosts, path, gateway_ip=self._gateway_ip, overrides=self._overrides, category_colors=self._cat_colors)
        QMessageBox.information(self, "Visio Exported", f"Saved editable Visio (.vsdx) topology to:\n{path}")

    def _sync_proxmox_topology(self) -> None:
        default_url = ""
        if self._storage:
            default_url = self._storage.get_hypervisor_config().get("proxmox_url", "")
        if not default_url:
            pve_h = next((h for h in self._hosts if "proxmox" in (h.display_name() + " " + h.summary).lower()), None)
            default_url = f"https://{pve_h.ip}:8006" if pve_h else "https://10.10.0.200:8006"
        url, ok1 = QInputDialog.getText(self, "Proxmox VE URL", "Proxmox VE API URL (read-only):", text=default_url)
        if not ok1 or not url.strip():
            return
        tok, ok2 = QInputDialog.getText(
            self,
            "Proxmox Read-Only API Token",
            "Enter read-only PVEAPIToken (format: user@pam!tokenid=secret-uuid — never stored):",
            QLineEdit.EchoMode.Password,
        )
        if not ok2 or not tok.strip():
            return
        snap = query_proxmox_cluster(url.strip(), tok.strip())
        if snap.get("error"):
            QMessageBox.warning(self, "Proxmox Sync Failed", str(snap["error"]))
            return
        if self._storage:
            self._storage.save_hypervisor_config({"proxmox_url": url.strip()})
        res = apply_hypervisor_to_hosts(self._hosts, snap, override_topology_links=self._overrides.setdefault("links", {}))
        self._save_overrides()
        self._build_graph()
        self._populate_accessible_list()
        self._fit_view()
        msg = f"Nested {res['matched']} VM/LXC guest(s) under {snap.get('host_ip')} ({res['storages']} storage pool(s) inspected)."
        if snap.get("alerts"):
            msg += "\n\nHypervisor Health Warnings:\n" + "\n".join(f"• {a['detail']}" for a in snap["alerts"][:5])
        QMessageBox.information(self, "Proxmox Auto-Topology Complete", msg)

    def _sync_wifi_controller(self) -> None:
        prov, ok0 = QInputDialog.getItem(self, "Wi-Fi Controller Provider", "Select Wi-Fi controller / AP:", ["UniFi OS / Network Controller", "MikroTik RouterOS v7 REST"], 0, False)
        if not ok0:
            return
        url, ok1 = QInputDialog.getText(self, "Controller URL", f"Enter {prov} URL:", text=f"https://{self._gateway_ip or '192.168.1.1'}")
        if not ok1 or not url.strip():
            return
        user, ok2 = QInputDialog.getText(self, "Controller Username", "Read-only username (never stored):", text="admin")
        if not ok2 or not user.strip():
            return
        pw, ok3 = QInputDialog.getText(self, "Controller Password", "Password (never stored):", QLineEdit.EchoMode.Password)
        if not ok3:
            return
        if "UniFi" in prov:
            res = fetch_unifi_wifi_associations(url.strip(), user.strip(), pw)
        else:
            res = fetch_mikrotik_wifi_associations(url.strip(), user.strip(), pw)
        if not res.get("ok"):
            QMessageBox.warning(self, "Wi-Fi Controller Sync Failed", str(res.get("error")))
            return
        cnt = apply_wifi_associations_to_hosts(self._hosts, res.get("associations") or [], override_topology_links=self._overrides.setdefault("links", {}))
        self._save_overrides()
        self._build_graph()
        self._populate_accessible_list()
        self._fit_view()
        QMessageBox.information(self, "Wi-Fi AP Auto-Link Complete", f"Mapped {cnt} wireless client(s) to their exact Access Points ({len(res.get('associations') or [])} active Wi-Fi clients seen).")

    def _resolve_link(self, host: HostRecord, gw_ip: str) -> tuple[str, str, str]:
        ov = (self._overrides.get("links") or {}).get(host.ip)
        if isinstance(ov, dict):
            return (
                str(ov.get("parent_ip") or gw_ip),
                str(ov.get("link_type") or "lan"),
                str(ov.get("port_label") or ""),
            )
        if host.hypervisor and host.hypervisor.get("role") == "guest" and host.hypervisor.get("parent_ip"):
            gtype = "VM" if host.hypervisor.get("guest_type") == "qemu" else "LXC"
            return str(host.hypervisor["parent_ip"]), "vm", f"{gtype} {host.hypervisor.get('vmid', '')}".strip()
        if host.upstream_switch_ip:
            return host.upstream_switch_ip, "lan", host.upstream_port_name or ""
        likely_wifi = host.category in ("mobile", "smarthome", "tv_streaming", "audio_av", "camera_sec")
        return gw_ip, ("wifi" if likely_wifi else "lan"), ""

    def _on_node_moved(self, ip: str, pos: QPointF) -> None:
        self._overrides.setdefault("positions", {})[ip] = [round(pos.x(), 1), round(pos.y(), 1)]
        self._save_overrides()
        self._update_edge_geometry()

    def _update_edge_geometry(self) -> None:
        for child_ip, parent_key, line, lbl in self._edge_records:
            c_item = self._node_items.get(child_ip)
            if c_item is None:
                continue
            p_item = self._node_items.get(parent_key)
            p1 = p_item.pos() if p_item is not None else QPointF(0, 120 if parent_key == "__GW__" else 0)
            p2 = c_item.pos()
            line.setLine(p1.x(), p1.y(), p2.x(), p2.y())
            if lbl is not None:
                # Place pill label 58% along the edge (closer to child card, avoiding crowded parent hub intersections)
                mx = p1.x() + (p2.x() - p1.x()) * 0.58
                my = p1.y() + (p2.y() - p1.y()) * 0.58
                lbl.setPos(mx, my)

    def _on_node_context_menu(self, host: HostRecord, screen_pos) -> None:
        menu = QMenu(self)
        links = self._overrides.setdefault("links", {})
        gw_host = self._find_gateway_host()
        gw_ip = gw_host.ip if gw_host else "__GW__"
        cur_parent, cur_type, cur_port = self._resolve_link(host, gw_ip)

        conn_menu = menu.addMenu("Connect Upstream To...")
        candidates = [
            h for h in self._hosts
            if h.ip != host.ip and h.category in ("router_gw", "switch_ap", "dns_server", "server")
        ]
        candidates.sort(key=lambda x: (0 if x == gw_host else (1 if x.category == "switch_ap" else 2), x.ip))
        for cand in candidates[:24]:
            mark = "✓ " if cand.ip == cur_parent else ""
            act = conn_menu.addAction(f"{mark}{cand.display_name()[:24]} ({cand.ip})")
            act.triggered.connect(lambda _=False, p_ip=cand.ip: self._set_host_link(host.ip, parent_ip=p_ip))
        conn_menu.addSeparator()
        act_custom = conn_menu.addAction("Enter custom upstream IP...")
        act_custom.triggered.connect(lambda: self._prompt_custom_parent(host))

        menu.addSeparator()
        act_lan = menu.addAction(("✓ " if cur_type == "lan" else "") + "Connection: Wired (LAN)")
        act_lan.triggered.connect(lambda: self._set_host_link(host.ip, link_type="lan"))
        act_wifi = menu.addAction(("✓ " if cur_type == "wifi" else "") + "Connection: Wireless (Wi-Fi)")
        act_wifi.triggered.connect(lambda: self._set_host_link(host.ip, link_type="wifi"))

        act_port = menu.addAction(f"Set Port / SSID Label... ({cur_port or 'none'})")
        act_port.triggered.connect(lambda: self._prompt_port_label(host, cur_port))

        menu.addSeparator()
        if host.ip in links or host.ip in (self._overrides.get("positions") or {}):
            act_rst = menu.addAction("Reset This Device to Auto-Detected")
            act_rst.triggered.connect(lambda: self._reset_single_host(host.ip))

        act_insp = menu.addAction("Inspect Host Details")
        act_insp.triggered.connect(lambda: self._on_select and self._on_select(host.ip))
        menu.exec(screen_pos)

    def _set_host_link(self, ip: str, parent_ip: str | None = None, link_type: str | None = None, port_label: str | None = None) -> None:
        gw_host = self._find_gateway_host()
        gw_ip = gw_host.ip if gw_host else "__GW__"
        h = next((x for x in self._hosts if x.ip == ip), None)
        if not h:
            return
        cp, ct, cport = self._resolve_link(h, gw_ip)
        self._overrides.setdefault("links", {})[ip] = {
            "parent_ip": parent_ip if parent_ip is not None else cp,
            "link_type": link_type if link_type is not None else ct,
            "port_label": port_label if port_label is not None else cport,
        }
        self._save_overrides()
        self._build_graph()
        self._populate_accessible_list()

    def _prompt_custom_parent(self, host: HostRecord) -> None:
        val, ok = QInputDialog.getText(self, "Upstream Parent IP", f"Enter upstream Switch/AP/Router IP for {host.display_name()}:")
        if ok and val.strip():
            self._set_host_link(host.ip, parent_ip=val.strip())

    def _prompt_port_label(self, host: HostRecord, current: str) -> None:
        val, ok = QInputDialog.getText(
            self,
            "Port / Wi-Fi Label",
            f"Label for {host.display_name()} (e.g. Port 4, SFP+1, 5GHz AP):",
            text=current,
        )
        if ok:
            self._set_host_link(host.ip, port_label=val.strip())

    def _reset_single_host(self, ip: str) -> None:
        (self._overrides.get("links") or {}).pop(ip, None)
        (self._overrides.get("positions") or {}).pop(ip, None)
        self._save_overrides()
        self._build_graph()
        self._populate_accessible_list()

    def _find_gateway_host(self) -> HostRecord | None:
        gw = next((h for h in self._hosts if self._gateway_ip and h.ip == self._gateway_ip), None)
        return gw or next((h for h in self._hosts if h.category == "router_gw"), None)

    def _build_graph(self) -> None:
        self.scene.clear()
        self._node_items.clear()
        self._edge_records.clear()

        t = self._tokens
        base_pt = self.font().pointSize() if self.font().pointSize() > 0 else 10
        scale_f = max(1.0, base_pt / 10.0)
        node_w = round(204.0 * scale_f)
        node_h = round(68.0 * scale_f)

        gw_host = self._find_gateway_host()
        gw_key = gw_host.ip if gw_host else "__GW__"

        infra_hosts = [
            h for h in self._hosts
            if h is not gw_host and h.category in ("switch_ap", "router_gw", "dns_server")
        ]
        client_hosts = [h for h in self._hosts if h is not gw_host and h not in infra_hosts]
        client_hosts.sort(key=lambda h: (self._resolve_link(h, gw_key)[0], h.category, h.ip))

        # Tier 0: Internet / WAN node
        inet_w, inet_h = round(160 * scale_f), round(48 * scale_f)
        inet = QGraphicsEllipseItem(QRectF(-inet_w / 2.0, -inet_h / 2.0, inet_w, inet_h))
        inet.setBrush(QBrush(QColor(t.surface_elevated if t.mode == "dark" else t.surface)))
        inet.setPen(QPen(QColor(t.accent), 2.0))
        inet.setZValue(1.5)
        self.scene.addItem(inet)
        inet_f = QFont("Sans Serif")
        inet_f.setPointSize(max(9, base_pt))
        inet_f.setBold(True)
        inet_fm = QFontMetrics(inet_f)
        inet_txt = "Internet / WAN"
        inet_lbl = QGraphicsSimpleTextItem(inet_txt, inet)
        inet_lbl.setFont(inet_f)
        inet_lbl.setBrush(QBrush(QColor(t.accent)))
        inet_lbl.setPos(-inet_fm.horizontalAdvance(inet_txt) / 2.0, -inet_fm.height() / 2.0)

        saved_pos = self._overrides.get("positions") or {}

        def _place_host(h: HostRecord, default_pt: QPointF) -> _HostNodeItem:
            _, ltype, plbl = self._resolve_link(h, gw_key)
            col = self._cat_colors.get(h.category, t.primary)
            item = _HostNodeItem(
                host=h,
                w=node_w,
                h=node_h,
                cat_color=col,
                link_type=ltype,
                port_label=plbl,
                tokens=t,
                base_pt=base_pt,
                on_moved=self._on_node_moved,
                on_context_menu=self._on_node_context_menu,
                on_selected=self._on_canvas_node_selected,
                on_double_click=self._on_select,
            )
            sp = saved_pos.get(h.ip)
            if isinstance(sp, list) and len(sp) == 2:
                item.setPos(float(sp[0]), float(sp[1]))
            else:
                item.setPos(default_pt)
            self.scene.addItem(item)
            self._node_items[h.ip] = item
            return item

        # Tier 1: Primary Gateway
        gw_pt = QPointF(0, round(128 * scale_f))
        if gw_host:
            gw_item = _place_host(gw_host, gw_pt)
            line_wan = QGraphicsLineItem(0, inet_h / 2.0, gw_item.pos().x(), gw_item.pos().y())
            line_wan.setPen(QPen(QColor(t.accent), 2.4))
            line_wan.setZValue(-2)
            self.scene.addItem(line_wan)
            self._edge_records.append((gw_host.ip, "__WAN__", line_wan, None))
        else:
            ph = QGraphicsRectItem(QRectF(-node_w / 2, gw_pt.y() - node_h / 2, node_w, node_h))
            ph.setBrush(QBrush(QColor(t.surface_elevated)))
            ph.setPen(QPen(QColor(t.border_strong), 1.5, Qt.PenStyle.DashLine))
            ph.setZValue(1.0)
            self.scene.addItem(ph)
            lbl = QGraphicsSimpleTextItem(f"Gateway ({self._gateway_ip or 'LAN'})", ph)
            lbl.setBrush(QBrush(QColor(t.text_primary)))
            lbl.setPos(-node_w / 2 + 16, gw_pt.y() - 8)
            line_wan = QGraphicsLineItem(0, inet_h / 2.0, 0, gw_pt.y() - node_h / 2)
            line_wan.setPen(QPen(QColor(t.accent), 2.4))
            line_wan.setZValue(-2)
            self.scene.addItem(line_wan)

        # Tier 2: Managed Switches, APs, DNS & Secondary Routers
        infra_y = round(285.0 * scale_f)
        if infra_hosts:
            spacing = round((node_w + 46.0))
            start_x = -((len(infra_hosts) - 1) * spacing) / 2.0
            for idx, h in enumerate(infra_hosts):
                _place_host(h, QPointF(start_x + idx * spacing, infra_y))

        # Tier 3: Clients grouped cleanly in multi-row grid with generous gap for edge labels
        client_y0 = round((455.0 if infra_hosts else 290.0) * scale_f)
        cols = max(4, min(8, int(math.ceil(math.sqrt(max(1, len(client_hosts)) * 1.5)))))
        col_gap = round(node_w + 36.0)
        row_gap = round(node_h + 44.0)
        for idx, h in enumerate(client_hosts):
            row = idx // cols
            col_i = idx % cols
            row_count = min(cols, len(client_hosts) - row * cols)
            start_x = -((row_count - 1) * col_gap) / 2.0
            _place_host(h, QPointF(start_x + col_i * col_gap, client_y0 + row * row_gap))

        # Build live edges with opaque pill-backed labels
        for h in self._hosts:
            if h is gw_host:
                continue
            parent_ip, ltype, plbl = self._resolve_link(h, gw_key)
            if parent_ip not in self._node_items and parent_ip != "__GW__":
                parent_ip = gw_key
            is_shadow = h.category == "router_gw"
            if is_shadow:
                ecol, dashed, width = t.wire_wan, True, 2.0
            elif ltype == "wifi":
                ecol, dashed, width = t.wire_wifi, True, 1.6
            elif ltype == "vm":
                ecol, dashed, width = t.wire_vm, True, 1.8
            else:
                ecol = t.wire_lan if (plbl or parent_ip != gw_key) else t.accent
                dashed, width = False, 1.8

            line = QGraphicsLineItem()
            pen = QPen(QColor(ecol), width)
            if dashed:
                pen.setStyle(Qt.PenStyle.DashLine)
            line.setPen(pen)
            line.setZValue(-1)
            self.scene.addItem(line)

            edge_txt = plbl or ("Wi-Fi" if ltype == "wifi" else "")
            lbl_item: _EdgeLabelItem | None = None
            if edge_txt:
                fg = ensure_text_contrast(ecol, t.surface, min_ratio=4.5)
                lbl_item = _EdgeLabelItem(edge_txt[:18], fg, t.surface, ecol, base_pt)
                self.scene.addItem(lbl_item)

            self._edge_records.append((h.ip, parent_ip, line, lbl_item))

            if h.upnp_forwards:
                fwd_line = QGraphicsLineItem()
                fpen = QPen(QColor(t.wire_wan), 1.6, Qt.PenStyle.DashLine)
                fwd_line.setPen(fpen)
                fwd_line.setZValue(-2)
                self.scene.addItem(fwd_line)
                self._edge_records.append((h.ip, "__WAN__", fwd_line, None))

        self._update_edge_geometry()
