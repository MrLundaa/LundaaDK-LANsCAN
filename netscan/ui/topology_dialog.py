"""Interactive Visual Network Topology Map (PySide6 QGraphicsView) for LANsCAN."""

from __future__ import annotations

import math
from typing import Any, Callable

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen, QPixmap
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
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from ..models import DEFAULT_COLORS, HostRecord


class _ZoomGraphicsView(QGraphicsView):
    def __init__(self, scene: QGraphicsScene, parent=None) -> None:
        super().__init__(scene, parent)
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setBackgroundBrush(QBrush(QColor("#0b1120")))

    def wheelEvent(self, event) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else (1.0 / 1.15)
        self.scale(factor, factor)


class _HostNodeItem(QGraphicsRectItem):
    def __init__(
        self,
        host: HostRecord,
        rect: QRectF,
        cat_color: str,
        on_select: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(rect)
        self.host = host
        self.on_select = on_select
        self.setCursor(Qt.PointingHandCursor)
        self.setAcceptHoverEvents(True)

        risk_col = DEFAULT_COLORS.get("risk", {}).get(host.risk_level, "#334155")
        border_col = risk_col if host.risk_level in ("critical", "high", "medium") else cat_color
        pen_w = 2.6 if host.risk_level in ("critical", "high") else 1.8
        self.setBrush(QBrush(QColor("#111c32")))
        self.setPen(QPen(QColor(border_col), pen_w))

        # Category accent bar
        bar = QGraphicsRectItem(QRectF(rect.x(), rect.y(), 6, rect.height()), self)
        bar.setBrush(QBrush(QColor(cat_color)))
        bar.setPen(Qt.NoPen)

        # Name + IP + Summary
        name_lbl = QGraphicsSimpleTextItem(host.display_name()[:22], self)
        nf = QFont("Sans Serif", 9)
        nf.setBold(True)
        name_lbl.setFont(nf)
        name_lbl.setBrush(QBrush(QColor("#f8fafc")))
        name_lbl.setPos(rect.x() + 12, rect.y() + 6)

        ip_lbl = QGraphicsSimpleTextItem(host.ip, self)
        ip_lbl.setFont(QFont("Monospace", 8))
        ip_lbl.setBrush(QBrush(QColor("#94a3b8")))
        ip_lbl.setPos(rect.x() + 12, rect.y() + 23)

        sub_txt = host.summary[:24] if host.summary else (host.vendor[:24] or host.category)
        sub_lbl = QGraphicsSimpleTextItem(sub_txt, self)
        sub_lbl.setFont(QFont("Sans Serif", 7))
        sub_lbl.setBrush(QBrush(QColor("#64748b")))
        sub_lbl.setPos(rect.x() + 12, rect.y() + 38)

        if host.risk_level in ("critical", "high", "medium") or host.upnp_forwards:
            badge_txt = "WAN!" if host.upnp_forwards and host.risk_level not in ("critical", "high") else host.risk_level.upper()[:4]
            badge_col = "#ef4444" if host.risk_level == "critical" else ("#f97316" if host.risk_level == "high" else "#f59e0b")
            bx = rect.right() - 42
            by = rect.y() + 6
            bg = QGraphicsRectItem(QRectF(bx, by, 36, 15), self)
            bg.setBrush(QBrush(QColor(badge_col)))
            bg.setPen(Qt.NoPen)
            bt = QGraphicsSimpleTextItem(badge_txt, self)
            bf = QFont("Sans Serif", 7)
            bf.setBold(True)
            bt.setFont(bf)
            bt.setBrush(QBrush(QColor("#ffffff")))
            bt.setPos(bx + 4, by + 1)

        self.setToolTip(
            f"{host.display_name()} ({host.ip})\n"
            f"Vendor: {host.vendor or 'Unknown'}\n"
            + (f"Switch Port: {host.switch_port}\n" if host.switch_port else "")
            + f"Summary: {host.summary or '-'}\n"
            f"Risk: {host.risk_level.upper()} ({len(host.security_findings)} finding(s))"
        )

    def mousePressEvent(self, event) -> None:
        if self.on_select:
            self.on_select(self.host.ip)
        super().mousePressEvent(event)


class TopologyDialog(QDialog):
    """Interactive visual network topology map: Internet -> Gateway -> Switches/APs & Shadow Routers -> Clients."""

    def __init__(
        self,
        hosts: list[HostRecord],
        gateway_ip: str = "",
        category_colors: dict[str, str] | None = None,
        on_select_host: Callable[[str], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Interactive Network Topology Map")
        self.resize(1160, 740)
        self._hosts = [h for h in hosts if h.diff_status != "offline"]
        self._gateway_ip = gateway_ip
        self._cat_colors = category_colors or {}
        self._on_select = on_select_host

        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        total_fwds = sum(len(h.upnp_forwards) for h in self._hosts)
        hdr = QLabel(
            f"<b>Visual LAN Topology</b> — {len(self._hosts)} active host(s)"
            + (f"  |  <span style='color:#f97316;'><b>{total_fwds} Active UPnP WAN Port Forward(s)</b></span>" if total_fwds else "")
            + "  <span style='color:#94a3b8;'>(Scroll to zoom · Drag to pan · Click any device to inspect)</span>"
        )
        top.addWidget(hdr, 1)

        btn_fit = QPushButton("Fit to View")
        btn_export = QPushButton("Export PNG")
        btn_close = QPushButton("Close")
        top.addWidget(btn_fit)
        top.addWidget(btn_export)
        top.addWidget(btn_close)
        layout.addLayout(top)

        self.scene = QGraphicsScene(self)
        self.view = _ZoomGraphicsView(self.scene, self)
        layout.addWidget(self.view, 1)

        btn_fit.clicked.connect(self._fit_view)
        btn_export.clicked.connect(self._export_png)
        btn_close.clicked.connect(self.accept)

        self._build_graph()
        self._fit_view()

    def _fit_view(self) -> None:
        self.view.fitInView(self.scene.itemsBoundingRect().adjusted(-40, -40, 40, 40), Qt.KeepAspectRatio)

    def _export_png(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Topology Map", "lanscan-topology.png", "PNG Images (*.png)")
        if not path:
            return
        rect = self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30)
        pix = QPixmap(int(rect.width()), int(rect.height()))
        pix.fill(QColor("#0b1120"))
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        self.scene.render(painter, QRectF(pix.rect()), rect)
        painter.end()
        pix.save(path, "PNG")

    def _add_edge(self, p1: QPointF, p2: QPointF, color: str = "#334155", dashed: bool = False, width: float = 1.6) -> None:
        line = QGraphicsLineItem(p1.x(), p1.y(), p2.x(), p2.y())
        pen = QPen(QColor(color), width)
        if dashed:
            pen.setStyle(Qt.DashLine)
        line.setPen(pen)
        line.setZValue(-1)
        self.scene.addItem(line)

    def _build_graph(self) -> None:
        self.scene.clear()
        node_w, node_h = 180.0, 56.0
        gw_host = next((h for h in self._hosts if self._gateway_ip and h.ip == self._gateway_ip), None)
        if gw_host is None:
            gw_host = next((h for h in self._hosts if h.category == "router_gw"), None)

        infra_hosts = [
            h for h in self._hosts
            if h is not gw_host and h.category in ("switch_ap", "router_gw", "dns_server")
        ]
        client_hosts = [h for h in self._hosts if h is not gw_host and h not in infra_hosts]
        client_hosts.sort(key=lambda h: (h.category, h.ip))

        # Tier 0: Internet / WAN node
        inet_center = QPointF(0, 0)
        inet = QGraphicsEllipseItem(QRectF(-70, -24, 140, 48))
        inet.setBrush(QBrush(QColor("#1e293b")))
        inet.setPen(QPen(QColor("#38bdf8"), 2.0))
        self.scene.addItem(inet)
        inet_lbl = QGraphicsSimpleTextItem("Internet / WAN", inet)
        f = QFont("Sans Serif", 9)
        f.setBold(True)
        inet_lbl.setFont(f)
        inet_lbl.setBrush(QBrush(QColor("#38bdf8")))
        inet_lbl.setPos(-48, -8)

        # Tier 1: Primary Gateway
        gw_center = QPointF(0, 120)
        self._add_edge(QPointF(0, 24), QPointF(0, gw_center.y() - node_h / 2), color="#38bdf8", width=2.4)
        if gw_host:
            col = self._cat_colors.get(gw_host.category, "#38bdf8")
            self.scene.addItem(_HostNodeItem(gw_host, QRectF(-node_w / 2, gw_center.y() - node_h / 2, node_w, node_h), col, self._on_select))
        else:
            ph = QGraphicsRectItem(QRectF(-node_w / 2, gw_center.y() - node_h / 2, node_w, node_h))
            ph.setBrush(QBrush(QColor("#1e293b")))
            ph.setPen(QPen(QColor("#64748b"), 1.5, Qt.DashLine))
            self.scene.addItem(ph)
            lbl = QGraphicsSimpleTextItem(f"Gateway ({self._gateway_ip or 'LAN'})", ph)
            lbl.setBrush(QBrush(QColor("#cbd5e1")))
            lbl.setPos(-node_w / 2 + 16, gw_center.y() - 8)

        # Tier 2: Managed Switches, APs, DNS & Secondary/Shadow Routers
        infra_y = 260.0
        infra_centers: list[QPointF] = []
        infra_pos_by_ip: dict[str, QPointF] = {}
        if infra_hosts:
            spacing = 215.0
            start_x = -((len(infra_hosts) - 1) * spacing) / 2.0
            for idx, h in enumerate(infra_hosts):
                cx = start_x + idx * spacing
                pos = QPointF(cx, infra_y)
                infra_centers.append(pos)
                infra_pos_by_ip[h.ip] = pos
                is_shadow = h.category == "router_gw"
                self._add_edge(
                    QPointF(gw_center.x(), gw_center.y() + node_h / 2),
                    QPointF(cx, infra_y - node_h / 2),
                    color="#f59e0b" if is_shadow else "#0ea5e9",
                    dashed=is_shadow,
                    width=2.0,
                )
                col = self._cat_colors.get(h.category, "#0ea5e9")
                self.scene.addItem(_HostNodeItem(h, QRectF(cx - node_w / 2, infra_y - node_h / 2, node_w, node_h), col, self._on_select))
                if is_shadow:
                    sub = QGraphicsEllipseItem(QRectF(cx - 65, infra_y + 48, 130, 32))
                    sub.setBrush(QBrush(QColor("#1f1608")))
                    sub.setPen(QPen(QColor("#f59e0b"), 1.4, Qt.DashLine))
                    self.scene.addItem(sub)
                    st = QGraphicsSimpleTextItem("Hidden NAT Subnet?", sub)
                    st.setFont(QFont("Sans Serif", 7))
                    st.setBrush(QBrush(QColor("#fbbf24")))
                    st.setPos(cx - 50, infra_y + 58)
                    self._add_edge(QPointF(cx, infra_y + node_h / 2), QPointF(cx, infra_y + 48), color="#f59e0b", dashed=True, width=1.4)

        # Tier 3: LAN Clients arranged in clean multi-row grid below infrastructure
        client_y0 = 400.0 if infra_hosts else 260.0
        cols = max(4, min(8, int(math.ceil(math.sqrt(max(1, len(client_hosts)) * 1.5)))))
        col_gap = 200.0
        row_gap = 84.0
        anchor_hub = QPointF(0, infra_y + node_h / 2 + 26) if infra_hosts else QPointF(0, gw_center.y() + node_h / 2)
        if infra_hosts:
            # Draw clean backbone bus line connecting infra tier to clients
            bus_y = client_y0 - 44.0
            self._add_edge(QPointF(0, gw_center.y() + node_h / 2), QPointF(0, bus_y), color="#334155", width=1.6)
            anchor_hub = QPointF(0, bus_y)

        for idx, h in enumerate(client_hosts):
            row = idx // cols
            col_i = idx % cols
            row_count = min(cols, len(client_hosts) - row * cols)
            start_x = -((row_count - 1) * col_gap) / 2.0
            cx = start_x + col_i * col_gap
            cy = client_y0 + row * row_gap
            if h.upstream_switch_ip and h.upstream_switch_ip in infra_pos_by_ip:
                sw_pos = infra_pos_by_ip[h.upstream_switch_ip]
                p1 = QPointF(sw_pos.x(), sw_pos.y() + node_h / 2)
                p2 = QPointF(cx, cy - node_h / 2)
                self._add_edge(p1, p2, color="#22c55e", width=1.8)
                if h.upstream_port_name:
                    plbl = QGraphicsSimpleTextItem(h.upstream_port_name[:18])
                    plbl.setFont(QFont("Monospace", 7))
                    plbl.setBrush(QBrush(QColor("#4ade80")))
                    plbl.setPos((p1.x() + p2.x()) / 2 - 22, (p1.y() + p2.y()) / 2 - 6)
                    self.scene.addItem(plbl)
            elif h.upstream_switch_ip and gw_host and h.upstream_switch_ip == gw_host.ip:
                self._add_edge(QPointF(gw_center.x(), gw_center.y() + node_h / 2), QPointF(cx, cy - node_h / 2), color="#22c55e", width=1.8)
            elif row == 0:
                self._add_edge(anchor_hub, QPointF(cx, cy - node_h / 2), color="#1e293b", width=1.2)
            col = self._cat_colors.get(h.category, "#6366f1")
            self.scene.addItem(_HostNodeItem(h, QRectF(cx - node_w / 2, cy - node_h / 2, node_w, node_h), col, self._on_select))
            if h.upnp_forwards:
                self._add_edge(QPointF(cx, cy - node_h / 2), QPointF(0, 24), color="#f97316", dashed=True, width=1.5)
