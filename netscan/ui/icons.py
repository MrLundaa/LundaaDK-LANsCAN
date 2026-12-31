"""Unified Clean-Room Vector Icon Library for LANsCAN Desktop (PySide6 QPainter).

Designed as the 1-to-1 visual sibling of LANsCAN Android's Material 3 icon set:
- Action / Toolbar icons: radar, stop, watch, topology, tools, manual, palette,
  history, export, heart, update, shield, lan, security, theme_dark, theme_light, profiles
- 19 Device Category glyphs drawn directly in CategoryPillDelegate & filter chips
- Zero external SVG/PNG dependencies; razor-sharp at any DPI.
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap

_ICON_CACHE: dict[tuple[str, str, int], QIcon] = {}
_LOGO_CACHE: dict[tuple[int, bool], QPixmap] = {}


def _pen(color: QColor, width: float = 1.6) -> QPen:
    p = QPen(color, width)
    p.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    return p


def draw_action_glyph(painter: QPainter, name: str, rect: QRectF, color: QColor) -> None:
    """Paint a crisp geometric toolbar/tab icon inside `rect` matching LANsCAN Android."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    cx, cy = rect.center().x(), rect.center().y()
    s = min(rect.width(), rect.height())
    r = s * 0.42
    w = max(1.3, s * 0.095)
    painter.setPen(_pen(color, w))
    painter.setBrush(Qt.BrushStyle.NoBrush)

    if name == "radar":
        painter.drawEllipse(QPointF(cx, cy), r, r)
        painter.drawEllipse(QPointF(cx, cy), r * 0.56, r * 0.56)
        painter.drawLine(QPointF(cx, cy), QPointF(cx + r * 0.72, cy - r * 0.65))
        painter.setBrush(QBrush(color))
        painter.drawEllipse(QPointF(cx, cy), r * 0.16, r * 0.16)
    elif name == "stop":
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(QRectF(cx - r * 0.62, cy - r * 0.62, r * 1.24, r * 1.24), 2.5, 2.5)
    elif name == "topology":
        # Central hub + 3 satellite nodes (matches Android Icons.Default.Hub)
        p0 = QPointF(cx, cy - r * 0.1)
        pts = [
            QPointF(cx - r * 0.72, cy - r * 0.58),
            QPointF(cx + r * 0.72, cy - r * 0.58),
            QPointF(cx, cy + r * 0.72),
        ]
        for pt in pts:
            painter.drawLine(p0, pt)
        painter.setBrush(QBrush(color))
        painter.drawEllipse(p0, r * 0.24, r * 0.24)
        for pt in pts:
            painter.drawEllipse(pt, r * 0.19, r * 0.19)
    elif name == "tools":
        # Clean diagonal wrench
        painter.drawLine(QPointF(cx - r * 0.65, cy + r * 0.65), QPointF(cx + r * 0.35, cy - r * 0.35))
        painter.drawArc(QRectF(cx + r * 0.05, cy - r * 0.85, r * 0.85, r * 0.85), 45 * 16, 250 * 16)
    elif name == "watch":
        # Eye / radar watch bell
        path = QPainterPath()
        path.moveTo(cx - r * 0.85, cy)
        path.quadTo(cx, cy - r * 0.78, cx + r * 0.85, cy)
        path.quadTo(cx, cy + r * 0.78, cx - r * 0.85, cy)
        painter.drawPath(path)
        painter.setBrush(QBrush(color))
        painter.drawEllipse(QPointF(cx, cy), r * 0.24, r * 0.24)
    elif name == "manual":
        # Open book
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy - r * 0.65, r * 0.82, r * 1.3), 1.5, 1.5)
        painter.drawRoundedRect(QRectF(cx, cy - r * 0.65, r * 0.82, r * 1.3), 1.5, 1.5)
    elif name == "palette":
        painter.drawEllipse(QPointF(cx, cy), r * 0.86, r * 0.82)
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        for dx, dy in ((-0.35, -0.25), (0.05, -0.40), (0.40, -0.15), (-0.30, 0.25)):
            painter.drawEllipse(QPointF(cx + r * dx, cy + r * dy), r * 0.14, r * 0.14)
    elif name == "history":
        painter.drawEllipse(QPointF(cx, cy), r * 0.85, r * 0.85)
        painter.drawLine(QPointF(cx, cy), QPointF(cx, cy - r * 0.5))
        painter.drawLine(QPointF(cx, cy), QPointF(cx + r * 0.42, cy + r * 0.2))
    elif name == "export":
        # Share / upload arrow
        painter.drawLine(QPointF(cx, cy + r * 0.35), QPointF(cx, cy - r * 0.65))
        painter.drawLine(QPointF(cx - r * 0.42, cy - r * 0.28), QPointF(cx, cy - r * 0.68))
        painter.drawLine(QPointF(cx + r * 0.42, cy - r * 0.28), QPointF(cx, cy - r * 0.68))
        painter.drawLine(QPointF(cx - r * 0.72, cy + r * 0.3), QPointF(cx - r * 0.72, cy + r * 0.72))
        painter.drawLine(QPointF(cx - r * 0.72, cy + r * 0.72), QPointF(cx + r * 0.72, cy + r * 0.72))
        painter.drawLine(QPointF(cx + r * 0.72, cy + r * 0.72), QPointF(cx + r * 0.72, cy + r * 0.3))
    elif name == "heart":
        path = QPainterPath()
        path.moveTo(cx, cy + r * 0.74)
        path.cubicTo(cx - r * 1.05, cy + r * 0.12, cx - r * 0.85, cy - r * 0.82, cx, cy - r * 0.25)
        path.cubicTo(cx + r * 0.85, cy - r * 0.82, cx + r * 1.05, cy + r * 0.12, cx, cy + r * 0.74)
        painter.setBrush(QBrush(color))
        painter.drawPath(path)
    elif name == "update":
        painter.drawLine(QPointF(cx, cy - r * 0.72), QPointF(cx, cy + r * 0.32))
        painter.drawLine(QPointF(cx - r * 0.42, cy - r * 0.02), QPointF(cx, cy + r * 0.38))
        painter.drawLine(QPointF(cx + r * 0.42, cy - r * 0.02), QPointF(cx, cy + r * 0.38))
        painter.drawLine(QPointF(cx - r * 0.68, cy + r * 0.72), QPointF(cx + r * 0.68, cy + r * 0.72))
    elif name in ("shield", "security"):
        path = QPainterPath()
        path.moveTo(cx, cy - r * 0.88)
        path.lineTo(cx + r * 0.76, cy - r * 0.52)
        path.lineTo(cx + r * 0.68, cy + r * 0.18)
        path.quadTo(cx + r * 0.45, cy + r * 0.68, cx, cy + r * 0.90)
        path.quadTo(cx - r * 0.45, cy + r * 0.68, cx - r * 0.68, cy + r * 0.18)
        path.lineTo(cx - r * 0.76, cy - r * 0.52)
        path.closeSubpath()
        painter.drawPath(path)
        if name == "security":
            painter.drawLine(QPointF(cx - r * 0.28, cy + r * 0.04), QPointF(cx - r * 0.05, cy + r * 0.28))
            painter.drawLine(QPointF(cx - r * 0.05, cy + r * 0.28), QPointF(cx + r * 0.34, cy - r * 0.22))
    elif name == "lan":
        # 3-node LAN tree (matches Android Icons.Default.Lan)
        painter.drawRect(QRectF(cx - r * 0.28, cy - r * 0.82, r * 0.56, r * 0.42))
        painter.drawRect(QRectF(cx - r * 0.82, cy + r * 0.34, r * 0.52, r * 0.42))
        painter.drawRect(QRectF(cx + r * 0.30, cy + r * 0.34, r * 0.52, r * 0.42))
        painter.drawLine(QPointF(cx, cy - r * 0.40), QPointF(cx, cy + r * 0.04))
        painter.drawLine(QPointF(cx - r * 0.56, cy + r * 0.04), QPointF(cx + r * 0.56, cy + r * 0.04))
        painter.drawLine(QPointF(cx - r * 0.56, cy + r * 0.04), QPointF(cx - r * 0.56, cy + r * 0.34))
        painter.drawLine(QPointF(cx + r * 0.56, cy + r * 0.04), QPointF(cx + r * 0.56, cy + r * 0.34))
    elif name == "theme_dark":
        # Crescent moon
        path = QPainterPath()
        path.addEllipse(QPointF(cx, cy), r * 0.78, r * 0.78)
        cut = QPainterPath()
        cut.addEllipse(QPointF(cx + r * 0.38, cy - r * 0.25), r * 0.65, r * 0.65)
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawPath(path.subtracted(cut))
    elif name == "theme_light":
        # Sun
        painter.setBrush(QBrush(color))
        painter.drawEllipse(QPointF(cx, cy), r * 0.38, r * 0.38)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for deg in range(0, 360, 45):
            rad = math.radians(deg)
            painter.drawLine(
                QPointF(cx + math.cos(rad) * r * 0.62, cy + math.sin(rad) * r * 0.62),
                QPointF(cx + math.cos(rad) * r * 0.90, cy + math.sin(rad) * r * 0.90),
            )
    elif name == "profiles":
        # Stacked layers / VLANs
        for dy in (-0.42, 0.0, 0.42):
            painter.drawLine(QPointF(cx - r * 0.75, cy + r * dy), QPointF(cx + r * 0.75, cy + r * dy))
    else:
        painter.drawEllipse(QPointF(cx, cy), r * 0.6, r * 0.6)

    painter.restore()


def draw_category_glyph(painter: QPainter, category: str, rect: QRectF, color: QColor) -> None:
    """Paint a crisp mini device-category icon (1-to-1 sibling of LANsCAN Android's category icons)."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    cx, cy = rect.center().x(), rect.center().y()
    s = min(rect.width(), rect.height())
    r = s * 0.42
    w = max(1.15, s * 0.11)
    painter.setPen(_pen(color, w))
    painter.setBrush(Qt.BrushStyle.NoBrush)

    if category == "router_gw":
        # Router box + dual antennas
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy + r * 0.05, r * 1.7, r * 0.68), 1.6, 1.6)
        painter.drawLine(QPointF(cx - r * 0.35, cy + r * 0.05), QPointF(cx - r * 0.55, cy - r * 0.75))
        painter.drawLine(QPointF(cx + r * 0.35, cy + r * 0.05), QPointF(cx + r * 0.55, cy - r * 0.75))
    elif category == "switch_ap":
        # Managed switch / AP arcs
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy - r * 0.28, r * 1.7, r * 0.62), 1.5, 1.5)
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        for dx in (-0.48, 0.0, 0.48):
            painter.drawEllipse(QPointF(cx + r * dx, cy + r * 0.03), r * 0.12, r * 0.12)
    elif category == "dns_server":
        # Globe
        painter.drawEllipse(QPointF(cx, cy), r * 0.82, r * 0.82)
        painter.drawLine(QPointF(cx - r * 0.82, cy), QPointF(cx + r * 0.82, cy))
        painter.drawEllipse(QPointF(cx, cy), r * 0.38, r * 0.82)
    elif category == "web_server":
        # Browser window
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy - r * 0.68, r * 1.64, r * 1.36), 1.8, 1.8)
        painter.drawLine(QPointF(cx - r * 0.82, cy - r * 0.25), QPointF(cx + r * 0.82, cy - r * 0.25))
    elif category == "server":
        # 2U rack server
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy - r * 0.72, r * 1.64, r * 0.62), 1.4, 1.4)
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy + r * 0.10, r * 1.64, r * 0.62), 1.4, 1.4)
    elif category in ("game_server", "gaming"):
        # Gamepad controller
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy - r * 0.45, r * 1.7, r * 0.92), 3.0, 3.0)
        painter.drawLine(QPointF(cx - r * 0.48, cy), QPointF(cx - r * 0.16, cy))
        painter.drawLine(QPointF(cx - r * 0.32, cy - r * 0.16), QPointF(cx - r * 0.32, cy + r * 0.16))
        painter.setBrush(QBrush(color))
        painter.drawEllipse(QPointF(cx + r * 0.36, cy - r * 0.08), r * 0.12, r * 0.12)
    elif category == "storage":
        # NAS / Disk cylinder
        painter.drawEllipse(QPointF(cx, cy - r * 0.50), r * 0.72, r * 0.28)
        painter.drawLine(QPointF(cx - r * 0.72, cy - r * 0.50), QPointF(cx - r * 0.72, cy + r * 0.48))
        painter.drawLine(QPointF(cx + r * 0.72, cy - r * 0.50), QPointF(cx + r * 0.72, cy + r * 0.48))
        painter.drawArc(QRectF(cx - r * 0.72, cy + r * 0.20, r * 1.44, r * 0.56), 180 * 16, 180 * 16)
    elif category == "workstation":
        # Desktop monitor
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy - r * 0.70, r * 1.64, r * 1.05), 1.6, 1.6)
        painter.drawLine(QPointF(cx, cy + r * 0.35), QPointF(cx, cy + r * 0.72))
        painter.drawLine(QPointF(cx - r * 0.42, cy + r * 0.72), QPointF(cx + r * 0.42, cy + r * 0.72))
    elif category == "mobile":
        # Smartphone
        painter.drawRoundedRect(QRectF(cx - r * 0.48, cy - r * 0.82, r * 0.96, r * 1.64), 2.0, 2.0)
        painter.drawLine(QPointF(cx - r * 0.15, cy + r * 0.55), QPointF(cx + r * 0.15, cy + r * 0.55))
    elif category == "tv_streaming":
        # Widescreen TV + play triangle
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy - r * 0.62, r * 1.70, r * 1.15), 1.6, 1.6)
        painter.drawLine(QPointF(cx - r * 0.32, cy + r * 0.72), QPointF(cx + r * 0.32, cy + r * 0.72))
    elif category == "audio_av":
        # Speaker box
        painter.drawRoundedRect(QRectF(cx - r * 0.55, cy - r * 0.82, r * 1.10, r * 1.64), 1.6, 1.6)
        painter.drawEllipse(QPointF(cx, cy + r * 0.22), r * 0.30, r * 0.30)
        painter.setBrush(QBrush(color))
        painter.drawEllipse(QPointF(cx, cy - r * 0.42), r * 0.12, r * 0.12)
    elif category == "camera_sec":
        # Camera lens
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy - r * 0.50, r * 1.70, r * 1.05), 1.8, 1.8)
        painter.drawEllipse(QPointF(cx, cy + r * 0.02), r * 0.32, r * 0.32)
    elif category == "smarthome":
        # House outline
        path = QPainterPath()
        path.moveTo(cx - r * 0.82, cy - r * 0.05)
        path.lineTo(cx, cy - r * 0.80)
        path.lineTo(cx + r * 0.82, cy - r * 0.05)
        path.lineTo(cx + r * 0.62, cy - r * 0.05)
        path.lineTo(cx + r * 0.62, cy + r * 0.72)
        path.lineTo(cx - r * 0.62, cy + r * 0.72)
        path.lineTo(cx - r * 0.62, cy - r * 0.05)
        path.closeSubpath()
        painter.drawPath(path)
    elif category == "printer":
        painter.drawRoundedRect(QRectF(cx - r * 0.82, cy - r * 0.22, r * 1.64, r * 0.78), 1.5, 1.5)
        painter.drawRect(QRectF(cx - r * 0.48, cy - r * 0.75, r * 0.96, r * 0.52))
    elif category == "printer_3d":
        # 3D wireframe cube
        painter.drawRect(QRectF(cx - r * 0.72, cy - r * 0.38, r * 1.05, r * 1.05))
        painter.drawLine(QPointF(cx - r * 0.72, cy - r * 0.38), QPointF(cx - r * 0.28, cy - r * 0.78))
        painter.drawLine(QPointF(cx + r * 0.33, cy - r * 0.38), QPointF(cx + r * 0.77, cy - r * 0.78))
        painter.drawLine(QPointF(cx + r * 0.33, cy + r * 0.67), QPointF(cx + r * 0.77, cy + r * 0.27))
        painter.drawLine(QPointF(cx - r * 0.28, cy - r * 0.78), QPointF(cx + r * 0.77, cy - r * 0.78))
        painter.drawLine(QPointF(cx + r * 0.77, cy - r * 0.78), QPointF(cx + r * 0.77, cy + r * 0.27))
    elif category == "voip_comm":
        # Headset / handset arc
        painter.drawArc(QRectF(cx - r * 0.72, cy - r * 0.72, r * 1.44, r * 1.44), 0, 180 * 16)
        painter.drawRoundedRect(QRectF(cx - r * 0.85, cy, r * 0.36, r * 0.65), 1.2, 1.2)
        painter.drawRoundedRect(QRectF(cx + r * 0.49, cy, r * 0.36, r * 0.65), 1.2, 1.2)
    elif category == "power_iot":
        # Lightning bolt
        path = QPainterPath()
        path.moveTo(cx + r * 0.15, cy - r * 0.85)
        path.lineTo(cx - r * 0.48, cy + r * 0.08)
        path.lineTo(cx + r * 0.05, cy + r * 0.08)
        path.lineTo(cx - r * 0.18, cy + r * 0.85)
        path.lineTo(cx + r * 0.50, cy - r * 0.10)
        path.lineTo(cx - r * 0.05, cy - r * 0.10)
        path.closeSubpath()
        painter.setBrush(QBrush(color))
        painter.drawPath(path)
    else:
        # Solid colored circle fallback (custom / unknown)
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QPointF(cx, cy), r * 0.55, r * 0.55)

    painter.restore()


def get_action_icon(name: str, color_hex: str = "#38bdf8", size: int = 18) -> QIcon:
    """Return a cached crisp vector QIcon matching LANsCAN Android's toolbar/tab iconography."""
    key = (name, color_hex.lower(), size)
    cached = _ICON_CACHE.get(key)
    if cached is not None:
        return cached
    dpr = 2
    pix = QPixmap(size * dpr, size * dpr)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    draw_action_glyph(p, name, QRectF(1.0, 1.0, size - 2.0, size - 2.0), QColor(color_hex))
    p.end()
    ico = QIcon(pix)
    _ICON_CACHE[key] = ico
    return ico


def get_category_icon(category: str, color_hex: str = "#38bdf8", size: int = 16) -> QIcon:
    """Return a cached crisp vector QIcon for any LANsCAN device category."""
    key = (f"cat:{category}", color_hex.lower(), size)
    cached = _ICON_CACHE.get(key)
    if cached is not None:
        return cached
    dpr = 2
    pix = QPixmap(size * dpr, size * dpr)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    draw_category_glyph(p, category, QRectF(1.0, 1.0, size - 2.0, size - 2.0), QColor(color_hex))
    p.end()
    ico = QIcon(pix)
    _ICON_CACHE[key] = ico
    return ico


def get_brand_logo_pixmap(size: int = 44, light: bool = False) -> QPixmap:
    """Render the official LANsCAN multi-color radar logo emblem cleanly at 2x HiDPI (pure QPainter)."""
    key = (size, light)
    cached = _LOGO_CACHE.get(key)
    if cached is not None:
        return cached
    dpr = 2
    pix = QPixmap(size * dpr, size * dpr)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)

    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    scale = size / 128.0
    p.scale(scale, scale)

    # Rounded dark-navy badge with subtle diagonal gradient & crisp accent border
    bg = QLinearGradient(6.0, 6.0, 122.0, 122.0)
    bg.setColorAt(0.0, QColor("#0f172a"))
    bg.setColorAt(1.0, QColor("#1e293b"))
    border_col = QColor("#2563eb") if light else QColor("#38bdf8")
    p.setBrush(QBrush(bg))
    p.setPen(QPen(border_col, 3.2))
    p.drawRoundedRect(QRectF(6.0, 6.0, 116.0, 116.0), 26.0, 26.0)

    # Concentric radar rings
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(QColor("#334155"), 2.5))
    for rad in (44.0, 29.0, 14.0):
        p.drawEllipse(QPointF(64.0, 64.0), rad, rad)

    # Crosshairs
    p.setPen(QPen(QColor("#334155"), 1.8))
    p.drawLine(QPointF(20.0, 64.0), QPointF(108.0, 64.0))
    p.drawLine(QPointF(64.0, 20.0), QPointF(64.0, 108.0))

    # Glowing radar sweep wedge (12 o'clock clockwise ~62 deg)
    sweep_grad = QLinearGradient(64.0, 20.0, 103.0, 64.0)
    c_start = QColor("#38bdf8")
    c_start.setAlphaF(0.62)
    c_end = QColor("#10b981")
    c_end.setAlphaF(0.10)
    sweep_grad.setColorAt(0.0, c_start)
    sweep_grad.setColorAt(1.0, c_end)
    wedge = QPainterPath()
    wedge.moveTo(64.0, 64.0)
    wedge.arcTo(QRectF(20.0, 20.0, 88.0, 88.0), 90.0, -62.0)
    wedge.closeSubpath()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(sweep_grad))
    p.drawPath(wedge)

    # Sweep needle
    needle_pen = QPen(QColor("#38bdf8"), 3.2)
    needle_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(needle_pen)
    p.drawLine(QPointF(64.0, 64.0), QPointF(103.0, 44.0))

    # Center hub node
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(QColor("#38bdf8")))
    p.drawEllipse(QPointF(64.0, 64.0), 6.2, 6.2)

    # Four signature color-coded discovered host dots
    dot_outline = QPen(QColor("#0f172a"), 2.2)
    p.setPen(dot_outline)
    for dx, dy, dr, dcol in (
        (84.0, 40.0, 6.2, "#10b981"),
        (44.0, 45.0, 5.8, "#8b5cf6"),
        (87.0, 79.0, 5.8, "#f59e0b"),
        (41.0, 84.0, 5.2, "#ec4899"),
    ):
        p.setBrush(QBrush(QColor(dcol)))
        p.drawEllipse(QPointF(dx, dy), dr, dr)

    p.end()
    _LOGO_CACHE[key] = pix
    return pix
