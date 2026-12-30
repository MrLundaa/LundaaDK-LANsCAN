"""Color math, contrast helpers, and custom Qt delegates for color-coded badges."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex, QPoint, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QPainter, QPen, QPolygon
from PySide6.QtWidgets import QStyle, QStyleOptionViewItem, QStyledItemDelegate

from ..models import CATEGORY_LABELS, CATEGORY_SHORT_LABELS, DISCOVERY_LABELS
from .icons import draw_category_glyph


def contrast_text(hex_color: str) -> str:
    """Return high-contrast text color (#ffffff or #0f172a) for a given hex background."""
    c = QColor(hex_color)
    if not c.isValid():
        return "#ffffff"
    luminance = 0.299 * c.red() + 0.587 * c.green() + 0.114 * c.blue()
    return "#0f172a" if luminance > 155 else "#ffffff"


def qcolor_with_alpha(hex_color: str, alpha: int) -> QColor:
    c = QColor(hex_color)
    if not c.isValid():
        c = QColor("#6b7280")
    c.setAlpha(max(0, min(255, alpha)))
    return c


def pill_stylesheet(bg_hex: str, subtle: bool = False) -> str:
    c = QColor(bg_hex)
    if not c.isValid():
        c = QColor("#6b7280")
    if subtle:
        return (
            f"background-color: rgba({c.red()}, {c.green()}, {c.blue()}, 48);"
            f"border: 1px solid rgba({c.red()}, {c.green()}, {c.blue()}, 150);"
            f"border-radius: 9px; padding: 2px 8px; font-weight: 600;"
        )
    fg = contrast_text(bg_hex)
    return (
        f"background-color: {c.name()}; color: {fg};"
        f"border-radius: 9px; padding: 2px 8px; font-weight: 600;"
    )


SHORT_TAG_NAMES: dict[str, str] = {
    "dns": "DNS",
    "mdns": "mDNS",
    "wsdd": "WSD",
    "cast": "Cast",
    "ubnt": "UBNT",
    "mndp": "MNDP",
    "ssdp": "SSDP",
    "netbios": "SMB",
    "snmp": "SNMP",
    "ipp": "IPP",
    "smb_nfs": "Share",
    "cockpit": "Cockpit",
    "tls": "TLS",
    "http": "HTTP",
    "mail": "Mail",
    "db": "DB",
    "game": "Game",
    "udp": "UDP",
    "ipv6": "IPv6",
    "os_fp": "OS",
    "lldp": "LLDP",
    "arp_only": "ARP",
    "dns_mismatch": "DNS!",
}


class AccentIPDelegate(QStyledItemDelegate):
    """Paints a sleek colored left accent bar on the IP cell + crisp monospace IP text."""

    def __init__(self, get_colors_fn, get_tint_mode_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn
        self._get_tint_mode = get_tint_mode_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        # Let Qt draw base selection/background first
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)

        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        diff_status = index.data(Qt.ItemDataRole.UserRole + 2) or "online"
        colors = self._get_colors()
        tint_mode = self._get_tint_mode()

        if diff_status in ("new", "changed", "offline"):
            bar_hex = colors["status"].get(diff_status, "#6b7280")
        else:
            bar_hex = colors["categories"].get(cat, "#6b7280")

        # Draw default background/selection
        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        # Left accent bar
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if tint_mode != "badges_only":
            bar_rect = QRect(option.rect.left() + 1, option.rect.top() + 3, 4, option.rect.height() - 6)
            painter.setBrush(QBrush(QColor(bar_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(bar_rect, 2, 2)

        # Professional corner-patch triangle + halo dot for NEW / CHANGED / OFFLINE hosts
        ip_left_pad = 11
        if diff_status in ("new", "changed", "offline"):
            sc = QColor(bar_hex)
            # Subtle top-left corner patch triangle
            tri = QPolygon([
                QPoint(option.rect.left(), option.rect.top()),
                QPoint(option.rect.left() + 11, option.rect.top()),
                QPoint(option.rect.left(), option.rect.top() + 11),
            ])
            painter.setBrush(QBrush(sc))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawPolygon(tri)

            # Subtle top & bottom highlight frame stroke
            frame_c = QColor(sc.red(), sc.green(), sc.blue(), 135)
            painter.setPen(QPen(frame_c, 1))
            painter.drawLine(option.rect.left(), option.rect.top(), option.rect.right(), option.rect.top())
            painter.drawLine(option.rect.left(), option.rect.bottom(), option.rect.right(), option.rect.bottom())

            # Glowing status dot beside IP
            cy = option.rect.center().y()
            dx = option.rect.left() + 13
            halo = QColor(sc.red(), sc.green(), sc.blue(), 65)
            painter.setBrush(QBrush(halo))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QPoint(dx, cy), 5, 5)
            painter.setBrush(QBrush(sc))
            painter.drawEllipse(QPoint(dx, cy), 3, 3)
            ip_left_pad = 22

        # Monospace IP text
        ip_text = index.data(Qt.ItemDataRole.DisplayRole) or ""
        text_rect = option.rect.adjusted(ip_left_pad, 0, -4, 0)
        font = QFont("Monospace", option.font.pointSize())
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        font.setBold(True)
        painter.setFont(font)

        if option.state & QStyle.StateFlag.State_Selected:
            painter.setPen(option.palette.highlightedText().color())
        else:
            fg = option.palette.text().color()
            if diff_status == "offline":
                fg.setAlpha(140)
            painter.setPen(fg)
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, ip_text)
        painter.restore()


class CategoryPillDelegate(QStyledItemDelegate):
    """Draws a color-coded category pill badge (supports all built-in & custom categories)."""

    def __init__(self, get_colors_fn, parent=None, get_short_label_fn=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn
        self._get_short_label = get_short_label_fn

    def _label_for(self, cat: str) -> str:
        if self._get_short_label is not None:
            return self._get_short_label(cat)
        return CATEGORY_SHORT_LABELS.get(cat, CATEGORY_LABELS.get(cat, cat))

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        label = self._label_for(cat)
        bg_hex = self._get_colors()["categories"].get(cat, "#6b7280")
        bg = QColor(bg_hex)

        font = QFont(option.font)
        font.setPointSize(max(8, option.font.pointSize() - 1))
        font.setBold(True)
        painter.setFont(font)
        fm = QFontMetrics(font)

        tw = fm.horizontalAdvance(label)
        pill_w = min(option.rect.width() - 8, tw + 32)
        pill_h = min(option.rect.height() - 8, fm.height() + 6)
        x = option.rect.left() + 5
        y = option.rect.top() + (option.rect.height() - pill_h) // 2
        pill_rect = QRect(x, y, pill_w, pill_h)

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        fill = QColor(bg.red(), bg.green(), bg.blue(), 50)
        border = QColor(bg.red(), bg.green(), bg.blue(), 190)
        painter.setBrush(QBrush(fill))
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(pill_rect, pill_h / 2, pill_h / 2)

        # Crisp category vector icon matching LANsCAN Android
        glyph_size = min(13.0, pill_h - 4.0)
        glyph_rect = QRectF(
            pill_rect.left() + 6.0,
            pill_rect.center().y() - glyph_size / 2.0 + 0.5,
            glyph_size,
            glyph_size,
        )
        draw_category_glyph(painter, cat, glyph_rect, bg)

        text_color = option.palette.highlightedText().color() if (option.state & QStyle.StateFlag.State_Selected) else option.palette.text().color()
        painter.setPen(text_color)
        text_rect = pill_rect.adjusted(22, 0, -5, 0)
        elided = fm.elidedText(label, Qt.TextElideMode.ElideRight, max(10, text_rect.width()))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        label = self._label_for(cat)
        font = QFont(option.font)
        font.setPointSize(max(8, option.font.pointSize() - 1))
        font.setBold(True)
        tw = QFontMetrics(font).horizontalAdvance(label)
        return QSize(tw + 38, 32)


class DiscoveryBadgesDelegate(QStyledItemDelegate):
    """Draws color-coded mini pills for each discovery protocol that identified a host."""

    def __init__(self, get_colors_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        tags: list[str] = index.data(Qt.ItemDataRole.UserRole + 3) or []
        disc_colors = self._get_colors()["discoveries"]

        font = QFont(option.font)
        font.setPointSize(max(7, option.font.pointSize() - 2))
        font.setBold(True)
        painter.setFont(font)
        fm = QFontMetrics(font)

        x = option.rect.left() + 5
        max_x = option.rect.right() - 6
        pill_h = min(option.rect.height() - 10, fm.height() + 5)
        y = option.rect.top() + (option.rect.height() - pill_h) // 2

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        for idx_t, tag in enumerate(tags):
            short = SHORT_TAG_NAMES.get(tag, tag.upper())
            tw = fm.horizontalAdvance(short)
            w = tw + 10
            if x + w > max_x:
                rem = len(tags) - idx_t
                more = f"+{rem}"
                mw = fm.horizontalAdvance(more) + 8
                if x + mw <= max_x:
                    r = QRect(x, y, mw, pill_h)
                    painter.setBrush(QBrush(QColor(120, 120, 120, 70)))
                    painter.setPen(Qt.PenStyle.NoPen)
                    painter.drawRoundedRect(r, 4, 4)
                    painter.setPen(option.palette.text().color())
                    painter.drawText(r, Qt.AlignmentFlag.AlignCenter, more)
                break

            bg_hex = disc_colors.get(tag, "#6b7280")
            bg = QColor(bg_hex)
            r = QRect(x, y, w, pill_h)
            painter.setBrush(QBrush(bg))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 4, 4)

            painter.setPen(QColor(contrast_text(bg_hex)))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, short)
            x += w + 4

        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        tags: list[str] = index.data(Qt.ItemDataRole.UserRole + 3) or []
        if not tags:
            return QSize(70, 32)
        font = QFont(option.font)
        font.setPointSize(max(7, option.font.pointSize() - 2))
        font.setBold(True)
        fm = QFontMetrics(font)
        total_w = 10
        for tag in tags:
            short = SHORT_TAG_NAMES.get(tag, tag.upper())
            total_w += fm.horizontalAdvance(short) + 14
        return QSize(max(80, total_w + 6), 32)


class StatusBadgeDelegate(QStyledItemDelegate):
    """Draws color-coded NEW / CHANGED / OFFLINE / OK badges."""

    def __init__(self, get_colors_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        status = index.data(Qt.ItemDataRole.UserRole + 2) or "online"
        label_map = {"new": "NEW", "changed": "CHANGED", "offline": "OFFLINE", "online": "Online"}
        text = label_map.get(status, status.upper())

        font = QFont(option.font)
        font.setPointSize(max(7, option.font.pointSize() - 1))
        font.setBold(status != "online")
        painter.setFont(font)
        fm = QFontMetrics(font)

        if status == "online":
            c = option.palette.text().color()
            c.setAlpha(155)
            painter.setPen(c)
            painter.drawText(option.rect.adjusted(6, 0, -4, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        else:
            bg_hex = self._get_colors()["status"].get(status, "#6b7280")
            tw = fm.horizontalAdvance(text)
            w = min(option.rect.width() - 8, tw + 12)
            h = min(option.rect.height() - 10, fm.height() + 5)
            x = option.rect.left() + 5
            y = option.rect.top() + (option.rect.height() - h) // 2
            r = QRect(x, y, w, h)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setBrush(QBrush(QColor(bg_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 4, 4)
            painter.setPen(QColor(contrast_text(bg_hex)))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, text)

        painter.restore()


class RiskBadgeDelegate(QStyledItemDelegate):
    """Draws a color-coded security risk level badge (CLEAN / LOW / MEDIUM / HIGH / CRITICAL)."""

    def __init__(self, get_colors_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        risk = index.data(Qt.ItemDataRole.UserRole + 5) or "clean"
        text = risk.upper()

        font = QFont(option.font)
        font.setPointSize(max(7, option.font.pointSize() - 1))
        font.setBold(risk != "clean")
        painter.setFont(font)
        fm = QFontMetrics(font)

        if risk == "clean":
            c = option.palette.text().color()
            c.setAlpha(135)
            painter.setPen(c)
            painter.drawText(option.rect.adjusted(6, 0, -4, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, "Clean")
        else:
            bg_hex = self._get_colors().get("risk", {}).get(risk, "#f59e0b")
            tw = fm.horizontalAdvance(text)
            w = min(option.rect.width() - 8, tw + 12)
            h = min(option.rect.height() - 10, fm.height() + 5)
            x = option.rect.left() + 5
            y = option.rect.top() + (option.rect.height() - h) // 2
            r = QRect(x, y, w, h)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setBrush(QBrush(QColor(bg_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 4, 4)
            painter.setPen(QColor(contrast_text(bg_hex)))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, text)

        painter.restore()
