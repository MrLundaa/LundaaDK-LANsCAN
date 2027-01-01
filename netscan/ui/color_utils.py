"""WCAG 2.1 color math, contrast helpers, and accessible custom Qt delegates."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex, QPoint, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QPainter, QPen, QPolygon
from PySide6.QtWidgets import QStyle, QStyleOptionViewItem, QStyledItemDelegate

from ..models import CATEGORY_LABELS, CATEGORY_SHORT_LABELS
from .icons import draw_category_glyph
from .theme import get_theme_tokens

_DARK_TEXT_HEX = "#020617"  # Deep navy-slate; guarantees >= 4.50:1 against ANY RGB when paired with #ffffff
_LIGHT_TEXT_HEX = "#ffffff"


def _to_qcolor(color: str | QColor, fallback: str = "#6b7280") -> QColor:
    if isinstance(color, QColor):
        return color if color.isValid() else QColor(fallback)
    c = QColor(str(color or "").strip())
    return c if c.isValid() else QColor(fallback)


def relative_luminance(color: str | QColor) -> float:
    """Compute exact WCAG 2.1 sRGB relative luminance in [0.0, 1.0]."""
    c = _to_qcolor(color)

    def _lin(ch: int) -> float:
        s = ch / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(c.red()) + 0.7152 * _lin(c.green()) + 0.0722 * _lin(c.blue())


def wcag_contrast_ratio(fg: str | QColor, bg: str | QColor) -> float:
    """Return WCAG 2.1 contrast ratio in [1.0, 21.0]."""
    l1 = relative_luminance(fg)
    l2 = relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def contrast_text(hex_color: str, dark_fg: str = _DARK_TEXT_HEX, light_fg: str = _LIGHT_TEXT_HEX) -> str:
    """Return the higher-contrast WCAG foreground (#020617 or #ffffff) for any background hex.

    Because #020617 (L≈0.0018) and #ffffff (L=1.0) cross over at ~4.502:1, every valid
    RGB background color achieves WCAG AA (>= 4.5:1) normal-text contrast.
    """
    c = _to_qcolor(hex_color, fallback="#1e293b")
    c_dark = wcag_contrast_ratio(dark_fg, c)
    c_light = wcag_contrast_ratio(light_fg, c)
    return dark_fg if c_dark >= c_light else light_fg


def blend_colors(fg: str | QColor, bg: str | QColor, alpha: float) -> QColor:
    """Alpha-composite `fg` over opaque `bg` (`alpha` in 0.0..1.0) for accurate contrast math."""
    a = max(0.0, min(1.0, alpha))
    cf = _to_qcolor(fg)
    cb = _to_qcolor(bg)
    r = round(cf.red() * a + cb.red() * (1.0 - a))
    g = round(cf.green() * a + cb.green() * (1.0 - a))
    b = round(cf.blue() * a + cb.blue() * (1.0 - a))
    return QColor(r, g, b)


def ensure_text_contrast(fg_hex: str, bg_hex: str, min_ratio: float = 4.5) -> str:
    """Adjust `fg_hex` toward white or deep slate until it reaches `min_ratio` on `bg_hex`."""
    fg = _to_qcolor(fg_hex)
    bg = _to_qcolor(bg_hex)
    if wcag_contrast_ratio(fg, bg) >= min_ratio:
        return fg.name()
    target = QColor(contrast_text(bg.name()))
    lo, hi = 0.0, 1.0
    best = target
    for _ in range(14):
        mid = (lo + hi) / 2.0
        cand = blend_colors(target, fg, mid)
        if wcag_contrast_ratio(cand, bg) >= min_ratio:
            best = cand
            hi = mid
        else:
            lo = mid
    return best.name()


def qcolor_with_alpha(hex_color: str, alpha: int) -> QColor:
    c = _to_qcolor(hex_color)
    c.setAlpha(max(0, min(255, alpha)))
    return c


def pill_stylesheet(bg_hex: str, subtle: bool = False, dark_mode: bool | None = None) -> str:
    """Return a WCAG-AA pill/banner QSS snippet for solid or subtle-tinted badges."""
    c = _to_qcolor(bg_hex)
    tokens = get_theme_tokens("dark" if dark_mode is True else ("light" if dark_mode is False else None))
    if subtle:
        alpha = 0.22 if tokens.mode == "dark" else 0.14
        blended_bg = blend_colors(c, tokens.surface, alpha)
        fg = ensure_text_contrast(c.name(), blended_bg.name(), min_ratio=4.5)
        border = ensure_text_contrast(c.name(), tokens.surface, min_ratio=3.0)
        return (
            f"background-color: {blended_bg.name()}; color: {fg};"
            f"border: 1px solid {border};"
            f"border-radius: 8px; padding: 3px 9px; font-weight: 600;"
        )
    fg = contrast_text(c.name())
    return (
        f"background-color: {c.name()}; color: {fg};"
        f"border: 1px solid {c.name()};"
        f"border-radius: 8px; padding: 3px 9px; font-weight: 700;"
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


def _draw_focus_frame(painter: QPainter, option: QStyleOptionViewItem) -> None:
    if option.state & QStyle.StateFlag.State_HasFocus:
        t = get_theme_tokens()
        painter.setPen(QPen(QColor(t.focus_ring), 2))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(option.rect.adjusted(1, 1, -2, -2), 4, 4)


def _scaled_badge_font(base_font: QFont, bold: bool = True) -> QFont:
    font = QFont(base_font)
    pt = font.pointSize()
    if pt > 0:
        font.setPointSize(max(9, pt - 1))
    font.setBold(bold)
    return font


class AccentIPDelegate(QStyledItemDelegate):
    """Paints a colored left accent bar + non-color status marker + crisp monospace IP text."""

    def __init__(self, get_colors_fn, get_tint_mode_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn
        self._get_tint_mode = get_tint_mode_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)

        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        diff_status = index.data(Qt.ItemDataRole.UserRole + 2) or "online"
        colors = self._get_colors()
        tint_mode = self._get_tint_mode()
        tokens = get_theme_tokens()

        if diff_status in ("new", "changed", "offline"):
            bar_hex = colors["status"].get(diff_status, "#6b7280")
        else:
            bar_hex = colors["categories"].get(cat, "#6b7280")

        style = opt.widget.style() if opt.widget else None
        if style:
            opt.text = ""
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if tint_mode != "badges_only":
            bar_rect = QRect(option.rect.left() + 1, option.rect.top() + 3, 4, max(8, option.rect.height() - 6))
            painter.setBrush(QBrush(QColor(bar_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(bar_rect, 2, 2)

        ip_left_pad = 11
        if diff_status in ("new", "changed", "offline"):
            sc = QColor(bar_hex)
            tri = QPolygon([
                QPoint(option.rect.left(), option.rect.top()),
                QPoint(option.rect.left() + 11, option.rect.top()),
                QPoint(option.rect.left(), option.rect.top() + 11),
            ])
            painter.setBrush(QBrush(sc))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawPolygon(tri)

            frame_c = QColor(sc.red(), sc.green(), sc.blue(), 145)
            painter.setPen(QPen(frame_c, 1))
            painter.drawLine(option.rect.left(), option.rect.top(), option.rect.right(), option.rect.top())
            painter.drawLine(option.rect.left(), option.rect.bottom(), option.rect.right(), option.rect.bottom())

            cy = option.rect.center().y()
            dx = option.rect.left() + 13
            halo = QColor(sc.red(), sc.green(), sc.blue(), 65)
            painter.setBrush(QBrush(halo))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QPoint(dx, cy), 5, 5)
            painter.setBrush(QBrush(sc))
            painter.drawEllipse(QPoint(dx, cy), 3, 3)
            ip_left_pad = 22

        ip_text = index.data(Qt.ItemDataRole.DisplayRole) or ""
        text_rect = option.rect.adjusted(ip_left_pad, 0, -4, 0)
        font = QFont("Monospace")
        if option.font.pointSize() > 0:
            font.setPointSize(option.font.pointSize())
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        font.setBold(True)
        painter.setFont(font)

        if option.state & QStyle.StateFlag.State_Selected:
            painter.setPen(QColor(tokens.selection_fg))
        else:
            fg = QColor(tokens.text_muted if diff_status == "offline" else tokens.text_primary)
            painter.setPen(fg)
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, ip_text)
        _draw_focus_frame(painter, option)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        font = QFont("Monospace")
        if option.font.pointSize() > 0:
            font.setPointSize(option.font.pointSize())
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        font.setBold(True)
        fm = QFontMetrics(font)
        return QSize(fm.horizontalAdvance("888.888.888.888") + 32, max(28, fm.height() + 10))


class CategoryPillDelegate(QStyledItemDelegate):
    """Draws a WCAG-AA color-coded category pill with icon + label (supports custom categories)."""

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

        tokens = get_theme_tokens()
        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        label = self._label_for(cat)
        bg_hex = self._get_colors()["categories"].get(cat, "#6b7280")
        bg = _to_qcolor(bg_hex)

        font = _scaled_badge_font(option.font, bold=True)
        painter.setFont(font)
        fm = QFontMetrics(font)

        tw = fm.horizontalAdvance(label)
        pill_w = min(option.rect.width() - 8, tw + 32)
        pill_h = min(option.rect.height() - 6, fm.height() + 8)
        x = option.rect.left() + 5
        y = option.rect.top() + (option.rect.height() - pill_h) // 2
        pill_rect = QRect(x, y, max(24, pill_w), max(18, pill_h))

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        surface_bg = tokens.selection_bg if selected else tokens.surface
        fill = blend_colors(bg, surface_bg, 0.22 if tokens.mode == "dark" else 0.16)
        border = QColor(ensure_text_contrast(bg.name(), surface_bg, min_ratio=3.0))
        painter.setBrush(QBrush(fill))
        painter.setPen(QPen(border, 1.2))
        painter.drawRoundedRect(pill_rect, pill_rect.height() / 2.0, pill_rect.height() / 2.0)

        glyph_col = QColor(ensure_text_contrast(bg.name(), fill.name(), min_ratio=3.5))
        glyph_size = min(14.0, pill_rect.height() - 5.0)
        glyph_rect = QRectF(
            pill_rect.left() + 6.0,
            pill_rect.center().y() - glyph_size / 2.0 + 0.5,
            glyph_size,
            glyph_size,
        )
        draw_category_glyph(painter, cat, glyph_rect, glyph_col)

        text_hex = contrast_text(fill.name())
        painter.setPen(QColor(text_hex))
        text_rect = pill_rect.adjusted(22, 0, -6, 0)
        elided = fm.elidedText(label, Qt.TextElideMode.ElideRight, max(10, text_rect.width()))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided)
        _draw_focus_frame(painter, option)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        cat = index.data(Qt.ItemDataRole.UserRole + 1) or "unknown"
        label = self._label_for(cat)
        font = _scaled_badge_font(option.font, bold=True)
        fm = QFontMetrics(font)
        return QSize(fm.horizontalAdvance(label) + 40, max(28, fm.height() + 12))


class DiscoveryBadgesDelegate(QStyledItemDelegate):
    """Draws WCAG-AA color-coded mini pills for each discovery protocol that identified a host."""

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

        tokens = get_theme_tokens()
        tags: list[str] = index.data(Qt.ItemDataRole.UserRole + 3) or []
        disc_colors = self._get_colors()["discoveries"]

        font = _scaled_badge_font(option.font, bold=True)
        painter.setFont(font)
        fm = QFontMetrics(font)

        x = option.rect.left() + 5
        max_x = option.rect.right() - 6
        pill_h = min(option.rect.height() - 6, fm.height() + 6)
        y = option.rect.top() + (option.rect.height() - pill_h) // 2

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        for idx_t, tag in enumerate(tags):
            short = SHORT_TAG_NAMES.get(tag, tag.upper())
            tw = fm.horizontalAdvance(short)
            w = tw + 12
            if x + w > max_x:
                rem = len(tags) - idx_t
                more = f"+{rem}"
                mw = fm.horizontalAdvance(more) + 10
                if x + mw <= max_x:
                    r = QRect(x, y, mw, pill_h)
                    painter.setBrush(QBrush(QColor(tokens.neutral_bg)))
                    painter.setPen(QPen(QColor(tokens.neutral_border), 1))
                    painter.drawRoundedRect(r, 4, 4)
                    painter.setPen(QColor(tokens.neutral_fg))
                    painter.drawText(r, Qt.AlignmentFlag.AlignCenter, more)
                break

            bg_hex = disc_colors.get(tag, "#6b7280")
            bg = _to_qcolor(bg_hex)
            r = QRect(x, y, w, pill_h)
            painter.setBrush(QBrush(bg))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 4, 4)

            painter.setPen(QColor(contrast_text(bg.name())))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, short)
            x += w + 4

        _draw_focus_frame(painter, option)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        tags: list[str] = index.data(Qt.ItemDataRole.UserRole + 3) or []
        font = _scaled_badge_font(option.font, bold=True)
        fm = QFontMetrics(font)
        if not tags:
            return QSize(70, max(28, fm.height() + 10))
        total_w = 10
        for tag in tags:
            short = SHORT_TAG_NAMES.get(tag, tag.upper())
            total_w += fm.horizontalAdvance(short) + 16
        return QSize(max(80, total_w + 6), max(28, fm.height() + 10))


class StatusBadgeDelegate(QStyledItemDelegate):
    """Draws WCAG-AA status badges with non-color symbol prefixes (+ NEW, Δ CHANGED, ○ OFFLINE, ● Online)."""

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

        tokens = get_theme_tokens()
        status = index.data(Qt.ItemDataRole.UserRole + 2) or "online"
        label_map = {
            "new": "+ NEW",
            "changed": "Δ CHG",
            "offline": "○ OFFLINE",
            "online": "● Online",
        }
        text = label_map.get(status, status.upper())

        font = _scaled_badge_font(option.font, bold=(status != "online"))
        painter.setFont(font)
        fm = QFontMetrics(font)

        if status == "online":
            fg = tokens.selection_fg if (option.state & QStyle.StateFlag.State_Selected) else tokens.text_secondary
            painter.setPen(QColor(fg))
            painter.drawText(option.rect.adjusted(6, 0, -4, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        else:
            bg_hex = self._get_colors()["status"].get(status, "#6b7280")
            tw = fm.horizontalAdvance(text)
            w = min(option.rect.width() - 8, tw + 14)
            h = min(option.rect.height() - 6, fm.height() + 6)
            x = option.rect.left() + 5
            y = option.rect.top() + (option.rect.height() - h) // 2
            r = QRect(x, y, max(24, w), max(18, h))
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setBrush(QBrush(_to_qcolor(bg_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 5, 5)
            painter.setPen(QColor(contrast_text(bg_hex)))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, text)

        _draw_focus_frame(painter, option)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        font = _scaled_badge_font(option.font, bold=True)
        fm = QFontMetrics(font)
        return QSize(fm.horizontalAdvance("○ OFFLINE") + 22, max(28, fm.height() + 10))


class RiskBadgeDelegate(QStyledItemDelegate):
    """Draws WCAG-AA security risk badges with non-color severity symbols (✓ CLEAN .. ✖ CRITICAL)."""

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

        tokens = get_theme_tokens()
        risk = index.data(Qt.ItemDataRole.UserRole + 5) or "clean"
        symbol_map = {
            "clean": "✓ CLEAN",
            "low": "• LOW",
            "medium": "▲ MED",
            "high": "▲ HIGH",
            "critical": "✖ CRIT",
        }
        text = symbol_map.get(risk, risk.upper())

        font = _scaled_badge_font(option.font, bold=True)
        painter.setFont(font)
        fm = QFontMetrics(font)

        tw = fm.horizontalAdvance(text)
        w = min(option.rect.width() - 8, tw + 14)
        h = min(option.rect.height() - 6, fm.height() + 6)
        x = option.rect.left() + 5
        y = option.rect.top() + (option.rect.height() - h) // 2
        r = QRect(x, y, max(24, w), max(18, h))
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        if risk == "clean":
            painter.setBrush(QBrush(QColor(tokens.ok_bg)))
            painter.setPen(QPen(QColor(tokens.ok_border), 1))
            painter.drawRoundedRect(r, 5, 5)
            painter.setPen(QColor(tokens.ok_fg))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, text)
        else:
            bg_hex = self._get_colors().get("risk", {}).get(risk, "#f59e0b")
            painter.setBrush(QBrush(_to_qcolor(bg_hex)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(r, 5, 5)
            painter.setPen(QColor(contrast_text(bg_hex)))
            painter.drawText(r, Qt.AlignmentFlag.AlignCenter, text)

        _draw_focus_frame(painter, option)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        font = _scaled_badge_font(option.font, bold=True)
        fm = QFontMetrics(font)
        return QSize(fm.horizontalAdvance("✓ CLEAN") + 22, max(28, fm.height() + 10))
