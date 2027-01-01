"""Unified LANsCAN Family Design System & Theme Engine (Desktop Qt6 <-> Android Material 3 Parity).

Shared semantic tokens preserve LANsCAN's recognizable navy/slate & royal-blue identity
across Dark and Light themes while meeting WCAG 2.1 AA contrast (>= 4.5:1 normal text,
>= 3:1 large text and meaningful UI boundaries), scaling with OS DPI/fonts, and
providing visible keyboard focus indicators across Linux, Windows, and macOS.
"""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class ThemeTokens:
    """Semantic color and surface tokens shared across QSS and custom QPainter widgets."""

    mode: str  # "dark" | "light"
    # Surfaces
    canvas: str
    surface: str
    surface_elevated: str
    surface_subtle: str
    surface_hover: str
    surface_pressed: str
    # Borders & dividers
    border: str
    border_strong: str
    divider: str
    # Typography
    text_primary: str
    text_secondary: str
    text_muted: str
    text_disabled: str
    # Brand & actions
    primary: str
    primary_hover: str
    primary_pressed: str
    on_primary: str
    accent: str
    accent_bg: str
    accent_border: str
    support_fg: str
    support_bg: str
    support_border: str
    # Focus & selection
    focus_ring: str
    selection_bg: str
    selection_fg: str
    # Semantic statuses (text + tinted surface + border, all WCAG AA on their surface)
    ok_fg: str
    ok_bg: str
    ok_border: str
    info_fg: str
    info_bg: str
    info_border: str
    warn_fg: str
    warn_bg: str
    warn_border: str
    danger_fg: str
    danger_bg: str
    danger_border: str
    neutral_fg: str
    neutral_bg: str
    neutral_border: str
    # Diagram / chart helpers
    grid_line: str
    chart_line: str
    wire_lan: str
    wire_wifi: str
    wire_wan: str
    wire_vm: str


DARK_TOKENS = ThemeTokens(
    mode="dark",
    canvas="#0b1120",
    surface="#0f172a",
    surface_elevated="#111c32",
    surface_subtle="#162238",
    surface_hover="#1a2944",
    surface_pressed="#1e3a5f",
    border="#243249",
    border_strong="#3b4f6e",
    divider="#1e293b",
    text_primary="#f1f5f9",
    text_secondary="#cbd5e1",
    text_muted="#94a3b8",
    text_disabled="#64748b",
    primary="#2563eb",
    primary_hover="#1d4ed8",
    primary_pressed="#1e40af",
    on_primary="#ffffff",
    accent="#38bdf8",
    accent_bg="#111c32",
    accent_border="#243249",
    support_fg="#f472b6",
    support_bg="#2b1326",
    support_border="#db2777",
    focus_ring="#38bdf8",
    selection_bg="#1d4ed8",
    selection_fg="#ffffff",
    ok_fg="#4ade80",
    ok_bg="#0d2818",
    ok_border="#16a34a",
    info_fg="#38bdf8",
    info_bg="#0c253a",
    info_border="#0284c7",
    warn_fg="#fbbf24",
    warn_bg="#2d1f06",
    warn_border="#d97706",
    danger_fg="#fca5a5",
    danger_bg="#311014",
    danger_border="#dc2626",
    neutral_fg="#cbd5e1",
    neutral_bg="#1e293b",
    neutral_border="#475569",
    grid_line="#1e293b",
    chart_line="#38bdf8",
    wire_lan="#22c55e",
    wire_wifi="#c084fc",
    wire_wan="#f97316",
    wire_vm="#a78bfa",
)

LIGHT_TOKENS = ThemeTokens(
    mode="light",
    canvas="#f8fafc",
    surface="#ffffff",
    surface_elevated="#f1f5f9",
    surface_subtle="#e2e8f0",
    surface_hover="#eff6ff",
    surface_pressed="#dbeafe",
    border="#cbd5e1",
    border_strong="#64748b",
    divider="#e2e8f0",
    text_primary="#0f172a",
    text_secondary="#334155",
    text_muted="#475569",
    text_disabled="#64748b",
    primary="#2563eb",
    primary_hover="#1d4ed8",
    primary_pressed="#1e40af",
    on_primary="#ffffff",
    accent="#0369a1",
    accent_bg="#eff6ff",
    accent_border="#93c5fd",
    support_fg="#be185d",
    support_bg="#fdf2f8",
    support_border="#db2777",
    focus_ring="#1d4ed8",
    selection_bg="#dbeafe",
    selection_fg="#0f172a",
    ok_fg="#166534",
    ok_bg="#dcfce7",
    ok_border="#16a34a",
    info_fg="#075985",
    info_bg="#e0f2fe",
    info_border="#0284c7",
    warn_fg="#92400e",
    warn_bg="#fef3c7",
    warn_border="#d97706",
    danger_fg="#991b1b",
    danger_bg="#fee2e2",
    danger_border="#dc2626",
    neutral_fg="#334155",
    neutral_bg="#e2e8f0",
    neutral_border="#64748b",
    grid_line="#cbd5e1",
    chart_line="#0369a1",
    wire_lan="#15803d",
    wire_wifi="#7e22ce",
    wire_wan="#c2410c",
    wire_vm="#6d28d9",
)

_ACTIVE_THEME_PREF: str = "dark"


def detect_system_theme_mode() -> str:
    """Resolve OS light/dark preference cleanly across Linux, Windows, and macOS."""
    app = QApplication.instance()
    if app is not None:
        try:
            hints = app.styleHints()
            if hints is not None and hasattr(hints, "colorScheme"):
                scheme = hints.colorScheme()
                if scheme == Qt.ColorScheme.Dark:
                    return "dark"
                if scheme == Qt.ColorScheme.Light:
                    return "light"
        except Exception:
            pass
        try:
            win_col = app.palette().color(QPalette.ColorRole.Window)
            return "dark" if win_col.lightness() < 128 else "light"
        except Exception:
            pass
    return "dark"


def resolve_theme_mode(mode: str | None = None) -> str:
    """Resolve 'dark', 'light', or 'system' into concrete 'dark' or 'light'."""
    m = (_ACTIVE_THEME_PREF if mode is None else mode).strip().lower()
    if m == "light":
        return "light"
    if m == "system":
        return detect_system_theme_mode()
    return "dark"


def set_active_theme_mode(mode: str) -> str:
    """Record the active UI theme preference ('dark', 'light', or 'system') and return resolved mode."""
    global _ACTIVE_THEME_PREF
    m = (mode or "dark").strip().lower()
    if m not in ("dark", "light", "system"):
        m = "dark"
    _ACTIVE_THEME_PREF = m
    return resolve_theme_mode(m)


def get_theme_tokens(mode: str | None = None) -> ThemeTokens:
    """Return active semantic ThemeTokens (resolving 'system' automatically)."""
    return LIGHT_TOKENS if resolve_theme_mode(mode) == "light" else DARK_TOKENS


def build_theme_stylesheet(t: ThemeTokens) -> str:
    """Generate scalable, WCAG-AA, keyboard-focus-visible Qt6 stylesheet from ThemeTokens."""
    return f"""
QMainWindow, QDialog, QWidget {{
    background-color: {t.canvas};
    color: {t.text_primary};
}}
QToolTip {{
    background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border_strong};
    border-radius: 6px;
    padding: 4px 8px;
}}
QMenuBar, QStatusBar {{
    background-color: {t.surface};
    color: {t.text_secondary};
    border-top: 1px solid {t.divider};
}}
QTabWidget::pane {{
    border: 1px solid {t.border};
    border-radius: 8px;
    background-color: {t.surface};
    top: -1px;
}}
QTabBar::tab {{
    background-color: {t.surface};
    color: {t.text_secondary};
    border: 1px solid {t.border};
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 6px 14px;
    margin-right: 3px;
    font-weight: 600;
}}
QTabBar::tab:selected {{
    background-color: {t.surface_elevated};
    color: {t.accent};
    border-color: {t.primary};
}}
QTabBar::tab:hover:!selected {{
    background-color: {t.surface_hover};
    color: {t.text_primary};
}}
QTabBar::tab:focus {{
    border: 2px solid {t.focus_ring};
}}
QPushButton, QToolButton {{
    background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border};
    border-radius: 7px;
    padding: 5px 11px;
    font-weight: 600;
}}
QPushButton[btnVariant="primary"], QToolButton[btnVariant="primary"] {{
    background-color: {t.primary};
    color: {t.on_primary};
    border: 1px solid {t.primary};
    font-weight: 700;
}}
QPushButton[btnVariant="primary"]:hover, QToolButton[btnVariant="primary"]:hover {{
    background-color: {t.primary_hover};
    border-color: {t.focus_ring};
    color: {t.on_primary};
}}
QPushButton[btnVariant="primary"]:pressed, QToolButton[btnVariant="primary"]:pressed {{
    background-color: {t.primary_pressed};
    color: {t.on_primary};
}}
QPushButton[btnVariant="danger"], QToolButton[btnVariant="danger"] {{
    background-color: {t.danger_bg};
    color: {t.danger_fg};
    border: 1px solid {t.danger_border};
    font-weight: 700;
}}
QPushButton[btnVariant="danger"]:hover, QToolButton[btnVariant="danger"]:hover {{
    background-color: {t.danger_border};
    color: #ffffff;
}}
QPushButton[btnVariant="subtle"], QToolButton[btnVariant="subtle"] {{
    background-color: transparent;
    color: {t.text_secondary};
    border: 1px solid {t.border};
}}
QToolButton::menu-indicator {{
    image: none;
    width: 0px;
}}
QFrame#topHeaderCard {{
    background-color: {t.surface};
    border: 1px solid {t.border};
    border-radius: 10px;
}}
QFrame#topRowDivider {{
    background-color: {t.divider};
    border: none;
    max-height: 1px;
    min-height: 1px;
}}
QFrame#topVDivider {{
    background-color: {t.border};
    border: none;
    max-width: 1px;
    min-width: 1px;
}}
QLabel#brandTitle {{
    background: transparent;
    color: {t.text_primary};
    font-weight: 800;
    letter-spacing: 0.5px;
}}
QLabel#brandSubtitle {{
    background: transparent;
    color: {t.text_muted};
    font-weight: 600;
}}
QLabel#brandVersionPill {{
    background-color: {t.accent_bg};
    color: {t.accent};
    border: 1px solid {t.accent_border};
    border-radius: 6px;
    padding: 2px 8px;
    font-weight: 700;
}}
QLabel#topFieldLabel {{
    background: transparent;
    color: {t.text_secondary};
    font-weight: 700;
}}
QLabel#mutedCaption {{
    background: transparent;
    color: {t.text_muted};
}}
QLabel#infoBanner, QFrame#infoBanner {{
    background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border};
    border-radius: 8px;
    padding: 6px 10px;
}}
QFrame[bannerTone="info"], QLabel[bannerTone="info"] {{
    background-color: {t.info_bg};
    color: {t.text_primary};
    border: 1px solid {t.info_border};
    border-left: 5px solid {t.info_border};
    border-radius: 7px;
    padding: 6px 10px;
}}
QFrame[bannerTone="warn"], QLabel[bannerTone="warn"] {{
    background-color: {t.warn_bg};
    color: {t.text_primary};
    border: 1px solid {t.warn_border};
    border-left: 5px solid {t.warn_border};
    border-radius: 7px;
    padding: 6px 10px;
}}
QFrame[bannerTone="danger"], QLabel[bannerTone="danger"] {{
    background-color: {t.danger_bg};
    color: {t.danger_fg};
    border: 1px solid {t.danger_border};
    border-left: 5px solid {t.danger_border};
    border-radius: 7px;
    padding: 6px 10px;
}}
QFrame[bannerTone="success"], QLabel[bannerTone="success"] {{
    background-color: {t.ok_bg};
    color: {t.text_primary};
    border: 1px solid {t.ok_border};
    border-left: 5px solid {t.ok_border};
    border-radius: 7px;
    padding: 6px 10px;
}}
QFrame[bannerTone] QLabel, QFrame#infoBanner QLabel {{
    background: transparent;
}}
QPushButton#supportBtn {{
    background-color: {t.surface_elevated};
    color: {t.support_fg};
    border: 1px solid {t.support_border};
    border-radius: 7px;
    padding: 5px 11px;
    font-weight: 700;
}}
QPushButton#supportBtn:hover {{
    background-color: {t.support_bg};
    border-color: {t.support_border};
    color: {t.support_fg};
}}
QPushButton:hover, QToolButton:hover {{
    background-color: {t.surface_hover};
    border-color: {t.focus_ring};
    color: {t.text_primary};
}}
QPushButton:pressed, QToolButton:pressed {{
    background-color: {t.surface_pressed};
}}
QPushButton:focus, QToolButton:focus {{
    border: 2px solid {t.focus_ring};
}}
QPushButton:disabled, QToolButton:disabled {{
    background-color: {t.surface};
    color: {t.text_disabled};
    border-color: {t.divider};
}}
QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {{
    background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border};
    border-radius: 7px;
    padding: 4px 8px;
    selection-background-color: {t.primary};
    selection-color: {t.on_primary};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus, QPlainTextEdit:focus {{
    border: 2px solid {t.focus_ring};
}}
QComboBox::drop-down {{
    border: none;
    width: 22px;
}}
QComboBox QAbstractItemView, QMenu {{
    background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border_strong};
    selection-background-color: {t.selection_bg};
    selection-color: {t.selection_fg};
    padding: 4px;
}}
QMenu::item {{
    padding: 5px 14px;
    border-radius: 5px;
}}
QMenu::item:selected {{
    background-color: {t.selection_bg};
    color: {t.selection_fg};
}}
QMenu::separator {{
    height: 1px;
    background: {t.divider};
    margin: 4px 8px;
}}
QTableView, QTableWidget, QTreeView, QTreeWidget, QListWidget {{
    background-color: {t.surface};
    alternate-background-color: {t.surface_elevated};
    color: {t.text_primary};
    border: 1px solid {t.border};
    border-radius: 8px;
    selection-background-color: {t.selection_bg};
    selection-color: {t.selection_fg};
}}
QTableView:focus, QTableWidget:focus, QTreeView:focus, QTreeWidget:focus, QListWidget:focus {{
    border: 2px solid {t.focus_ring};
}}
QHeaderView::section {{
    background-color: {t.surface_elevated};
    color: {t.text_secondary};
    border: none;
    border-bottom: 1px solid {t.border};
    border-right: 1px solid {t.divider};
    padding: 5px 8px;
    font-weight: 700;
}}
QProgressBar {{
    background-color: {t.surface_elevated};
    border: 1px solid {t.border};
    border-radius: 5px;
    text-align: center;
    color: {t.text_primary};
}}
QProgressBar::chunk {{
    background-color: {t.primary};
    border-radius: 4px;
}}
QScrollBar:vertical, QScrollBar:horizontal {{
    background: {t.canvas};
    width: 11px;
    height: 11px;
    margin: 0;
}}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
    background: {t.border_strong};
    border-radius: 5px;
    min-height: 28px;
    min-width: 28px;
}}
QScrollBar::handle:hover {{
    background: {t.accent};
}}
QScrollBar::add-line, QScrollBar::sub-line {{
    width: 0;
    height: 0;
}}
QSplitter::handle {{
    background-color: {t.border};
    width: 3px;
    height: 3px;
}}
QGroupBox {{
    border: 1px solid {t.border};
    border-radius: 8px;
    margin-top: 10px;
    padding-top: 10px;
    font-weight: 700;
    color: {t.accent};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px;
}}
QCheckBox {{
    background: transparent;
    spacing: 6px;
    color: {t.text_primary};
    padding: 2px 4px;
    border-radius: 5px;
}}
QCheckBox:focus {{
    border: 2px solid {t.focus_ring};
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid {t.border_strong};
    background-color: {t.surface_elevated};
}}
QCheckBox::indicator:hover {{
    border-color: {t.focus_ring};
}}
QCheckBox::indicator:checked {{
    background-color: {t.primary};
    border-color: {t.primary};
}}
QCheckBox:disabled {{
    color: {t.text_disabled};
}}
"""


LANSCAN_DARK_QSS = build_theme_stylesheet(DARK_TOKENS)
LANSCAN_LIGHT_QSS = build_theme_stylesheet(LIGHT_TOKENS)


def get_theme_stylesheet(mode: str = "dark") -> str:
    """Return the unified LANsCAN Qt stylesheet for 'dark', 'light', or 'system' (resolved to OS dark/light)."""
    resolved = resolve_theme_mode(mode)
    return LANSCAN_LIGHT_QSS if resolved == "light" else LANSCAN_DARK_QSS
