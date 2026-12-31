"""Unified LANsCAN Family Theme Stylesheets (Desktop Qt6 <-> Android Material 3 Parity).

Shares exact color tokens with LANsCAN Android (`Theme.kt`) and Web Dashboard (`web_server.py`):
- Dark (Default): Canvas #0B1120 · Header/Bar #0F172A · Cards #111C32 · Borders #1E293B ·
  Primary Royal Blue #2563EB · Electric Sky Accent #38BDF8 · Text #F1F5F9 / #94A3B8
- Light: Canvas #F8FAFC · Cards #FFFFFF · Surface Variant #F1F5F9 · Borders #CBD5E1 ·
  Primary Royal Blue #2563EB · Sky Accent #0EA5E9 · Text #0F172A / #475569
"""

from __future__ import annotations

LANSCAN_DARK_QSS = """
QMainWindow, QDialog, QWidget {
    background-color: #0b1120;
    color: #f1f5f9;
}
QMenuBar, QStatusBar {
    background-color: #0f172a;
    color: #94a3b8;
    border-top: 1px solid #1e293b;
}
QTabWidget::pane {
    border: 1px solid #1e293b;
    border-radius: 8px;
    background-color: #0f172a;
    top: -1px;
}
QTabBar::tab {
    background-color: #0f172a;
    color: #94a3b8;
    border: 1px solid #1e293b;
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 6px 14px;
    margin-right: 3px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #111c32;
    color: #38bdf8;
    border-color: #2563eb;
}
QTabBar::tab:hover:!selected {
    background-color: #162238;
    color: #e2e8f0;
}
QPushButton, QToolButton {
    background-color: #111c32;
    color: #e2e8f0;
    border: 1px solid #243249;
    border-radius: 7px;
    padding: 0px 10px;
    font-weight: 600;
}
QToolButton::menu-indicator {
    image: none;
    width: 0px;
}
QFrame#topHeaderCard {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
}
QFrame#topRowDivider {
    background-color: #1e293b;
    border: none;
    max-height: 1px;
    min-height: 1px;
}
QFrame#topVDivider {
    background-color: #243249;
    border: none;
    max-width: 1px;
    min-width: 1px;
}
QLabel#brandTitle {
    background: transparent;
    color: #f8fafc;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: 0.6px;
}
QLabel#brandSubtitle {
    background: transparent;
    color: #94a3b8;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.35px;
}
QLabel#brandVersionPill {
    background-color: #111c32;
    color: #38bdf8;
    border: 1px solid #243249;
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#topFieldLabel {
    background: transparent;
    color: #94a3b8;
    font-size: 12px;
    font-weight: 700;
}
QLabel#infoBanner, QFrame#infoBanner {
    background-color: #0f172a;
    color: #e2e8f0;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 6px 10px;
}
QPushButton#supportBtn {
    background-color: #111c32;
    color: #f472b6;
    border: 1px solid rgba(236, 72, 153, 140);
    border-radius: 7px;
    padding: 0px 11px;
    font-weight: 700;
}
QPushButton#supportBtn:hover {
    background-color: rgba(236, 72, 153, 38);
    border-color: #ec4899;
    color: #fbcfe8;
}
QPushButton:hover, QToolButton:hover {
    background-color: #1a2944;
    border-color: #38bdf8;
    color: #ffffff;
}
QPushButton:pressed, QToolButton:pressed {
    background-color: #1e3a5f;
}
QPushButton:disabled, QToolButton:disabled {
    background-color: #0f172a;
    color: #475569;
    border-color: #1e293b;
}
QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {
    background-color: #111c32;
    color: #f1f5f9;
    border: 1px solid #243249;
    border-radius: 7px;
    padding: 4px 8px;
    selection-background-color: #2563eb;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus {
    border-color: #38bdf8;
}
QComboBox::drop-down {
    border: none;
    width: 20px;
}
QComboBox QAbstractItemView, QMenu {
    background-color: #111c32;
    color: #f1f5f9;
    border: 1px solid #334155;
    selection-background-color: #1e3a5f;
    selection-color: #ffffff;
    padding: 4px;
}
QMenu::separator {
    height: 1px;
    background: #1e293b;
    margin: 4px 8px;
}
QTableView, QTableWidget, QTreeView, QListWidget {
    background-color: #0f172a;
    alternate-background-color: #111c32;
    color: #f1f5f9;
    border: 1px solid #1e293b;
    border-radius: 8px;
    selection-background-color: rgba(37, 99, 235, 110);
    selection-color: #ffffff;
    outline: none;
}
QHeaderView::section {
    background-color: #111c32;
    color: #94a3b8;
    border: none;
    border-bottom: 1px solid #1e293b;
    border-right: 1px solid #1e293b;
    padding: 5px 8px;
    font-weight: 700;
}
QProgressBar {
    background-color: #111c32;
    border: 1px solid #1e293b;
    border-radius: 5px;
    text-align: center;
    color: #f8fafc;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
QScrollBar:vertical, QScrollBar:horizontal {
    background: #0b1120;
    width: 10px;
    height: 10px;
    margin: 0;
}
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
    background: #243249;
    border-radius: 5px;
    min-height: 24px;
}
QScrollBar::handle:hover {
    background: #38bdf8;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0;
    height: 0;
}
QSplitter::handle {
    background-color: #1e293b;
    width: 2px;
    height: 2px;
}
QGroupBox {
    border: 1px solid #1e293b;
    border-radius: 8px;
    margin-top: 8px;
    padding-top: 8px;
    font-weight: 700;
    color: #38bdf8;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 4px;
}
QCheckBox {
    background: transparent;
    spacing: 6px;
    color: #cbd5e1;
}
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #3b4f6e;
    background-color: #111c32;
}
QCheckBox::indicator:hover {
    border-color: #38bdf8;
}
QCheckBox::indicator:checked {
    background-color: #2563eb;
    border-color: #3b82f6;
}
"""

LANSCAN_LIGHT_QSS = """
QMainWindow, QDialog, QWidget {
    background-color: #f8fafc;
    color: #0f172a;
}
QMenuBar, QStatusBar {
    background-color: #f1f5f9;
    color: #475569;
    border-top: 1px solid #cbd5e1;
}
QTabWidget::pane {
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    background-color: #ffffff;
    top: -1px;
}
QTabBar::tab {
    background-color: #f1f5f9;
    color: #475569;
    border: 1px solid #cbd5e1;
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 6px 14px;
    margin-right: 3px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #ffffff;
    color: #2563eb;
    border-color: #2563eb;
}
QPushButton, QToolButton {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    padding: 0px 10px;
    font-weight: 600;
}
QToolButton::menu-indicator {
    image: none;
    width: 0px;
}
QFrame#topHeaderCard {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
}
QFrame#topRowDivider {
    background-color: #e2e8f0;
    border: none;
    max-height: 1px;
    min-height: 1px;
}
QFrame#topVDivider {
    background-color: #cbd5e1;
    border: none;
    max-width: 1px;
    min-width: 1px;
}
QLabel#brandTitle {
    background: transparent;
    color: #0f172a;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: 0.6px;
}
QLabel#brandSubtitle {
    background: transparent;
    color: #64748b;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.35px;
}
QLabel#brandVersionPill {
    background-color: #eff6ff;
    color: #2563eb;
    border: 1px solid #bfdbfe;
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#topFieldLabel {
    background: transparent;
    color: #475569;
    font-size: 12px;
    font-weight: 700;
}
QLabel#infoBanner, QFrame#infoBanner {
    background-color: #f1f5f9;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 6px 10px;
}
QPushButton#supportBtn {
    background-color: #ffffff;
    color: #db2777;
    border: 1px solid rgba(219, 39, 119, 140);
    border-radius: 7px;
    padding: 0px 11px;
    font-weight: 700;
}
QPushButton#supportBtn:hover {
    background-color: #fdf2f8;
    border-color: #db2777;
    color: #be185d;
}
QPushButton:hover, QToolButton:hover {
    background-color: #eff6ff;
    border-color: #2563eb;
    color: #1d4ed8;
}
QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    padding: 4px 8px;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border-color: #2563eb;
}
QComboBox::drop-down {
    border: none;
    width: 20px;
}
QTableView, QTableWidget, QTreeView, QListWidget {
    background-color: #ffffff;
    alternate-background-color: #f8fafc;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    selection-background-color: rgba(37, 99, 235, 55);
    selection-color: #0f172a;
    outline: none;
}
QHeaderView::section {
    background-color: #f1f5f9;
    color: #475569;
    border: none;
    border-bottom: 1px solid #cbd5e1;
    border-right: 1px solid #e2e8f0;
    padding: 5px 8px;
    font-weight: 700;
}
QProgressBar {
    background-color: #e2e8f0;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    text-align: center;
    color: #0f172a;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
QMenu {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    padding: 4px;
}
QMenu::item:selected {
    background-color: #dbeafe;
    color: #1e3a8a;
}
QSplitter::handle {
    background-color: #cbd5e1;
    width: 2px;
    height: 2px;
}
QCheckBox {
    background: transparent;
    spacing: 6px;
    color: #0f172a;
}
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #94a3b8;
    background-color: #ffffff;
}
QCheckBox::indicator:hover {
    border-color: #2563eb;
}
QCheckBox::indicator:checked {
    background-color: #2563eb;
    border-color: #2563eb;
}
"""


def get_theme_stylesheet(mode: str = "dark") -> str:
    """Return the unified LANsCAN Qt stylesheet ('dark', 'light', or 'system' -> empty)."""
    m = (mode or "dark").strip().lower()
    if m == "light":
        return LANSCAN_LIGHT_QSS
    if m == "system":
        return ""
    return LANSCAN_DARK_QSS
