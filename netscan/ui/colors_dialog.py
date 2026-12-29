"""User-customizable color coding dialog for categories, discovery protocols, and statuses."""

from __future__ import annotations

import copy

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QColorDialog,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSlider,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..models import CATEGORIES, DEFAULT_COLORS, DIFF_STATUSES, DISCOVERY_TYPES, RISK_LEVELS
from .color_utils import contrast_text

COLOR_PRESETS: dict[str, dict[str, dict[str, str]]] = {
    "Vibrant (Default)": DEFAULT_COLORS,
    "Soft / Pastel": {
        "categories": {
            "network": "#60a5fa",
            "server": "#a78bfa",
            "storage": "#fbbf24",
            "smarthome": "#34d399",
            "iot_printer": "#22d3ee",
            "workstation": "#f472b6",
            "unknown": "#94a3b8",
        },
        "discoveries": {
            "dns": "#4ade80",
            "mdns": "#2dd4bf",
            "wsdd": "#38bdf8",
            "cast": "#fb923c",
            "ubnt": "#38bdf8",
            "mndp": "#60a5fa",
            "ssdp": "#c084fc",
            "netbios": "#facc15",
            "snmp": "#a3e635",
            "ipp": "#22d3ee",
            "smb_nfs": "#fbbf24",
            "cockpit": "#f87171",
            "tls": "#818cf8",
            "http": "#7dd3fc",
            "mail": "#f472b6",
            "db": "#a78bfa",
            "game": "#34d399",
            "udp": "#bef264",
            "ipv6": "#d8b4fe",
            "os_fp": "#f9a8d4",
            "lldp": "#60a5fa",
            "arp_only": "#fb7185",
            "dns_mismatch": "#fdba74",
        },
        "status": {
            "new": "#4ade80",
            "changed": "#fbbf24",
            "offline": "#f87171",
        },
        "risk": {
            "clean": "#4ade80",
            "low": "#7dd3fc",
            "medium": "#fbbf24",
            "high": "#fb923c",
            "critical": "#f87171",
        },
    },
    "Nord / Cool": {
        "categories": {
            "network": "#5e81ac",
            "server": "#b48ead",
            "storage": "#ebcb8b",
            "smarthome": "#a3be8c",
            "iot_printer": "#88c0d0",
            "workstation": "#d08770",
            "unknown": "#4c566a",
        },
        "discoveries": {
            "dns": "#a3be8c",
            "mdns": "#8fbcbb",
            "wsdd": "#81a1c1",
            "cast": "#d08770",
            "ubnt": "#81a1c1",
            "mndp": "#5e81ac",
            "ssdp": "#b48ead",
            "netbios": "#ebcb8b",
            "snmp": "#a3be8c",
            "ipp": "#88c0d0",
            "smb_nfs": "#d08770",
            "cockpit": "#bf616a",
            "tls": "#5e81ac",
            "http": "#88c0d0",
            "mail": "#b48ead",
            "db": "#b48ead",
            "game": "#a3be8c",
            "udp": "#8fbcbb",
            "ipv6": "#b48ead",
            "os_fp": "#d08770",
            "lldp": "#5e81ac",
            "arp_only": "#bf616a",
            "dns_mismatch": "#d08770",
        },
        "status": {
            "new": "#a3be8c",
            "changed": "#ebcb8b",
            "offline": "#bf616a",
        },
        "risk": {
            "clean": "#a3be8c",
            "low": "#88c0d0",
            "medium": "#ebcb8b",
            "high": "#d08770",
            "critical": "#bf616a",
        },
    },
    "High Contrast": {
        "categories": {
            "network": "#2563eb",
            "server": "#7c3aed",
            "storage": "#d97706",
            "smarthome": "#059669",
            "iot_printer": "#0891b2",
            "workstation": "#db2777",
            "unknown": "#4b5563",
        },
        "discoveries": {
            "dns": "#16a34a",
            "mdns": "#0d9488",
            "wsdd": "#0284c7",
            "cast": "#ea580c",
            "ubnt": "#0284c7",
            "mndp": "#1d4ed8",
            "ssdp": "#9333ea",
            "netbios": "#ca8a04",
            "snmp": "#65a30d",
            "ipp": "#0891b2",
            "smb_nfs": "#b45309",
            "cockpit": "#dc2626",
            "tls": "#4f46e5",
            "http": "#0369a1",
            "mail": "#db2777",
            "db": "#7c3aed",
            "game": "#059669",
            "udp": "#4d7c0f",
            "ipv6": "#7e22ce",
            "os_fp": "#be185d",
            "lldp": "#1d4ed8",
            "arp_only": "#e11d48",
            "dns_mismatch": "#f97316",
        },
        "status": {
            "new": "#16a34a",
            "changed": "#d97706",
            "offline": "#dc2626",
        },
        "risk": {
            "clean": "#16a34a",
            "low": "#0284c7",
            "medium": "#d97706",
            "high": "#ea580c",
            "critical": "#dc2626",
        },
    },
}


class ColorsDialog(QDialog):
    def __init__(
        self,
        current_colors: dict[str, dict[str, str]],
        row_tint_mode: str,
        row_tint_alpha: int,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Customize Discovery & Category Colors")
        self.resize(560, 560)
        self.colors = copy.deepcopy(current_colors)
        self.row_tint_mode = row_tint_mode
        self.row_tint_alpha = row_tint_alpha
        self._widgets: dict[tuple[str, str], tuple[QLabel, QPushButton]] = {}

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Header + Preset selector
        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel("<b>Color Palette Preset:</b>"))
        self.preset_combo = QComboBox()
        self.preset_combo.addItem("Custom / Current")
        for name in COLOR_PRESETS:
            self.preset_combo.addItem(name)
        self.preset_combo.currentTextChanged.connect(self._on_preset_changed)
        top_bar.addWidget(self.preset_combo, 1)

        reset_btn = QPushButton("Reset Defaults")
        reset_btn.clicked.connect(self._on_reset)
        top_bar.addWidget(reset_btn)
        layout.addLayout(top_bar)

        # Row tinting controls
        tint_box = QFrame()
        tint_box.setFrameShape(QFrame.Shape.StyledPanel)
        tint_layout = QHBoxLayout(tint_box)
        tint_layout.addWidget(QLabel("Table Coloring:"))
        self.tint_mode_combo = QComboBox()
        self.tint_mode_combo.addItem("Subtle Row Tint + Accent + Badges", "subtle")
        self.tint_mode_combo.addItem("Left Accent Bar + Badges Only", "accent_only")
        self.tint_mode_combo.addItem("Badges Only (Minimal)", "badges_only")
        idx = self.tint_mode_combo.findData(self.row_tint_mode)
        if idx >= 0:
            self.tint_mode_combo.setCurrentIndex(idx)
        tint_layout.addWidget(self.tint_mode_combo)

        tint_layout.addSpacing(12)
        tint_layout.addWidget(QLabel("Tint Opacity:"))
        self.alpha_slider = QSlider(Qt.Orientation.Horizontal)
        self.alpha_slider.setRange(8, 75)
        self.alpha_slider.setValue(self.row_tint_alpha)
        self.alpha_slider.setFixedWidth(100)
        self.alpha_label = QLabel(f"{int((self.row_tint_alpha / 255) * 100)}%")
        self.alpha_slider.valueChanged.connect(lambda v: self.alpha_label.setText(f"{int((v / 255) * 100)}%"))
        tint_layout.addWidget(self.alpha_slider)
        tint_layout.addWidget(self.alpha_label)
        layout.addWidget(tint_box)

        # Tabs for Categories, Discovery Protocols, Diff Status, and Security Risk
        tabs = QTabWidget()
        tabs.addTab(self._make_section_tab("categories", CATEGORIES), "Device Categories")
        tabs.addTab(self._make_section_tab("discoveries", DISCOVERY_TYPES), "Discovery Protocols")
        tabs.addTab(self._make_section_tab("risk", RISK_LEVELS), "Security Risk")
        tabs.addTab(self._make_section_tab("status", DIFF_STATUSES), "Diff / Status")
        layout.addWidget(tabs, 1)

        # OK / Cancel
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _make_section_tab(self, section: str, items: list[tuple[str, str]]) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        container = QWidget()
        grid = QGridLayout(container)
        grid.setColumnStretch(1, 1)
        grid.setVerticalSpacing(8)
        grid.setHorizontalSpacing(12)

        for row, (key, label) in enumerate(items):
            hex_col = self.colors[section].get(key, "#6b7280")

            preview = QLabel(label)
            preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
            preview.setMinimumWidth(175)
            preview.setFixedHeight(28)

            name_lbl = QLabel(f"<span style='opacity:0.75'>{key}</span>")

            pick_btn = QPushButton(hex_col.upper())
            pick_btn.setFixedWidth(105)
            pick_btn.clicked.connect(lambda _=False, s=section, k=key: self._pick_color(s, k))

            self._widgets[(section, key)] = (preview, pick_btn)
            self._apply_swatch(section, key, hex_col)

            grid.addWidget(preview, row, 0)
            grid.addWidget(name_lbl, row, 1)
            grid.addWidget(pick_btn, row, 2)

        grid.setRowStretch(len(items), 1)
        scroll.setWidget(container)
        return scroll

    def _apply_swatch(self, section: str, key: str, hex_col: str) -> None:
        preview, btn = self._widgets[(section, key)]
        fg = contrast_text(hex_col)
        preview.setStyleSheet(
            f"background-color: {hex_col}; color: {fg}; border-radius: 6px; padding: 2px 10px; font-weight: 600;"
        )
        btn.setText(hex_col.upper())
        btn.setStyleSheet(
            f"QPushButton {{ border-left: 14px solid {hex_col}; text-align: left; padding: 4px 8px; }}"
        )

    def _pick_color(self, section: str, key: str) -> None:
        current = QColor(self.colors[section].get(key, "#6b7280"))
        chosen = QColorDialog.getColor(current, self, f"Select color for {key}")
        if chosen.isValid():
            hex_col = chosen.name()
            self.colors[section][key] = hex_col
            self._apply_swatch(section, key, hex_col)
            self.preset_combo.blockSignals(True)
            self.preset_combo.setCurrentIndex(0)
            self.preset_combo.blockSignals(False)

    def _on_preset_changed(self, name: str) -> None:
        if name not in COLOR_PRESETS:
            return
        self.colors = copy.deepcopy(COLOR_PRESETS[name])
        for (section, key) in self._widgets:
            self._apply_swatch(section, key, self.colors[section][key])

    def _on_reset(self) -> None:
        self.colors = copy.deepcopy(DEFAULT_COLORS)
        for (section, key) in self._widgets:
            self._apply_swatch(section, key, self.colors[section][key])
        self.tint_mode_combo.setCurrentIndex(0)
        self.alpha_slider.setValue(32)
        self.preset_combo.blockSignals(True)
        self.preset_combo.setCurrentText("Vibrant (Default)")
        self.preset_combo.blockSignals(False)

    def result_values(self) -> tuple[dict[str, dict[str, str]], str, int]:
        return self.colors, self.tint_mode_combo.currentData(), self.alpha_slider.value()
