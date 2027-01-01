"""User-customizable color coding dialog for categories, discovery protocols, and statuses."""

from __future__ import annotations

import copy
import re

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
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSlider,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..models import CATEGORIES, DEFAULT_COLORS, DIFF_STATUSES, DISCOVERY_TYPES, RISK_LEVELS
from .color_utils import contrast_text, wcag_contrast_ratio

COLOR_PRESETS: dict[str, dict[str, dict[str, str]]] = {
    "Vibrant (Default)": DEFAULT_COLORS,
    "Soft / Pastel": {
        "categories": {
            "router_gw": "#60a5fa",
            "switch_ap": "#38bdf8",
            "dns_server": "#0ea5e9",
            "web_server": "#4ade80",
            "server": "#a78bfa",
            "game_server": "#e879f9",
            "storage": "#fbbf24",
            "workstation": "#f472b6",
            "mobile": "#fb7185",
            "tv_streaming": "#c084fc",
            "audio_av": "#2dd4bf",
            "gaming": "#818cf8",
            "camera_sec": "#f87171",
            "smarthome": "#34d399",
            "printer": "#22d3ee",
            "printer_3d": "#fb923c",
            "voip_comm": "#a3e635",
            "power_iot": "#facc15",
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
            "router_gw": "#5e81ac",
            "switch_ap": "#81a1c1",
            "dns_server": "#6c98b5",
            "web_server": "#88c0d0",
            "server": "#b48ead",
            "game_server": "#c574dd",
            "storage": "#ebcb8b",
            "workstation": "#d08770",
            "mobile": "#bf616a",
            "tv_streaming": "#a38db0",
            "audio_av": "#8fbcbb",
            "gaming": "#6c8ebf",
            "camera_sec": "#c1666b",
            "smarthome": "#a3be8c",
            "printer": "#88c0d0",
            "printer_3d": "#d08770",
            "voip_comm": "#9fb886",
            "power_iot": "#e5c07b",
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
            "router_gw": "#1d4ed8",
            "switch_ap": "#0284c7",
            "dns_server": "#0369a1",
            "web_server": "#16a34a",
            "server": "#7c3aed",
            "game_server": "#c026d3",
            "storage": "#d97706",
            "workstation": "#db2777",
            "mobile": "#e11d48",
            "tv_streaming": "#9333ea",
            "audio_av": "#0d9488",
            "gaming": "#4f46e5",
            "camera_sec": "#dc2626",
            "smarthome": "#059669",
            "printer": "#0891b2",
            "printer_3d": "#ea580c",
            "voip_comm": "#65a30d",
            "power_iot": "#ca8a04",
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
        custom_categories: list[dict[str, str]] | None = None,
        start_tab: int = 0,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Customize Colors & Custom Categories")
        self.resize(610, 600)
        self.colors = copy.deepcopy(current_colors)
        self.custom_categories = copy.deepcopy(custom_categories or [])
        self.deleted_custom_ids: list[str] = []
        self.row_tint_mode = row_tint_mode
        self.row_tint_alpha = row_tint_alpha
        self._start_tab = start_tab
        self._new_cat_color = "#6366f1"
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

        # Tabs for Categories, Custom Categories, Discovery Protocols, Risk, and Status
        self.tabs = QTabWidget()
        self.tabs.addTab(self._make_section_tab("categories", CATEGORIES), "Device Categories")
        self.tabs.addTab(self._make_custom_categories_tab(), "Custom Categories")
        self.tabs.addTab(self._make_section_tab("discoveries", DISCOVERY_TYPES), "Discovery Protocols")
        self.tabs.addTab(self._make_section_tab("risk", RISK_LEVELS), "Security Risk")
        self.tabs.addTab(self._make_section_tab("status", DIFF_STATUSES), "Diff / Status")
        if 0 <= self._start_tab < self.tabs.count():
            self.tabs.setCurrentIndex(self._start_tab)
        layout.addWidget(self.tabs, 1)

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
            preview.setMinimumWidth(190)

            name_lbl = QLabel(key)
            name_lbl.setObjectName("mutedCaption")

            pick_btn = QPushButton(hex_col.upper())
            pick_btn.setMinimumWidth(108)
            pick_btn.setAccessibleName(f"Choose color for {label}")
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
        ratio = wcag_contrast_ratio(fg, hex_col)
        base_lbl = preview.property("_base_label") or preview.text()
        preview.setProperty("_base_label", base_lbl)
        preview.setText(f"{base_lbl}  (AA {ratio:.1f}:1)")
        preview.setStyleSheet(
            f"background-color: {hex_col}; color: {fg}; border-radius: 6px; padding: 4px 10px; font-weight: 600;"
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

    def _make_custom_categories_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        lay.addWidget(QLabel(
            "Create your own custom device categories (e.g., <i>Kids' Devices</i>, <i>Studio Audio</i>, <i>Lab Gear</i>). "
            "Assign them from any host's Category pill, right-click menu, or Notes tab."
        ))

        add_row = QHBoxLayout()
        self.new_cat_name = QLineEdit()
        self.new_cat_name.setPlaceholderText("New category name (e.g. Lab Gear, Guest Devices)...")
        self.new_cat_color_btn = QPushButton(self._new_cat_color.upper())
        self.new_cat_color_btn.setFixedWidth(100)
        self.new_cat_color_btn.clicked.connect(self._pick_new_custom_color)
        self._style_new_cat_btn()

        add_btn = QPushButton("+ Add Category")
        add_btn.clicked.connect(self._add_custom_category)
        self.new_cat_name.returnPressed.connect(self._add_custom_category)

        add_row.addWidget(self.new_cat_name, 1)
        add_row.addWidget(self.new_cat_color_btn)
        add_row.addWidget(add_btn)
        lay.addLayout(add_row)

        self.custom_scroll = QScrollArea()
        self.custom_scroll.setWidgetResizable(True)
        self.custom_scroll.setFrameShape(QFrame.Shape.StyledPanel)
        self.custom_list_container = QWidget()
        self.custom_list_lay = QVBoxLayout(self.custom_list_container)
        self.custom_list_lay.setSpacing(6)
        self.custom_scroll.setWidget(self.custom_list_container)
        lay.addWidget(self.custom_scroll, 1)

        self._rebuild_custom_list()
        return w

    def _style_new_cat_btn(self) -> None:
        self.new_cat_color_btn.setText(self._new_cat_color.upper())
        self.new_cat_color_btn.setStyleSheet(
            f"QPushButton {{ border-left: 14px solid {self._new_cat_color}; text-align: left; padding: 4px 8px; }}"
        )

    def _pick_new_custom_color(self) -> None:
        chosen = QColorDialog.getColor(QColor(self._new_cat_color), self, "Pick Custom Category Color")
        if chosen.isValid():
            self._new_cat_color = chosen.name()
            self._style_new_cat_btn()

    def _add_custom_category(self) -> None:
        name = self.new_cat_name.text().strip()
        if not name:
            return
        slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "group"
        existing = {c["id"] for c in self.custom_categories}
        cid = f"custom_{slug}"
        n = 2
        while cid in existing:
            cid = f"custom_{slug}_{n}"
            n += 1
        entry = {"id": cid, "label": name, "short": name[:14], "color": self._new_cat_color}
        self.custom_categories.append(entry)
        self.colors["categories"][cid] = self._new_cat_color
        self.new_cat_name.clear()
        self._rebuild_custom_list()

    def _pick_existing_custom_color(self, cid: str) -> None:
        for cc in self.custom_categories:
            if cc["id"] == cid:
                chosen = QColorDialog.getColor(QColor(cc.get("color", "#6366f1")), self, f"Color for {cc['label']}")
                if chosen.isValid():
                    cc["color"] = chosen.name()
                    self.colors["categories"][cid] = chosen.name()
                    self._rebuild_custom_list()
                break

    def _delete_custom_category(self, cid: str) -> None:
        self.custom_categories = [c for c in self.custom_categories if c["id"] != cid]
        self.colors["categories"].pop(cid, None)
        if cid not in self.deleted_custom_ids:
            self.deleted_custom_ids.append(cid)
        self._rebuild_custom_list()

    def _rebuild_custom_list(self) -> None:
        while self.custom_list_lay.count():
            item = self.custom_list_lay.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()

        if not self.custom_categories:
            empty = QLabel("No custom categories yet. Add one above!")
            empty.setObjectName("mutedCaption")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.custom_list_lay.addWidget(empty)
        else:
            for cc in self.custom_categories:
                cid = cc["id"]
                col = cc.get("color", "#6366f1")
                fg = contrast_text(col)
                ratio = wcag_contrast_ratio(fg, col)
                row_w = QWidget()
                rl = QHBoxLayout(row_w)
                rl.setContentsMargins(4, 2, 4, 2)

                pill = QLabel(f"{cc['label']}  (AA {ratio:.1f}:1)")
                pill.setMinimumWidth(190)
                pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
                pill.setStyleSheet(
                    f"background-color: {col}; color: {fg}; border-radius: 6px; padding: 4px 10px; font-weight: 600;"
                )

                c_btn = QPushButton(col.upper())
                c_btn.setMinimumWidth(100)
                c_btn.setAccessibleName(f"Choose color for {cc['label']}")
                c_btn.setStyleSheet(f"QPushButton {{ border-left: 14px solid {col}; text-align: left; padding: 4px 8px; }}")
                c_btn.clicked.connect(lambda _=False, k=cid: self._pick_existing_custom_color(k))

                del_btn = QPushButton("Delete")
                del_btn.setProperty("btnVariant", "danger")
                del_btn.clicked.connect(lambda _=False, k=cid: self._delete_custom_category(k))

                rl.addWidget(pill, 1)
                rl.addWidget(c_btn)
                rl.addWidget(del_btn)
                self.custom_list_lay.addWidget(row_w)

        self.custom_list_lay.addStretch()

    def _on_preset_changed(self, name: str) -> None:
        if name not in COLOR_PRESETS:
            return
        custom_cols = {c["id"]: c.get("color", "#6366f1") for c in self.custom_categories}
        self.colors = copy.deepcopy(COLOR_PRESETS[name])
        self.colors["categories"].update(custom_cols)
        for (section, key) in self._widgets:
            self._apply_swatch(section, key, self.colors[section][key])

    def _on_reset(self) -> None:
        custom_cols = {c["id"]: c.get("color", "#6366f1") for c in self.custom_categories}
        self.colors = copy.deepcopy(DEFAULT_COLORS)
        self.colors["categories"].update(custom_cols)
        for (section, key) in self._widgets:
            self._apply_swatch(section, key, self.colors[section][key])
        self.tint_mode_combo.setCurrentIndex(0)
        self.alpha_slider.setValue(32)
        self.preset_combo.blockSignals(True)
        self.preset_combo.setCurrentText("Vibrant (Default)")
        self.preset_combo.blockSignals(False)

    def result_values(self) -> tuple[dict[str, dict[str, str]], str, int]:
        return self.colors, self.tint_mode_combo.currentData(), self.alpha_slider.value()

    def result_custom_categories(self) -> tuple[list[dict[str, str]], list[str]]:
        return self.custom_categories, self.deleted_custom_ids
