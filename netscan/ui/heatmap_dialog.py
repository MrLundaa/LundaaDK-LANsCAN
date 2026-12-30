"""Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Painter Dialog (PySide6).

Load any PNG/JPG floorplan image (or use the built-in room grid), click spots on the map
to record live local Wi-Fi RSSI dBm (or enter custom dBm readings), render an interpolated
Green->Yellow->Red IDW heatmap overlay, and export the final heatmap as a PNG image.
"""

from __future__ import annotations

import os
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QImage, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..wifi_analyzer import scan_wifi_neighbors
from ..wifi_heatmap import HeatmapSample, interpolate_heatmap_grid, rssi_to_rgba, summarize_heatmap


class _HeatmapCanvas(QWidget):
    """Interactive floorplan canvas: click anywhere to drop a Wi-Fi RSSI sample pin."""

    def __init__(self, on_click_norm, parent=None) -> None:
        super().__init__(parent)
        self._on_click_norm = on_click_norm
        self._bg_pixmap: QPixmap | None = None
        self._samples: list[HeatmapSample] = []
        self._grid: list[list[float]] = []
        self.setMinimumSize(640, 420)
        self.setCursor(Qt.CrossCursor)

    def set_background(self, pixmap: QPixmap | None) -> None:
        self._bg_pixmap = pixmap
        self.update()

    def set_samples(self, samples: list[HeatmapSample]) -> None:
        self._samples = list(samples)
        self._grid = interpolate_heatmap_grid(self._samples, cols=64, rows=44) if self._samples else []
        self.update()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            r = self.rect().adjusted(8, 8, -8, -8)
            if r.width() > 0 and r.height() > 0 and r.contains(event.position().toPoint()):
                nx = max(0.0, min(1.0, (event.position().x() - r.left()) / r.width()))
                ny = max(0.0, min(1.0, (event.position().y() - r.top()) / r.height()))
                self._on_click_norm(nx, ny)
        super().mousePressEvent(event)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = self.rect().adjusted(8, 8, -8, -8)
        p.fillRect(r, QColor("#0b1120"))

        if self._bg_pixmap and not self._bg_pixmap.isNull():
            scaled = self._bg_pixmap.scaled(r.size(), Qt.IgnoreAspectRatio, Qt.SmoothTransformation)
            p.drawPixmap(r.topLeft(), scaled)
        else:
            # Draw clean architectural room grid when no custom image is loaded
            p.setPen(QPen(QColor("#1e293b"), 1))
            step = 40
            for x in range(r.left(), r.right(), step):
                p.drawLine(x, r.top(), x, r.bottom())
            for y in range(r.top(), r.bottom(), step):
                p.drawLine(r.left(), y, r.right(), y)
            p.setPen(QColor("#475569"))
            p.drawText(r, Qt.AlignCenter, "Click anywhere to record Wi-Fi RSSI dBm (or load any PNG/JPG floorplan)")

        # Draw interpolated IDW heatmap overlay
        if self._grid:
            rows = len(self._grid)
            cols = len(self._grid[0])
            img = QImage(cols, rows, QImage.Format_RGBA8888)
            for ry in range(rows):
                for cx in range(cols):
                    cr, cg, cb, ca = rssi_to_rgba(self._grid[ry][cx], alpha=150)
                    img.setPixelColor(cx, ry, QColor(cr, cg, cb, ca))
            p.drawImage(r, img)

        # Draw measurement pins
        font = QFont("Monospace", 8)
        font.setBold(True)
        p.setFont(font)
        for s in self._samples:
            px = int(r.left() + s.x * r.width())
            py = int(r.top() + s.y * r.height())
            cr, cg, cb, _ = rssi_to_rgba(s.rssi_dbm, alpha=255)
            p.setPen(QPen(QColor("#ffffff"), 2))
            p.setBrush(QColor(cr, cg, cb))
            p.drawEllipse(px - 7, py - 7, 14, 14)
            tag = f"{s.label + ' ' if s.label else ''}{s.rssi_dbm} dBm"
            p.setPen(QColor("#0f172a"))
            p.drawText(px + 10, py + 5, tag)
            p.setPen(QColor("#f8fafc"))
            p.drawText(px + 9, py + 4, tag)

        p.setPen(QPen(QColor("#334155"), 2))
        p.setBrush(Qt.NoBrush)
        p.drawRect(r)


class WifiHeatmapDialog(QDialog):
    """Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Painter."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — 2D Wi-Fi Floorplan Signal Heatmap Painter")
        self.resize(980, 680)
        self._samples: list[HeatmapSample] = []

        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        bar = QHBoxLayout()
        load_btn = QPushButton("Load Floorplan Image (PNG/JPG)...")
        load_btn.clicked.connect(self._load_image)
        bar.addWidget(load_btn)

        bar.addWidget(QLabel("Fallback Manual dBm:"))
        self.manual_dbm = QSpinBox()
        self.manual_dbm.setRange(-95, -25)
        self.manual_dbm.setValue(-58)
        self.manual_dbm.setSuffix(" dBm")
        bar.addWidget(self.manual_dbm)

        undo_btn = QPushButton("Undo Last Pin")
        undo_btn.clicked.connect(self._undo_last)
        bar.addWidget(undo_btn)

        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self._clear_all)
        bar.addWidget(clear_btn)

        export_btn = QPushButton("Export PNG...")
        export_btn.clicked.connect(self._export_png)
        bar.addWidget(export_btn)

        self.guide_btn = QPushButton("How-To Guide ▾")
        self.guide_btn.setCheckable(True)
        self.guide_btn.setChecked(True)
        self.guide_btn.toggled.connect(self._toggle_guide)
        bar.addWidget(self.guide_btn)
        bar.addStretch(1)
        layout.addLayout(bar)

        self.guide_lbl = QLabel(
            "<b style='color:#38bdf8;'>How to Map Your Wi-Fi Properly (4 Easy Steps):</b><br>"
            "<b>1. Load Floorplan (Optional):</b> Click <i>Load Floorplan Image</i> to import any house/office blueprint or photo (or use the blank grid below).<br>"
            "<b>2. Start at Your Router / AP:</b> Stand next to your Wi-Fi router first and click its spot on the map to record your strong baseline (usually -35 to -50 dBm).<br>"
            "<b>3. Walk Room-to-Room:</b> Walk to the center of each room &amp; far corners, pause <b>3 seconds</b> so your Wi-Fi card updates its RSSI reading, then click your spot on the map (aim for <b>5–10 pins</b>).<br>"
            "<b>4. Spot Dead Zones &amp; Export:</b> Green = Strong, Yellow = Fair, Red = Dead Zone. Click <i>Export PNG</i> to save the finished map.<br>"
            "<small style='color:#94a3b8;'>Tip: On a desktop PC wired over Ethernet (no Wi-Fi), use the 'Fallback Manual dBm' spinner or map from a laptop / the LANsCAN Android app!</small>"
        )
        self.guide_lbl.setWordWrap(True)
        self.guide_lbl.setStyleSheet("padding: 8px 12px; background: #0f172a; border: 1px solid #1e3a5f; border-radius: 8px;")
        layout.addWidget(self.guide_lbl)

        self.summary_lbl = QLabel("Click anywhere on the floorplan to drop your first Wi-Fi signal pin (works with any router or AP brand).")
        self.summary_lbl.setWordWrap(True)
        self.summary_lbl.setStyleSheet("padding: 7px 10px; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px;")
        layout.addWidget(self.summary_lbl)

        self.canvas = _HeatmapCanvas(self._on_canvas_click)
        layout.addWidget(self.canvas, 1)

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.75;'>Legend: 🟢 Strong (≥ -60 dBm) · 🟡 Fair (-65..-74 dBm) · 🟠 Weak (-75..-82 dBm) · 🔴 Dead Zone (≤ -83 dBm)</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

    def _toggle_guide(self, checked: bool) -> None:
        self.guide_lbl.setVisible(checked)
        self.guide_btn.setText("How-To Guide ▾" if checked else "How-To Guide ▸")

    def _detect_live_rssi(self) -> tuple[int | None, str]:
        try:
            env = scan_wifi_neighbors()
            aps = env.get("aps") or []
            active = [a for a in aps if a.get("in_use")]
            pick = active[0] if active else (aps[0] if aps else None)
            if pick and isinstance(pick.get("rssi_dbm"), int):
                return int(pick["rssi_dbm"]), str(pick.get("ssid") or "")
        except Exception:
            pass
        return None, ""

    def _on_canvas_click(self, nx: float, ny: float) -> None:
        live_dbm, ssid = self._detect_live_rssi()
        dbm = live_dbm if live_dbm is not None else self.manual_dbm.value()
        room, ok = QInputDialog.getText(
            self,
            "Pin Wi-Fi Sample",
            f"Recorded {'live ' + ssid + ' ' if live_dbm is not None else 'manual '}signal: {dbm} dBm.\nOptional room label (e.g. Living Room, Office):",
            text=f"Room {len(self._samples) + 1}",
        )
        if not ok:
            return
        self._samples.append(HeatmapSample(x=nx, y=ny, rssi_dbm=dbm, label=room.strip()))
        if len(self._samples) >= 2:
            self.guide_btn.setChecked(False)
        self._refresh()

    def _undo_last(self) -> None:
        if self._samples:
            self._samples.pop()
            self._refresh()

    def _clear_all(self) -> None:
        self._samples.clear()
        self._refresh()

    def _refresh(self) -> None:
        self.canvas.set_samples(self._samples)
        st = summarize_heatmap(self._samples)
        if st["sample_count"] == 0:
            self.summary_lbl.setText("Click anywhere on the floorplan to drop Wi-Fi signal sample pins.")
        else:
            self.summary_lbl.setText(
                f"<b>Samples:</b> {st['sample_count']} &nbsp;|&nbsp; "
                f"<b>Avg:</b> {st['avg_dbm']} dBm (Min {st['min_dbm']} / Max {st['max_dbm']}) &nbsp;|&nbsp; "
                f"<span style='color:#4ade80;'><b>Strong:</b> {st['strong_pct']}%</span> · "
                f"<span style='color:#facc15;'><b>Fair:</b> {st['fair_pct']}%</span> · "
                f"<span style='color:#ef4444;'><b>Weak/Dead:</b> {st['weak_pct']}%</span><br>"
                f"<small>{st['advice']}</small>"
            )

    def _load_image(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Floorplan Image",
            os.path.expanduser("~"),
            "Images (*.png *.jpg *.jpeg *.bmp *.webp);;All Files (*)",
        )
        if not path:
            return
        pix = QPixmap(path)
        if pix.isNull():
            QMessageBox.warning(self, "Invalid Image", "Could not load the selected floorplan image.")
            return
        self.canvas.set_background(pix)

    def _export_png(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Wi-Fi Floorplan Heatmap PNG",
            os.path.expanduser("~/lanscan_wifi_heatmap.png"),
            "PNG Image (*.png)",
        )
        if not path:
            return
        pix = self.canvas.grab()
        if pix.save(path, "PNG"):
            QMessageBox.information(self, "Exported", f"Saved Wi-Fi Floorplan Heatmap to:\n{path}")
        else:
            QMessageBox.warning(self, "Export Failed", f"Could not write PNG to {path}.")
