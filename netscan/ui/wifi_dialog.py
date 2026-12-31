"""Wi-Fi 2.4 / 5 / 6 GHz Channel Congestion Graph & Evil-Twin SSID Detector Dialog (PySide6)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..wifi_analyzer import scan_wifi_neighbors


_DETACHED_WORKERS: list[QThread] = []


def _cleanup_qthread(worker: QThread | None) -> None:
    if worker is not None and worker.isRunning():
        try:
            worker.done.disconnect()  # type: ignore[attr-defined]
        except Exception:
            pass
        worker.quit()
        if not worker.wait(300):
            _DETACHED_WORKERS.append(worker)
            worker.finished.connect(
                lambda w=worker: (_DETACHED_WORKERS.remove(w) if w in _DETACHED_WORKERS else None, w.deleteLater())
            )


class _WifiScanWorker(QThread):
    done = Signal(dict)

    def run(self) -> None:
        self.done.emit(scan_wifi_neighbors())


class _ChannelOverlapCanvas(QWidget):
    """QPainter bell-curve RF channel overlap visualizer for 2.4 GHz / 5 GHz / 6 GHz Wi-Fi APs."""

    _PALETTE = ("#38bdf8", "#22c55e", "#f59e0b", "#ec4899", "#a855f7", "#14b8a6", "#f97316", "#6366f1")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(200)
        self._aps: list[dict[str, Any]] = []
        self._band = "2.4 GHz"

    def set_data(self, aps: list[dict[str, Any]], band: str) -> None:
        self._aps = [a for a in aps if a.get("band") == band]
        self._band = band
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = self.rect().adjusted(6, 6, -6, -6)
        p.fillRect(r, QColor("#0b1120"))
        p.setPen(QPen(QColor("#1e293b"), 1))
        p.drawRect(r)

        pad_l, pad_r, pad_t, pad_b = 38, 18, 20, 28
        w = max(1, r.width() - pad_l - pad_r)
        h = max(1, r.height() - pad_t - pad_b)

        if self._band == "2.4 GHz":
            ch_min, ch_max, half_bw = 0, 14, 2.0
            ticks = list(range(1, 14))
        elif self._band == "5 GHz":
            ch_min, ch_max, half_bw = 32, 169, 2.5
            ticks = [36, 44, 52, 60, 100, 116, 132, 149, 157, 165]
        else:
            ch_min, ch_max, half_bw = 1, 233, 4.0
            ticks = [1, 33, 65, 97, 129, 161, 193, 225]

        def ch_x(ch: float) -> float:
            return r.left() + pad_l + ((ch - ch_min) / max(1, ch_max - ch_min)) * w

        def dbm_y(dbm: float) -> float:
            clamped = max(-100.0, min(-20.0, dbm))
            frac = (clamped - (-100.0)) / 80.0
            return r.bottom() - pad_b - frac * h

        # Axes & grid
        p.setPen(QPen(QColor("#1e293b"), 1, Qt.DashLine))
        for dbm in (-90, -70, -50, -30):
            gy = int(dbm_y(dbm))
            p.drawLine(r.left() + pad_l, gy, r.right() - pad_r, gy)
            p.setPen(QColor("#64748b"))
            p.drawText(r.left() + 4, gy + 4, f"{dbm}")
            p.setPen(QPen(QColor("#1e293b"), 1, Qt.DashLine))

        p.setPen(QColor("#94a3b8"))
        for t in ticks:
            tx = int(ch_x(t))
            p.drawText(tx - 8, r.bottom() - 8, str(t))

        if not self._aps:
            p.setPen(QColor("#64748b"))
            p.drawText(r, Qt.AlignCenter, f"No {self._band} Wi-Fi access points detected")
            return

        base_y = dbm_y(-100.0)
        for i, ap in enumerate(self._aps[:24]):
            ch = float(ap.get("channel", 1))
            rssi = float(ap.get("rssi_dbm", -80))
            col = QColor(self._PALETTE[i % len(self._PALETTE)])
            x0, x1, x2 = ch_x(ch - half_bw), ch_x(ch), ch_x(ch + half_bw)
            top_y = dbm_y(rssi)

            path = QPainterPath()
            path.moveTo(x0, base_y)
            path.quadTo((x0 + x1) / 2.0, top_y, x1, top_y)
            path.quadTo((x1 + x2) / 2.0, top_y, x2, base_y)
            fill = QColor(col)
            fill.setAlpha(42)
            p.fillPath(path, fill)
            p.setPen(QPen(col, 2.0 if ap.get("in_use") else 1.4))
            p.drawPath(path)
            p.drawText(int(x1 - 24), max(r.top() + 14, int(top_y - 4)), str(ap.get("ssid", ""))[:12])


class WifiAnalyzerDialog(QDialog):
    """Wi-Fi 2.4 / 5 / 6 GHz Channel Congestion Visualizer, Best Channel Picker & Evil-Twin Detector."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Wi-Fi 2.4 / 5 / 6 GHz Channel & Evil-Twin Analyzer")
        self.resize(980, 660)
        self._data: dict[str, Any] = {}
        self._worker: _WifiScanWorker | None = None

        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        self.band_combo = QComboBox()
        self.band_combo.addItems(["2.4 GHz", "5 GHz", "6 GHz"])
        self.band_combo.currentTextChanged.connect(self._update_canvas)
        self.scan_btn = QPushButton("Rescan Wi-Fi Neighbors")
        self.scan_btn.clicked.connect(self._start_scan)
        top.addWidget(QLabel("<b>Band Graph:</b>"))
        top.addWidget(self.band_combo)
        top.addWidget(self.scan_btn)
        top.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        top.addWidget(close_btn)
        layout.addLayout(top)

        self.summary_lbl = QLabel("Scanning nearby Wi-Fi networks...")
        self.summary_lbl.setWordWrap(True)
        self.summary_lbl.setStyleSheet("padding: 7px 10px; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px;")
        layout.addWidget(self.summary_lbl)

        self.alert_lbl = QLabel("")
        self.alert_lbl.setWordWrap(True)
        self.alert_lbl.setVisible(False)
        layout.addWidget(self.alert_lbl)

        self.canvas = _ChannelOverlapCanvas()
        layout.addWidget(self.canvas)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["SSID", "BSSID", "Band", "Channel", "Signal (dBm)", "Security"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table, 1)

        self._start_scan()

    def _start_scan(self) -> None:
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning...")
        self._worker = _WifiScanWorker()
        self._worker.done.connect(self._on_done)
        self._worker.start()

    def _on_done(self, data: dict[str, Any]) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Rescan Wi-Fi Neighbors")
        self._data = data
        aps = data.get("aps") or []
        if data.get("error") and not aps:
            self.summary_lbl.setText(f"<span style='color:#f59e0b;'>{data['error']}</span>")
        else:
            self.summary_lbl.setText(
                f"<b>Found {len(aps)} AP(s)</b> (2.4G: {data.get('count_24', 0)} · 5G: {data.get('count_5', 0)} · 6G: {data.get('count_6', 0)}) &nbsp;|&nbsp; "
                f"<span style='color:#4ade80;'><b>Best Clean 2.4 GHz Ch: {data.get('best_channel_24', 1)}</b></span> &nbsp;|&nbsp; "
                f"<span style='color:#38bdf8;'><b>Best Clean 5 GHz Ch: {data.get('best_channel_5', 36)}</b></span>"
            )
        alerts = data.get("alerts") or []
        if alerts:
            txt = "<br>".join(f"⚠ <b>[{a['severity'].upper()}] {a['title']}</b> — {a['detail']}" for a in alerts[:6])
            self.alert_lbl.setStyleSheet("padding: 7px 10px; background: #2b1215; border: 1px solid #ef4444; border-radius: 8px; color: #fecaca;")
            self.alert_lbl.setText(txt)
            self.alert_lbl.setVisible(True)
        else:
            self.alert_lbl.setVisible(False)

        self.table.setRowCount(len(aps))
        for i, ap in enumerate(aps):
            ssid = ("★ " if ap.get("in_use") else "") + str(ap.get("ssid", ""))
            self.table.setItem(i, 0, QTableWidgetItem(ssid))
            self.table.setItem(i, 1, QTableWidgetItem(str(ap.get("bssid", ""))))
            self.table.setItem(i, 2, QTableWidgetItem(str(ap.get("band", ""))))
            self.table.setItem(i, 3, QTableWidgetItem(f"Ch {ap.get('channel', '')} ({ap.get('freq_mhz', '')} MHz)"))
            self.table.setItem(i, 4, QTableWidgetItem(f"{ap.get('signal_pct', 0)}% ({ap.get('rssi_dbm', -90)} dBm)"))
            self.table.setItem(i, 5, QTableWidgetItem(str(ap.get("security", ""))))

        self._update_canvas()

    def _update_canvas(self) -> None:
        self.canvas.set_data(self._data.get("aps") or [], self.band_combo.currentText())

    def done(self, result: int) -> None:
        _cleanup_qthread(self._worker)
        super().done(result)
