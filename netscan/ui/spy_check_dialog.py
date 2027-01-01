"""1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Audit Dialog (PySide6)."""

from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ..models import HostRecord
from ..spy_check import SPYCAM_PORTS, analyze_hidden_cameras, probe_spycam_ports, scan_nearby_ble_devices
from .theme import get_theme_tokens
from .workers import cleanup_qthread as _cleanup_qthread


class _SpyProbeWorker(QThread):
    done = Signal(dict)

    def __init__(self, ips: list[str]) -> None:
        super().__init__()
        self._ips = ips

    def run(self) -> None:
        res = probe_spycam_ports(self._ips)
        self.done.emit(res)


class _BleScanWorker(QThread):
    done = Signal(dict)

    def run(self) -> None:
        self.done.emit(scan_nearby_ble_devices(duration_sec=5))


class SpyCheckDialog(QDialog):
    """1-Click Hidden Camera & Covert IoT Spy-Device Auditor (100% local & free)."""

    def __init__(
        self,
        hosts: list[HostRecord],
        local_ip: str = "",
        gateway_ip: str = "",
        on_select_host: Callable[[str], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Travel / Hidden Camera & Spy-Device Check")
        self.resize(920, 620)
        self._hosts = list(hosts)
        self._local_ip = local_ip
        self._gateway_ip = gateway_ip
        self._on_select = on_select_host
        self._extra_ports: dict[str, list[int]] = {}
        self._worker: _SpyProbeWorker | None = None
        self._ble_worker: _BleScanWorker | None = None
        self._ble_devices: list[dict[str, Any]] = []

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Verdict Banner
        self.verdict_card = QFrame()
        self.verdict_card.setFrameShape(QFrame.Shape.StyledPanel)
        vc_lay = QVBoxLayout(self.verdict_card)
        self.verdict_lbl = QLabel("")
        self.summary_lbl = QLabel("")
        self.summary_lbl.setWordWrap(True)
        self.scope_lbl = QLabel(
            "<b>Scope &amp; Limitations:</b> Network and BLE checks only detect devices reachable on this LAN or actively advertising Bluetooth LE. "
            "They cannot detect offline/SD-card cameras, cellular or separate-SSID cameras, or non-transmitting lenses — always perform a physical check."
        )
        self.scope_lbl.setWordWrap(True)
        self.scope_lbl.setObjectName("mutedCaption")
        vc_lay.addWidget(self.verdict_lbl)
        vc_lay.addWidget(self.summary_lbl)
        vc_lay.addWidget(self.scope_lbl)
        layout.addWidget(self.verdict_card)

        # Action bar
        bar = QHBoxLayout()
        self.probe_btn = QPushButton(f"Deep-Probe Covert Camera Ports ({len(SPYCAM_PORTS)} ports)")
        self.probe_btn.setToolTip("Probes common RTSP/ONVIF/DVR/P2P camera ports (554, 8554, 1935, 5000, 6668, 8899, 10554, 34567, 37777). Never touches printer ports.")
        self.probe_btn.clicked.connect(self._run_active_probe)
        bar.addWidget(self.probe_btn)

        self.ble_btn = QPushButton("Scan Nearby BLE Trackers && Cams")
        self.ble_btn.setToolTip("Passive nearby Bluetooth LE scan for AirTag, SmartTag, Tile, and BLE-advertising mini spy cameras (Linux BlueZ).")
        self.ble_btn.clicked.connect(self._run_ble_scan)
        bar.addWidget(self.ble_btn)
        bar.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        bar.addWidget(close_btn)
        layout.addLayout(bar)

        # Flagged Devices Table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Level", "IP Address", "Name / Vendor", "Ports", "Detection Evidence"])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.doubleClicked.connect(self._on_row_dbl)
        layout.addWidget(self.table, 1)

        # Physical Checklist Tips
        self.ble_lbl = QLabel("")
        self.ble_lbl.setWordWrap(True)
        self.ble_lbl.setVisible(False)
        self.ble_lbl.setObjectName("infoBanner")
        layout.addWidget(self.ble_lbl)

        self.tips_lbl = QLabel("")
        self.tips_lbl.setWordWrap(True)
        self.tips_lbl.setObjectName("infoBanner")
        layout.addWidget(self.tips_lbl)

        self._refresh()

    def _run_active_probe(self) -> None:
        ips = [h.ip for h in self._hosts if h.diff_status != "offline" and h.ip != self._local_ip]
        if not ips:
            return
        self.probe_btn.setEnabled(False)
        self.probe_btn.setText(f"Probing {len(ips)} host(s)...")
        self._worker = _SpyProbeWorker(ips)
        self._worker.done.connect(self._on_probe_done)
        self._worker.start()

    def _on_probe_done(self, found: dict[str, list[int]]) -> None:
        self.probe_btn.setEnabled(True)
        self.probe_btn.setText(f"Re-Probe Covert Camera Ports ({len(SPYCAM_PORTS)} ports)")
        self._extra_ports = found
        self._refresh()

    def _run_ble_scan(self) -> None:
        self.ble_btn.setEnabled(False)
        self.ble_btn.setText("Scanning BLE (5s)...")
        self._ble_worker = _BleScanWorker()
        self._ble_worker.done.connect(self._on_ble_done)
        self._ble_worker.start()

    def _on_ble_done(self, res: dict[str, Any]) -> None:
        self.ble_btn.setEnabled(True)
        self.ble_btn.setText("Scan Nearby BLE Trackers & Cams")
        self.ble_lbl.setVisible(True)
        self._ble_devices = list(res.get("flagged") or [])
        if not res.get("available"):
            self.ble_lbl.setText(f"<b>Nearby BLE Scan:</b> {res.get('note', 'Unavailable')}")
            return
        flagged = res.get("flagged") or []
        tokens = get_theme_tokens()
        if flagged:
            items = "".join(
                f"<li><b>[{d['level'].upper()}] {d['name']}</b> (<code>{d['mac']}</code>"
                + (f" · {d['proximity']}" if d.get("proximity") else "")
                + f") — {d['reason']}</li>"
                for d in flagged[:10]
            )
            self.ble_lbl.setProperty("bannerTone", "warn")
            self.ble_lbl.style().unpolish(self.ble_lbl)
            self.ble_lbl.style().polish(self.ble_lbl)
            self.ble_lbl.setText(f"<span style='color:{tokens.warn_fg};'><b>BLE Tracker / Covert-Cam Alert ({len(flagged)}):</b></span><ul>{items}</ul>")
        else:
            self.ble_lbl.setProperty("bannerTone", "info")
            self.ble_lbl.style().unpolish(self.ble_lbl)
            self.ble_lbl.style().polish(self.ble_lbl)
            self.ble_lbl.setText(
                f"<b>BLE Scan — No tracker/camera signatures seen:</b> {res.get('note', '')} "
                "(Does not rule out non-advertising or powered-off devices.)"
            )

    def _refresh(self) -> None:
        tokens = get_theme_tokens()
        res = analyze_hidden_cameras(
            self._hosts,
            extra_spy_ports=self._extra_ports,
            local_ip=self._local_ip,
            gateway_ip=self._gateway_ip,
        )
        verdict = str(res["verdict"])
        if verdict == "CAMERA DETECTED":
            tone, fg, sym = "danger", tokens.danger_fg, "✖"
        elif "REVIEW" in verdict:
            tone, fg, sym = "warn", tokens.warn_fg, "▲"
        else:
            tone, fg, sym = "info", tokens.ok_fg, "✓"
        self.verdict_card.setProperty("bannerTone", tone)
        self.verdict_card.style().unpolish(self.verdict_card)
        self.verdict_card.style().polish(self.verdict_card)
        self.verdict_lbl.setText(f"<span style='font-size:14pt;font-weight:800;color:{fg};'>{sym} {verdict}</span>")
        self.summary_lbl.setText(res["summary"])

        rows = res["high"] + res["medium"]
        self.table.setRowCount(len(rows))
        for i, item in enumerate(rows):
            lvl_it = QTableWidgetItem("HIGH (CAMERA)" if item["level"] == "high" else "REVIEW (IOT)")
            lvl_it.setData(Qt.UserRole, item["ip"])
            self.table.setItem(i, 0, lvl_it)
            self.table.setItem(i, 1, QTableWidgetItem(item["ip"]))
            self.table.setItem(i, 2, QTableWidgetItem(f"{item['name']} ({item['vendor']})"))
            self.table.setItem(i, 3, QTableWidgetItem(", ".join(str(p) for p in item["ports"][:8]) or "—"))
            self.table.setItem(i, 4, QTableWidgetItem(" • ".join(item["reasons"])))

        tips_html = "<b>Physical Privacy Inspection Tips:</b><ul>" + "".join(f"<li>{t}</li>" for t in res["tips"]) + "</ul>"
        self.tips_lbl.setText(tips_html)

    def _on_row_dbl(self, idx) -> None:
        it = self.table.item(idx.row(), 0)
        if it and self._on_select:
            ip = it.data(Qt.UserRole)
            if ip:
                self._on_select(str(ip))
                self.accept()

    def done(self, result: int) -> None:
        _cleanup_qthread(self._worker)
        _cleanup_qthread(self._ble_worker)
        super().done(result)
