"""In-App Offline User Manual & Setup Guide Viewer Dialog (PySide6).

Loads `docs/USER_MANUAL.md` (with an embedded offline fallback summary if packaged without docs/)
and renders it cleanly with clickable section jump buttons across Linux, Windows 11, and macOS.
"""

from __future__ import annotations

import os

from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
)


_MANUAL_SECTIONS: list[tuple[str, str]] = [
    ("1. Quick Start", "1. Quick Start"),
    ("2. Scan Modes", "2. Scan Modes Explained"),
    ("3. Editable Topology Map", "3. Interactive Editable Network Topology Map"),
    ("4. Switch Panel (SNMP Setup)", "4. Visual Switch Front-Panel"),
    ("5. IPAM Grid & DHCP Sync", "5. Visual `/24` IPAM Subnet Grid"),
    ("6. Wi-Fi & 2D Heatmap Guide", "6. Wi-Fi Analyzer & 2D Wi-Fi Floorplan Signal Heatmap"),
    ("7. Toolbox & Speed Tests", "7. Sysadmin Diagnostic Toolbox"),
    ("8. Security, CVEs & Spy-Cam", "8. Security Auditing"),
    ("9. Remote Actions & Backups", "9. Host Remote Actions"),
    ("10. Web Agent, Grafana & MCP", "10. 24/7 Self-Hosted Web Dashboard"),
    ("11. Troubleshooting & FAQ", "11. Troubleshooting & FAQ"),
]

_FALLBACK_MANUAL = """# LANsCAN — Quick-Start Manual & Setup Guide

- **Interactive Topology Map:** Drag any device to move it; right-click any device to connect it to a Switch / AP / Gateway and choose Wired (LAN) vs Wireless (Wi-Fi); click **Auto-Link Switches (SNMP)** to map physical switch ports automatically.
- **Visual Switch Front-Panel:** Enable read-only SNMP (UDP 161) on your managed switch (UniFi, Cisco, TP-Link, Netgear, MikroTik, Aruba), select the switch IP, enter your community/SNMPv3 credentials, and click **Query Switch**.
- **2D Wi-Fi Floorplan Heatmap:** Load any PNG/JPG floorplan (or use the blank grid), stand near your router for Pin #1, walk room-to-room pausing 3s per room, tap/click 5–10 spots, and export PNG.
- **LAN vs WAN Speed Test:** Use the 1-Tap WAN Speed & Bufferbloat test with zero setup. For Local LAN Speed Test, start the SpeedTest Server (`:5209`) on a LANsCAN Desktop PC first, then connect from Android or another PC using that PC's LAN IP.
- **Passive Traffic Sensor:** Silently watches ARP/mDNS/SSDP and only logs when a brand-new unseen device joins or an existing IP changes MAC.
"""


def load_user_manual_markdown() -> str:
    """Locate and read `docs/USER_MANUAL.md` relative to the package root, with safe embedded fallback."""
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "docs", "USER_MANUAL.md"),
        os.path.join(os.getcwd(), "docs", "USER_MANUAL.md"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    txt = f.read()
                if txt.strip():
                    return txt
            except Exception:
                pass
    return _FALLBACK_MANUAL


class UserManualDialog(QDialog):
    """Cross-platform offline User Manual & Setup Guide viewer (Linux, Windows 11, macOS)."""

    def __init__(self, initial_section: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — User Manual & Setup Guides")
        self.resize(1020, 700)
        self._raw_md = load_user_manual_markdown()

        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        top.addWidget(QLabel("<b>LANsCAN User Manual &amp; Feature Setup Guides</b> <small style='opacity:0.75;'>(Offline · Linux / Windows 11 / macOS / Android / Web Agent)</small>"))
        top.addStretch(1)
        layout.addLayout(top)

        splitter = QSplitter()
        self.nav = QListWidget()
        self.nav.setMaximumWidth(250)
        for label, _ in _MANUAL_SECTIONS:
            self.nav.addItem(label)
        self.nav.currentRowChanged.connect(self._on_section_picked)
        splitter.addWidget(self.nav)

        self.viewer = QTextBrowser()
        self.viewer.setOpenExternalLinks(True)
        self.viewer.setMarkdown(self._raw_md)
        splitter.addWidget(self.viewer)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.75;'>Full Markdown manual also saved in <code>docs/USER_MANUAL.md</code>.</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

        if initial_section:
            for idx, (_, anchor) in enumerate(_MANUAL_SECTIONS):
                if initial_section.lower() in anchor.lower():
                    self.nav.setCurrentRow(idx)
                    break

    def _on_section_picked(self, row: int) -> None:
        if 0 <= row < len(_MANUAL_SECTIONS):
            needle = _MANUAL_SECTIONS[row][1]
            # Scroll viewer to the matching heading text
            self.viewer.moveCursor(self.viewer.textCursor().MoveOperation.Start)
            self.viewer.find(needle)
