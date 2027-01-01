"""In-App Offline User Manual & Setup Guide Viewer Dialog (PySide6).

Loads `docs/USER_MANUAL.md` (with an embedded offline fallback summary if packaged without docs/)
and renders it cleanly with clickable section jump buttons across Linux, Windows 11, and macOS.
"""

from __future__ import annotations

import os
import sys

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
    ("1. Quick Start & Install", "1. Quick Start & Installation"),
    ("2. Scan Modes & OT-Safe", "2. Scan Modes Explained"),
    ("3. Categories & Theme", "3. Device Categories"),
    ("4. Baselines & Watch Mode", "4. Per-Network Memory"),
    ("5. Topology, Wi-Fi & Proxmox", "5. Interactive Editable Network Topology Map"),
    ("6. Switch Panel (SNMP)", "6. Visual Switch Front-Panel"),
    ("7. IPAM, DHCP & IP History", "7. Visual `/24` IPAM Grid"),
    ("8. Wi-Fi & 2D Heatmap", "8. Wi-Fi Channel Congestion"),
    ("9. Toolbox & Speed Tests", "9. Sysadmin Diagnostic Toolbox"),
    ("10. Security, KEV & Quarantine", "10. Security Auditing"),
    ("11. Remote & Deep Inventory", "11. Host Remote Actions"),
    ("12. Enterprise, PCAP & MQTT", "12. Enterprise Monitor"),
    ("13. 24/7 Hub & Android Sync", "13. 24/7 Self-Hosted LANsCAN Web Hub"),
    ("14. Headless CLI & MCP", "14. Headless CLI"),
    ("15. Independence & FAQ", "15. Independence, Printer Safety"),
]

_FALLBACK_MANUAL = """# LANsCAN — Quick-Start Manual & Setup Guide

- **Interactive Topology Map:** Drag any device to move it; right-click any device to connect it to a Switch / AP / Gateway and choose Wired (LAN) vs Wireless (Wi-Fi); click **Auto-Link Switches (SNMP)** to map physical switch ports automatically.
- **Visual Switch Front-Panel:** Enable read-only SNMP (UDP 161) on your managed switch (UniFi, Cisco, TP-Link, Netgear, MikroTik, Aruba), select the switch IP, enter your community/SNMPv3 credentials, and click **Query Switch**.
- **2D Wi-Fi Floorplan Heatmap:** Load any PNG/JPG floorplan (or use the blank grid), stand near your router for Pin #1, walk room-to-room pausing 3s per room, tap/click 5–10 spots, and export PNG.
- **LAN vs WAN Speed Test:** Use the 1-Tap WAN Speed & Bufferbloat test with zero setup. For Local LAN Speed Test, start the SpeedTest Server (`:5209`) on a LANsCAN Desktop PC first, then connect from Android or another PC using that PC's LAN IP.
- **Passive Traffic Sensor:** Silently watches ARP/mDNS/SSDP and only logs when a brand-new unseen device joins or an existing IP changes MAC.
"""


def load_user_manual_markdown() -> str:
    """Locate and read `docs/USER_MANUAL.md` across dev tree, PyInstaller bundles, and Linux packages."""
    candidates: list[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "docs", "USER_MANUAL.md"))
    pkg_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    candidates.extend([
        os.path.join(pkg_root, "docs", "USER_MANUAL.md"),
        os.path.join(sys.prefix, "share", "doc", "lanscan", "USER_MANUAL.md"),
        "/app/lib/lanscan/docs/USER_MANUAL.md",
        "/app/share/doc/lanscan/USER_MANUAL.md",
        "/usr/lib/lanscan/docs/USER_MANUAL.md",
        "/usr/share/doc/lanscan/USER_MANUAL.md",
        os.path.join(os.getcwd(), "docs", "USER_MANUAL.md"),
    ])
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
