#!/usr/bin/env python3
"""NetScan GUI entry point."""

from __future__ import annotations

import os
import sys

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from netscan.ui.main_window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("LundaaDK-LANsCAN")
    app.setApplicationDisplayName("LundaaDK-LANsCAN")
    app.setOrganizationName("LundaaDK")
    # Proper Wayland/KDE taskbar icon & grouping matching netscan.desktop
    QGuiApplication.setDesktopFileName("netscan")

    base_dir = os.path.dirname(os.path.abspath(__file__))
    icon_path = os.path.join(base_dir, "assets", "netscan.svg")

    win = MainWindow(icon_path=icon_path)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
