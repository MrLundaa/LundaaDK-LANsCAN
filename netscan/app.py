"""Universal application entrypoint for LANsCAN (supports source checkout, pip/wheel, deb, rpm, Arch, Flatpak, AppImage)."""

from __future__ import annotations

import argparse
import os
import sys

from . import __app_name__, __author__, __license__, __version__


def find_icon_path() -> str:
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    meipass = getattr(sys, "_MEIPASS", "")
    candidates = [
        os.path.join(meipass, "netscan", "assets", "lanscan.ico") if meipass and sys.platform == "win32" else "",
        os.path.join(meipass, "netscan", "assets", "netscan.svg") if meipass else "",
        os.path.join(pkg_dir, "assets", "lanscan.ico") if sys.platform == "win32" else "",
        os.path.join(pkg_dir, "assets", "netscan.svg"),
        os.path.join(os.path.dirname(pkg_dir), "assets", "netscan.svg"),
        "/usr/share/icons/hicolor/scalable/apps/lanscan.svg",
        "/usr/share/pixmaps/lanscan.svg",
    ]
    for p in candidates:
        if p and os.path.exists(p):
            return p
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lanscan",
        description=f"{__app_name__} v{__version__} — Multi-layer local network scanner & security auditor",
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"{__app_name__} {__version__} by {__author__} ({__license__})",
    )
    parser.parse_args(argv)

    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication
    from .ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationDisplayName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setOrganizationName(__app_name__)
    QGuiApplication.setDesktopFileName("lanscan")

    win = MainWindow(icon_path=find_icon_path())
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
