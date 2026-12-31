#!/usr/bin/env python3
"""Build LANsCAN standalone Windows 11 app (PyInstaller) + Setup .exe (Inno Setup 6)."""

from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SVG_PATH = os.path.join(ROOT, "assets", "netscan.svg")
ICO_PATH = os.path.join(ROOT, "netscan", "assets", "lanscan.ico")
OUI_PATH = os.path.join(ROOT, "netscan", "assets", "oui.txt")
ISS_PATH = os.path.join(ROOT, "packaging", "windows", "installer.iss")


def build_ico() -> None:
    """Render assets/netscan.svg into a crisp multi-size Windows .ico using PySide6 + Pillow."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QByteArray, QBuffer, QIODevice
    from PySide6.QtGui import QGuiApplication, QImage, QPainter
    from PySide6.QtSvg import QSvgRenderer
    from PIL import Image

    app = QGuiApplication.instance() or QGuiApplication([])
    renderer = QSvgRenderer(SVG_PATH)
    sizes = [16, 24, 32, 48, 64, 128, 256]
    pil_images = []
    for sz in sizes:
        img = QImage(sz, sz, QImage.Format.Format_ARGB32)
        img.fill(0)
        painter = QPainter(img)
        renderer.render(painter)
        painter.end()
        ba = QByteArray()
        buf = QBuffer(ba)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        img.save(buf, "PNG")
        pil_images.append(Image.open(io.BytesIO(bytes(ba))).convert("RGBA"))

    pil_images[-1].save(ICO_PATH, format="ICO", sizes=[(s, s) for s in sizes])
    print(f"Generated Windows icon: {ICO_PATH}")


def fetch_oui_table() -> None:
    """Download public IEEE MA-L OUI CSV into build-only netscan/assets/oui.txt for offline vendor lookup."""
    url = "https://standards-oui.ieee.org/oui/oui.csv"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "LANsCAN-Builder/1.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
        reader = csv.DictReader(io.StringIO(text))
        count = 0
        with open(OUI_PATH, "w", encoding="utf-8") as out:
            out.write("# Public IEEE MA-L OUI Registry (https://standards-oui.ieee.org/oui/oui.csv)\n")
            for row in reader:
                prefix = (row.get("Assignment") or "").strip().upper()
                org = (row.get("Organization Name") or "").strip()
                if len(prefix) == 6 and org:
                    out.write(f"{prefix}\t{org}\n")
                    count += 1
        print(f"Fetched IEEE OUI database: {count} vendors -> {OUI_PATH}")
    except Exception as e:
        print(f"Warning: could not fetch IEEE OUI table ({e}); continuing without bundled OUI.")


def run_pyinstaller() -> None:
    sep = ";" if sys.platform == "win32" else ":"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name", "LANsCAN",
        "--icon", ICO_PATH,
        "--add-data", f"{os.path.join(ROOT, 'netscan', 'assets')}{sep}netscan/assets",
        "--add-data", f"{os.path.join(ROOT, 'docs', 'USER_MANUAL.md')}{sep}docs",
        "--hidden-import", "zeroconf",
        "--hidden-import", "zeroconf._utils.ipaddress",
        "--hidden-import", "zeroconf._handlers.answers",
        "--hidden-import", "dns.resolver",
        "--hidden-import", "dns.reversename",
        "--hidden-import", "cryptography.x509",
        "--distpath", os.path.join(ROOT, "dist"),
        "--workpath", os.path.join(ROOT, "build", "pyinstaller"),
        os.path.join(ROOT, "main.py"),
    ]
    print("Running PyInstaller:", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


def run_inno_setup() -> None:
    iscc = shutil.which("iscc") or shutil.which("ISCC.exe")
    if not iscc:
        for cand in (
            r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
            r"C:\Program Files\Inno Setup 6\ISCC.exe",
        ):
            if os.path.exists(cand):
                iscc = cand
                break
    if not iscc:
        raise RuntimeError("Inno Setup 6 (ISCC.exe) not found!")
    print("Running Inno Setup:", iscc, ISS_PATH)
    subprocess.run([iscc, ISS_PATH], cwd=ROOT, check=True)


def main() -> int:
    build_ico()
    fetch_oui_table()
    run_pyinstaller()
    run_inno_setup()
    print("Windows build complete! Output in dist/:")
    for fn in os.listdir(os.path.join(ROOT, "dist")):
        if fn.endswith(".exe"):
            print(" ", os.path.join(ROOT, "dist", fn))
    return 0


if __name__ == "__main__":
    sys.exit(main())
