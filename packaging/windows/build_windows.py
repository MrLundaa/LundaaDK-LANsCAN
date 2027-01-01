#!/usr/bin/env python3
"""Build LANsCAN standalone Windows 11 app (PyInstaller) + Setup .exe (Inno Setup 6)."""

from __future__ import annotations

import csv
import io
import os
import re
import shutil
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SVG_PATH = os.path.join(ROOT, "assets", "netscan.svg")
ICO_PATH = os.path.join(ROOT, "netscan", "assets", "lanscan.ico")
OUI_PATH = os.path.join(ROOT, "netscan", "assets", "oui.txt")
ISS_PATH = os.path.join(ROOT, "packaging", "windows", "installer.iss")
VERSION_PATH = os.path.join(ROOT, "VERSION")
VERSION_INFO_PATH = os.path.join(ROOT, "build", "pyinstaller", "version_info.txt")


def read_version() -> tuple[str, tuple[int, int, int, int]]:
    """Read SemVer from VERSION and return (ver_str, (major, minor, patch, 0))."""
    with open(VERSION_PATH, "r", encoding="utf-8") as f:
        ver = f.read().strip()
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ver)
    if not m:
        raise ValueError(f"Invalid VERSION {ver!r}; expected MAJOR.MINOR.PATCH")
    return ver, (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0)


def generate_version_file(output_path: str = VERSION_INFO_PATH) -> str:
    """Generate a PyInstaller VSVersionInfo file so LANsCAN.exe embeds PE version metadata."""
    ver, ver_tuple = read_version()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    content = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={ver_tuple},
    prodvers={ver_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
      StringTable(
        '040904B0',
        [StringStruct('CompanyName', 'MrLundaa (LundaaDK)'),
         StringStruct('FileDescription', 'LANsCAN - Multi-Layer Local Network Scanner & Security Auditor'),
         StringStruct('FileVersion', '{ver}.0'),
         StringStruct('InternalName', 'LANsCAN'),
         StringStruct('LegalCopyright', 'Copyright (C) MrLundaa (LundaaDK) - GPL-3.0-or-later'),
         StringStruct('OriginalFilename', 'LANsCAN.exe'),
         StringStruct('ProductName', 'LANsCAN'),
         StringStruct('ProductVersion', '{ver}')])
      ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"Generated Windows PE version info ({ver}): {output_path}")
    return output_path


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


def run_pyinstaller(version_file: str) -> None:
    sep = ";" if sys.platform == "win32" else ":"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name", "LANsCAN",
        "--icon", ICO_PATH,
        "--version-file", version_file,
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
    version_file = generate_version_file()
    run_pyinstaller(version_file)
    run_inno_setup()
    print("Windows build complete! Output in dist/:")
    for fn in os.listdir(os.path.join(ROOT, "dist")):
        if fn.endswith(".exe"):
            print(" ", os.path.join(ROOT, "dist", fn))
    return 0


if __name__ == "__main__":
    sys.exit(main())
