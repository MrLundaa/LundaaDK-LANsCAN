#!/usr/bin/env python3
"""Build macOS .icns icon and patch LANsCAN.app/Contents/Info.plist version metadata."""

from __future__ import annotations

import argparse
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG_PATH = os.path.join(ROOT, "assets", "netscan.svg")
BUNDLE_ID = "io.github.mrlundaa.lanscan"
COPYRIGHT = "Copyright (C) MrLundaa (LundaaDK). Licensed under GPL-3.0-or-later."

ICONSET_SPECS: list[tuple[str, int]] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]


def _render_svg_png(svg_path: str, size: int, out_png: str) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QGuiApplication, QImage, QPainter
    from PySide6.QtSvg import QSvgRenderer

    _app = QGuiApplication.instance() or QGuiApplication([])
    renderer = QSvgRenderer(svg_path)
    if not renderer.isValid():
        raise RuntimeError(f"Failed to load SVG icon: {svg_path}")
    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(0)
    painter = QPainter(img)
    renderer.render(painter)
    painter.end()
    if not img.save(out_png, "PNG"):
        raise RuntimeError(f"Failed to save rendered PNG: {out_png}")


def build_icns(output_path: str, svg_path: str = SVG_PATH) -> str:
    """Render SVG into an Apple .icns icon using macOS iconutil (or Pillow fallback)."""
    output_path = os.path.abspath(output_path)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lanscan_icns_") as tmpdir:
        iconset_dir = os.path.join(tmpdir, "LANsCAN.iconset")
        os.makedirs(iconset_dir, exist_ok=True)
        for filename, px in ICONSET_SPECS:
            _render_svg_png(svg_path, px, os.path.join(iconset_dir, filename))

        iconutil = shutil.which("iconutil")
        if iconutil:
            subprocess.run(
                [iconutil, "-c", "icns", iconset_dir, "-o", output_path],
                check=True,
            )
        else:
            from PIL import Image

            largest = os.path.join(iconset_dir, "icon_512x512@2x.png")
            with Image.open(largest) as im:
                im.convert("RGBA").save(
                    output_path,
                    format="ICNS",
                    sizes=[(16, 16), (32, 32), (64, 64), (128, 128), (256, 256), (512, 512)],
                )
    if not os.path.isfile(output_path) or os.path.getsize(output_path) == 0:
        raise RuntimeError(f"Generated .icns file is missing or empty: {output_path}")
    print(f"Generated macOS icon: {output_path} ({os.path.getsize(output_path)} bytes)")
    return output_path


def patch_info_plist(plist_path: str, version: str) -> dict:
    """Update LANsCAN.app/Contents/Info.plist with real SemVer and bundle metadata."""
    version = version.strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Invalid SemVer {version!r}; expected MAJOR.MINOR.PATCH")
    with open(plist_path, "rb") as f:
        data = plistlib.load(f)
    data["CFBundleShortVersionString"] = version
    data["CFBundleVersion"] = version
    data["CFBundleIdentifier"] = BUNDLE_ID
    data["CFBundleName"] = "LANsCAN"
    data["CFBundleDisplayName"] = "LANsCAN"
    data["NSHumanReadableCopyright"] = COPYRIGHT
    with open(plist_path, "wb") as f:
        plistlib.dump(data, f, fmt=plistlib.FMT_XML, sort_keys=True)
    with open(plist_path, "rb") as f:
        verified = plistlib.load(f)
    assert verified.get("CFBundleShortVersionString") == version
    assert verified.get("CFBundleVersion") == version
    assert verified.get("CFBundleIdentifier") == BUNDLE_ID
    print(
        f"Patched Info.plist ({plist_path}): "
        f"CFBundleShortVersionString={version}, CFBundleVersion={version}, "
        f"CFBundleIdentifier={BUNDLE_ID}"
    )
    return verified


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build macOS .icns icon or patch Info.plist.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_icon = sub.add_parser("icon", help="Render assets/netscan.svg to an .icns file")
    p_icon.add_argument("output", help="Destination .icns file path")
    p_icon.add_argument("--svg", default=SVG_PATH, help="Source SVG icon path")

    p_plist = sub.add_parser("patch-plist", help="Patch Info.plist version and bundle metadata")
    p_plist.add_argument("plist", help="Path to LANsCAN.app/Contents/Info.plist")
    p_plist.add_argument("version", help="Release SemVer (e.g. 2.0.13)")

    args = parser.parse_args(argv)
    if args.command == "icon":
        build_icns(args.output, svg_path=args.svg)
    elif args.command == "patch-plist":
        patch_info_plist(args.plist, args.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
