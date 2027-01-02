#!/usr/bin/env python3
"""Build the static GitHub Pages showcase site into an output directory (default: _site)."""

from __future__ import annotations

import argparse
import datetime
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ASSET_COPIES: list[tuple[str, str]] = [
    ("packaging/android/play-store/icon-512.png", "assets/icon-512.png"),
    ("docs/screenshots/desktop-hosts-dark.png", "assets/desktop-hosts-dark.png"),
    ("docs/screenshots/desktop-topology-dark.png", "assets/desktop-topology-dark.png"),
    ("docs/screenshots/desktop-ipam-dark.png", "assets/desktop-ipam-dark.png"),
    ("docs/screenshots/social-preview-1280x640.png", "assets/social-preview-1280x640.png"),
    ("packaging/android/play-store/screenshots/phone/08-hosts-dark.png", "assets/phone-08-hosts-dark.png"),
    ("packaging/android/play-store/screenshots/phone/03-health.png", "assets/phone-03-health.png"),
    ("packaging/android/play-store/screenshots/phone/05-ipam.png", "assets/phone-05-ipam.png"),
    ("packaging/android/play-store/screenshots/phone/07-topology-dark.png", "assets/phone-07-topology-dark.png"),
    ("packaging/android/play-store/screenshots/tablet-10in/01-hosts.png", "assets/tablet-01-hosts.png"),
    ("packaging/android/play-store/screenshots/tablet-10in/07-topology-dark.png", "assets/tablet-07-topology-dark.png"),
]


def build_site(root: str = ROOT, out_dir: str | None = None) -> str:
    out = out_dir or os.path.join(root, "_site")
    with open(os.path.join(root, "VERSION"), "r", encoding="utf-8") as f:
        version = f.read().strip()
    today = datetime.date.today().isoformat()

    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(os.path.join(out, "assets"), exist_ok=True)

    # Render templates from site/
    site_src = os.path.join(root, "site")
    for fn in ("index.html", "robots.txt", "sitemap.xml"):
        src_p = os.path.join(site_src, fn)
        with open(src_p, "r", encoding="utf-8") as f:
            txt = f.read()
        txt = txt.replace("{{VERSION}}", version).replace("{{TODAY}}", today)
        with open(os.path.join(out, fn), "w", encoding="utf-8") as f:
            f.write(txt)

    # Create .nojekyll so GitHub Pages serves everything verbatim
    with open(os.path.join(out, ".nojekyll"), "w", encoding="utf-8") as f:
        f.write("")

    # Copy existing screenshots & icon without duplicating binaries in git
    for src_rel, dst_rel in ASSET_COPIES:
        src_p = os.path.join(root, src_rel)
        if not os.path.isfile(src_p):
            raise FileNotFoundError(f"Missing required site asset: {src_rel}")
        dst_p = os.path.join(out, dst_rel)
        os.makedirs(os.path.dirname(dst_p), exist_ok=True)
        shutil.copy2(src_p, dst_p)

    # Verify every local assets/... reference in index.html exists in out
    with open(os.path.join(out, "index.html"), "r", encoding="utf-8") as f:
        html = f.read()
    assert "{{VERSION}}" not in html, "Unreplaced {{VERSION}} placeholder in index.html"
    missing = [
        m.group(1)
        for m in re.finditer(r'(?:src|href)="(assets/[^"]+)"', html)
        if not os.path.isfile(os.path.join(out, m.group(1)))
    ]
    if missing:
        raise FileNotFoundError(f"index.html references missing built assets: {missing}")

    print(f"Built LANsCAN GitHub Pages site v{version} -> {out} ({len(ASSET_COPIES)} assets verified)")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build LANsCAN static GitHub Pages showcase site.")
    parser.add_argument("--out", default="", help="Output directory (defaults to <repo>/_site)")
    args = parser.parse_args(argv)
    build_site(ROOT, args.out or None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
