#!/usr/bin/env python3
"""Verify that VERSION matches every code, packaging, README, Flatpak, Android, and CHANGELOG reference."""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

README_ASSET_PATTERNS: list[tuple[str, str]] = [
    ("Android APK", r"LANsCAN-(\d+\.\d+\.\d+)-android\.apk"),
    ("Android Play AAB", r"LANsCAN-(\d+\.\d+\.\d+)-android-play\.aab"),
    ("Windows Setup", r"LANsCAN-Setup-(\d+\.\d+\.\d+)-x64\.exe"),
    ("Windows Portable", r"LANsCAN-Portable-(\d+\.\d+\.\d+)-win64\.zip"),
    ("macOS DMG", r"LANsCAN-(\d+\.\d+\.\d+)-macos\.dmg"),
    ("Arch package", r"lanscan-(\d+\.\d+\.\d+)-1-any\.pkg\.tar\.zst"),
    ("Debian package", r"lanscan_(\d+\.\d+\.\d+)_all\.deb"),
    ("RPM package", r"lanscan-(\d+\.\d+\.\d+)-1\.\*\.noarch\.rpm"),
    ("Python wheel", r"lanscan-(\d+\.\d+\.\d+)-py3-none-any\.whl"),
]


def check_consistency(root: str = ROOT, expected_tag: str | None = None) -> tuple[str, list[str]]:
    errors: list[str] = []
    ver_path = os.path.join(root, "VERSION")
    with open(ver_path, "r", encoding="utf-8") as f:
        ver = f.read().strip()

    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ver)
    if not m:
        return ver, [f"VERSION contains invalid SemVer: {ver!r}"]

    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    expected_ver_code = major * 10000 + minor * 100 + patch

    if expected_tag and expected_tag.startswith("v") and expected_tag != f"v{ver}":
        errors.append(f"Git tag {expected_tag!r} does not match VERSION {ver!r} (expected v{ver})")

    exact_checks: list[tuple[str, str]] = [
        ("netscan/__init__.py", f'__version__ = "{ver}"'),
        ("pyproject.toml", f'version = "{ver}"'),
        ("packaging/arch/PKGBUILD", f"pkgver={ver}"),
        ("packaging/deb/control.in", f"Version: {ver}"),
        ("packaging/rpm/lanscan.spec", f"Version:        {ver}"),
        ("packaging/windows/installer.iss", f'#define MyAppVersion "{ver}"'),
        ("android/app/build.gradle.kts", f'versionName = "{ver}"'),
        ("android/app/build.gradle.kts", f"versionCode = {expected_ver_code}"),
        (
            "packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml",
            f'<release version="{ver}"',
        ),
        (
            "packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml",
            "<launchable type=\"desktop-id\">io.github.mrlundaa.LANsCAN.desktop</launchable>",
        ),
        ("README.md", f"**Current Version:** `{ver}`"),
        ("CHANGELOG.md", f"## [{ver}]"),
    ]

    for rel_path, expected in exact_checks:
        full = os.path.join(root, rel_path)
        if not os.path.isfile(full):
            errors.append(f"Missing required file: {rel_path}")
            continue
        with open(full, "r", encoding="utf-8") as f:
            txt = f.read()
        if expected not in txt:
            errors.append(f"{rel_path} missing expected string {expected!r}")

    readme_path = os.path.join(root, "README.md")
    if os.path.isfile(readme_path):
        with open(readme_path, "r", encoding="utf-8") as f:
            readme_txt = f.read()
        for label, pattern in README_ASSET_PATTERNS:
            found = re.findall(pattern, readme_txt)
            if not found:
                errors.append(f"README.md missing download/install reference for {label}")
            else:
                stale = [v for v in found if v != ver]
                if stale:
                    errors.append(
                        f"README.md has stale version(s) {stale} for {label} (expected {ver})"
                    )

    return ver, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check LANsCAN version consistency across all files.")
    parser.add_argument("--root", default=ROOT, help="Repository root path")
    parser.add_argument("--tag", default="", help="Optional Git tag name (e.g. v2.0.13) to match against VERSION")
    args = parser.parse_args(argv)

    ver, errors = check_consistency(root=args.root, expected_tag=args.tag or None)
    if errors:
        print(f"Version consistency check FAILED for VERSION {ver}:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"All packaging, Android, Flatpak, README, and CHANGELOG files match VERSION {ver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
