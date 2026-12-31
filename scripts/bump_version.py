#!/usr/bin/env python3
"""Semantic version bumper for LANsCAN (MAJOR.MINOR.PATCH).

Usage:
    python3 scripts/bump_version.py --patch          # 0.0.1 -> 0.0.2
    python3 scripts/bump_version.py --minor          # 0.0.1 -> 0.1.0
    python3 scripts/bump_version.py --major          # 0.0.1 -> 1.0.0
    python3 scripts/bump_version.py --set 0.2.0      # explicit version
"""

from __future__ import annotations

import argparse
import datetime
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def read_current_version() -> str:
    vpath = os.path.join(ROOT, "VERSION")
    with open(vpath, "r", encoding="utf-8") as f:
        v = f.read().strip()
    if not SEMVER_RE.match(v):
        raise ValueError(f"Invalid current VERSION: {v!r}")
    return v


def compute_next(current: str, part: str | None, explicit: str | None) -> str:
    if explicit:
        if not SEMVER_RE.match(explicit):
            raise ValueError(f"Invalid SemVer: {explicit!r} (expected MAJOR.MINOR.PATCH)")
        return explicit
    major, minor, patch = (int(x) for x in current.split("."))
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    if part == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError("Specify --major, --minor, --patch, or --set X.Y.Z")


def replace_in_file(rel_path: str, pattern: str, replacement: str, count: int = 1) -> bool:
    full = os.path.join(ROOT, rel_path)
    if not os.path.exists(full):
        return False
    with open(full, "r", encoding="utf-8") as f:
        old = f.read()
    new, matched = re.subn(pattern, replacement, old, count=count, flags=re.MULTILINE)
    if matched == 0:
        return False
    if new != old:
        with open(full, "w", encoding="utf-8") as f:
            f.write(new)
    return True


def prepend_flatpak_release(new_ver: str) -> bool:
    rel_path = "packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml"
    full = os.path.join(ROOT, rel_path)
    if not os.path.exists(full):
        return False
    with open(full, "r", encoding="utf-8") as f:
        old = f.read()
    if f'<release version="{new_ver}"' in old:
        return False
    today = datetime.date.today().isoformat()
    entry = f'    <release version="{new_ver}" date="{today}"/>\n'
    new, matched = re.subn(r"(<releases>\s*\n)", rf"\g<1>{entry}", old, count=1)
    if matched == 0:
        return False
    with open(full, "w", encoding="utf-8") as f:
        f.write(new)
    return True


def update_changelog(new_ver: str) -> None:
    cpath = os.path.join(ROOT, "CHANGELOG.md")
    if not os.path.exists(cpath):
        return
    with open(cpath, "r", encoding="utf-8") as f:
        txt = f.read()
    if f"## [{new_ver}]" in txt:
        return
    today = datetime.date.today().isoformat()
    entry = f"## [{new_ver}] - {today}\n\n### Changed\n- Version bump to {new_ver}.\n\n"
    m = re.search(r"^## \[", txt, flags=re.MULTILINE)
    if m:
        txt = txt[:m.start()] + entry + txt[m.start():]
    else:
        txt = txt.rstrip() + "\n\n" + entry
    with open(cpath, "w", encoding="utf-8") as f:
        f.write(txt)


def main() -> int:
    parser = argparse.ArgumentParser(description="Bump LANsCAN semantic version across all code and packaging files.")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--major", action="store_true", help="Increment MAJOR (X.0.0)")
    grp.add_argument("--minor", action="store_true", help="Increment MINOR (0.X.0)")
    grp.add_argument("--patch", action="store_true", help="Increment PATCH (0.0.X)")
    grp.add_argument("--set", dest="explicit", help="Set explicit MAJOR.MINOR.PATCH")
    parser.add_argument("--no-changelog", action="store_true", help="Do not prepend entry to CHANGELOG.md")
    args = parser.parse_args()

    cur = read_current_version()
    part = "major" if args.major else ("minor" if args.minor else ("patch" if args.patch else None))
    nxt = compute_next(cur, part, args.explicit)

    with open(os.path.join(ROOT, "VERSION"), "w", encoding="utf-8") as f:
        f.write(nxt + "\n")

    # Compute integer Android versionCode from SemVer: major*10000 + minor*100 + patch
    maj_i, min_i, pat_i = (int(x) for x in nxt.split("."))
    ver_code = maj_i * 10000 + min_i * 100 + pat_i

    targets = [
        ("netscan/__init__.py", r'^__version__\s*=\s*"[^"]+"', f'__version__ = "{nxt}"', 1),
        ("pyproject.toml", r'^version\s*=\s*"[^"]+"', f'version = "{nxt}"', 1),
        ("packaging/arch/PKGBUILD", r"^pkgver=.*$", f"pkgver={nxt}", 1),
        ("packaging/rpm/lanscan.spec", r"^Version:\s*.*$", f"Version:        {nxt}", 1),
        ("packaging/deb/control.in", r"^Version:\s*.*$", f"Version: {nxt}", 1),
        ("packaging/windows/installer.iss", r'^#define MyAppVersion "[^"]+"', f'#define MyAppVersion "{nxt}"', 1),
        ("android/app/build.gradle.kts", r'versionName\s*=\s*"[^"]+"', f'versionName = "{nxt}"', 1),
        ("android/app/build.gradle.kts", r"versionCode\s*=\s*\d+", f"versionCode = {ver_code}", 1),
        ("README.md", r"(\*\*Current Version:\*\*\s*`)[^`]+(`)", rf"\g<1>{nxt}\g<2>", 1),
        ("README.md", r"(LANsCAN-)\d+\.\d+\.\d+(-android\.apk)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(LANsCAN-)\d+\.\d+\.\d+(-android-play\.aab)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(LANsCAN-Setup-)\d+\.\d+\.\d+(-x64\.exe)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(LANsCAN-Portable-)\d+\.\d+\.\d+(-win64\.zip)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(LANsCAN-)\d+\.\d+\.\d+(-macos\.dmg)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(lanscan-)\d+\.\d+\.\d+(-1-any\.pkg\.tar\.zst)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(lanscan_)\d+\.\d+\.\d+(_all\.deb)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(lanscan-)\d+\.\d+\.\d+(-1\.\*\.noarch\.rpm)", rf"\g<1>{nxt}\g<2>", 0),
        ("README.md", r"(lanscan-)\d+\.\d+\.\d+(-py3-none-any\.whl)", rf"\g<1>{nxt}\g<2>", 0),
    ]
    updated = ["VERSION"]
    for rel, pat, rep, cnt in targets:
        if replace_in_file(rel, pat, rep, count=cnt):
            if rel not in updated:
                updated.append(rel)

    if prepend_flatpak_release(nxt):
        updated.append("packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml")

    if not args.no_changelog:
        update_changelog(nxt)
        updated.append("CHANGELOG.md")

    print(f"Bumped LANsCAN version: {cur} -> {nxt}")
    for u in updated:
        print(f"  updated: {u}")
    print(f"\nNext steps:\n  git add -A && git commit -m 'Release v{nxt}' && git tag v{nxt} && git push origin main --tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
