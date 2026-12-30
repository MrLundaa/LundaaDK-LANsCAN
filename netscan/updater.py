"""Lightweight GitHub Releases update checker for LANsCAN (zero telemetry, read-only public API)."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from typing import Any

from . import __version__

GITHUB_API_LATEST = "https://api.github.com/repos/MrLundaa/LundaaDK-LANsCAN/releases/latest"
RELEASES_PAGE_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN/releases/latest"
_SEMVER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")


def parse_semver(version: str) -> tuple[int, int, int]:
    m = _SEMVER_RE.search(version or "")
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_newer_version(latest: str, current: str = __version__) -> bool:
    return parse_semver(latest) > parse_semver(current)


def _pick_platform_asset(assets: list[dict[str, Any]]) -> tuple[str, str]:
    """Return (asset_name, download_url) best matching the user's current OS/distro."""
    if not assets:
        return "", ""

    def find_suffix(suffix: str) -> tuple[str, str] | None:
        for a in assets:
            name = str(a.get("name", ""))
            url = str(a.get("browser_download_url", ""))
            if name.lower().endswith(suffix.lower()) and url:
                return name, url
        return None

    if sys.platform == "win32":
        hit = find_suffix(".exe")
        if hit:
            return hit
    elif sys.platform.startswith("linux"):
        os_rel = ""
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                os_rel = f.read().lower()
        except Exception:
            pass
        if any(k in os_rel for k in ("arch", "cachyos", "manjaro", "endeavouros")):
            hit = find_suffix(".pkg.tar.zst")
            if hit:
                return hit
        elif any(k in os_rel for k in ("ubuntu", "debian", "mint", "pop")):
            hit = find_suffix(".deb")
            if hit:
                return hit
        elif any(k in os_rel for k in ("fedora", "rhel", "centos", "rocky", "alma", "suse")):
            hit = find_suffix(".rpm")
            if hit:
                return hit
        for sfx in (".pkg.tar.zst", ".deb", ".rpm", ".whl"):
            hit = find_suffix(sfx)
            if hit:
                return hit

    return "", ""


def check_latest_release(current_version: str = __version__, timeout: float = 5.0) -> dict[str, Any]:
    """Query GitHub's latest release endpoint and compare against current_version.

    Raises on network/HTTP errors when called manually; background callers can safely catch exceptions.
    """
    req = urllib.request.Request(
        GITHUB_API_LATEST,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"LANsCAN/{current_version}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(131072).decode("utf-8", errors="ignore"))

    tag = str(data.get("tag_name", "")).strip()
    latest = tag.lstrip("vV")
    release_url = str(data.get("html_url", "")).strip() or RELEASES_PAGE_URL
    notes = str(data.get("body", "")).strip()
    published = str(data.get("published_at", "")).strip()[:10]
    assets = data.get("assets", []) if isinstance(data.get("assets"), list) else []
    asset_name, download_url = _pick_platform_asset(assets)

    return {
        "current_version": current_version,
        "latest_version": latest,
        "tag_name": tag or f"v{latest}",
        "has_update": is_newer_version(latest, current_version),
        "release_url": release_url,
        "download_url": download_url or release_url,
        "asset_name": asset_name,
        "notes": notes,
        "published_at": published,
    }
