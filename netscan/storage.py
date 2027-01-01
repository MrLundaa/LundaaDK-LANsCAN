"""Settings, customizable color themes, host annotations, and scan history/diff storage."""

from __future__ import annotations

import copy
import datetime
import ipaddress
import json
import os
import re
import sys
from typing import Any

from .models import (
    CATEGORIES,
    CATEGORY_LABELS,
    CATEGORY_SHORT_LABELS,
    DEFAULT_COLORS,
    HostRecord,
    normalize_category_key,
)

if sys.platform == "win32":
    CONFIG_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "LANsCAN")
else:
    CONFIG_DIR = os.path.expanduser("~/.config/netscan")
SETTINGS_PATH = os.path.join(CONFIG_DIR, "settings.json")
ANNOTATIONS_PATH = os.path.join(CONFIG_DIR, "annotations.json")
NETWORKS_PATH = os.path.join(CONFIG_DIR, "networks.json")
TIMELINE_PATH = os.path.join(CONFIG_DIR, "timeline.json")
UPTIME_PATH = os.path.join(CONFIG_DIR, "uptime.json")
SITES_PATH = os.path.join(CONFIG_DIR, "remote_sites.json")
IP_HISTORY_PATH = os.path.join(CONFIG_DIR, "ip_history.json")
WATCHDOG_SNAPSHOTS_PATH = os.path.join(CONFIG_DIR, "watchdog_snapshots.json")
HISTORY_DIR = os.path.join(CONFIG_DIR, "history")
PORTABLE_MODE = False
PORTABLE_MARKER_NAME = "lanscan_portable.marker"


def _apply_config_dir(new_dir: str) -> None:
    """Update CONFIG_DIR and all derived storage paths atomically (used by Portable USB Mode)."""
    global CONFIG_DIR, SETTINGS_PATH, ANNOTATIONS_PATH, NETWORKS_PATH
    global TIMELINE_PATH, UPTIME_PATH, SITES_PATH, IP_HISTORY_PATH, WATCHDOG_SNAPSHOTS_PATH, HISTORY_DIR
    CONFIG_DIR = os.path.abspath(new_dir)
    SETTINGS_PATH = os.path.join(CONFIG_DIR, "settings.json")
    ANNOTATIONS_PATH = os.path.join(CONFIG_DIR, "annotations.json")
    NETWORKS_PATH = os.path.join(CONFIG_DIR, "networks.json")
    TIMELINE_PATH = os.path.join(CONFIG_DIR, "timeline.json")
    UPTIME_PATH = os.path.join(CONFIG_DIR, "uptime.json")
    SITES_PATH = os.path.join(CONFIG_DIR, "remote_sites.json")
    IP_HISTORY_PATH = os.path.join(CONFIG_DIR, "ip_history.json")
    WATCHDOG_SNAPSHOTS_PATH = os.path.join(CONFIG_DIR, "watchdog_snapshots.json")
    HISTORY_DIR = os.path.join(CONFIG_DIR, "history")


def detect_portable_base_dir() -> str | None:
    """Detect Portable USB Mode via LANSCAN_PORTABLE env var or `lanscan_portable.marker` file."""
    env_val = (os.environ.get("LANSCAN_PORTABLE") or "").strip().lower()
    if env_val in ("1", "true", "yes"):
        return os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else os.getcwd()
    candidates = [
        os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else "",
        os.getcwd(),
    ]
    for base in candidates:
        if base and os.path.isfile(os.path.join(base, PORTABLE_MARKER_NAME)):
            return base
    return None


def enable_portable_mode(base_dir: str | None = None) -> str:
    """Activate Zero-Install Portable USB Mode, storing all data under `<base_dir>/lanscan_data`."""
    global PORTABLE_MODE
    root = base_dir or (
        os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else os.getcwd()
    )
    data_dir = os.path.join(os.path.abspath(root), "lanscan_data")
    _apply_config_dir(data_dir)
    PORTABLE_MODE = True
    _ensure_dirs()
    return data_dir


def is_portable_mode() -> bool:
    return PORTABLE_MODE


# Auto-activate Portable USB Mode if marker file or env var is present on import
_auto_portable_root = detect_portable_base_dir()
if _auto_portable_root:
    enable_portable_mode(_auto_portable_root)


def _ensure_dirs() -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(HISTORY_DIR, exist_ok=True)


def _atomic_write_json(path: str, data: Any, ensure_ascii: bool = False, mode: int | None = None) -> None:
    """Crash-safe atomic JSON write via sibling temp file + os.replace()."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=ensure_ascii)
        if mode is not None and os.name == "posix":
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def _merge_colors(saved: dict[str, Any] | None, custom_categories: list[dict[str, str]] | None = None) -> dict[str, dict[str, str]]:
    merged = copy.deepcopy(DEFAULT_COLORS)
    if isinstance(saved, dict):
        for section, defaults in merged.items():
            if isinstance(saved.get(section), dict):
                for k in defaults:
                    val = saved[section].get(k)
                    if isinstance(val, str) and val.startswith("#") and len(val) in (4, 7, 9):
                        defaults[k] = val
                # Preserve custom category colors saved under categories
                if section == "categories":
                    for k, val in saved[section].items():
                        if k.startswith("custom_") and isinstance(val, str) and val.startswith("#") and len(val) in (4, 7, 9):
                            defaults[k] = val
    for cc in (custom_categories or []):
        cid = cc.get("id", "")
        col = cc.get("color", "#64748b")
        if cid and isinstance(col, str) and col.startswith("#"):
            merged["categories"][cid] = col
    return merged


class StorageManager:
    def __init__(self) -> None:
        _ensure_dirs()
        self.settings: dict[str, Any] = self._load_settings()
        self.annotations: dict[str, dict[str, str]] = self._load_annotations()
        self.networks: dict[str, dict[str, Any]] = self._load_networks()

    # ------------------------------------------------------------------
    # Settings & Customizable Colors
    # ------------------------------------------------------------------
    def _load_settings(self) -> dict[str, Any]:
        defaults: dict[str, Any] = {
            "colors": copy.deepcopy(DEFAULT_COLORS),
            "custom_categories": [],       # list of {"id": "custom_...", "label": "...", "short": "...", "color": "#..."}
            "row_tint_mode": "subtle",     # "subtle" | "accent_only" | "off"
            "row_tint_alpha": 32,          # 0..90
            "show_offline_hosts": True,
            "default_ssh_user": "",
            "last_scan_mode": "full",
            "max_history": 40,
            "check_updates_on_startup": True,
            "skipped_update_version": "",
            "subnet_profiles": [],         # list of {"id": "...", "name": "...", "target_range": "...", "gateway_ip": "...", "mode": "full"}
            "watch_interval_min": 0,       # 0 = Off, else rescan interval in minutes
            "watch_webhook_url": "",       # Optional Discord/Slack/ntfy/Gotify/JSON alert webhook
            "watch_desktop_notify": True,
            "suppressed_findings": [],     # list of {"host_id": "<mac_or_ip>", "title": "<finding_title>"}
            "disclaimer_accepted_version": 0,
        }
        if os.path.exists(SETTINGS_PATH):
            try:
                with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    defaults.update(loaded)
                    custom_cats = loaded.get("custom_categories", [])
                    if not isinstance(custom_cats, list):
                        custom_cats = []
                    defaults["custom_categories"] = [
                        c for c in custom_cats
                        if isinstance(c, dict) and c.get("id") and c.get("label")
                    ]
                    profiles = loaded.get("subnet_profiles", [])
                    if not isinstance(profiles, list):
                        profiles = []
                    defaults["subnet_profiles"] = [
                        p for p in profiles
                        if isinstance(p, dict) and p.get("id") and p.get("name") and p.get("target_range")
                    ]
                    defaults["colors"] = _merge_colors(loaded.get("colors"), defaults["custom_categories"])
            except Exception:
                pass
        return defaults

    def save_settings(self) -> None:
        _ensure_dirs()
        _atomic_write_json(SETTINGS_PATH, self.settings, ensure_ascii=True, mode=0o600)

    def get_colors(self) -> dict[str, dict[str, str]]:
        return self.settings["colors"]

    def set_colors(self, colors: dict[str, dict[str, str]], row_tint_mode: str, row_tint_alpha: int) -> None:
        self.settings["colors"] = _merge_colors(colors, self.get_custom_categories())
        self.settings["row_tint_mode"] = row_tint_mode
        self.settings["row_tint_alpha"] = max(0, min(90, int(row_tint_alpha)))
        self.save_settings()

    def reset_colors(self) -> dict[str, dict[str, str]]:
        self.settings["colors"] = _merge_colors(DEFAULT_COLORS, self.get_custom_categories())
        self.settings["row_tint_mode"] = "subtle"
        self.settings["row_tint_alpha"] = 32
        self.save_settings()
        return self.settings["colors"]

    # ------------------------------------------------------------------
    # Custom User Categories (CRUD + Combined Lookups)
    # ------------------------------------------------------------------
    def get_custom_categories(self) -> list[dict[str, str]]:
        return list(self.settings.get("custom_categories", []))

    def set_custom_categories(self, custom_cats: list[dict[str, str]]) -> None:
        cleaned: list[dict[str, str]] = []
        seen: set[str] = set()
        for cc in custom_cats:
            cid = str(cc.get("id", "")).strip()
            lbl = str(cc.get("label", "")).strip()
            col = str(cc.get("color", "#64748b")).strip()
            if not cid or not lbl or cid in seen:
                continue
            seen.add(cid)
            short = str(cc.get("short", "")).strip() or lbl[:14]
            if not (col.startswith("#") and len(col) in (4, 7, 9)):
                col = "#64748b"
            cleaned.append({"id": cid, "label": lbl, "short": short, "color": col})
        self.settings["custom_categories"] = cleaned
        self.settings["colors"] = _merge_colors(self.settings.get("colors"), cleaned)
        self.save_settings()

    def add_custom_category(self, label: str, color: str = "#6366f1", short: str = "") -> dict[str, str]:
        lbl = label.strip()
        slug = re.sub(r"[^a-z0-9]+", "_", lbl.lower()).strip("_") or "group"
        existing = {c["id"] for c in self.get_custom_categories()}
        cid = f"custom_{slug}"
        n = 2
        while cid in existing:
            cid = f"custom_{slug}_{n}"
            n += 1
        entry = {
            "id": cid,
            "label": lbl,
            "short": (short.strip() or lbl[:14]),
            "color": color if (color.startswith("#") and len(color) in (4, 7, 9)) else "#6366f1",
        }
        cats = self.get_custom_categories()
        cats.append(entry)
        self.set_custom_categories(cats)
        return entry

    def delete_custom_category(self, cid: str) -> None:
        cats = [c for c in self.get_custom_categories() if c["id"] != cid]
        self.set_custom_categories(cats)
        # Clear any annotations pointing to this deleted custom category
        changed = False
        for entry in self.annotations.values():
            if entry.get("category_override") == cid:
                entry.pop("category_override", None)
                changed = True
        if changed:
            self.save_annotations()

    # ------------------------------------------------------------------
    # Saved Subnet / VLAN Profiles (CRUD)
    # ------------------------------------------------------------------
    def get_subnet_profiles(self) -> list[dict[str, str]]:
        return list(self.settings.get("subnet_profiles", []))

    def add_subnet_profile(
        self,
        name: str,
        target_range: str,
        gateway_ip: str = "",
        mode: str = "full",
    ) -> dict[str, str]:
        lbl = name.strip()
        rng = target_range.strip()
        if not lbl or not rng:
            raise ValueError("Profile name and target range are required")
        slug = re.sub(r"[^a-z0-9]+", "_", lbl.lower()).strip("_") or "subnet"
        existing = {p["id"] for p in self.get_subnet_profiles()}
        pid = f"prof_{slug}"
        n = 2
        while pid in existing:
            pid = f"prof_{slug}_{n}"
            n += 1
        entry = {
            "id": pid,
            "name": lbl,
            "target_range": rng,
            "gateway_ip": (gateway_ip or "").strip(),
            "mode": mode if mode in ("quick", "full", "aggressive", "audit", "deep") else "full",
        }
        profs = self.get_subnet_profiles()
        profs.append(entry)
        self.settings["subnet_profiles"] = profs
        self.save_settings()
        return entry

    def delete_subnet_profile(self, pid: str) -> None:
        profs = [p for p in self.get_subnet_profiles() if p.get("id") != pid]
        self.settings["subnet_profiles"] = profs
        self.save_settings()

    # ------------------------------------------------------------------
    # Authorized Finding Whitelist / Suppression & Watchdog Settings
    # ------------------------------------------------------------------
    def get_suppressed_finding_keys(self) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for item in self.settings.get("suppressed_findings", []) or []:
            if isinstance(item, dict):
                hid = str(item.get("host_id") or "").strip().lower()
                title = str(item.get("title") or "").strip().lower()
                if hid and title:
                    out.add((hid, title))
        return out

    def suppress_finding(self, host_id: str, title: str) -> None:
        hid = (host_id or "").strip().lower()
        tl = (title or "").strip()
        if not hid or not tl:
            return
        cur = list(self.settings.get("suppressed_findings", []) or [])
        if not any(str(x.get("host_id", "")).lower() == hid and str(x.get("title", "")).lower() == tl.lower() for x in cur if isinstance(x, dict)):
            cur.append({"host_id": hid, "title": tl})
            self.settings["suppressed_findings"] = cur
            self.save_settings()

    def unsuppress_finding(self, host_id: str, title: str) -> None:
        hid = (host_id or "").strip().lower()
        tl = (title or "").strip().lower()
        cur = [
            x for x in (self.settings.get("suppressed_findings", []) or [])
            if isinstance(x, dict) and not (str(x.get("host_id", "")).lower() == hid and str(x.get("title", "")).lower() == tl)
        ]
        self.settings["suppressed_findings"] = cur
        self.save_settings()

    def get_watchdog_config(self) -> dict[str, Any]:
        return {
            "interval_min": int(self.settings.get("watch_interval_min", 0) or 0),
            "webhook_url": str(self.settings.get("watch_webhook_url", "") or "").strip(),
            "desktop_notify": bool(self.settings.get("watch_desktop_notify", True)),
        }

    def set_watchdog_config(self, interval_min: int, webhook_url: str = "", desktop_notify: bool = True) -> None:
        self.settings["watch_interval_min"] = max(0, int(interval_min))
        self.settings["watch_webhook_url"] = (webhook_url or "").strip()
        self.settings["watch_desktop_notify"] = bool(desktop_notify)
        self.save_settings()

    def get_all_categories(self) -> list[tuple[str, str]]:
        """Built-in categories (with Unknown last) + user custom categories."""
        base = [(k, lbl) for k, lbl in CATEGORIES if k != "unknown"]
        custom = [(c["id"], c["label"]) for c in self.get_custom_categories()]
        return base + custom + [("unknown", CATEGORY_LABELS["unknown"])]

    def get_category_label(self, key: str) -> str:
        nk = normalize_category_key(key)
        if nk in CATEGORY_LABELS:
            return CATEGORY_LABELS[nk]
        for c in self.get_custom_categories():
            if c["id"] == nk:
                return c["label"]
        return nk

    def get_category_short_label(self, key: str) -> str:
        nk = normalize_category_key(key)
        if nk in CATEGORY_SHORT_LABELS:
            return CATEGORY_SHORT_LABELS[nk]
        for c in self.get_custom_categories():
            if c["id"] == nk:
                return c.get("short") or c["label"]
        return nk

    def valid_category_keys(self) -> set[str]:
        return set(CATEGORY_LABELS.keys()) | {c["id"] for c in self.get_custom_categories()}

    # ------------------------------------------------------------------
    # Custom Host Labels & Notes (keyed by MAC first, IP fallback)
    # ------------------------------------------------------------------
    def _load_annotations(self) -> dict[str, dict[str, str]]:
        if os.path.exists(ANNOTATIONS_PATH):
            try:
                with open(ANNOTATIONS_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {}

    def save_annotations(self) -> None:
        _ensure_dirs()
        _atomic_write_json(ANNOTATIONS_PATH, self.annotations)

    @staticmethod
    def _host_keys(host: HostRecord) -> list[str]:
        keys: list[str] = []
        if host.mac:
            keys.append(f"mac:{host.mac.lower()}")
        if host.ip:
            keys.append(f"ip:{host.ip}")
        return keys

    def apply_annotations(self, hosts: list[HostRecord]) -> None:
        valid_keys = self.valid_category_keys()
        for h in hosts:
            h.category = normalize_category_key(h.category)
            if not h.auto_category:
                h.auto_category = h.category
            ann = None
            for k in self._host_keys(h):
                if k in self.annotations:
                    ann = self.annotations[k]
                    break
            if ann:
                h.custom_label = ann.get("label", "")
                h.notes = ann.get("notes", "")
                ov = normalize_category_key(ann.get("category_override", "")) if ann.get("category_override") else ""
                if ov and ov in valid_keys:
                    h.category_override = ov
                    h.category = ov
                else:
                    h.category_override = ""
            else:
                h.category_override = ""

    def set_host_annotation(self, host: HostRecord, label: str, notes: str, category_override: str = "") -> None:
        primary_key = f"mac:{host.mac.lower()}" if host.mac else f"ip:{host.ip}"
        host.custom_label = label.strip()
        host.notes = notes.strip()
        ov = normalize_category_key(category_override) if category_override else ""
        if ov:
            if not host.auto_category:
                host.auto_category = host.category
            host.category_override = ov
            host.category = ov
        else:
            host.category_override = ""
            if host.auto_category:
                host.category = host.auto_category

        if not host.custom_label and not host.notes and not ov:
            self.annotations.pop(primary_key, None)
            self.annotations.pop(f"ip:{host.ip}", None)
        else:
            entry = {
                "label": host.custom_label,
                "notes": host.notes,
                "last_ip": host.ip,
                "last_mac": host.mac,
            }
            if ov:
                entry["category_override"] = ov
            self.annotations[primary_key] = entry
        self.save_annotations()

    # ------------------------------------------------------------------
    # Per-Network Memory & Change Monitoring Baselines
    # ------------------------------------------------------------------
    @staticmethod
    def make_network_id(target_range: str, gateway_ip: str = "") -> str:
        rng = re.sub(r"\s+", "", (target_range or "").strip().lower())
        gw = (gateway_ip or "").strip().lower()
        return f"{rng}@{gw}" if gw else rng

    def _load_networks(self) -> dict[str, dict[str, Any]]:
        if os.path.exists(NETWORKS_PATH):
            try:
                with open(NETWORKS_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {}

    def save_networks(self) -> None:
        _ensure_dirs()
        _atomic_write_json(NETWORKS_PATH, self.networks)

    def get_network_baseline(self, target_range: str, gateway_ip: str = "") -> tuple[dict[str, Any], list[HostRecord]] | None:
        """Find a remembered network baseline matching the exact (target_range, gateway_ip) network ID."""
        nid = self.make_network_id(target_range, gateway_ip)
        entry = self.networks.get(nid)
        if not isinstance(entry, dict):
            return None
        hosts = [HostRecord.from_dict(d) for d in entry.get("hosts", []) if isinstance(d, dict)]
        self.apply_annotations(hosts)
        return entry, hosts

    def save_network_baseline(
        self,
        target_range: str,
        gateway_ip: str,
        hosts: list[HostRecord],
        name: str = "",
        scan_mode: str = "full",
    ) -> dict[str, Any]:
        nid = self.make_network_id(target_range, gateway_ip)
        now = datetime.datetime.now().isoformat(timespec="seconds")
        existing = self.networks.get(nid, {})
        active = [h.to_dict() for h in hosts if h.diff_status != "offline"]
        clean_mode = (scan_mode or existing.get("scan_mode") or "full").strip().lower()
        entry = {
            "id": nid,
            "name": name.strip() or existing.get("name") or target_range.strip(),
            "target_range": target_range.strip(),
            "gateway_ip": gateway_ip.strip(),
            "scan_mode": clean_mode,
            "first_seen": existing.get("first_seen") or now,
            "last_updated": now,
            "scan_count": int(existing.get("scan_count", 0)) + 1,
            "host_count": len(active),
            "hosts": active,
        }
        self.networks[nid] = entry
        self.save_networks()
        return entry

    def touch_network_scan_time(self, target_range: str, gateway_ip: str) -> None:
        nid = self.make_network_id(target_range, gateway_ip)
        entry = self.networks.get(nid)
        if entry:
            entry["last_checked"] = datetime.datetime.now().isoformat(timespec="seconds")
            entry["scan_count"] = int(entry.get("scan_count", 0)) + 1
            self.save_networks()

    def list_remembered_networks(self) -> list[dict[str, Any]]:
        return sorted(
            self.networks.values(),
            key=lambda e: e.get("last_updated", ""),
            reverse=True,
        )

    def delete_remembered_network(self, nid: str) -> None:
        if nid in self.networks:
            self.networks.pop(nid, None)
            self.save_networks()

    # ------------------------------------------------------------------
    # Scan History & Diff Engine
    # ------------------------------------------------------------------
    def save_scan_snapshot(
        self,
        target_range: str,
        mode: str,
        duration_sec: float,
        hosts: list[HostRecord],
        dns_servers: list[str],
    ) -> str:
        _ensure_dirs()
        now = datetime.datetime.now()
        snap_id = now.strftime("%Y%m%d_%H%M%S")
        path = os.path.join(HISTORY_DIR, f"scan_{snap_id}.json")
        # Only persist actually online/scanned hosts in the snapshot (not ghost offline rows)
        active = [h.to_dict() for h in hosts if h.diff_status != "offline"]
        payload = {
            "id": snap_id,
            "timestamp": now.isoformat(timespec="seconds"),
            "target_range": target_range,
            "mode": mode,
            "duration_sec": round(duration_sec, 1),
            "host_count": len(active),
            "dns_servers": dns_servers,
            "hosts": active,
        }
        _atomic_write_json(path, payload)

        # Prune old snapshots beyond max_history
        self._prune_history()
        return snap_id

    def _prune_history(self) -> None:
        max_h = int(self.settings.get("max_history", 40))
        files = sorted(
            [os.path.join(HISTORY_DIR, fn) for fn in os.listdir(HISTORY_DIR) if fn.startswith("scan_") and fn.endswith(".json")]
        )
        while len(files) > max_h:
            oldest = files.pop(0)
            try:
                os.remove(oldest)
            except Exception:
                pass

    def list_snapshots(self) -> list[dict[str, Any]]:
        _ensure_dirs()
        snaps: list[dict[str, Any]] = []
        for fn in sorted(os.listdir(HISTORY_DIR), reverse=True):
            if not (fn.startswith("scan_") and fn.endswith(".json")):
                continue
            path = os.path.join(HISTORY_DIR, fn)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                snaps.append({
                    "id": data.get("id", fn),
                    "path": path,
                    "timestamp": data.get("timestamp", ""),
                    "target_range": data.get("target_range", ""),
                    "mode": data.get("mode", ""),
                    "duration_sec": data.get("duration_sec", 0),
                    "host_count": data.get("host_count", len(data.get("hosts", []))),
                })
            except Exception:
                continue
        return snaps

    def load_snapshot(self, snap_id: str) -> tuple[dict[str, Any], list[HostRecord]] | None:
        path = os.path.join(HISTORY_DIR, f"scan_{snap_id}.json")
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            hosts = [HostRecord.from_dict(d) for d in data.get("hosts", [])]
            self.apply_annotations(hosts)
            return data, hosts
        except Exception:
            return None

    def load_latest_snapshot(self) -> tuple[dict[str, Any], list[HostRecord]] | None:
        snaps = self.list_snapshots()
        if not snaps:
            return None
        return self.load_snapshot(snaps[0]["id"])

    def delete_snapshot(self, snap_id: str) -> None:
        path = os.path.join(HISTORY_DIR, f"scan_{snap_id}.json")
        if os.path.exists(path):
            os.remove(path)

    @staticmethod
    def _comparable_ports_for_modes(baseline_mode: str, current_mode: str) -> set[int] | None:
        """Return the set of ports safely comparable across two scan modes, or None if all ports are comparable."""
        bm = (baseline_mode or "").strip().lower()
        cm = (current_mode or "").strip().lower()
        if not bm and not cm:
            return None
        if bm == "quick" or cm == "quick":
            return set()
        if bm == "ot_safe" or cm == "ot_safe":
            from .passive_ot import OT_SAFE_PORTS
            return set(OT_SAFE_PORTS)
        if bm and cm and ((bm == "deep") != (cm == "deep")):
            from .engine import HOMELAB_PORTS
            return set(HOMELAB_PORTS)
        return None

    @staticmethod
    def _has_narrower_discovery(baseline_mode: str, current_mode: str) -> bool:
        """Return True if current_mode intentionally uses narrower host discovery than baseline_mode."""
        bm = (baseline_mode or "").strip().lower()
        cm = (current_mode or "").strip().lower()
        if not bm or not cm or bm == cm:
            return False
        if cm == "ot_safe" and bm in ("quick", "full", "aggressive", "audit", "deep"):
            return True
        if bm == "aggressive" and cm in ("quick", "ot_safe", "full", "audit", "deep"):
            return True
        return False

    def compute_diff(
        self,
        current_hosts: list[HostRecord],
        baseline_hosts: list[HostRecord],
        include_offline: bool = True,
        current_mode: str = "",
        baseline_mode: str = "",
        compare_ports: bool = True,
    ) -> list[HostRecord]:
        """Compare current scan against a baseline snapshot, respecting scan-mode scope differences."""
        if not baseline_hosts:
            for h in current_hosts:
                h.diff_status = "online"
                h.diff_details = ""
            return current_hosts

        bm = (baseline_mode or "").strip().lower()
        cm = (current_mode or "").strip().lower()
        # Treat legacy pre-v2.0.11 baselines (empty scan_mode) as 'full' when current_mode is known.
        if not bm and cm:
            bm = "full"
        comparable_ports = self._comparable_ports_for_modes(bm, cm) if compare_ports else set()
        skip_risk_escalation = (bm in ("quick", "ot_safe")) or (cm in ("quick", "ot_safe") and bm and bm != cm)
        skip_name_diff = bool(bm and cm and bm != cm and ("ot_safe" in (bm, cm)))
        allow_offline = bool(include_offline) and not self._has_narrower_discovery(bm, cm)

        base_by_mac: dict[str, HostRecord] = {}
        base_by_ip: dict[str, HostRecord] = {}
        for bh in baseline_hosts:
            if bh.diff_status == "offline":
                continue
            if bh.mac:
                base_by_mac[bh.mac.lower()] = bh
            base_by_ip[bh.ip] = bh

        matched_base_ips: set[str] = set()
        result: list[HostRecord] = []

        for h in current_hosts:
            prev = None
            if h.mac and h.mac.lower() in base_by_mac:
                prev = base_by_mac[h.mac.lower()]
            elif h.ip in base_by_ip:
                prev = base_by_ip[h.ip]

            if prev is None:
                h.diff_status = "new"
                h.diff_details = "Newly discovered since baseline scan"
            else:
                matched_base_ips.add(prev.ip)
                changes: list[str] = []
                if prev.ip != h.ip:
                    changes.append(f"IP changed ({prev.ip} → {h.ip})")
                if prev.mac and h.mac and prev.mac.lower() != h.mac.lower():
                    changes.append(f"MAC changed ({prev.mac} → {h.mac})")
                prev_name = (prev.best_name or "").strip()
                curr_name = (h.best_name or "").strip()
                if not skip_name_diff and prev_name and curr_name and prev_name.lower() != curr_name.lower():
                    changes.append(f"Name changed ({prev_name} → {curr_name})")
                if comparable_ports is None or len(comparable_ports) > 0:
                    prev_ports = set(prev.open_ports_list())
                    curr_ports = set(h.open_ports_list())
                    if comparable_ports is not None:
                        prev_ports &= comparable_ports
                        curr_ports &= comparable_ports
                    if (prev_ports or curr_ports) and prev_ports != curr_ports:
                        added = sorted(curr_ports - prev_ports)
                        removed = sorted(prev_ports - curr_ports)
                        if added:
                            changes.append(f"+ports {','.join(map(str, added[:6]))}")
                        if removed:
                            changes.append(f"-ports {','.join(map(str, removed[:6]))}")
                from .models import RISK_ORDER
                if not skip_risk_escalation and RISK_ORDER.get(h.risk_level, 0) > RISK_ORDER.get(prev.risk_level, 0):
                    changes.append(f"Risk escalated ({prev.risk_level.upper()} → {h.risk_level.upper()})")
                if changes:
                    h.diff_status = "changed"
                    h.diff_details = "; ".join(changes)
                else:
                    h.diff_status = "online"
                    h.diff_details = ""
            result.append(h)

        # Add offline hosts that were in baseline but not in current scan
        if allow_offline:
            curr_ips = {h.ip for h in current_hosts}
            for bh in baseline_hosts:
                if bh.diff_status == "offline":
                    continue
                if bh.ip not in matched_base_ips and bh.ip not in curr_ips:
                    ghost = copy.deepcopy(bh)
                    ghost.diff_status = "offline"
                    ghost.diff_details = "Present in baseline scan, not seen now"
                    ghost.alive_probe = False
                    result.append(ghost)

        result.sort(key=lambda h: int(ipaddress.IPv4Address(h.ip)))
        return result

    # ------------------------------------------------------------------
    # Chronological Event Timeline & Per-Host Uptime History
    # ------------------------------------------------------------------
    def _load_timeline(self) -> list[dict[str, Any]]:
        if os.path.exists(TIMELINE_PATH):
            try:
                with open(TIMELINE_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data
            except Exception:
                pass
        return []

    def _save_timeline(self, events: list[dict[str, Any]]) -> None:
        _ensure_dirs()
        _atomic_write_json(TIMELINE_PATH, events[:1000])

    def get_timeline_events(self, limit: int = 200, host_filter: str = "", event_type: str = "") -> list[dict[str, Any]]:
        events = self._load_timeline()
        hf = (host_filter or "").strip().lower()
        et = (event_type or "").strip().upper()
        out: list[dict[str, Any]] = []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if et and et != "ALL" and str(ev.get("event_type", "")).upper() != et:
                continue
            if hf:
                blob = f"{ev.get('ip', '')} {ev.get('mac', '')} {ev.get('name', '')} {ev.get('detail', '')}".lower()
                if hf not in blob:
                    continue
            out.append(ev)
            if len(out) >= limit:
                break
        return out

    def count_timeline_events(self, host_filter: str = "", event_type: str = "") -> int:
        events = self._load_timeline()
        hf = (host_filter or "").strip().lower()
        et = (event_type or "").strip().upper()
        cnt = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if et and et != "ALL" and str(ev.get("event_type", "")).upper() != et:
                continue
            if hf:
                blob = f"{ev.get('ip', '')} {ev.get('mac', '')} {ev.get('name', '')} {ev.get('detail', '')}".lower()
                if hf not in blob:
                    continue
            cnt += 1
        return cnt

    def clear_timeline_events(self) -> None:
        self._save_timeline([])

    def restore_timeline_events(self, events: list[dict[str, Any]]) -> int:
        """Safely restore cleared timeline events, preserving any new events recorded since clearing."""
        if not events:
            return 0
        current = self._load_timeline()
        merged: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str, str]] = set()
        for ev in list(current) + list(events):
            if not isinstance(ev, dict):
                continue
            key = (
                str(ev.get("timestamp", "")),
                str(ev.get("event_type", "")).upper(),
                str(ev.get("ip", "")),
                str(ev.get("mac", "")),
                str(ev.get("detail", "")),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(ev)
        merged.sort(key=lambda e: str(e.get("timestamp", "")), reverse=True)
        merged = merged[:1000]
        self._save_timeline(merged)
        return len(merged)

    def append_custom_timeline_event(
        self,
        event_type: str,
        severity: str,
        ip: str,
        name: str,
        detail: str,
        mac: str = "",
        network: str = "",
    ) -> dict[str, Any]:
        """Append a single custom timeline event (passive sensor arrival, ISP outage/recovery, sync node alert)."""
        ev = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "network": network,
            "event_type": event_type.upper(),
            "severity": severity.lower(),
            "ip": ip,
            "mac": mac,
            "name": name,
            "detail": detail,
        }
        existing = self._load_timeline()
        self._save_timeline([ev] + existing)
        return ev

    # ------------------------------------------------------------------
    # Multi-Site / Multi-VLAN Sync Node Registry
    # ------------------------------------------------------------------
    def _load_remote_sites(self) -> dict[str, Any]:
        if os.path.exists(SITES_PATH):
            try:
                with open(SITES_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {}

    def save_remote_site_snapshot(self, site_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Persist a synced scan snapshot pushed from a remote LANsCAN VLAN/branch node."""
        clean_name = re.sub(r"[^A-Za-z0-9._\-\s:/]", "", (site_name or "remote-node").strip())[:64] or "remote-node"
        sites = self._load_remote_sites()
        hosts = payload.get("hosts") if isinstance(payload.get("hosts"), list) else []
        online = [h for h in hosts if isinstance(h, dict) and h.get("diff_status") != "offline"]
        rec = {
            "site_name": clean_name,
            "target": str(payload.get("target") or ""),
            "gateway": str(payload.get("gateway") or ""),
            "last_sync_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "host_count": len(online),
            "total_count": len(hosts),
            "risk_count": sum(1 for h in online if str(h.get("risk_level", "clean")) in ("medium", "high", "critical")),
            "grade": str(payload.get("grade") or ""),
            "hosts": hosts[:512],
        }
        sites[clean_name] = rec
        _ensure_dirs()
        _atomic_write_json(SITES_PATH, sites)
        return rec

    def list_remote_sites(self) -> list[dict[str, Any]]:
        sites = self._load_remote_sites()
        return sorted(sites.values(), key=lambda x: str(x.get("last_sync_at", "")), reverse=True)

    def record_timeline_events(
        self,
        target_range: str,
        diffed_hosts: list[HostRecord],
        baseline_hosts: list[HostRecord],
        gateway_ip: str = "",
    ) -> list[dict[str, Any]]:
        """Persist chronological events for new joins, offline departures, MAC/port changes & risk escalations."""
        now = datetime.datetime.now().isoformat(timespec="seconds")
        net_id = self.make_network_id(target_range, gateway_ip) or target_range
        new_events: list[dict[str, Any]] = []
        for h in diffed_hosts:
            if h.diff_status == "new":
                new_events.append({
                    "timestamp": now,
                    "network": net_id,
                    "event_type": "HOST_JOINED",
                    "severity": "high" if h.risk_level in ("high", "critical") else "medium",
                    "ip": h.ip,
                    "mac": h.mac,
                    "name": h.display_name(),
                    "detail": f"New device joined ({h.vendor or 'Unknown vendor'})",
                })
            elif h.diff_status == "offline":
                new_events.append({
                    "timestamp": now,
                    "network": net_id,
                    "event_type": "HOST_OFFLINE",
                    "severity": "low",
                    "ip": h.ip,
                    "mac": h.mac,
                    "name": h.display_name(),
                    "detail": "Baseline device went offline",
                })
            elif h.diff_status == "changed" and h.diff_details:
                dl = h.diff_details.lower()
                if "mac changed" in dl:
                    etype, sev = "MAC_CHANGED", "critical"
                elif "risk escalated" in dl:
                    etype, sev = "RISK_ESCALATED", "high"
                elif "+ports" in dl or "-ports" in dl:
                    etype, sev = "PORTS_CHANGED", "medium"
                else:
                    etype, sev = "HOST_CHANGED", "low"
                new_events.append({
                    "timestamp": now,
                    "network": net_id,
                    "event_type": etype,
                    "severity": sev,
                    "ip": h.ip,
                    "mac": h.mac,
                    "name": h.display_name(),
                    "detail": h.diff_details,
                })
        if new_events:
            existing = self._load_timeline()
            self._save_timeline(new_events + existing)
        return new_events

    def record_uptime_sample(self, target_range: str, hosts: list[HostRecord], gateway_ip: str = "") -> None:
        """Track cumulative scans & online counts per host MAC/IP to compute Uptime %."""
        data: dict[str, Any] = {}
        if os.path.exists(UPTIME_PATH):
            try:
                with open(UPTIME_PATH, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                pass
        net_key = self.make_network_id(target_range, gateway_ip) or "default"
        net_rec = data.setdefault(net_key, {"total_scans": 0, "hosts": {}})
        net_rec["total_scans"] = int(net_rec.get("total_scans", 0)) + 1
        hmap = net_rec.setdefault("hosts", {})
        now = datetime.datetime.now().isoformat(timespec="seconds")
        net_rec["_updated"] = now
        for h in hosts:
            if h.diff_status == "offline":
                continue
            hid = (h.mac or h.ip).strip().lower()
            entry = hmap.setdefault(hid, {"seen": 0, "first_seen": now, "ip": h.ip, "name": h.display_name()})
            entry["seen"] = int(entry.get("seen", 0)) + 1
            entry["last_seen"] = now
            entry["ip"] = h.ip
            entry["name"] = h.display_name()
        while len(data) > 32:
            oldest = min((k for k in data if k != net_key), key=lambda k: str((data.get(k) or {}).get("_updated", "")), default=None)
            if oldest is None:
                break
            data.pop(oldest, None)
        _ensure_dirs()
        _atomic_write_json(UPTIME_PATH, data)

    def get_host_uptime_map(self, target_range: str, gateway_ip: str = "") -> dict[str, float]:
        """Return {host_id_lower: uptime_pct} for the given target network."""
        if not os.path.exists(UPTIME_PATH):
            return {}
        try:
            with open(UPTIME_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return {}
        net_key = self.make_network_id(target_range, gateway_ip) or "default"
        net_rec = data.get(net_key)
        if not isinstance(net_rec, dict):
            return {}
        total = max(1, int(net_rec.get("total_scans", 1)))
        out: dict[str, float] = {}
        for hid, rec in (net_rec.get("hosts") or {}).items():
            seen = int(rec.get("seen", 0))
            out[hid] = min(100.0, round((seen / total) * 100.0, 1))
        return out

    # ------------------------------------------------------------------
    # Per-Network Watchdog Alert Deduplication Snapshots
    # ------------------------------------------------------------------
    def _load_watchdog_snapshots(self) -> dict[str, dict[str, Any]]:
        if os.path.exists(WATCHDOG_SNAPSHOTS_PATH):
            try:
                with open(WATCHDOG_SNAPSHOTS_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
        return {}

    def get_watchdog_snapshot(self, target_range: str, gateway_ip: str = "") -> dict[str, list[str]]:
        nid = self.make_network_id(target_range, gateway_ip) or "default"
        entry = self._load_watchdog_snapshots().get(nid)
        if not isinstance(entry, dict):
            return {"hosts": [], "findings": []}
        return {
            "hosts": [str(x) for x in (entry.get("hosts") or []) if x],
            "findings": [str(x) for x in (entry.get("findings") or []) if x],
        }

    def save_watchdog_snapshot(self, target_range: str, gateway_ip: str, snapshot: dict[str, list[str]]) -> None:
        nid = self.make_network_id(target_range, gateway_ip) or "default"
        data = self._load_watchdog_snapshots()
        now = datetime.datetime.now().isoformat(timespec="seconds")
        data[nid] = {
            "updated": now,
            "hosts": sorted({str(x).lower() for x in (snapshot.get("hosts") or []) if x}),
            "findings": sorted({str(x).lower() for x in (snapshot.get("findings") or []) if x}),
        }
        while len(data) > 32:
            oldest = min((k for k in data if k != nid), key=lambda k: str((data.get(k) or {}).get("updated", "")), default=None)
            if oldest is None:
                break
            data.pop(oldest, None)
        _ensure_dirs()
        _atomic_write_json(WATCHDOG_SNAPSHOTS_PATH, data)

    # ------------------------------------------------------------------
    # Custom Post-Scan / Host Action Commands
    # ------------------------------------------------------------------
    def get_custom_actions(self) -> list[dict[str, str]]:
        raw = self.settings.get("custom_actions")
        if isinstance(raw, list) and raw:
            return [x for x in raw if isinstance(x, dict) and x.get("name") and x.get("cmd")]
        return [
            {"name": "MTR / Trace Path", "cmd": "mtr {ip}"},
            {"name": "Nmap Service Probe (-sV)", "cmd": "nmap -sV --exclude-ports 515,9100-9107 {ip}"},
            {"name": "HTTP Headers (curl -I)", "cmd": "curl -Ik --max-time 4 http://{ip}"},
        ]

    def save_custom_actions(self, actions: list[dict[str, str]]) -> None:
        self.settings["custom_actions"] = actions
        self.save_settings()

    # ------------------------------------------------------------------
    # Maintenance Windows & Alert Quiet Hours
    # ------------------------------------------------------------------
    def get_maintenance_config(self) -> dict[str, Any]:
        raw = self.settings.get("maintenance")
        if not isinstance(raw, dict):
            raw = {}
        snoozed = raw.get("snoozed_hosts")
        if not isinstance(snoozed, dict):
            snoozed = {}
        return {
            "quiet_enabled": bool(raw.get("quiet_enabled", False)),
            "quiet_start": str(raw.get("quiet_start") or "02:00"),
            "quiet_end": str(raw.get("quiet_end") or "04:00"),
            "snoozed_hosts": {str(k).lower(): float(v) for k, v in snoozed.items()},
        }

    def save_maintenance_config(self, cfg: dict[str, Any]) -> None:
        self.settings["maintenance"] = {
            "quiet_enabled": bool(cfg.get("quiet_enabled", False)),
            "quiet_start": str(cfg.get("quiet_start") or "02:00"),
            "quiet_end": str(cfg.get("quiet_end") or "04:00"),
            "snoozed_hosts": dict(cfg.get("snoozed_hosts") or {}),
        }
        self.save_settings()

    def snooze_host_alerts(self, host_key: str, minutes: int) -> float:
        import time as _t
        cfg = self.get_maintenance_config()
        key = (host_key or "").strip().lower()
        until = _t.time() + max(0, int(minutes)) * 60.0
        if key:
            if minutes <= 0:
                cfg["snoozed_hosts"].pop(key, None)
            else:
                cfg["snoozed_hosts"][key] = until
            self.save_maintenance_config(cfg)
        return until

    # ------------------------------------------------------------------
    # Custom Interactive Topology Map Overrides (Links, LAN/Wi-Fi, Positions)
    # ------------------------------------------------------------------
    def get_topology_overrides(self, network_key: str = "") -> dict[str, Any]:
        all_ov = self.settings.get("topology_overrides")
        if not isinstance(all_ov, dict):
            return {"links": {}, "positions": {}}
        nk = re.sub(r"\s+", "", (network_key or "default").strip().lower()) or "default"
        rec = all_ov.get(nk)
        if not isinstance(rec, dict):
            return {"links": {}, "positions": {}}
        return {
            "links": dict(rec.get("links") or {}),
            "positions": dict(rec.get("positions") or {}),
        }

    def save_topology_overrides(self, network_key: str, data: dict[str, Any]) -> None:
        all_ov = self.settings.get("topology_overrides")
        if not isinstance(all_ov, dict):
            all_ov = {}
        nk = re.sub(r"\s+", "", (network_key or "default").strip().lower()) or "default"
        all_ov[nk] = {
            "links": dict(data.get("links") or {}),
            "positions": dict(data.get("positions") or {}),
        }
        self.settings["topology_overrides"] = all_ov
        self.save_settings()

    # ------------------------------------------------------------------
    # 30-Second Critical Service Uptime Watchlist & Mini-DCIM Asset Meta
    # ------------------------------------------------------------------
    def get_watched_services(self) -> list[dict[str, str]]:
        raw = self.settings.get("watched_services")
        if isinstance(raw, list):
            return [x for x in raw if isinstance(x, dict) and x.get("target")]
        return []

    def save_watched_services(self, services: list[dict[str, str]]) -> None:
        self.settings["watched_services"] = [
            {"name": str(s.get("name") or s.get("target")), "target": str(s.get("target"))}
            for s in services if s.get("target")
        ]
        self.save_settings()

    def get_asset_metadata_map(self) -> dict[str, dict[str, str]]:
        raw = self.settings.get("asset_dcim_meta")
        if isinstance(raw, dict):
            return {str(k).lower(): dict(v) for k, v in raw.items() if isinstance(v, dict)}
        return {}

    def save_host_asset_metadata(self, host_key: str, meta: dict[str, str]) -> None:
        key = (host_key or "").strip().lower()
        if not key:
            return
        cur = self.get_asset_metadata_map()
        cur[key] = {
            "location": str(meta.get("location") or "").strip(),
            "rack_u": str(meta.get("rack_u") or "").strip(),
            "serial": str(meta.get("serial") or "").strip(),
            "warranty_until": str(meta.get("warranty_until") or "").strip(),
        }
        self.settings["asset_dcim_meta"] = cur
        self.save_settings()

    # ------------------------------------------------------------------
    # Home Assistant MQTT Discovery & Hypervisor Non-Secret Defaults
    # ------------------------------------------------------------------
    def get_mqtt_config(self) -> dict[str, Any]:
        raw = self.settings.get("ha_mqtt")
        if not isinstance(raw, dict):
            raw = {}
        return {
            "host": str(raw.get("host") or ""),
            "port": int(raw.get("port") or 1883),
            "username": str(raw.get("username") or ""),
            "discovery_prefix": str(raw.get("discovery_prefix") or "homeassistant"),
            "base_topic": str(raw.get("base_topic") or "lanscan"),
        }

    def save_mqtt_config(self, cfg: dict[str, Any]) -> None:
        self.settings["ha_mqtt"] = {
            "host": str(cfg.get("host") or "").strip(),
            "port": int(cfg.get("port") or 1883),
            "username": str(cfg.get("username") or "").strip(),
            "discovery_prefix": str(cfg.get("discovery_prefix") or "homeassistant").strip() or "homeassistant",
            "base_topic": str(cfg.get("base_topic") or "lanscan").strip() or "lanscan",
        }
        self.save_settings()

    def get_hypervisor_config(self) -> dict[str, Any]:
        raw = self.settings.get("hypervisor")
        if not isinstance(raw, dict):
            raw = {}
        return {
            "proxmox_url": str(raw.get("proxmox_url") or ""),
            "storage_warn_pct": float(raw.get("storage_warn_pct") or 85.0),
            "storage_crit_pct": float(raw.get("storage_crit_pct") or 95.0),
        }

    def save_hypervisor_config(self, cfg: dict[str, Any]) -> None:
        self.settings["hypervisor"] = {
            "proxmox_url": str(cfg.get("proxmox_url") or "").strip(),
            "storage_warn_pct": float(cfg.get("storage_warn_pct") or 85.0),
            "storage_crit_pct": float(cfg.get("storage_crit_pct") or 95.0),
        }
        self.save_settings()

    # ------------------------------------------------------------------
    # Per-IP Lease / Holder History Audit Trail & IP-Conflict Detector
    # ------------------------------------------------------------------
    def _load_ip_history(self) -> dict[str, Any]:
        if os.path.exists(IP_HISTORY_PATH):
            try:
                with open(IP_HISTORY_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
        return {}

    def _save_ip_history(self, data: dict[str, Any]) -> None:
        _ensure_dirs()
        _atomic_write_json(IP_HISTORY_PATH, data)

    def record_ip_history(
        self,
        hosts: list[HostRecord],
        target_range: str = "",
        gateway_ip: str = "",
    ) -> list[dict[str, Any]]:
        """Update per-IP lease/holder history (scoped by network ID when provided) and return IP conflicts."""
        raw = self._load_ip_history()
        now = datetime.datetime.now().isoformat(timespec="seconds")
        today_cut = (datetime.datetime.now() - datetime.timedelta(hours=24)).isoformat(timespec="seconds")
        conflicts: list[dict[str, Any]] = []

        nid = self.make_network_id(target_range, gateway_ip)
        if nid:
            nets = raw.setdefault("_networks", {})
            if not isinstance(nets, dict):
                nets = {}
                raw["_networks"] = nets
            bucket = nets.setdefault(nid, {})
            if not isinstance(bucket, dict):
                bucket = {}
                nets[nid] = bucket
        else:
            bucket = raw

        for h in hosts:
            if h.diff_status == "offline" or not h.ip:
                continue
            mac_l = (h.mac or "").strip().lower()
            entries = bucket.get(h.ip)
            if not isinstance(entries, list):
                entries = []
            matched = None
            for e in entries:
                if mac_l and (e.get("mac") or "").lower() == mac_l:
                    matched = e
                    break
                if not mac_l and not e.get("mac") and e.get("name") == h.display_name():
                    matched = e
                    break
            if matched is not None:
                matched["last_seen"] = now
                matched["seen_count"] = int(matched.get("seen_count", 1)) + 1
                if h.display_name() and h.display_name() != "(Unnamed)":
                    matched["name"] = h.display_name()
                if h.vendor:
                    matched["vendor"] = h.vendor
            else:
                entries.insert(0, {
                    "mac": mac_l,
                    "name": h.display_name(),
                    "vendor": h.vendor or "",
                    "first_seen": now,
                    "last_seen": now,
                    "seen_count": 1,
                })
            entries.sort(key=lambda x: str(x.get("last_seen", "")), reverse=True)
            bucket[h.ip] = entries[:25]

            # Detect IP conflict: >= 2 distinct real MACs observed on the same IP within last 24h
            recent_macs = sorted({
                str(e.get("mac")).lower()
                for e in entries
                if e.get("mac") and str(e.get("last_seen", "")) >= today_cut
            })
            if len(recent_macs) >= 2:
                conflicts.append({
                    "ip": h.ip,
                    "macs": recent_macs,
                    "last_seen": now,
                    "detail": f"Multiple MACs held {h.ip} within 24h: {', '.join(recent_macs)}",
                })

        if nid:
            bucket["_updated"] = now
            ip_keys = [k for k in bucket if k != "_updated"]
            if len(ip_keys) > 4096:
                oldest_ips = sorted(
                    ip_keys,
                    key=lambda k: str((bucket[k][0] if isinstance(bucket.get(k), list) and bucket[k] else {}).get("last_seen", "")),
                )
                for old_ip in oldest_ips[: len(ip_keys) - 4096]:
                    bucket.pop(old_ip, None)
            nets = raw["_networks"]
            while len(nets) > 32:
                oldest_net = min(
                    (k for k in nets if k != nid),
                    key=lambda k: str((nets.get(k) or {}).get("_updated", "")),
                    default=None,
                )
                if oldest_net is None:
                    break
                nets.pop(oldest_net, None)

        self._save_ip_history(raw)
        return conflicts

    def _ip_history_bucket(self, target_range: str = "", gateway_ip: str = "") -> dict[str, list[dict[str, Any]]]:
        raw = self._load_ip_history()
        nid = self.make_network_id(target_range, gateway_ip)
        if nid:
            nets = raw.get("_networks")
            if isinstance(nets, dict) and isinstance(nets.get(nid), dict):
                return {k: v for k, v in nets[nid].items() if k != "_updated" and isinstance(v, list)}
            return {}
        # Global / legacy view: merge top-level legacy IP entries with scoped networks
        merged: dict[str, list[dict[str, Any]]] = {}
        for k, v in raw.items():
            if k != "_networks" and isinstance(v, list):
                merged[k] = list(v)
        nets = raw.get("_networks")
        if isinstance(nets, dict):
            for net_bucket in nets.values():
                if not isinstance(net_bucket, dict):
                    continue
                for ip, entries in net_bucket.items():
                    if ip == "_updated" or not isinstance(entries, list):
                        continue
                    merged.setdefault(ip, []).extend(entries)
        return merged

    def get_ip_history(
        self,
        ip: str = "",
        target_range: str = "",
        gateway_ip: str = "",
    ) -> dict[str, list[dict[str, Any]]] | list[dict[str, Any]]:
        """Return historical MAC/hostname holders for a single IP (list) or all IPs (dict)."""
        hist = self._ip_history_bucket(target_range=target_range, gateway_ip=gateway_ip)
        if ip:
            return list(hist.get(ip.strip()) or [])
        return hist

    def detect_ip_conflicts(
        self,
        window_hours: int = 24,
        target_range: str = "",
        gateway_ip: str = "",
    ) -> list[dict[str, Any]]:
        """Return all IPs where >= 2 distinct MAC addresses were seen within `window_hours`."""
        hist = self._ip_history_bucket(target_range=target_range, gateway_ip=gateway_ip)
        cutoff = (datetime.datetime.now() - datetime.timedelta(hours=max(1, int(window_hours)))).isoformat(timespec="seconds")
        out: list[dict[str, Any]] = []
        for ip, entries in hist.items():
            macs = sorted({
                str(e.get("mac")).lower()
                for e in entries
                if e.get("mac") and str(e.get("last_seen", "")) >= cutoff
            })
            if len(macs) >= 2:
                out.append({
                    "ip": ip,
                    "macs": macs,
                    "holders": [e for e in entries if str(e.get("last_seen", "")) >= cutoff],
                    "detail": f"{ip} claimed by {len(macs)} MACs within {window_hours}h: {', '.join(macs)}",
                })
        out.sort(key=lambda x: tuple(int(p) for p in x["ip"].split(".")) if x["ip"].count(".") == 3 else (0,))
        return out
