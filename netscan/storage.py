"""Settings, customizable color themes, host annotations, and scan history/diff storage."""

from __future__ import annotations

import copy
import datetime
import ipaddress
import json
import os
import sys
from typing import Any

from .models import DEFAULT_COLORS, HostRecord

if sys.platform == "win32":
    CONFIG_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "LANsCAN")
else:
    CONFIG_DIR = os.path.expanduser("~/.config/netscan")
SETTINGS_PATH = os.path.join(CONFIG_DIR, "settings.json")
ANNOTATIONS_PATH = os.path.join(CONFIG_DIR, "annotations.json")
HISTORY_DIR = os.path.join(CONFIG_DIR, "history")


def _ensure_dirs() -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(HISTORY_DIR, exist_ok=True)


def _merge_colors(saved: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    merged = copy.deepcopy(DEFAULT_COLORS)
    if not isinstance(saved, dict):
        return merged
    for section, defaults in merged.items():
        if isinstance(saved.get(section), dict):
            for k in defaults:
                val = saved[section].get(k)
                if isinstance(val, str) and val.startswith("#") and len(val) in (4, 7, 9):
                    defaults[k] = val
    return merged


class StorageManager:
    def __init__(self) -> None:
        _ensure_dirs()
        self.settings: dict[str, Any] = self._load_settings()
        self.annotations: dict[str, dict[str, str]] = self._load_annotations()

    # ------------------------------------------------------------------
    # Settings & Customizable Colors
    # ------------------------------------------------------------------
    def _load_settings(self) -> dict[str, Any]:
        defaults: dict[str, Any] = {
            "colors": copy.deepcopy(DEFAULT_COLORS),
            "row_tint_mode": "subtle",     # "subtle" | "accent_only" | "off"
            "row_tint_alpha": 32,          # 0..90
            "show_offline_hosts": True,
            "default_ssh_user": "",
            "last_scan_mode": "full",
            "max_history": 40,
        }
        if os.path.exists(SETTINGS_PATH):
            try:
                with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    defaults.update(loaded)
                    defaults["colors"] = _merge_colors(loaded.get("colors"))
            except Exception:
                pass
        return defaults

    def save_settings(self) -> None:
        _ensure_dirs()
        with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
            json.dump(self.settings, f, indent=2)

    def get_colors(self) -> dict[str, dict[str, str]]:
        return self.settings["colors"]

    def set_colors(self, colors: dict[str, dict[str, str]], row_tint_mode: str, row_tint_alpha: int) -> None:
        self.settings["colors"] = _merge_colors(colors)
        self.settings["row_tint_mode"] = row_tint_mode
        self.settings["row_tint_alpha"] = max(0, min(90, int(row_tint_alpha)))
        self.save_settings()

    def reset_colors(self) -> dict[str, dict[str, str]]:
        self.settings["colors"] = copy.deepcopy(DEFAULT_COLORS)
        self.settings["row_tint_mode"] = "subtle"
        self.settings["row_tint_alpha"] = 32
        self.save_settings()
        return self.settings["colors"]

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
        with open(ANNOTATIONS_PATH, "w", encoding="utf-8") as f:
            json.dump(self.annotations, f, indent=2, ensure_ascii=False)

    @staticmethod
    def _host_keys(host: HostRecord) -> list[str]:
        keys: list[str] = []
        if host.mac:
            keys.append(f"mac:{host.mac.lower()}")
        if host.ip:
            keys.append(f"ip:{host.ip}")
        return keys

    def apply_annotations(self, hosts: list[HostRecord]) -> None:
        for h in hosts:
            ann = None
            for k in self._host_keys(h):
                if k in self.annotations:
                    ann = self.annotations[k]
                    break
            if ann:
                h.custom_label = ann.get("label", "")
                h.notes = ann.get("notes", "")
                if ann.get("category_override"):
                    h.category = ann["category_override"]

    def set_host_annotation(self, host: HostRecord, label: str, notes: str, category_override: str = "") -> None:
        primary_key = f"mac:{host.mac.lower()}" if host.mac else f"ip:{host.ip}"
        host.custom_label = label.strip()
        host.notes = notes.strip()
        if category_override:
            host.category = category_override

        if not host.custom_label and not host.notes and not category_override:
            self.annotations.pop(primary_key, None)
            self.annotations.pop(f"ip:{host.ip}", None)
        else:
            entry = {
                "label": host.custom_label,
                "notes": host.notes,
                "last_ip": host.ip,
                "last_mac": host.mac,
            }
            if category_override:
                entry["category_override"] = category_override
            self.annotations[primary_key] = entry
        self.save_annotations()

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
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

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

    def compute_diff(
        self,
        current_hosts: list[HostRecord],
        baseline_hosts: list[HostRecord],
    ) -> list[HostRecord]:
        """Compare current scan against a baseline snapshot and append offline ghost entries."""
        if not baseline_hosts:
            for h in current_hosts:
                h.diff_status = "online"
                h.diff_details = ""
            return current_hosts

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
                prev_ports = set(prev.open_ports_list())
                curr_ports = set(h.open_ports_list())
                if prev_ports and curr_ports and prev_ports != curr_ports:
                    added = sorted(curr_ports - prev_ports)
                    removed = sorted(prev_ports - curr_ports)
                    if added:
                        changes.append(f"+ports {','.join(map(str, added[:6]))}")
                    if removed:
                        changes.append(f"-ports {','.join(map(str, removed[:6]))}")
                if changes:
                    h.diff_status = "changed"
                    h.diff_details = "; ".join(changes)
                else:
                    h.diff_status = "online"
                    h.diff_details = ""
            result.append(h)

        # Add offline hosts that were in baseline but not in current scan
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
