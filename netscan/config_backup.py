"""Opt-In Router / Switch / Server Config Backup & Drift Diff Tracker (Pure Python Stdlib).

Uses existing SSH keys (`BatchMode=yes`, zero stored passwords) to pull running configs
from MikroTik RouterOS, Cisco IOS/NX-OS, UniFi/EdgeOS, OPNsense/pfSense, or Linux hosts,
stores versioned local snapshots, and produces line-by-line unified drift diffs.
"""

from __future__ import annotations

import datetime
import difflib
import os
import re
import shutil
import subprocess
import sys
from typing import Any

from .storage import CONFIG_DIR

BACKUP_ROOT = os.path.join(CONFIG_DIR, "config_backups")

DEVICE_CONFIG_PROFILES: dict[str, tuple[str, str]] = {
    "mikrotik": ("MikroTik RouterOS (/export terse)", "/export terse"),
    "cisco_ios": ("Cisco IOS / Switch (show running-config)", "show running-config"),
    "edgeos_unifi": ("Ubiquiti EdgeOS / UniFi (/config/config.boot)", "cat /config/config.boot 2>/dev/null || cat /tmp/system.cfg"),
    "opnsense_pfsense": ("OPNsense / pfSense (/conf/config.xml)", "cat /conf/config.xml"),
    "linux_net": ("Linux Network & Firewall State", "uname -a; ip -br a; ip route; ss -tulpn"),
}


def _safe_host_dir(ip: str, base_dir: str | None = None) -> str:
    clean = re.sub(r"[^0-9A-Za-z._\-]", "_", (ip or "unknown").strip())
    return os.path.join(base_dir or BACKUP_ROOT, clean)


def save_config_snapshot(
    ip: str,
    config_text: str,
    profile: str = "generic",
    base_dir: str | None = None,
) -> dict[str, Any]:
    """Save a timestamped config snapshot and return metadata + diff against previous snapshot (if any)."""
    hdir = _safe_host_dir(ip, base_dir=base_dir)
    os.makedirs(hdir, exist_ok=True)
    prev_files = list_config_snapshots(ip, base_dir=base_dir)
    prev_text = ""
    prev_path = ""
    if prev_files:
        prev_path = prev_files[0]["path"]
        try:
            with open(prev_path, "r", encoding="utf-8", errors="ignore") as f:
                prev_text = f.read()
        except Exception:
            prev_text = ""

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_prof = re.sub(r"[^a-z0-9_]", "", (profile or "generic").lower()) or "generic"
    path = os.path.join(hdir, f"{ts}_{clean_prof}.cfg")
    with open(path, "w", encoding="utf-8") as f:
        f.write(config_text)

    diff_txt = diff_config_texts(prev_text, config_text, os.path.basename(prev_path) or "previous", os.path.basename(path)) if prev_text else ""
    changed = bool(prev_text and prev_text != config_text)
    return {
        "path": path,
        "filename": os.path.basename(path),
        "bytes": len(config_text.encode("utf-8")),
        "lines": len(config_text.splitlines()),
        "changed_from_previous": changed,
        "previous_file": os.path.basename(prev_path) if prev_path else "",
        "diff": diff_txt,
    }


def list_config_snapshots(ip: str, base_dir: str | None = None) -> list[dict[str, Any]]:
    """List saved config snapshots for a host IP, newest first."""
    hdir = _safe_host_dir(ip, base_dir=base_dir)
    if not os.path.isdir(hdir):
        return []
    files = sorted((f for f in os.listdir(hdir) if f.endswith(".cfg")), reverse=True)
    out: list[dict[str, Any]] = []
    for fn in files:
        fp = os.path.join(hdir, fn)
        try:
            sz = os.path.getsize(fp)
        except OSError:
            sz = 0
        out.append({"filename": fn, "path": fp, "bytes": sz})
    return out


def diff_config_texts(old_text: str, new_text: str, old_label: str = "previous", new_label: str = "latest") -> str:
    """Compute a readable unified diff between two config snapshots."""
    return "".join(
        difflib.unified_diff(
            (old_text or "").splitlines(keepends=True),
            (new_text or "").splitlines(keepends=True),
            fromfile=old_label,
            tofile=new_label,
            n=2,
        )
    )


def backup_device_config_ssh(
    ip: str,
    profile: str = "linux_net",
    username: str = "",
    port: int = 22,
    timeout: float = 12.0,
    base_dir: str | None = None,
) -> dict[str, Any]:
    """Pull a device's running config via existing SSH keys (`BatchMode=yes`), save snapshot, and diff."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "OpenSSH client (`ssh`) not found on PATH."}
    _, remote_cmd = DEVICE_CONFIG_PROFILES.get(profile, DEVICE_CONFIG_PROFILES["linux_net"])
    target = f"{username.strip()}@{ip}" if username.strip() else ip
    cmd = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5",
        "-p", str(port),
        target,
        remote_cmd,
    ]
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode != 0 and not proc.stdout.strip():
            return {"error": (proc.stderr or "SSH config backup failed (verify SSH key auth & device profile).").strip()}
        snap = save_config_snapshot(ip, proc.stdout, profile=profile, base_dir=base_dir)
        snap["error"] = ""
        snap["target"] = target
        snap["profile"] = profile
        return snap
    except subprocess.TimeoutExpired:
        return {"error": f"SSH config backup to {target}:{port} timed out after {timeout:.0f}s."}
    except Exception as e:
        return {"error": str(e)}
