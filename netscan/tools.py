"""Sysadmin diagnostic & utility helpers: Wake-on-LAN magic packets and cross-platform Ping diagnostics."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
from typing import Any


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase colon-separated format, or return empty string if invalid."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", (mac or "").strip())
    if len(cleaned) != 12:
        return ""
    low = cleaned.lower()
    if low in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(low[i : i + 2] for i in range(0, 12, 2))


def build_wol_packet(mac: str) -> bytes:
    """Construct a standard 102-byte IEEE Wake-on-LAN magic packet (6x 0xFF + 16x MAC)."""
    norm = normalize_mac(mac)
    if not norm:
        raise ValueError(f"Invalid MAC address for Wake-on-LAN: {mac!r}")
    mac_bytes = bytes.fromhex(norm.replace(":", ""))
    return b"\xff" * 6 + mac_bytes * 16


def send_wake_on_lan(mac: str, broadcast_ip: str = "255.255.255.255", port: int = 9) -> str:
    """Broadcast a Wake-on-LAN magic packet over UDP port 9 (and 7) and return normalized MAC."""
    norm = normalize_mac(mac)
    packet = build_wol_packet(norm)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(2.0)
        sock.sendto(packet, (broadcast_ip, port))
        if port != 7:
            try:
                sock.sendto(packet, (broadcast_ip, 7))
            except OSError:
                pass
    return norm


def run_ping_diagnostics(ip: str, count: int = 5, timeout_sec: int = 1) -> dict[str, Any]:
    """Run an N-packet ICMP ping test and return structured RTT & packet-loss stats."""
    count = max(1, min(20, int(count)))
    timeout_sec = max(1, min(5, int(timeout_sec)))
    if sys.platform == "win32":
        cmd = ["ping", "-n", str(count), "-w", str(timeout_sec * 1000), ip]
        kwargs: dict[str, Any] = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), "-i", "0.25", ip]
        kwargs = {}

    rtts: list[float] = []
    raw_out = ""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=count * (timeout_sec + 1) + 4,
            **kwargs,
        )
        raw_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for m in re.finditer(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", raw_out, re.IGNORECASE):
            rtts.append(float(m.group(1)))
    except Exception as e:
        return {
            "ip": ip,
            "sent": count,
            "received": 0,
            "loss_pct": 100.0,
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "summary": f"Ping error: {e}",
        }

    received = min(count, len(rtts))
    loss_pct = round(((count - received) / count) * 100.0, 1)
    if rtts:
        min_ms = min(rtts)
        avg_ms = sum(rtts) / len(rtts)
        max_ms = max(rtts)
        summary = (
            f"{received}/{count} replies ({loss_pct:.0f}% loss) · "
            f"min {min_ms:.2f} / avg {avg_ms:.2f} / max {max_ms:.2f} ms"
        )
    else:
        min_ms = avg_ms = max_ms = None
        summary = f"0/{count} replies (100% loss — host unreachable or ICMP blocked)"

    return {
        "ip": ip,
        "sent": count,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "summary": summary,
    }


def send_desktop_notification(title: str, body: str) -> bool:
    """Best-effort OS notification fallback (notify-send on Linux, osascript on macOS)."""
    if sys.platform.startswith("linux"):
        try:
            subprocess.Popen(
                ["notify-send", "-a", "LANsCAN", "-u", "normal", title, body],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            return False
    if sys.platform == "darwin":
        try:
            safe_t = title.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
            safe_b = body.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{safe_b}" with title "{safe_t}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            return False
    return False


# ------------------------------------------------------------------
# One-Click Remote Admin Launchers (RDP, VNC, SMB Shares, SFTP)
# ------------------------------------------------------------------
def launch_rdp(ip: str, port: int = 3389) -> tuple[bool, str]:
    """Launch an RDP client connected to `ip` across Linux, Windows, and macOS."""
    target = f"{ip}:{port}" if port != 3389 else ip
    try:
        if sys.platform == "win32":
            subprocess.Popen(["mstsc", f"/v:{target}"])
            return True, f"Launched Remote Desktop (mstsc) → {target}"
        if sys.platform == "darwin":
            subprocess.Popen(["open", f"rdp://full%20address=s:{target}"])
            return True, f"Opened RDP URI → {target}"
        for bin_name, args in (
            ("remmina", ["remmina", "-c", f"rdp://{target}"]),
            ("krdc", ["krdc", f"rdp://{target}"]),
            ("xfreerdp3", ["xfreerdp3", f"/v:{target}", "/cert:tofu", "/dynamic-resolution"]),
            ("xfreerdp", ["xfreerdp", f"/v:{target}", "/cert-tofu", "/dynamic-resolution"]),
            ("rdesktop", ["rdesktop", target]),
        ):
            if shutil.which(bin_name):
                subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True, f"Launched {bin_name} → {target}"
        return False, "No RDP client found (install remmina, krdc, or freerdp)."
    except Exception as e:
        return False, f"Failed to launch RDP: {e}"


def launch_vnc(ip: str, port: int = 5900) -> tuple[bool, str]:
    """Launch a VNC viewer connected to `ip:port` across Linux, Windows, and macOS."""
    target = f"{ip}:{port}"
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["open", f"vnc://{target}"])
            return True, f"Opened Screen Sharing (VNC) → {target}"
        if sys.platform == "win32":
            for bin_name in ("vncviewer.exe", "tvnviewer.exe"):
                if shutil.which(bin_name):
                    subprocess.Popen([bin_name, target])
                    return True, f"Launched {bin_name} → {target}"
            os.startfile(f"vnc://{target}")  # type: ignore[attr-defined]
            return True, f"Opened vnc://{target}"
        for bin_name, args in (
            ("krdc", ["krdc", f"vnc://{target}"]),
            ("remmina", ["remmina", "-c", f"vnc://{target}"]),
            ("vncviewer", ["vncviewer", target]),
            ("gvncviewer", ["gvncviewer", target]),
        ):
            if shutil.which(bin_name):
                subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True, f"Launched {bin_name} → {target}"
        return False, "No VNC client found (install tigervnc, krdc, or remmina)."
    except Exception as e:
        return False, f"Failed to launch VNC: {e}"


def launch_smb(ip: str) -> tuple[bool, str]:
    """Open the host's SMB/CIFS shares in the native OS file manager."""
    try:
        if sys.platform == "win32":
            subprocess.Popen(["explorer", f"\\\\{ip}"])
            return True, f"Opened SMB shares \\\\{ip} in Explorer"
        if sys.platform == "darwin":
            subprocess.Popen(["open", f"smb://{ip}"])
            return True, f"Opened smb://{ip} in Finder"
        for bin_name, args in (
            ("dolphin", ["dolphin", f"smb://{ip}"]),
            ("nautilus", ["nautilus", f"smb://{ip}"]),
            ("thunar", ["thunar", f"smb://{ip}"]),
            ("nemo", ["nemo", f"smb://{ip}"]),
            ("xdg-open", ["xdg-open", f"smb://{ip}"]),
        ):
            if shutil.which(bin_name):
                subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True, f"Opened smb://{ip} in {bin_name}"
        return False, "No file manager / xdg-open available to browse SMB shares."
    except Exception as e:
        return False, f"Failed to open SMB shares: {e}"


def launch_sftp(ip: str, port: int = 22) -> tuple[bool, str]:
    """Open an SFTP session in the native file manager or FileZilla/WinSCP."""
    uri = f"sftp://{ip}:{port}" if port != 22 else f"sftp://{ip}"
    try:
        if sys.platform == "win32":
            for bin_name in ("filezilla.exe", "WinSCP.exe"):
                if shutil.which(bin_name):
                    subprocess.Popen([bin_name, uri])
                    return True, f"Launched {bin_name} → {uri}"
            return False, "Install FileZilla or WinSCP to open SFTP directly on Windows."
        if sys.platform == "darwin":
            if shutil.which("filezilla"):
                subprocess.Popen(["filezilla", uri])
                return True, f"Launched FileZilla → {uri}"
            subprocess.Popen(["open", uri])
            return True, f"Opened {uri}"
        for bin_name, args in (
            ("dolphin", ["dolphin", uri]),
            ("nautilus", ["nautilus", uri]),
            ("thunar", ["thunar", uri]),
            ("filezilla", ["filezilla", uri]),
            ("xdg-open", ["xdg-open", uri]),
        ):
            if shutil.which(bin_name):
                subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True, f"Opened {uri} in {bin_name}"
        return False, "No SFTP client or file manager found."
    except Exception as e:
        return False, f"Failed to launch SFTP: {e}"
