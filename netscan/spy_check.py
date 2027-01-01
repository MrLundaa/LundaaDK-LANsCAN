"""1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Audit Engine.

100% offline/local analysis + optional safe covert-camera port sweep (never touches printer ports 515, 9100-9107).
"""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import socket
import subprocess
import sys
from typing import Any

from .models import HostRecord

# Known BLE personal trackers & covert BLE-advertising camera / IoT keywords
BLE_TRACKER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("airtag", "Apple AirTag / Find My Tracker", "high"),
    ("find my", "Apple Find My Accessory / Tracker", "high"),
    ("smarttag", "Samsung Galaxy SmartTag", "high"),
    ("tile", "Tile Bluetooth Tracker", "high"),
    ("chipolo", "Chipolo Bluetooth Tracker", "high"),
    ("pebblebee", "Pebblebee GPS/BLE Tracker", "high"),
    ("smarttrack", "Eufy SmartTrack Link/Card", "high"),
    ("itag", "Generic iTag BLE Tracker", "medium"),
    ("nutale", "Nutale BLE Tracker", "medium"),
)

BLE_CAMERA_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("v380", "V380 Hidden/Mini Wi-Fi Camera (BLE Setup)", "high"),
    ("ipcam", "Covert IP Camera (BLE Pairing)", "high"),
    ("minicam", "Mini Spy Camera (BLE Advertising)", "high"),
    ("esp32-cam", "ESP32-CAM DIY Camera Module", "high"),
    ("ty-", "Tuya Smart-Cam / IoT BLE Device", "medium"),
    ("tuya", "Tuya Smart-Cam / IoT BLE Device", "medium"),
    ("hi35", "HiSilicon Camera SoC (BLE)", "medium"),
    ("espressif", "Espressif ESP32 BLE Module", "medium"),
)

_BLE_DEV_RE = re.compile(r"Device\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*(.*)")


def classify_ble_device(mac: str, name: str, rssi: int | None = None) -> dict[str, Any]:
    """Classify a nearby Bluetooth / BLE advertisement for personal trackers or covert spy cameras."""
    nm = (name or "").strip()
    low = nm.lower()
    level = "clean"
    category = "BLE Device"
    reason = ""

    for kw, label, sev in BLE_TRACKER_SIGNATURES:
        if kw in low:
            level = sev
            category = "BLE Tracker"
            reason = f"Matches personal tracker signature ({label})"
            break

    if level == "clean":
        for kw, label, sev in BLE_CAMERA_SIGNATURES:
            if kw in low:
                level = sev
                category = "BLE Camera / IoT"
                reason = f"Matches covert camera / IoT BLE setup signature ({label})"
                break

    proximity = ""
    if rssi is not None:
        if rssi >= -55:
            proximity = f"Very Close ({rssi} dBm)"
        elif rssi >= -72:
            proximity = f"Same Room ({rssi} dBm)"
        else:
            proximity = f"Nearby ({rssi} dBm)"

    return {
        "mac": mac.upper(),
        "name": nm or "(Unnamed BLE)",
        "rssi": rssi,
        "proximity": proximity,
        "category": category,
        "level": level,
        "reason": reason,
    }


def parse_bluetoothctl_devices(raw_output: str) -> list[dict[str, Any]]:
    """Parse `bluetoothctl devices` / scan output into classified BLE/Bluetooth device records."""
    by_mac: dict[str, dict[str, Any]] = {}
    for line in (raw_output or "").splitlines():
        m = _BLE_DEV_RE.search(line)
        if not m:
            continue
        mac = m.group(1).upper()
        rest = m.group(2).strip()
        # Strip RSSI suffixes if present in scan output
        rssi: int | None = None
        rm = re.search(r"RSSI:\s*(-?\d+)", rest, re.IGNORECASE)
        if rm:
            rssi = int(rm.group(1))
            rest = re.sub(r"RSSI:\s*-?\d+", "", rest, flags=re.IGNORECASE).strip()
        # Ignore bare MAC echoed as name
        if rest.replace("-", ":").upper() == mac:
            rest = ""
        cur = by_mac.get(mac)
        rec = classify_ble_device(mac, rest or (cur["name"] if cur else ""), rssi=rssi if rssi is not None else (cur["rssi"] if cur else None))
        by_mac[mac] = rec
    order = {"high": 0, "medium": 1, "clean": 2}
    return sorted(by_mac.values(), key=lambda x: (order.get(x["level"], 3), -(x["rssi"] if x["rssi"] is not None else -120)))


def scan_nearby_ble_devices(duration_sec: int = 5) -> dict[str, Any]:
    """Read-only nearby Bluetooth/BLE tracker & covert-camera scan (uses `bluetoothctl` on Linux)."""
    if not sys.platform.startswith("linux"):
        return {
            "available": False,
            "devices": [],
            "flagged": [],
            "note": "Nearby BLE tracker scanning via BlueZ is supported on Linux (use your OS Bluetooth settings or Android companion on other platforms).",
        }
    bt = shutil.which("bluetoothctl")
    if not bt:
        return {"available": False, "devices": [], "flagged": [], "note": "`bluetoothctl` (BlueZ) not found on PATH."}
    try:
        # Brief bounded scan + read discovered devices (zero root required)
        dur = max(2, min(12, int(duration_sec)))
        subprocess.run([bt, "--timeout", str(dur), "scan", "on"], capture_output=True, text=True, timeout=dur + 4)
        proc = subprocess.run([bt, "devices"], capture_output=True, text=True, timeout=5)
        devs = parse_bluetoothctl_devices(proc.stdout)
        flagged = [d for d in devs if d["level"] in ("high", "medium")]
        return {
            "available": True,
            "devices": devs,
            "flagged": flagged,
            "note": f"Scanned nearby BLE/Bluetooth devices ({len(devs)} seen, {len(flagged)} tracker/camera match(es)).",
        }
    except Exception as e:
        return {"available": False, "devices": [], "flagged": [], "note": f"BLE scan unavailable: {e}"}

# Common IP camera, NVR, P2P spy-cam, and covert streaming ports (printer spooler ports strictly excluded!)
SPYCAM_PORTS: tuple[int, ...] = (554, 8554, 1935, 5000, 6668, 8899, 10554, 34567, 37777)

# Camera & covert Wi-Fi camera module vendors (OUI / mDNS / SSDP / HTTP hints)
CAMERA_VENDORS_HIGH: tuple[str, ...] = (
    "hikvision",
    "hangzhou hikvision",
    "dahua",
    "zhejiang dahua",
    "reolink",
    "amcrest",
    "axis communications",
    "foscam",
    "xiongmai",
    "hangzhou xiongmai",
    "hanwha",
    "vivotek",
    "uniview",
    "wyze",
    "eufy",
    "anker",
    "arlo",
    "ring ",
    "blink",
    "ezviz",
    "imou",
    "lorex",
    "swann",
    "yi technology",
    "shenzhen bilian",
    "shenzhen cam",
    "ipcam",
    "netcam",
)

CAMERA_CHIP_VENDORS_MED: tuple[str, ...] = (
    "espressif",
    "tuya",
    "beken",
    "shenzhen",
    "realtek semiconductor",
    "hi-flying",
    "hangzhou",
    "guangzhou",
    "chongqing",
    "quectel",
    "bouffalo",
    "ingenuic",
    "ingenic",
    "anyka",
    "fullhan",
    "hisilicon",
    "grain media",
)


def probe_spycam_ports(ips: list[str], timeout: float = 0.45) -> dict[str, list[int]]:
    """Fast read-only TCP connect sweep of covert/IP camera ports across target IPs."""
    found: dict[str, list[int]] = {}
    if not ips:
        return found

    def _check_one(ip: str, port: int) -> tuple[str, int] | None:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return ip, port
        except Exception:
            return None

    tasks = [(ip, p) for ip in ips[:256] for p in SPYCAM_PORTS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for res in ex.map(lambda pair: _check_one(pair[0], pair[1]), tasks):
            if res:
                found.setdefault(res[0], []).append(res[1])
    for ip in found:
        found[ip].sort()
    return found


def analyze_hidden_cameras(
    hosts: list[HostRecord],
    extra_spy_ports: dict[str, list[int]] | None = None,
    local_ip: str = "",
    gateway_ip: str = "",
) -> dict[str, Any]:
    """Audit all active hosts on the current LAN for hidden cameras, audio bugs, or covert IoT spy devices."""
    online = [h for h in hosts if h.diff_status != "offline"]
    extra_ports = extra_spy_ports or {}

    high_items: list[dict[str, Any]] = []
    medium_items: list[dict[str, Any]] = []
    clean_count = 0

    for h in online:
        # Skip our own scanning device and primary gateway unless gateway itself exposes RTSP
        is_self = bool(local_ip and h.ip == local_ip)
        is_gw = bool(gateway_ip and h.ip == gateway_ip)

        ports = set(h.open_ports_list()) | set(extra_ports.get(h.ip, []))
        blob = " ".join([
            h.display_name(),
            h.best_name or "",
            h.vendor or "",
            h.summary or "",
            h.avahi or "",
            " ".join((h.ssdp or {}).get("friendly", []) or []),
            " ".join((h.ssdp or {}).get("servers", []) or []),
            " ".join(((s.http or {}).get("title") or "") + " " + ((s.http or {}).get("server") or "") for s in h.services),
        ]).lower()

        reasons: list[str] = []
        level = "clean"

        # High-confidence camera indicators
        if h.category == "camera_sec":
            reasons.append("Classified as IP Camera / NVR")
            level = "high"
        if h.rtsp_sip and h.rtsp_sip.get("rtsp"):
            reasons.append("Active RTSP video stream responded")
            level = "high"
        if h.wsdd and any("nvt" in str(x).lower() or "onvif" in str(x).lower() for x in h.wsdd.values()):
            reasons.append("Advertises ONVIF Network Video Transmitter (camera)")
            level = "high"
        if 554 in ports or 8554 in ports or 10554 in ports:
            matched = sorted(ports & {554, 8554, 10554})
            reasons.append(f"RTSP video streaming port open ({', '.join(str(p) for p in matched)})")
            if level == "clean":
                level = "medium"
        if 34567 in ports:
            reasons.append("Xiongmai / DVR / hidden-cam protocol port :34567 open")
            if level == "clean":
                level = "medium"
        if 37777 in ports:
            reasons.append("Dahua / OEM IP camera control port :37777 open")
            if level == "clean":
                level = "medium"
        if 8899 in ports and not is_gw:
            reasons.append("ONVIF / IP camera management port :8899 open")
            if level == "clean":
                level = "medium"
        if 1935 in ports and not is_self:
            reasons.append("RTMP live video streaming port :1935 open")
            if level == "clean":
                level = "medium"
        if any(v in blob for v in CAMERA_VENDORS_HIGH) and not is_self:
            reasons.append(f"Known camera vendor/signature ({h.vendor or h.display_name()})")
            level = "high"

        # Medium-confidence spy-cam / suspicious IoT module indicators
        if level == "clean" and not is_self and not is_gw:
            if 6668 in ports:
                reasons.append("Tuya smart-camera / IoT local control port :6668 open")
                level = "medium"
            if any(v in blob for v in CAMERA_CHIP_VENDORS_MED):
                reasons.append(f"Common Wi-Fi spy-cam / IoT module chipset vendor ({h.vendor or 'IoT chip'})")
                level = "medium"
            elif h.category == "unknown" and not h.open_ports_list() and h.mac:
                # Stealth or cloud-only P2P device with no local ports (common for cheap cloud spy-cams)
                if "randomized" not in (h.vendor or "").lower() and "apple" not in (h.vendor or "").lower():
                    reasons.append("Unidentified silent/cloud-only device (no local ports — verify physically)")
                    level = "medium"

        if is_self:
            level = "clean"

        if level == "high":
            high_items.append({
                "ip": h.ip,
                "name": h.display_name(),
                "mac": h.mac or "—",
                "vendor": h.vendor or "Unknown",
                "ports": sorted(ports),
                "reasons": reasons,
                "level": "high",
            })
        elif level == "medium":
            medium_items.append({
                "ip": h.ip,
                "name": h.display_name(),
                "mac": h.mac or "—",
                "vendor": h.vendor or "Unknown",
                "ports": sorted(ports),
                "reasons": reasons,
                "level": "medium",
            })
        else:
            clean_count += 1

    if high_items:
        verdict = "CAMERA DETECTED"
        verdict_color = "#ef4444"
        summary = (
            f"{len(high_items)} high-confidence camera / video streaming device(s) detected on this network"
            + (f", plus {len(medium_items)} IoT/unknown device(s) worth reviewing." if medium_items else ".")
        )
    elif medium_items:
        verdict = "REVIEW RECOMMENDED"
        verdict_color = "#f59e0b"
        summary = (
            f"No confirmed RTSP/ONVIF cameras found, but {len(medium_items)} unconfirmed service or IoT device(s) "
            "should be verified physically (smart plugs, hubs, or cloud-only cameras)."
        )
    else:
        verdict = "ALL CLEAR"
        verdict_color = "#22c55e"
        summary = f"No hidden cameras or suspicious spy-device signatures detected across {len(online)} active host(s)."

    tips = [
        "Inspect common hiding spots: smoke detectors, USB wall chargers, bedside alarm clocks, air purifiers, photo frames, and mirrors.",
        "Turn off room lights and scan slowly with a flashlight (lenses reflect a small bright pinpoint glare) or your phone camera (can sometimes spot 850nm IR LEDs).",
        "Note: Some cameras operate on a separate guest/IoT Wi-Fi SSID, cellular SIM, or local SD card without joining your Wi-Fi.",
    ]

    return {
        "verdict": verdict,
        "verdict_color": verdict_color,
        "summary": summary,
        "total_checked": len(online),
        "high": high_items,
        "medium": medium_items,
        "clean_count": clean_count,
        "tips": tips,
    }
