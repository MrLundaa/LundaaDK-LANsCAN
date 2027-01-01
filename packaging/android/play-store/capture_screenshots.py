#!/usr/bin/env python3
"""Capture Google Play store screenshots of the LANsCAN Android app.

Uses the fictional demo network that exists only in debug builds, so no real
network data can appear in the store listing. Produces 24-bit PNGs (no alpha)
at Google Play's recommended sizes:

  phone        1080x1920  (9:16 portrait)
  tablet-7in   1920x1080  (16:9 landscape, sw600dp)
  tablet-10in  2560x1440  (16:9 landscape, sw800dp)

Run against an emulator (recommended) or a device you don't mind being reset:
the debug app's data is cleared before each profile.

  python3 packaging/android/play-store/capture_screenshots.py --serial emulator-5580 --build
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[3]
ANDROID = ROOT / "android"
OUT_DIR = Path(__file__).resolve().parent / "screenshots"
DEBUG_APK = ANDROID / "app/build/outputs/apk/play/debug/app-play-debug.apk"
PACKAGE = "io.github.mrlundaa.lanscan.debug"
ACTIVITY = f"{PACKAGE}/io.github.mrlundaa.lanscan.MainActivity"


@dataclass(frozen=True)
class Profile:
    name: str
    width: int
    height: int
    density: int
    label: str


PROFILES = [
    Profile("phone", 1080, 1920, 420, "Phone, 9:16 portrait"),
    Profile("tablet-7in", 1920, 1080, 288, "7-inch tablet, 16:9 landscape"),
    Profile("tablet-10in", 2560, 1440, 288, "10-inch tablet, 16:9 landscape"),
]


class Device:
    def __init__(self, serial: str):
        self.serial = serial

    def adb(self, *args: str, check: bool = True, binary: bool = False):
        proc = subprocess.run(["adb", "-s", self.serial, *args], capture_output=True, check=False)
        if check and proc.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args)} failed: {proc.stderr.decode(errors='replace')}")
        return proc.stdout if binary else proc.stdout.decode(errors="replace")

    def shell(self, cmd: str, check: bool = True) -> str:
        return self.adb("shell", cmd, check=check)

    def nodes(self) -> list[dict]:
        for _ in range(5):
            xml = self.adb("exec-out", "uiautomator dump /dev/tty", check=False)
            xml = xml[xml.find("<?xml"): xml.rfind(">") + 1] if "<?xml" in xml else ""
            if xml:
                break
            time.sleep(1)
        else:
            raise RuntimeError("uiautomator dump returned no hierarchy")
        out = []
        for n in ET.fromstring(xml).iter("node"):
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
            if not m:
                continue
            x1, y1, x2, y2 = map(int, m.groups())
            out.append({
                "text": n.get("text", ""),
                "desc": n.get("content-desc", ""),
                "selected": n.get("selected") == "true",
                "scrollable": n.get("scrollable") == "true",
                "bounds": (x1, y1, x2, y2),
            })
        return out

    def find(self, label: str, exact: bool = False, timeout: float = 8.0) -> dict | None:
        deadline = time.time() + timeout
        while True:
            for n in self.nodes():
                for value in (n["text"], n["desc"]):
                    if value and (value == label if exact else label.lower() in value.lower()):
                        return n
            if time.time() >= deadline:
                return None
            time.sleep(0.7)

    def tap(self, label: str, exact: bool = False, timeout: float = 8.0, required: bool = True) -> bool:
        n = self.find(label, exact, timeout)
        if n is None:
            if required:
                raise RuntimeError(f"UI element {label!r} not found")
            return False
        x1, y1, x2, y2 = n["bounds"]
        self.shell(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
        time.sleep(1.2)
        return True

    def tap_in_list(self, label: str, max_swipes: int = 6) -> None:
        """Scroll the main content until `label` is visible, then tap it."""
        for _ in range(max_swipes):
            if self.tap(label, timeout=1.5, required=False):
                return
            self.swipe_up()
        raise RuntimeError(f"UI element {label!r} not found after scrolling")

    def swipe_up(self, fraction: float = 0.45) -> None:
        w, h = self.size()
        self.shell(f"input swipe {w // 2} {int(h * 0.75)} {w // 2} {int(h * (0.75 - fraction))} 350")
        time.sleep(0.8)

    def size(self) -> tuple[int, int]:
        out = self.shell("wm size")
        m = re.search(r"Override size: (\d+)x(\d+)", out) or re.search(r"Physical size: (\d+)x(\d+)", out)
        if m is None:
            raise RuntimeError(f"Could not parse 'wm size' output: {out.strip()!r}")
        w, h = int(m.group(1)), int(m.group(2))
        rot = self.shell("dumpsys input | grep -m1 SurfaceOrientation", check=False)
        return (h, w) if re.search(r"SurfaceOrientation: [13]", rot) else (w, h)

    def back(self) -> None:
        self.shell("input keyevent KEYCODE_BACK")
        time.sleep(1.0)

    def screenshot(self, path: Path, expected: tuple[int, int]) -> None:
        time.sleep(1.5)
        raw = self.adb("exec-out", "screencap -p", binary=True)
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        if img.size != expected:
            raise RuntimeError(f"{path.name}: captured {img.size}, expected {expected}")
        path.parent.mkdir(parents=True, exist_ok=True)
        img.save(path, "PNG", optimize=True)
        print(f"  saved {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")


@dataclass(frozen=True)
class Shot:
    file: str
    alt: str


SHOTS = [
    Shot("01-hosts", "Device list after a scan, with device categories, risk badges and a banner for new, changed and offline devices."),
    Shot("02-host-detail", "Device details for a camera with an open Telnet port, with the finding, quick actions and discovery sources."),
    Shot("03-health", "Health dashboard with Wi-Fi link details, scan totals and the security findings list."),
    Shot("04-spy-cam", "Spy-Cam check flagging a camera and other devices that stream video or need a closer look."),
    Shot("05-ipam", "IPAM grid of the /24 subnet showing responding, offline, risky and unused addresses."),
    Shot("06-timeline", "Timeline of network changes: a device joined, one went offline and one device's risk increased."),
    Shot("07-topology-dark", "Network topology map in dark mode, from the internet gateway through switches and Wi-Fi to each device."),
    Shot("08-hosts-dark", "Device list in dark mode."),
]


def is_dark(dev: Device) -> bool:
    raw = dev.adb("exec-out", "screencap -p", binary=True)
    img = Image.open(io.BytesIO(raw)).convert("L")
    w, h = img.size
    return img.getpixel((w // 2, int(h * 0.12))) < 90


def set_status_bar(dev: Device, demo: bool) -> None:
    def demo_cmd(extra: str) -> None:
        dev.shell(f"am broadcast -a com.android.systemui.demo -e command {extra}", check=False)

    if demo:
        dev.shell("settings put global sysui_demo_allowed 1", check=False)
        demo_cmd("enter")
        demo_cmd("clock -e hhmm 1200")
        demo_cmd("battery -e level 100 -e plugged false")
        demo_cmd("network -e wifi show -e level 4 -e mobile hide")
        demo_cmd("notifications -e visible false")
    else:
        demo_cmd("exit")


def app_version(dev: Device) -> str:
    n = dev.find("by MrLundaa", timeout=10)
    m = re.search(r"v(\d+\.\d+\.\d+)", n["text"] if n else "")
    if not m:
        raise RuntimeError("Could not read the app version from the header")
    return m.group(1)


def capture_profile(dev: Device, profile: Profile, version: str, out_dir: Path) -> list[Path]:
    print(f"== {profile.name}: {profile.label} ({profile.width}x{profile.height} @ {profile.density}dpi)")
    dev.shell(f"wm size {profile.width}x{profile.height}")
    dev.shell(f"wm density {profile.density}")
    dev.shell("cmd uimode night no", check=False)
    dev.shell(f"pm clear {PACKAGE}")
    dev.shell(f"am start -W -n {ACTIVITY} --ez lanscan_demo true")
    time.sleep(3)
    set_status_bar(dev, True)
    dev.tap("I Understand")
    shown = app_version(dev)
    if shown != version:
        raise RuntimeError(f"App shows v{shown} but VERSION is {version}; rebuild the debug APK")

    # First scan becomes the baseline; the second shows a NEW, a CHANGED and an OFFLINE device.
    dev.tap("Scan", exact=True)
    if not dev.find("· 19 hosts", timeout=40):
        raise RuntimeError("First demo scan did not finish")
    dev.tap("Scan", exact=True)
    time.sleep(2)
    if not dev.find("· 20 hosts", timeout=40):
        raise RuntimeError("Second demo scan did not finish")

    size = (profile.width, profile.height)
    tablet = profile.width > profile.height
    d = out_dir / profile.name
    files: dict[str, Path] = {s.file: d / f"{s.file}.png" for s in SHOTS}

    if tablet:
        dev.tap("gateway.home.lan")
    dev.screenshot(files["01-hosts"], size)
    dev.tap_in_list("Front Door Camera")
    dev.screenshot(files["02-host-detail"], size)
    if not tablet:
        dev.back()

    dev.tap("Health", exact=True)
    dev.screenshot(files["03-health"], size)

    dev.tap("Tools", exact=True)
    dev.tap("Choose Tools")
    dev.tap("Spy-Cam", exact=True)
    dev.screenshot(files["04-spy-cam"], size)

    dev.tap("Choose Tools")
    dev.tap("IPAM Grid", exact=True)
    # The 7" landscape viewport is short; a smaller scroll keeps the first candidate card whole.
    dev.swipe_up({"tablet-7in": 0.1, "tablet-10in": 0.2}.get(profile.name, 0.4))
    dev.screenshot(files["05-ipam"], size)

    dev.tap("Choose Tools")
    dev.tap("Timeline", exact=True)
    dev.screenshot(files["06-timeline"], size)

    for _ in range(3):
        if is_dark(dev):
            break
        dev.tap("Toggle Theme")
    if not is_dark(dev):
        raise RuntimeError("Could not switch the app to dark mode")
    dev.tap("Topology Map")
    dev.screenshot(files["07-topology-dark"], size)
    dev.tap("Close")

    dev.tap("Hosts", exact=True)
    for _ in range(4):
        w, h = dev.size()
        dev.shell(f"input swipe {w // 2} {int(h * 0.4)} {w // 2} {int(h * 0.9)} 250")
    time.sleep(1)
    dev.screenshot(files["08-hosts-dark"], size)
    return list(files.values())


def write_readme(out_dir: Path, version: str, serial_info: str) -> None:
    today = dt.date.today().isoformat()
    lines = [
        "# Google Play screenshots",
        "",
        f"**App version:** `{version}`  ",
        f"**Captured:** {today} on {serial_info}  ",
        "**Data:** the fictional demo network that exists only in debug builds (no real network data).",
        "",
        "Regenerate these for every new app version (and after visible Android UI changes):",
        "",
        "```bash",
        "python3 packaging/android/play-store/capture_screenshots.py --serial <emulator-serial> --build",
        "```",
        "",
        "| Folder | Play Console section | Size |",
        "|---|---|---|",
    ]
    sections = {"phone": "Phone", "tablet-7in": "7-inch tablet", "tablet-10in": "10-inch tablet"}
    for p in PROFILES:
        lines.append(f"| `{p.name}/` | {sections[p.name]} | {p.width}×{p.height} ({p.label}) |")
    lines += ["", "## Alt text (paste into Play Console)", "", "| File | Alt text |", "|---|---|"]
    for s in SHOTS:
        lines.append(f"| `{s.file}.png` | {s.alt} |")
    (out_dir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_debug_apk() -> None:
    subprocess.run(["./gradlew", "-q", ":app:assemblePlayDebug"], cwd=ANDROID, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--serial", required=True, help="adb serial of an emulator (its debug app data is cleared)")
    parser.add_argument("--build", action="store_true", help="build the Play debug APK first")
    parser.add_argument("--apk", type=Path, default=DEBUG_APK)
    parser.add_argument("--profiles", nargs="*", default=[p.name for p in PROFILES],
                        choices=[p.name for p in PROFILES])
    parser.add_argument("--out", type=Path, default=OUT_DIR)
    args = parser.parse_args(argv)

    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    if args.build:
        build_debug_apk()
    if not args.apk.is_file():
        raise SystemExit(f"Debug APK not found: {args.apk} (use --build)")

    dev = Device(args.serial)
    model = dev.shell("getprop ro.product.model").strip()
    api = dev.shell("getprop ro.build.version.release").strip()
    dev.adb("install", "-r", "-g", str(args.apk))
    try:
        for p in PROFILES:
            if p.name in args.profiles:
                capture_profile(dev, p, version, args.out)
    finally:
        set_status_bar(dev, False)
        dev.shell("wm size reset", check=False)
        dev.shell("wm density reset", check=False)
        dev.shell(f"am start -n {ACTIVITY} --ez lanscan_demo false", check=False)
        dev.shell(f"am force-stop {PACKAGE}", check=False)
    write_readme(args.out, version, f"{model} emulator, Android {api}")
    print(f"Done: screenshots for v{version} in {args.out.relative_to(ROOT) if args.out.is_relative_to(ROOT) else args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
