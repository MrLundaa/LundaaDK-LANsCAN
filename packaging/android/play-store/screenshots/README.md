# Google Play screenshots

**App version:** `2.0.15`  
**Captured:** 2027-01-01 on sdk_gphone64_x86_64 emulator, Android 17  
**Data:** the fictional demo network that exists only in debug builds (no real network data).

Regenerate these for every new app version (and after visible Android UI changes):

```bash
python3 packaging/android/play-store/capture_screenshots.py --serial <emulator-serial> --build
```

| Folder | Play Console section | Size |
|---|---|---|
| `phone/` | Phone | 1080×1920 (Phone, 9:16 portrait) |
| `tablet-7in/` | 7-inch tablet | 1920×1080 (7-inch tablet, 16:9 landscape) |
| `tablet-10in/` | 10-inch tablet | 2560×1440 (10-inch tablet, 16:9 landscape) |

## Alt text (paste into Play Console)

| File | Alt text |
|---|---|
| `01-hosts.png` | Device list after a scan, with device categories, risk badges and a banner for new, changed and offline devices. |
| `02-host-detail.png` | Device details for a camera with an open Telnet port, with the finding, quick actions and discovery sources. |
| `03-health.png` | Health dashboard with Wi-Fi link details, scan totals and the security findings list. |
| `04-spy-cam.png` | Spy-Cam check flagging a camera and other devices that stream video or need a closer look. |
| `05-ipam.png` | IPAM grid of the /24 subnet showing responding, offline, risky and unused addresses. |
| `06-timeline.png` | Timeline of network changes: a device joined, one went offline and one device's risk increased. |
| `07-topology-dark.png` | Network topology map in dark mode, from the internet gateway through switches and Wi-Fi to each device. |
| `08-hosts-dark.png` | Device list in dark mode. |
