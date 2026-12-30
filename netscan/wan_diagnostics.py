"""100% Opt-In WAN Internet Speed Test, Bufferbloat Grader & ISP Outage Monitor (Pure Python Stdlib).

Zero background external traffic unless explicitly invoked by the user (button click or `--isp-monitor`).
Measures:
- Idle WAN latency (TCP/HTTPS RTT to public anycast endpoints)
- Download throughput (Mbps) via Cloudflare's public HTTP speed endpoint
- Loaded latency & Bufferbloat Grade (A+ through F) while saturating download
- Optional multi-endpoint ISP Outage Monitor for the 24/7 `--web` Agent (requires ALL targets
  to fail simultaneously before logging an `ISP_OUTAGE` timeline event, preventing false alarms).
"""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time
import urllib.request
from typing import Any, Callable


_DEFAULT_WAN_PROBES: list[tuple[str, int]] = [
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
    ("9.9.9.9", 443),
]


def grade_bufferbloat(idle_ms: float | None, loaded_ms: float | None) -> tuple[str, str]:
    """Compute RFC/Waveform-style Bufferbloat grade (A+ through F) from latency increase under load."""
    if idle_ms is None or loaded_ms is None:
        return "—", "Insufficient latency samples"
    delta = max(0.0, loaded_ms - idle_ms)
    if delta < 5.0:
        return "A+", f"+{delta:.1f} ms under load (Ultra-low latency)"
    if delta < 30.0:
        return "A", f"+{delta:.1f} ms under load (Excellent)"
    if delta < 60.0:
        return "B", f"+{delta:.1f} ms under load (Good)"
    if delta < 200.0:
        return "C", f"+{delta:.1f} ms under load (Moderate bufferbloat)"
    if delta < 400.0:
        return "D", f"+{delta:.1f} ms under load (Noticeable bufferbloat)"
    return "F", f"+{delta:.1f} ms under load (Severe bufferbloat — enable SQM/Cake QoS)"


def _tcp_rtt_ms(host: str, port: int = 443, timeout: float = 2.0) -> float | None:
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def check_wan_connectivity(targets: list[tuple[str, int]] | None = None, timeout: float = 2.0) -> dict[str, Any]:
    """Multi-target WAN reachability check (online if ANY anycast target answers TCP 443)."""
    probes = targets or _DEFAULT_WAN_PROBES
    rtts: list[float] = []
    reachable: list[str] = []
    for host, port in probes:
        r = _tcp_rtt_ms(host, port, timeout=timeout)
        if r is not None:
            rtts.append(r)
            reachable.append(host)
    return {
        "online": bool(reachable),
        "reachable_targets": reachable,
        "avg_rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "checked_at": datetime.datetime.now().isoformat(timespec="seconds"),
    }


def run_opt_in_wan_speedtest(
    download_bytes: int = 10_000_000,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run an explicit, opt-in WAN download speed + idle/loaded bufferbloat test.

    Uses Cloudflare's public HTTP benchmark endpoint (`https://speed.cloudflare.com/__down`).
    """
    download_bytes = max(1_000_000, min(50_000_000, int(download_bytes)))
    # 1) Idle latency (4 quick TCP 443 probes to 1.1.1.1)
    idle_samples = [r for _ in range(4) if (r := _tcp_rtt_ms("1.1.1.1", 443, timeout=2.0)) is not None]
    idle_ms = round(sum(idle_samples) / len(idle_samples), 2) if idle_samples else None

    # 2) Background latency sampler during download to measure Bufferbloat!
    loaded_samples: list[float] = []
    stop_evt = threading.Event()

    def _loaded_probe() -> None:
        while not stop_evt.is_set():
            r = _tcp_rtt_ms("1.1.1.1", 443, timeout=1.5)
            if r is not None:
                loaded_samples.append(r)
            stop_evt.wait(0.25)

    probe_thread = threading.Thread(target=_loaded_probe, daemon=True)
    probe_thread.start()

    url = f"https://speed.cloudflare.com/__down?bytes={download_bytes}"
    req = urllib.request.Request(url, headers={"User-Agent": "LANsCAN-WAN-Test"})
    total_read = 0
    err = ""
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total_read += len(chunk)
    except Exception as e:
        err = str(e)
    finally:
        elapsed = max(0.001, time.perf_counter() - t0)
        stop_evt.set()
        probe_thread.join(timeout=1.0)

    mbps = round((total_read * 8.0) / (elapsed * 1_000_000.0), 2) if total_read > 0 else 0.0
    loaded_ms = round(sum(loaded_samples) / len(loaded_samples), 2) if loaded_samples else idle_ms
    grade, grade_note = grade_bufferbloat(idle_ms, loaded_ms)
    return {
        "download_mbps": mbps,
        "bytes_transferred": total_read,
        "duration_sec": round(elapsed, 2),
        "idle_latency_ms": idle_ms,
        "loaded_latency_ms": loaded_ms,
        "bufferbloat_grade": grade,
        "bufferbloat_note": grade_note,
        "endpoint": "speed.cloudflare.com",
        "error": err,
    }


class IspOutageMonitor:
    """Opt-in background ISP outage tracker for the 24/7 `--web` Agent."""

    def __init__(
        self,
        check_interval_sec: int = 30,
        on_transition: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.check_interval_sec = max(10, int(check_interval_sec))
        self.on_transition = on_transition
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.running = False
        self.online = True
        self.outage_started_at = ""
        self.last_rtt_ms: float | None = None
        self.last_checked_at = ""
        self.outage_count = 0

    def evaluate_sample(self, is_online: bool, avg_rtt_ms: float | None = None) -> tuple[str, str] | None:
        """Pure state-machine transition evaluator (returns (event_type, detail) on state flip)."""
        now = datetime.datetime.now().isoformat(timespec="seconds")
        transition: tuple[str, str] | None = None
        with self._lock:
            self.last_checked_at = now
            self.last_rtt_ms = avg_rtt_ms
            if self.online and not is_online:
                self.online = False
                self.outage_started_at = now
                self.outage_count += 1
                transition = ("ISP_OUTAGE", "All WAN reachability probes failed (1.1.1.1, 8.8.8.8, 9.9.9.9)")
            elif not self.online and is_online:
                started = self.outage_started_at or now
                self.online = True
                self.outage_started_at = ""
                rtt_s = f" ({avg_rtt_ms:.1f} ms)" if avg_rtt_ms is not None else ""
                transition = ("ISP_RESTORED", f"WAN connectivity restored{rtt_s} — outage began at {started}")
        if transition and self.on_transition:
            try:
                sev = "critical" if transition[0] == "ISP_OUTAGE" else "medium"
                self.on_transition(transition[0], sev, transition[1])
            except Exception:
                pass
        return transition

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.running = True

        def _loop() -> None:
            while not self._stop.is_set():
                res = check_wan_connectivity()
                self.evaluate_sample(bool(res["online"]), res.get("avg_rtt_ms"))
                self._stop.wait(self.check_interval_sec)

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "online": self.online,
                "last_rtt_ms": self.last_rtt_ms,
                "last_checked_at": self.last_checked_at,
                "outage_started_at": self.outage_started_at,
                "outage_count": self.outage_count,
            }
