"""30-Second Critical Service Uptime Monitor (Pure Python Stdlib — Mini Uptime-Kuma).

Monitors critical LAN/homelab endpoints on a fast 30s interval between full subnet scans:
- HTTP / HTTPS (`https://10.10.0.10:8006`) — verifies 2xx/3xx/401/403 status & response latency
- TCP (`tcp://10.10.0.50:445`) — verifies TCP connect & RTT
- DNS (`dns://10.10.0.10` or `dns://10.10.0.10:53`) — sends RFC 1035 query and measures RTT

Tracks rolling 40-check history, uptime %, average latency, and fires state-change callbacks
(DOWN / RECOVERED) to Event Timeline, Webhooks (respecting Quiet Hours), and Prometheus `/metrics`.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from .net_tools import _query_dns_single


def probe_service_target(target: str, timeout: float = 4.0) -> dict[str, Any]:
    """Run a single HTTP/HTTPS, TCP, or DNS synthetic check and return {up, latency_ms, status, error}."""
    t = (target or "").strip()
    if not t:
        return {"up": False, "latency_ms": None, "status": "Empty target", "error": "Empty target"}
    low = t.lower()
    t0 = time.perf_counter()

    if low.startswith(("http://", "https://")):
        req = urllib.request.Request(t, method="GET", headers={"User-Agent": "LANsCAN-ServiceMonitor"})
        ctx = ssl._create_unverified_context() if low.startswith("https://") else None
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                code = int(resp.status)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {"up": 200 <= code < 500, "latency_ms": ms, "status": f"HTTP {code}", "error": ""}
        except urllib.error.HTTPError as e:
            code = e.code
            err_s = str(e)
            try:
                e.close()
            except Exception:
                pass
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            # 401/403 means the web app IS alive and protecting itself with auth!
            if code in (401, 403):
                return {"up": True, "latency_ms": ms, "status": f"HTTP {code} (Auth)", "error": ""}
            return {"up": False, "latency_ms": ms, "status": f"HTTP {code}", "error": err_s}
        except Exception as e:
            return {"up": False, "latency_ms": None, "status": "DOWN", "error": str(e)}

    if low.startswith("dns://"):
        host = t[6:].split("/", 1)[0].split(":", 1)[0].strip()
        try:
            recs = _query_dns_single("cloudflare.com", "A", host, timeout=timeout)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if recs:
                return {"up": True, "latency_ms": ms, "status": f"DNS OK ({len(recs)} rec)", "error": ""}
            return {"up": False, "latency_ms": ms, "status": "DNS Empty", "error": "No DNS answer"}
        except Exception as e:
            return {"up": False, "latency_ms": None, "status": "DNS DOWN", "error": str(e)}

    # Default / tcp://host:port
    raw = t[6:] if low.startswith("tcp://") else t
    raw = raw.split("/", 1)[0]
    if ":" not in raw:
        return {"up": False, "latency_ms": None, "status": "Invalid TCP target", "error": "Expected host:port"}
    host, port_s = raw.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError:
        return {"up": False, "latency_ms": None, "status": "Invalid port", "error": f"Bad port: {port_s}"}

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host.strip(), port))
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"up": True, "latency_ms": ms, "status": f"TCP:{port} OPEN", "error": ""}
    except Exception as e:
        return {"up": False, "latency_ms": None, "status": "TCP DOWN", "error": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass


class CriticalServiceMonitor:
    """Fast 30-second synthetic service monitor with rolling uptime % and DOWN/RECOVERED alerts."""

    def __init__(
        self,
        services: list[dict[str, str]] | None = None,
        interval_sec: int = 30,
        on_transition: Callable[[str, str, str, str], None] | None = None,
    ) -> None:
        self.interval_sec = max(10, int(interval_sec))
        self.on_transition = on_transition
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.running = False
        self._services: list[dict[str, Any]] = []
        if services:
            self.set_services(services)

    def set_services(self, services: list[dict[str, str]]) -> None:
        with self._lock:
            prev_by_target = {s["target"]: s for s in self._services}
            new_list: list[dict[str, Any]] = []
            for item in services:
                tgt = str(item.get("target") or "").strip()
                if not tgt:
                    continue
                name = str(item.get("name") or tgt).strip()
                old = prev_by_target.get(tgt)
                new_list.append({
                    "name": name,
                    "target": tgt,
                    "up": old["up"] if old else None,
                    "latency_ms": old["latency_ms"] if old else None,
                    "status": old["status"] if old else "Pending",
                    "last_checked": old["last_checked"] if old else "",
                    "history": list(old["history"]) if old else [],
                })
            self._services = new_list

    def check_all_once(self) -> list[dict[str, Any]]:
        with self._lock:
            targets = [(s["name"], s["target"]) for s in self._services]

        now = datetime.datetime.now().isoformat(timespec="seconds")
        transitions: list[tuple[str, str, str, str]] = []
        for name, tgt in targets:
            res = probe_service_target(tgt)
            is_up = bool(res["up"])
            with self._lock:
                entry = next((x for x in self._services if x["target"] == tgt), None)
                if entry is None:
                    continue
                prev_up = entry["up"]
                entry["up"] = is_up
                entry["latency_ms"] = res.get("latency_ms")
                entry["status"] = str(res.get("status") or "")
                entry["last_checked"] = now
                entry["history"].append(1 if is_up else 0)
                if len(entry["history"]) > 40:
                    del entry["history"][:-40]
                if prev_up is True and not is_up:
                    transitions.append(("SERVICE_DOWN", "critical", name, f"{tgt} failed ({res.get('error') or res.get('status')})"))
                elif prev_up is False and is_up:
                    transitions.append(("SERVICE_RECOVERED", "medium", name, f"{tgt} recovered ({res.get('status')}, {res.get('latency_ms')} ms)"))

        for et, sev, name, detail in transitions:
            if self.on_transition:
                try:
                    self.on_transition(et, sev, name, detail)
                except Exception:
                    pass
        return self.snapshot()

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            for s in self._services:
                hist = s["history"]
                pct = round((sum(hist) / len(hist)) * 100.0, 1) if hist else None
                out.append({
                    "name": s["name"],
                    "target": s["target"],
                    "up": s["up"],
                    "latency_ms": s["latency_ms"],
                    "status": s["status"],
                    "last_checked": s["last_checked"],
                    "uptime_pct": pct,
                    "history": list(hist),
                })
            return out

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.running = True

        def _loop() -> None:
            while not self._stop.is_set():
                if self._services:
                    self.check_all_once()
                self._stop.wait(self.interval_sec)

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False
