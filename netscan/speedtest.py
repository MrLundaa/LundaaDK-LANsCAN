"""Zero-Cloud Local LAN-to-LAN Throughput Benchmark Server & Client (pure TCP stream + optional iperf3).

Allows measuring real Wi-Fi / Ethernet Download & Upload Mbps directly between any two LANsCAN
instances (Desktop <-> Desktop, Desktop <-> Android, Raspberry Pi <-> Laptop) on TCP port 5209.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import threading
import time
from typing import Any

DEFAULT_SPEEDTEST_PORT = 5209
_CHUNK = b"\x5a" * 65536


class LanSpeedTestServer:
    """Lightweight background TCP throughput responder (protocol: 'UP\\n' or 'DN\\n' followed by stream)."""

    def __init__(self, bind_host: str = "0.0.0.0", port: int = DEFAULT_SPEEDTEST_PORT) -> None:
        self.bind_host = bind_host
        self.port = port
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def start(self) -> int:
        self._stop.clear()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind_host, self.port))
            s.listen(8)
            s.settimeout(0.5)
        except Exception:
            s.close()
            raise
        self._sock = s
        actual_port = s.getsockname()[1]
        self.port = actual_port
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return actual_port

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            hdr = conn.recv(16).decode("ascii", errors="ignore").strip().upper()
            if hdr.startswith("UP"):
                # Drain bytes sent by client until EOF
                while not self._stop.is_set():
                    data = conn.recv(65536)
                    if not data:
                        break
            elif hdr.startswith("DN"):
                # Stream bytes back for requested duration (max 10s); tolerate comma decimals from older clients
                parts = hdr.split()
                raw_dur = parts[1].replace(",", ".") if len(parts) > 1 else "3.0"
                dur = min(10.0, max(1.0, float(raw_dur)))
                end = time.perf_counter() + dur
                while time.perf_counter() < end and not self._stop.is_set():
                    try:
                        conn.sendall(_CHUNK)
                    except OSError:
                        break
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


def run_lan_speed_test(
    server_ip: str,
    port: int = DEFAULT_SPEEDTEST_PORT,
    duration_sec: float = 3.0,
) -> dict[str, Any]:
    """Measure TCP RTT, Upload Mbps, and Download Mbps against a LANsCAN SpeedTest Server (or fallback iperf3)."""
    dur = max(1.0, min(10.0, float(duration_sec)))

    # 1) Measure TCP connect RTT
    t0 = time.perf_counter()
    try:
        with socket.create_connection((server_ip, port), timeout=3.0) as s:
            rtt_ms = (time.perf_counter() - t0) * 1000.0
            s.settimeout(dur + 3.0)
            s.sendall(b"UP\n")
            sent = 0
            u_start = time.perf_counter()
            u_end = u_start + dur
            while time.perf_counter() < u_end:
                s.sendall(_CHUNK)
                sent += len(_CHUNK)
            s.shutdown(socket.SHUT_WR)
            u_elapsed = max(0.01, time.perf_counter() - u_start)
            up_mbps = (sent * 8.0) / (u_elapsed * 1_000_000.0)
    except Exception as e:
        # Optional fallback if user targeted an existing iperf3 server (port 5201) and iperf3 CLI is installed
        if port == 5201 and shutil.which("iperf3"):
            return _run_iperf3_fallback(server_ip, port, int(dur))
        return {"server": f"{server_ip}:{port}", "error": f"Connection failed: {e}"}

    # 2) Measure Download Mbps
    try:
        with socket.create_connection((server_ip, port), timeout=3.0) as s:
            s.settimeout(dur + 3.0)
            s.sendall(f"DN {dur:.1f}\n".encode("ascii"))
            recvd = 0
            d_start = time.perf_counter()
            while True:
                buf = s.recv(65536)
                if not buf:
                    break
                recvd += len(buf)
            d_elapsed = max(0.01, time.perf_counter() - d_start)
            down_mbps = (recvd * 8.0) / (d_elapsed * 1_000_000.0)
    except Exception as e:
        return {"server": f"{server_ip}:{port}", "rtt_ms": round(rtt_ms, 2), "upload_mbps": round(up_mbps, 1), "error": f"Download failed: {e}"}

    return {
        "server": f"{server_ip}:{port}",
        "engine": "LANsCAN TCP Stream",
        "rtt_ms": round(rtt_ms, 2),
        "upload_mbps": round(up_mbps, 1),
        "download_mbps": round(down_mbps, 1),
        "error": "",
    }


def _run_iperf3_fallback(server_ip: str, port: int, dur: int) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            ["iperf3", "-c", server_ip, "-p", str(port), "-t", str(dur), "-J"],
            capture_output=True,
            text=True,
            timeout=dur + 10,
        )
        j = json.loads(proc.stdout)
        up = j["end"]["sum_sent"]["bits_per_second"] / 1_000_000.0
        dn = j["end"]["sum_received"]["bits_per_second"] / 1_000_000.0
        return {
            "server": f"{server_ip}:{port}",
            "engine": "iperf3",
            "rtt_ms": None,
            "upload_mbps": round(up, 1),
            "download_mbps": round(dn, 1),
            "error": "",
        }
    except Exception as e:
        return {"server": f"{server_ip}:{port}", "error": f"iperf3 error: {e}"}
