"""Background QThread workers so network scans, diagnostics, and security audits never freeze the GUI."""

from __future__ import annotations

import atexit
import copy
import time

from PySide6.QtCore import QThread, Signal

from ..engine import NetworkScanner
from ..models import HostRecord, ScanConfig
from ..tools import run_ping_diagnostics
from ..updater import check_latest_release


_DETACHED_WORKERS: list[QThread] = []


def cleanup_qthread(worker: QThread | None, wait_ms: int = 300) -> None:
    """Safely detach or join a dialog QThread so closing never aborts Qt6."""
    if worker is None:
        return
    try:
        running = worker.isRunning()
    except RuntimeError:
        return
    if not running:
        return
    for sig_name in ("done", "finished_ping", "finished_scan", "finished_host", "update_checked", "check_failed"):
        sig = getattr(worker, sig_name, None)
        if sig is not None:
            try:
                sig.disconnect()
            except Exception:
                pass
    worker.quit()
    if not worker.wait(wait_ms):
        if worker not in _DETACHED_WORKERS:
            _DETACHED_WORKERS.append(worker)
            worker.finished.connect(
                lambda w=worker: (_DETACHED_WORKERS.remove(w) if w in _DETACHED_WORKERS else None, w.deleteLater())
            )


def wait_detached_workers(timeout_ms: int = 5000) -> None:
    """Drain detached dialog QThreads before exit so Qt6 never aborts with SIGABRT."""
    deadline = time.monotonic() + max(0.1, timeout_ms / 1000.0)
    for w in list(_DETACHED_WORKERS):
        try:
            if w.isRunning():
                rem = max(50, int((deadline - time.monotonic()) * 1000))
                w.quit()
                w.wait(rem)
        except RuntimeError:
            pass
        if w in _DETACHED_WORKERS:
            _DETACHED_WORKERS.remove(w)


atexit.register(wait_detached_workers)


class FullScanWorker(QThread):
    progress = Signal(int, str)
    hosts_updated = Signal(list)
    finished_scan = Signal(list, float, bool)  # hosts, duration_sec, was_cancelled
    error = Signal(str)

    def __init__(self, config: ScanConfig, parent=None) -> None:
        super().__init__(parent)
        self.config = config
        self.scanner = NetworkScanner()

    def cancel(self) -> None:
        self.scanner.cancel()

    def run(self) -> None:
        start = time.monotonic()
        try:
            hosts = self.scanner.run_scan(
                self.config,
                on_progress=lambda pct, msg: self.progress.emit(pct, msg),
                on_hosts_update=lambda hs: self.hosts_updated.emit(copy.deepcopy(hs)),
            )
            elapsed = time.monotonic() - start
            self.finished_scan.emit(hosts, elapsed, self.scanner.cancelled)
        except Exception as e:
            self.error.emit(str(e))


class DeepScanWorker(QThread):
    progress = Signal(int, str)
    finished_host = Signal(object, bool)
    error = Signal(str)

    def __init__(self, host: HostRecord, port_range: str = "1-65535", parent=None) -> None:
        super().__init__(parent)
        self.host = copy.deepcopy(host)
        self.port_range = port_range
        self.scanner = NetworkScanner()

    def cancel(self) -> None:
        self.scanner.cancel()

    def run(self) -> None:
        try:
            updated = self.scanner.deep_scan_host(
                self.host,
                port_range=self.port_range,
                on_progress=lambda pct, msg: self.progress.emit(pct, msg),
            )
            self.finished_host.emit(updated, self.scanner.cancelled)
        except Exception as e:
            self.error.emit(str(e))


class SecurityAuditWorker(QThread):
    progress = Signal(int, str)
    finished_host = Signal(object, bool)
    error = Signal(str)

    def __init__(self, host: HostRecord, parent=None) -> None:
        super().__init__(parent)
        self.host = copy.deepcopy(host)
        self.scanner = NetworkScanner()

    def cancel(self) -> None:
        self.scanner.cancel()

    def run(self) -> None:
        try:
            updated = self.scanner.security_audit_host(
                self.host,
                on_progress=lambda pct, msg: self.progress.emit(pct, msg),
            )
            self.finished_host.emit(updated, self.scanner.cancelled)
        except Exception as e:
            self.error.emit(str(e))


class PingWorker(QThread):
    finished_ping = Signal(dict)

    def __init__(self, ip: str, count: int = 5, parent=None) -> None:
        super().__init__(parent)
        self.ip = ip
        self.count = count

    def run(self) -> None:
        result = run_ping_diagnostics(self.ip, count=self.count)
        self.finished_ping.emit(result)


class UpdateCheckWorker(QThread):
    update_checked = Signal(dict, bool)  # info_dict, is_manual
    check_failed = Signal(str, bool)     # error_msg, is_manual

    def __init__(self, current_version: str, manual: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.current_version = current_version
        self.manual = manual

    def run(self) -> None:
        try:
            info = check_latest_release(self.current_version, timeout=8.0)
            self.update_checked.emit(info, self.manual)
        except Exception as e:
            self.check_failed.emit(str(e), self.manual)
