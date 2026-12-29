"""Background QThread workers so network scans and security audits never freeze the GUI."""

from __future__ import annotations

import copy
import time

from PySide6.QtCore import QThread, Signal

from ..engine import NetworkScanner
from ..models import HostRecord, ScanConfig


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
