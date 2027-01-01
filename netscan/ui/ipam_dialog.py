"""Visual /24 IPAM Subnet Utilization Heatmap Grid Dialog (PySide6)."""

from __future__ import annotations

import ipaddress
from typing import Callable

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..dhcp_monitor import fetch_dhcp_pool_status
from ..models import DEFAULT_COLORS, HostRecord
from ..network_env import parse_target_ips
from ..storage import StorageManager
from .workers import cleanup_qthread as _cleanup_qthread


class _DhcpWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        self.done.emit(fetch_dhcp_pool_status(**self._kwargs))


class IpamDialog(QDialog):
    """Interactive 16x16 /24 IPAM Utilization Heatmap Grid + 'Suggest Next Free Static IP' tool."""

    def __init__(
        self,
        hosts: list[HostRecord],
        target_range: str = "",
        category_colors: dict[str, str] | None = None,
        on_select_host: Callable[[str], None] | None = None,
        storage: StorageManager | None = None,
        gateway_ip: str = "",
        last_scan_target_range: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Visual /24 IPAM Subnet Utilization Grid & Lease History")
        self.resize(1060, 760)
        self._hosts = list(hosts)
        self._cat_colors = category_colors or DEFAULT_COLORS["categories"]
        self._on_select = on_select_host
        self._storage = storage
        self._target_range = (last_scan_target_range or target_range or "").strip()
        self._gateway_ip = (gateway_ip or "").strip()
        try:
            self._scanned_ips: set[str] = set(parse_target_ips(last_scan_target_range or target_range)) if (last_scan_target_range or target_range).strip() else set()
        except Exception:
            self._scanned_ips = set()
        self._by_ip: dict[str, HostRecord] = {h.ip: h for h in self._hosts}
        self._dhcp_leases: dict[str, dict[str, str]] = {}
        self._dhcp_worker: _DhcpWorker | None = None
        self._conflicts: dict[str, dict] = {
            c["ip"]: c for c in (
                self._storage.detect_ip_conflicts(24, target_range=self._target_range, gateway_ip=self._gateway_ip)
                if self._storage else []
            )
        }

        # Discover all /24 prefixes present across hosts and target_range
        prefixes: list[str] = []
        for h in self._hosts:
            try:
                p = ".".join(h.ip.split(".")[:3])
                if p not in prefixes:
                    prefixes.append(p)
            except Exception:
                pass
        if not prefixes and target_range:
            first_tok = target_range.replace("-", "/").split("/")[0].strip()
            try:
                ipaddress.IPv4Address(first_tok)
                prefixes.append(".".join(first_tok.split(".")[:3]))
            except ValueError:
                pass
        if not prefixes:
            prefixes.append("192.168.1")
        prefixes.sort(key=lambda p: tuple(int(x) for x in p.split(".")))
        self._prefixes = prefixes

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Header & controls bar
        top = QHBoxLayout()
        top.addWidget(QLabel("<b>/24 Subnet Block:</b>"))
        self.prefix_combo = QComboBox()
        for p in self._prefixes:
            self.prefix_combo.addItem(f"{p}.0/24", p)
        self.prefix_combo.currentIndexChanged.connect(self._render_grid)
        top.addWidget(self.prefix_combo)

        top.addSpacing(14)
        top.addWidget(QLabel("Suggest candidate IP starting at:"))
        self.offset_spin = QSpinBox()
        self.offset_spin.setRange(1, 254)
        self.offset_spin.setValue(10)
        self.offset_spin.setPrefix(".")
        self.offset_spin.valueChanged.connect(self._update_suggested_ip)
        top.addWidget(self.offset_spin)

        self.suggest_lbl = QLabel("<b>—</b>")
        self.suggest_lbl.setStyleSheet("padding: 4px 10px; border-radius: 6px; background: #0f291e; color: #4ade80; font-family: monospace;")
        top.addWidget(self.suggest_lbl)

        self.copy_suggest_btn = QPushButton("Copy Candidate IP")
        self.copy_suggest_btn.clicked.connect(self._copy_suggested)
        top.addWidget(self.copy_suggest_btn)
        top.addStretch(1)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        top.addWidget(btn_close)
        layout.addLayout(top)

        # KPI strip
        self.kpi_lbl = QLabel("")
        self.kpi_lbl.setObjectName("infoBanner")
        layout.addWidget(self.kpi_lbl)

        # Opt-in Live DHCP Pool Utilization Sync Strip
        dhcp_row = QHBoxLayout()
        dhcp_row.addWidget(QLabel("<b>DHCP Pool Sync:</b>"))
        self.dhcp_prov = QComboBox()
        self.dhcp_prov.addItem("AdGuard Home", "adguard")
        self.dhcp_prov.addItem("Pi-hole v6", "pihole")
        self.dhcp_prov.addItem("OPNsense", "opnsense")
        self.dhcp_prov.addItem("UniFi", "unifi")
        dhcp_row.addWidget(self.dhcp_prov)
        self.dhcp_url = QLineEdit()
        self.dhcp_url.setPlaceholderText("Server URL (e.g. http://192.168.1.2:3000)")
        dhcp_row.addWidget(self.dhcp_url, 2)
        self.dhcp_user = QLineEdit()
        self.dhcp_user.setPlaceholderText("User / Key (opt)")
        dhcp_row.addWidget(self.dhcp_user, 1)
        self.dhcp_secret = QLineEdit()
        self.dhcp_secret.setPlaceholderText("Pass / API Token")
        self.dhcp_secret.setEchoMode(QLineEdit.Password)
        dhcp_row.addWidget(self.dhcp_secret, 1)
        self.dhcp_btn = QPushButton("Fetch DHCP Pool")
        self.dhcp_btn.clicked.connect(self._fetch_dhcp)
        dhcp_row.addWidget(self.dhcp_btn)
        layout.addLayout(dhcp_row)

        self.dhcp_status_lbl = QLabel("")
        self.dhcp_status_lbl.setVisible(False)
        self.dhcp_status_lbl.setObjectName("infoBanner")
        layout.addWidget(self.dhcp_status_lbl)

        # Legend
        legend = QLabel(
            "<span style='color:#38bdf8;'>■</span> Online (Category Color) &nbsp;&nbsp; "
            "<span style='color:#64748b;'>■</span> Offline Baseline &nbsp;&nbsp; "
            "<span style='color:#ef4444;'>▢</span> Security Risk Border &nbsp;&nbsp; "
            "<span style='color:#334155;'>■</span> No Reply (Scanned Candidate) &nbsp;&nbsp; "
            "<span style='color:#0f172a;'>■</span> Not Scanned &nbsp;&nbsp; "
            "<span style='color:#94a3b8;'>(Verify DHCP leases/reservations before assigning)</span>"
        )
        layout.addWidget(legend)

        # Scrollable 16x16 Heatmap
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.grid_holder = QWidget()
        self.grid_layout = QGridLayout(self.grid_holder)
        self.grid_layout.setSpacing(4)
        scroll.setWidget(self.grid_holder)
        layout.addWidget(scroll, 1)

        # Per-IP Lease History Audit Drawer
        hist_row = QHBoxLayout()
        self.history_lbl = QLabel(
            "<b>Per-IP Lease History & Conflict Audit:</b> Click any IP cell above to see who held that IP over time."
        )
        self.history_lbl.setWordWrap(True)
        self.history_lbl.setObjectName("infoBanner")
        hist_row.addWidget(self.history_lbl, 1)
        self.open_host_btn = QPushButton("Inspect Selected Host")
        self.open_host_btn.setVisible(False)
        self.open_host_btn.clicked.connect(self._open_selected_host)
        hist_row.addWidget(self.open_host_btn)
        layout.addLayout(hist_row)
        self._selected_ip = ""

        self._suggested_ip = ""
        self._render_grid()

    def _current_prefix(self) -> str:
        return str(self.prefix_combo.currentData() or self._prefixes[0])

    def _render_grid(self) -> None:
        while self.grid_layout.count():
            item = self.grid_layout.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()

        prefix = self._current_prefix()
        online_cnt = 0
        offline_cnt = 0
        risk_cnt = 0

        mono = QFont("Monospace", 8)
        mono.setBold(True)

        for octet in range(256):
            r = octet // 16
            c = octet % 16
            ip = f"{prefix}.{octet}"
            h = self._by_ip.get(ip)

            btn = QPushButton(f".{octet}")
            btn.setFont(mono)
            btn.setMinimumSize(54, 32)
            btn.setCursor(Qt.PointingHandCursor if h else Qt.ArrowCursor)

            if octet in (0, 255):
                btn.setText(f".{octet}\n{'NET' if octet == 0 else 'BCAST'}")
                btn.setEnabled(False)
                btn.setStyleSheet(
                    "QPushButton { background: #0b1120; color: #475569; border: 1px dashed #334155; border-radius: 5px; font-size: 9px; }"
                )
            elif h is not None:
                is_off = h.diff_status == "offline"
                if is_off:
                    offline_cnt += 1
                    bg = "#1e293b"
                    fg = "#94a3b8"
                    border = "1px dashed #64748b"
                else:
                    online_cnt += 1
                    bg = self._cat_colors.get(h.category, "#2563eb")
                    fg = "#ffffff"
                    if h.risk_level in ("critical", "high"):
                        risk_cnt += 1
                        border = "2.5px solid #ef4444"
                    elif h.risk_level == "medium":
                        risk_cnt += 1
                        border = "2px solid #f59e0b"
                    else:
                        border = "1px solid rgba(255,255,255,0.22)"
                if ip in self._conflicts:
                    border = "3px solid #f43f5e"
                btn.setStyleSheet(
                    f"QPushButton {{ background: {bg}; color: {fg}; border: {border}; border-radius: 5px; }}"
                    f"QPushButton:hover {{ border: 2px solid #ffffff; }}"
                )
                lease = self._dhcp_leases.get(ip)
                lease_tip = f"\nDHCP Lease: {lease.get('hostname') or '—'} ({lease.get('expires') or 'active'})" if lease else ""
                conf_tip = f"\n⚠ IP CONFLICT (24h): {', '.join(self._conflicts[ip]['macs'])}" if ip in self._conflicts else ""
                tip = (
                    f"{ip} — {h.display_name()}\n"
                    f"Status: {'OFFLINE (baseline)' if is_off else 'ONLINE'}\n"
                    f"MAC: {h.mac or '—'} ({h.vendor or 'Unknown'})\n"
                    f"Switch Port: {h.switch_port or '—'}\n"
                    f"Risk: {h.risk_level.upper()} ({len(h.security_findings)} finding(s)){lease_tip}{conf_tip}"
                )
                btn.setToolTip(tip)
                btn.clicked.connect(lambda _=False, target_ip=ip: self._inspect_cell_history(target_ip))
            else:
                in_scan = (not self._scanned_ips) or (ip in self._scanned_ips)
                lease = self._dhcp_leases.get(ip)
                if lease:
                    btn.setStyleSheet(
                        "QPushButton { background: #1e293b; color: #fbbf24; border: 1px solid #f59e0b; border-radius: 5px; }"
                        "QPushButton:hover { border: 1px solid #ffffff; }"
                    )
                    btn.setToolTip(
                        f"{ip} — DHCP Lease Active ({lease.get('hostname') or '—'}, {lease.get('expires') or 'active'})"
                    )
                    btn.clicked.connect(lambda _=False, target_ip=ip: self._inspect_cell_history(target_ip))
                elif in_scan:
                    btn.setStyleSheet(
                        "QPushButton { background: #111827; color: #64748b; border: 1px solid #1f2937; border-radius: 5px; }"
                        "QPushButton:hover { border: 1px solid #38bdf8; color: #cbd5e1; }"
                    )
                    btn.setToolTip(f"{ip} — No reply in last scan (candidate only; verify DHCP before assigning)")
                    btn.clicked.connect(lambda _=False, free_ip=ip: self._click_free_cell(free_ip))
                else:
                    btn.setEnabled(False)
                    btn.setStyleSheet(
                        "QPushButton { background: #0b1120; color: #334155; border: 1px dashed #1e293b; border-radius: 5px; }"
                    )
                    btn.setToolTip(f"{ip} — Not included in last scan range")

            self.grid_layout.addWidget(btn, r, c)

        used_total = online_cnt + offline_cnt
        no_reply_cnt = sum(
            1
            for o in range(1, 255)
            if f"{prefix}.{o}" not in self._by_ip
            and f"{prefix}.{o}" not in self._dhcp_leases
            and ((not self._scanned_ips) or (f"{prefix}.{o}" in self._scanned_ips))
        )
        util_pct = (used_total / 254.0) * 100.0
        conf_in_prefix = sum(1 for cip in self._conflicts if cip.startswith(prefix + "."))
        conf_html = (
            f" &nbsp;|&nbsp; <span style='color:#f43f5e;'><b>IP Conflicts (24h):</b> {conf_in_prefix}</span>"
            if conf_in_prefix else ""
        )
        self.kpi_lbl.setText(
            f"<b>{prefix}.0/24</b> &nbsp;|&nbsp; "
            f"<span style='color:#4ade80;'><b>Responding:</b> {online_cnt}</span> &nbsp;|&nbsp; "
            f"<span style='color:#94a3b8;'><b>Offline Baseline:</b> {offline_cnt}</span> &nbsp;|&nbsp; "
            f"<span style='color:#38bdf8;'><b>No Reply (Scanned):</b> {no_reply_cnt}</span> &nbsp;|&nbsp; "
            f"<b>Utilization:</b> {util_pct:.1f}% &nbsp;|&nbsp; "
            f"<span style='color:{'#ef4444' if risk_cnt else '#22c55e'};'><b>Hosts w/ Risk:</b> {risk_cnt}</span>{conf_html}"
        )
        self._update_suggested_ip()

    def _update_suggested_ip(self) -> None:
        prefix = self._current_prefix()
        start = self.offset_spin.value()
        found = ""
        for o in list(range(start, 255)) + list(range(1, start)):
            cand = f"{prefix}.{o}"
            if cand not in self._by_ip and cand not in self._dhcp_leases and ((not self._scanned_ips) or (cand in self._scanned_ips)):
                found = cand
                break
        self._suggested_ip = found
        self.suggest_lbl.setText(f"<b>{found or 'No scanned candidate'}</b>")
        self.copy_suggest_btn.setEnabled(bool(found))

    def _copy_suggested(self) -> None:
        if self._suggested_ip:
            self._copy_ip(self._suggested_ip)

    def _copy_ip(self, ip: str) -> None:
        QApplication.clipboard().setText(ip)
        self.copy_suggest_btn.setText(f"Copied {ip}!")

    def _fetch_dhcp(self) -> None:
        url = self.dhcp_url.text().strip()
        if not url:
            return
        self.dhcp_btn.setEnabled(False)
        self.dhcp_btn.setText("Fetching...")
        self.dhcp_status_lbl.setVisible(True)
        self.dhcp_status_lbl.setText(f"Querying {self.dhcp_prov.currentText()} at {url}...")
        self._dhcp_worker = _DhcpWorker({
            "provider": str(self.dhcp_prov.currentData() or "adguard"),
            "base_url": url,
            "username": self.dhcp_user.text().strip(),
            "secret": self.dhcp_secret.text(),
        })
        self._dhcp_worker.done.connect(self._on_dhcp_done)
        self._dhcp_worker.start()

    def _on_dhcp_done(self, res: dict) -> None:
        self.dhcp_btn.setEnabled(True)
        self.dhcp_btn.setText("Fetch DHCP Pool")
        self.dhcp_status_lbl.setVisible(True)
        if res.get("error"):
            self.dhcp_status_lbl.setText(f"<span style='color:#f59e0b;'>{res['error']}</span>")
            return
        self._dhcp_leases = dict(res.get("lease_by_ip") or {})
        pool_s = f"{res['pool_start']}–{res['pool_end']} ({res['utilization_pct']}% used, {res['remaining_ips']} free)" if res.get("pool_size") else f"{res.get('active_leases', 0)} active leases"
        warn = f" &nbsp;|&nbsp; <span style='color:#ef4444;'><b>{res['warning']}</b></span>" if res.get("warning") else ""
        self.dhcp_status_lbl.setText(f"<b>{res.get('provider', 'DHCP')}:</b> {pool_s}{warn}")
        self._render_grid()

    def _click_free_cell(self, ip: str) -> None:
        self._copy_ip(ip)
        self._inspect_cell_history(ip)

    def _inspect_cell_history(self, ip: str) -> None:
        self._selected_ip = ip
        has_host = ip in self._by_ip
        self.open_host_btn.setVisible(has_host and self._on_select is not None)
        entries = (
            self._storage.get_ip_history(ip, target_range=self._target_range, gateway_ip=self._gateway_ip)
            if self._storage else []
        )
        if not isinstance(entries, list):
            entries = []
        conf = self._conflicts.get(ip)
        hdr = f"<b>Lease History for <code>{ip}</code></b>"
        if conf:
            hdr += f" &nbsp;<span style='color:#f43f5e;'><b>[IP CONFLICT: {', '.join(conf['macs'])}]</b></span>"
        if entries:
            parts = [
                f"<code>{e.get('mac') or 'no-mac'}</code> ({e.get('name') or '—'}, {e.get('vendor') or 'Unknown'} · "
                f"seen {e.get('seen_count', 1)}x, last {e.get('last_seen', '')})"
                for e in entries[:4]
            ]
            self.history_lbl.setText(hdr + "<br>" + " &nbsp;|&nbsp; ".join(parts))
        elif has_host:
            h = self._by_ip[ip]
            self.history_lbl.setText(hdr + f"<br>Currently held by <b>{h.display_name()}</b> (<code>{h.mac or '—'}</code>).")
        else:
            self.history_lbl.setText(hdr + " — Never observed on this network (copied to clipboard).")

    def _open_selected_host(self) -> None:
        if self._selected_ip:
            self._pick_host(self._selected_ip)

    def _pick_host(self, ip: str) -> None:
        if self._on_select:
            self._on_select(ip)
        self.accept()

    def done(self, result: int) -> None:
        _cleanup_qthread(self._dhcp_worker)
        super().done(result)
