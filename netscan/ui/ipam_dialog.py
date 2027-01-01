"""Visual /24 IPAM Subnet Utilization Heatmap Grid Dialog (PySide6)."""

from __future__ import annotations

import html
import ipaddress
from typing import Callable

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QFont, QFontMetrics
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
from .color_utils import contrast_text
from .theme import get_theme_tokens
from .workers import cleanup_qthread as _cleanup_qthread


class _DhcpWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        self.done.emit(fetch_dhcp_pool_status(**self._kwargs))


class IpamDialog(QDialog):
    """Interactive 16x16 /24 IPAM Utilization Grid with accessible state markers & lease history."""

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
        self.resize(1120, 800)
        self._hosts = list(hosts)
        self._cat_colors = category_colors or DEFAULT_COLORS["categories"]
        self._on_select = on_select_host
        self._storage = storage
        self._target_range = (last_scan_target_range or target_range or "").strip()
        self._gateway_ip = (gateway_ip or "").strip()
        try:
            self._scanned_ips: set[str] = (
                set(parse_target_ips(last_scan_target_range or target_range))
                if (last_scan_target_range or target_range).strip()
                else set()
            )
        except Exception:
            self._scanned_ips = set()
        self._by_ip: dict[str, HostRecord] = {h.ip: h for h in self._hosts}
        self._dhcp_leases: dict[str, dict[str, str]] = {}
        self._dhcp_worker: _DhcpWorker | None = None
        self._conflicts: dict[str, dict] = {
            c["ip"]: c
            for c in (
                self._storage.detect_ip_conflicts(24, target_range=self._target_range, gateway_ip=self._gateway_ip)
                if self._storage
                else []
            )
        }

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

        tokens = get_theme_tokens()
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Header & candidate controls bar
        top = QHBoxLayout()
        sub_lbl = QLabel("<b>/24 Subnet Block:</b>")
        top.addWidget(sub_lbl)
        self.prefix_combo = QComboBox()
        self.prefix_combo.setAccessibleName("Select /24 Subnet Block")
        sub_lbl.setBuddy(self.prefix_combo)
        for p in self._prefixes:
            self.prefix_combo.addItem(f"{p}.0/24", p)
        self.prefix_combo.currentIndexChanged.connect(self._render_grid)
        top.addWidget(self.prefix_combo)

        top.addSpacing(12)
        cand_lbl = QLabel("Suggest no-response candidate from:")
        top.addWidget(cand_lbl)
        self.offset_spin = QSpinBox()
        self.offset_spin.setRange(1, 254)
        self.offset_spin.setValue(10)
        self.offset_spin.setPrefix(".")
        self.offset_spin.setAccessibleName("Starting host octet for IP suggestion")
        cand_lbl.setBuddy(self.offset_spin)
        self.offset_spin.valueChanged.connect(self._update_suggested_ip)
        top.addWidget(self.offset_spin)

        self.suggest_lbl = QLabel("<b>—</b>")
        self.suggest_lbl.setStyleSheet(
            f"padding: 4px 10px; border-radius: 6px; background: {tokens.ok_bg}; "
            f"color: {tokens.ok_fg}; border: 1px solid {tokens.ok_border}; font-family: monospace; font-weight: 700;"
        )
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
        self.kpi_lbl.setWordWrap(True)
        self.kpi_lbl.setObjectName("infoBanner")
        layout.addWidget(self.kpi_lbl)

        # Opt-in Live DHCP Pool Utilization Sync Strip
        dhcp_row = QHBoxLayout()
        dhcp_row.addWidget(QLabel("<b>DHCP Pool Sync:</b>"))
        self.dhcp_prov = QComboBox()
        self.dhcp_prov.setAccessibleName("DHCP Server Provider")
        self.dhcp_prov.addItem("AdGuard Home", "adguard")
        self.dhcp_prov.addItem("Pi-hole v6", "pihole")
        self.dhcp_prov.addItem("OPNsense", "opnsense")
        self.dhcp_prov.addItem("UniFi", "unifi")
        dhcp_row.addWidget(self.dhcp_prov)
        self.dhcp_url = QLineEdit()
        self.dhcp_url.setPlaceholderText("Server URL (e.g. http://192.168.1.2:3000)")
        self.dhcp_url.setAccessibleName("DHCP Server URL")
        dhcp_row.addWidget(self.dhcp_url, 2)
        self.dhcp_user = QLineEdit()
        self.dhcp_user.setPlaceholderText("User / Key (opt)")
        self.dhcp_user.setAccessibleName("DHCP Username or API Key")
        dhcp_row.addWidget(self.dhcp_user, 1)
        self.dhcp_secret = QLineEdit()
        self.dhcp_secret.setPlaceholderText("Pass / API Token")
        self.dhcp_secret.setAccessibleName("DHCP Password or API Token")
        self.dhcp_secret.setEchoMode(QLineEdit.EchoMode.Password)
        dhcp_row.addWidget(self.dhcp_secret, 1)
        self.dhcp_btn = QPushButton("Fetch DHCP Pool")
        self.dhcp_btn.clicked.connect(self._fetch_dhcp)
        dhcp_row.addWidget(self.dhcp_btn)
        layout.addLayout(dhcp_row)

        self.dhcp_status_lbl = QLabel("")
        self.dhcp_status_lbl.setVisible(False)
        self.dhcp_status_lbl.setWordWrap(True)
        self.dhcp_status_lbl.setObjectName("infoBanner")
        layout.addWidget(self.dhcp_status_lbl)

        # Non-color-only state legend + safety disclaimer
        legend = QLabel(
            f"<b>State Symbols:</b> "
            f"<b>●</b> Responding (Category Color) &nbsp;·&nbsp; "
            f"<span style='color:{tokens.danger_fg};'><b>⚠</b></span> Risk / IP Conflict &nbsp;·&nbsp; "
            f"<b>OFF</b> Offline Baseline &nbsp;·&nbsp; "
            f"<span style='color:{tokens.warn_fg};'><b>DHCP</b></span> Active DHCP Lease &nbsp;·&nbsp; "
            f"<b>—</b> No Response (Scanned Candidate) &nbsp;·&nbsp; "
            f"<b>×</b> Not Scanned<br>"
            f"<span style='color:{tokens.text_muted};'>Note: A no-response cell is not guaranteed free (firewalled, sleeping, or reserved hosts may still own it). Verify DHCP leases and static reservations before assigning.</span>"
        )
        legend.setWordWrap(True)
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
            "<b>Per-IP Lease History &amp; Conflict Audit:</b> Click or select any IP cell above to inspect its state and lease history."
        )
        self.history_lbl.setWordWrap(True)
        self.history_lbl.setObjectName("infoBanner")
        hist_row.addWidget(self.history_lbl, 1)
        self.open_host_btn = QPushButton("Inspect Selected Host")
        self.open_host_btn.setProperty("btnVariant", "primary")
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

        tokens = get_theme_tokens()
        prefix = self._current_prefix()
        online_cnt = 0
        offline_cnt = 0
        dhcp_only_cnt = 0
        risk_cnt = 0
        not_scanned_cnt = 0

        base_pt = self.font().pointSize() if self.font().pointSize() > 0 else 10
        mono = QFont("Monospace")
        mono.setPointSize(max(9, base_pt - 1))
        mono.setStyleHint(QFont.StyleHint.TypeWriter)
        mono.setBold(True)
        fm = QFontMetrics(mono)
        cell_w = max(62, fm.horizontalAdvance(".254") + 20, fm.horizontalAdvance("BCAST") + 16)
        cell_h = max(38, fm.height() * 2 + 12)

        for octet in range(256):
            r = octet // 16
            c = octet % 16
            ip = f"{prefix}.{octet}"
            h = self._by_ip.get(ip)

            btn = QPushButton(f".{octet}")
            btn.setFont(mono)
            btn.setMinimumSize(cell_w, cell_h)
            btn.setCursor(Qt.CursorShape.PointingHandCursor if h else Qt.CursorShape.ArrowCursor)

            if octet in (0, 255):
                tag = "NET" if octet == 0 else "BCAST"
                btn.setText(f".{octet}\n{tag}")
                btn.setEnabled(False)
                btn.setAccessibleName(f"{ip} {tag} reserved address")
                btn.setStyleSheet(
                    f"QPushButton {{ background: {tokens.canvas}; color: {tokens.text_muted}; "
                    f"border: 1px dashed {tokens.border}; border-radius: 5px; padding: 2px; }}"
                )
            elif h is not None:
                is_off = h.diff_status == "offline"
                has_conf = ip in self._conflicts
                has_risk = h.risk_level in ("critical", "high", "medium")
                if is_off:
                    offline_cnt += 1
                    bg = tokens.neutral_bg
                    fg = tokens.neutral_fg
                    border = f"1px dashed {tokens.neutral_border}"
                    marker = "OFF"
                    state_desc = "Offline baseline"
                else:
                    online_cnt += 1
                    bg = self._cat_colors.get(h.category, tokens.primary)
                    fg = contrast_text(bg)
                    if has_conf:
                        border = f"3px solid {tokens.danger_border}"
                        marker = "⚠"
                        state_desc = "Responding with IP conflict"
                    elif h.risk_level in ("critical", "high"):
                        risk_cnt += 1
                        border = f"2.5px solid {tokens.danger_border}"
                        marker = "⚠"
                        state_desc = f"Responding ({h.risk_level} risk)"
                    elif h.risk_level == "medium":
                        risk_cnt += 1
                        border = f"2px solid {tokens.warn_border}"
                        marker = "▲"
                        state_desc = "Responding (medium risk)"
                    else:
                        border = f"1px solid {tokens.border_strong}"
                        marker = "●"
                        state_desc = "Responding"
                if has_conf and not is_off and has_risk:
                    risk_cnt += 1
                btn.setText(f".{octet}\n{marker}")
                btn.setAccessibleName(f"{ip}, {h.display_name()}, {state_desc}")
                btn.setStyleSheet(
                    f"QPushButton {{ background: {bg}; color: {fg}; border: {border}; border-radius: 5px; padding: 2px; }}"
                    f"QPushButton:hover {{ border: 2px solid {tokens.focus_ring}; }}"
                    f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                )
                lease = self._dhcp_leases.get(ip)
                lease_tip = f"\nDHCP Lease: {lease.get('hostname') or '—'} ({lease.get('expires') or 'active'})" if lease else ""
                conf_tip = f"\n⚠ IP CONFLICT (24h): {', '.join(self._conflicts[ip]['macs'])}" if has_conf else ""
                tip = (
                    f"{ip} — {h.display_name()}\n"
                    f"Status: {'OFFLINE (baseline)' if is_off else 'RESPONDING'}\n"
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
                    dhcp_only_cnt += 1
                    btn.setText(f".{octet}\nDHCP")
                    btn.setAccessibleName(f"{ip}, Active DHCP lease, {lease.get('hostname') or 'unnamed'}")
                    btn.setStyleSheet(
                        f"QPushButton {{ background: {tokens.warn_bg}; color: {tokens.warn_fg}; "
                        f"border: 1.5px solid {tokens.warn_border}; border-radius: 5px; padding: 2px; }}"
                        f"QPushButton:hover {{ border: 2px solid {tokens.focus_ring}; }}"
                        f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                    )
                    btn.setToolTip(
                        f"{ip} — Active DHCP Lease ({lease.get('hostname') or '—'}, {lease.get('expires') or 'active'})"
                    )
                    btn.clicked.connect(lambda _=False, target_ip=ip: self._inspect_cell_history(target_ip))
                elif in_scan:
                    btn.setText(f".{octet}\n—")
                    btn.setAccessibleName(f"{ip}, No response in last scan, candidate only")
                    btn.setStyleSheet(
                        f"QPushButton {{ background: {tokens.surface_elevated}; color: {tokens.text_secondary}; "
                        f"border: 1px solid {tokens.border}; border-radius: 5px; padding: 2px; }}"
                        f"QPushButton:hover {{ border: 2px solid {tokens.focus_ring}; color: {tokens.text_primary}; }}"
                        f"QPushButton:focus {{ border: 2px solid {tokens.focus_ring}; }}"
                    )
                    btn.setToolTip(f"{ip} — No response in last scan (candidate only; not guaranteed free — verify DHCP/reservations)")
                    btn.clicked.connect(lambda _=False, free_ip=ip: self._click_free_cell(free_ip))
                else:
                    not_scanned_cnt += 1
                    btn.setText(f".{octet}\n×")
                    btn.setEnabled(False)
                    btn.setAccessibleName(f"{ip}, Not included in last scan range")
                    btn.setStyleSheet(
                        f"QPushButton {{ background: {tokens.canvas}; color: {tokens.text_muted}; "
                        f"border: 1px dashed {tokens.border}; border-radius: 5px; padding: 2px; }}"
                    )
                    btn.setToolTip(f"{ip} — Not included in last scan range")

            self.grid_layout.addWidget(btn, r, c)

        used_total = online_cnt + offline_cnt + dhcp_only_cnt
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
            f" &nbsp;|&nbsp; <span style='color:{tokens.danger_fg};'><b>IP Conflicts (24h):</b> {conf_in_prefix}</span>"
            if conf_in_prefix
            else ""
        )
        dhcp_html = (
            f" &nbsp;|&nbsp; <span style='color:{tokens.warn_fg};'><b>DHCP-Leased:</b> {dhcp_only_cnt}</span>"
            if dhcp_only_cnt
            else ""
        )
        unscanned_html = f" &nbsp;|&nbsp; <b>Not Scanned:</b> {not_scanned_cnt}" if not_scanned_cnt else ""
        self.kpi_lbl.setText(
            f"<b>{prefix}.0/24</b> &nbsp;|&nbsp; "
            f"<span style='color:{tokens.ok_fg};'><b>Responding:</b> {online_cnt}</span> &nbsp;|&nbsp; "
            f"<b>Offline Baseline:</b> {offline_cnt}{dhcp_html} &nbsp;|&nbsp; "
            f"<span style='color:{tokens.info_fg};'><b>No Response (Scanned):</b> {no_reply_cnt}</span>{unscanned_html} &nbsp;|&nbsp; "
            f"<b>Observed Utilization:</b> {util_pct:.1f}% &nbsp;|&nbsp; "
            f"<span style='color:{tokens.danger_fg if risk_cnt else tokens.ok_fg};'><b>Hosts w/ Risk:</b> {risk_cnt}</span>{conf_html}"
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
        self.copy_suggest_btn.setToolTip(
            "Copy this no-response candidate IP (verify DHCP leases/reservations before assigning)"
            if found
            else "Disabled: no scanned address without a response or DHCP lease was found in this /24."
        )

    def _copy_suggested(self) -> None:
        if self._suggested_ip:
            self._copy_ip(self._suggested_ip)

    def _copy_ip(self, ip: str) -> None:
        QApplication.clipboard().setText(ip)
        self.copy_suggest_btn.setText(f"Copied {ip}!")

    def _fetch_dhcp(self) -> None:
        url = self.dhcp_url.text().strip()
        if not url:
            self.dhcp_status_lbl.setVisible(True)
            self.dhcp_status_lbl.setText("Enter a DHCP server URL first (e.g. http://192.168.1.2:3000).")
            return
        self.dhcp_btn.setEnabled(False)
        self.dhcp_btn.setText("Fetching...")
        self.dhcp_status_lbl.setVisible(True)
        self.dhcp_status_lbl.setText(f"Querying {html.escape(self.dhcp_prov.currentText())} at {html.escape(url)}...")
        self._dhcp_worker = _DhcpWorker({
            "provider": str(self.dhcp_prov.currentData() or "adguard"),
            "base_url": url,
            "username": self.dhcp_user.text().strip(),
            "secret": self.dhcp_secret.text(),
        })
        self._dhcp_worker.done.connect(self._on_dhcp_done)
        self._dhcp_worker.start()

    def _on_dhcp_done(self, res: dict) -> None:
        tokens = get_theme_tokens()
        self.dhcp_btn.setEnabled(True)
        self.dhcp_btn.setText("Fetch DHCP Pool")
        self.dhcp_status_lbl.setVisible(True)
        if res.get("error"):
            self.dhcp_status_lbl.setText(f"<span style='color:{tokens.warn_fg};'>{html.escape(str(res['error']))}</span>")
            return
        self._dhcp_leases = dict(res.get("lease_by_ip") or {})
        pool_s = (
            f"{res['pool_start']}–{res['pool_end']} ({res['utilization_pct']}% used, {res['remaining_ips']} remaining)"
            if res.get("pool_size")
            else f"{res.get('active_leases', 0)} active leases"
        )
        warn = f" &nbsp;|&nbsp; <span style='color:{tokens.danger_fg};'><b>{html.escape(str(res['warning']))}</b></span>" if res.get("warning") else ""
        self.dhcp_status_lbl.setText(f"<b>{html.escape(str(res.get('provider', 'DHCP')))}:</b> {html.escape(pool_s)}{warn}")
        self._render_grid()

    def _click_free_cell(self, ip: str) -> None:
        self._copy_ip(ip)
        self._inspect_cell_history(ip)

    def _inspect_cell_history(self, ip: str) -> None:
        tokens = get_theme_tokens()
        self._selected_ip = ip
        has_host = ip in self._by_ip
        self.open_host_btn.setVisible(has_host and self._on_select is not None)
        entries = (
            self._storage.get_ip_history(ip, target_range=self._target_range, gateway_ip=self._gateway_ip)
            if self._storage
            else []
        )
        if not isinstance(entries, list):
            entries = []
        conf = self._conflicts.get(ip)
        hdr = f"<b>Lease History for <code>{html.escape(ip)}</code></b>"
        if conf:
            hdr += f" &nbsp;<span style='color:{tokens.danger_fg};'><b>[IP CONFLICT: {html.escape(', '.join(conf['macs']))}]</b></span>"
        if entries:
            parts = [
                f"<code>{html.escape(str(e.get('mac') or 'no-mac'))}</code> "
                f"({html.escape(str(e.get('name') or '—'))}, {html.escape(str(e.get('vendor') or 'Unknown'))} · "
                f"seen {e.get('seen_count', 1)}x, last {html.escape(str(e.get('last_seen', '')))})"
                for e in entries[:4]
            ]
            self.history_lbl.setText(hdr + "<br>" + " &nbsp;|&nbsp; ".join(parts))
        elif has_host:
            h = self._by_ip[ip]
            self.history_lbl.setText(
                hdr + f"<br>Currently held by <b>{html.escape(h.display_name())}</b> (<code>{html.escape(h.mac or '—')}</code>)."
            )
        elif ip in self._dhcp_leases:
            lease = self._dhcp_leases[ip]
            self.history_lbl.setText(
                hdr + f"<br>Active DHCP lease: <b>{html.escape(str(lease.get('hostname') or 'Unnamed'))}</b> "
                f"({html.escape(str(lease.get('expires') or 'active'))})."
            )
        else:
            self.history_lbl.setText(
                hdr + " — No response in last scan (copied to clipboard; verify DHCP leases/reservations before assigning)."
            )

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
