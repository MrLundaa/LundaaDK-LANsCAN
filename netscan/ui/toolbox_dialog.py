"""Built-in Sysadmin Diagnostic Toolbox Dialog (PySide6).

Tabs:
1. Multi-Record DNS Inspector (A, AAAA, MX, TXT, NS, SOA, PTR + SPF/DMARC Health)
2. Hop-by-Hop Traceroute (LAN / CGNAT / Public Scope Labels)
3. WHOIS & Opt-in Public IP / Double-NAT (CGNAT) Detector
4. IPv4 / IPv6 CIDR & VLAN Subnet Calculator
5. Live LAN Latency, RFC 3550 Jitter & Packet-Loss Sparkline Monitor
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..models import HostRecord
from ..net_tools import (
    calculate_subnet,
    check_dkim_records,
    check_public_ip_and_cgnat,
    check_smtp_starttls,
    dns_lookup,
    measure_latency_jitter,
    run_traceroute,
    whois_lookup,
)
from ..probes_wave2 import get_upnp_external_ip
from ..speedtest import DEFAULT_SPEEDTEST_PORT, LanSpeedTestServer, run_lan_speed_test
from ..wan_diagnostics import run_opt_in_wan_speedtest
from .theme import get_theme_tokens


class _FnWorker(QThread):
    finished_res = Signal(object)

    def __init__(self, fn, *args, **kwargs) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            res = self._fn(*self._args, **self._kwargs)
        except Exception as e:
            res = {"error": str(e)}
        self.finished_res.emit(res)


class _LatencySparkline(QWidget):
    """Lightweight QPainter RTT & packet-loss chart for the Latency/Jitter monitor."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(140)
        self._samples: list[float | None] = []

    def set_samples(self, samples: list[float | None]) -> None:
        self._samples = list(samples)
        self.update()

    def paintEvent(self, event) -> None:
        t = get_theme_tokens()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = self.rect().adjusted(6, 6, -6, -6)
        p.fillRect(r, QColor(t.canvas))
        p.setPen(QPen(QColor(t.border), 1))
        p.drawRect(r)

        if not self._samples:
            p.setPen(QColor(t.text_muted))
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, "Run a stability test to plot RTT & jitter samples")
            return

        valid = [v for v in self._samples if v is not None]
        max_v = max(valid) if valid else 10.0
        max_v = max(max_v * 1.15, 1.0)
        n = len(self._samples)
        pad_x = 18
        pad_y = 18
        w = max(1, r.width() - 2 * pad_x)
        h = max(1, r.height() - 2 * pad_y)
        step_x = w / max(1, n - 1)

        # Gridlines
        p.setPen(QPen(QColor(t.grid_line), 1, Qt.PenStyle.DashLine))
        for frac in (0.25, 0.5, 0.75):
            gy = int(r.top() + pad_y + h * frac)
            p.drawLine(r.left() + pad_x, gy, r.right() - pad_x, gy)

        pts: list[tuple[int, int] | None] = []
        for i, v in enumerate(self._samples):
            x = int(r.left() + pad_x + i * step_x)
            if v is None:
                pts.append(None)
                p.setPen(QPen(QColor(t.danger_border), 2))
                p.drawLine(x, r.top() + pad_y, x, r.bottom() - pad_y)
            else:
                y = int(r.bottom() - pad_y - (v / max_v) * h)
                pts.append((x, y))

        p.setPen(QPen(QColor(t.chart_line), 2.2))
        for i in range(1, len(pts)):
            if pts[i - 1] is not None and pts[i] is not None:
                p.drawLine(pts[i - 1][0], pts[i - 1][1], pts[i][0], pts[i][1])

        p.setBrush(QColor(t.chart_line))
        for pt in pts:
            if pt is not None:
                p.drawEllipse(pt[0] - 3, pt[1] - 3, 6, 6)


class ToolboxDialog(QDialog):
    """All-in-one Sysadmin Diagnostic Toolbox (DNS, Traceroute, WHOIS/CGNAT, Subnet Calc, Jitter Monitor)."""

    def __init__(
        self,
        hosts: list[HostRecord],
        gateway_ip: str = "",
        dns_servers: list[str] | None = None,
        target_cidr: str = "192.168.1.0/24",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Sysadmin Network Diagnostic Toolbox")
        self.resize(980, 680)
        self._hosts = [h for h in hosts if h.diff_status != "offline"]
        self._gateway_ip = gateway_ip
        self._dns_servers = list(dns_servers or [])
        self._workers: list[_FnWorker] = []
        self._speed_srv: LanSpeedTestServer | None = None

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)

        self._build_dns_tab()
        self._build_trace_tab()
        self._build_whois_tab()
        self._build_subnet_tab(target_cidr)
        self._build_jitter_tab()
        self._build_speedtest_tab()

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.7;'>All tools run natively using standard RFC protocols (DNS/ICMP/WHOIS/UPnP) with zero external binaries required.</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

    def _run_bg(self, fn, on_done, *args, **kwargs) -> None:
        w = _FnWorker(fn, *args, **kwargs)
        w.finished_res.connect(on_done)
        w.finished.connect(lambda: self._workers.remove(w) if w in self._workers else None)
        self._workers.append(w)
        w.start()

    # ---------------- Tab 1: Multi-Record DNS Inspector ----------------
    def _build_dns_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        top = QHBoxLayout()
        self.dns_query = QLineEdit("cloudflare.com")
        self.dns_query.setPlaceholderText("Domain (e.g. example.com) or IP for reverse PTR")
        self.dns_srv = QComboBox()
        self.dns_srv.setEditable(True)
        for s in self._dns_servers + ["1.1.1.1", "8.8.8.8", "9.9.9.9"]:
            if s and self.dns_srv.findText(s) < 0:
                self.dns_srv.addItem(s)
        self.dns_btn = QPushButton("Query DNS")
        self.dns_btn.clicked.connect(self._run_dns)
        top.addWidget(QLabel("Target:"))
        top.addWidget(self.dns_query, 2)
        top.addWidget(QLabel("Server:"))
        top.addWidget(self.dns_srv, 1)
        top.addWidget(self.dns_btn)
        lay.addLayout(top)

        chk_row = QHBoxLayout()
        self._dns_checks: dict[str, QCheckBox] = {}
        for rt in ("A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME"):
            cb = QCheckBox(rt)
            cb.setChecked(rt in ("A", "AAAA", "MX", "TXT", "NS", "SOA"))
            self._dns_checks[rt] = cb
            chk_row.addWidget(cb)
        chk_row.addStretch(1)
        lay.addLayout(chk_row)

        self.dns_health_lbl = QLabel("")
        self.dns_health_lbl.setWordWrap(True)
        lay.addWidget(self.dns_health_lbl)

        # Mail Security Row (DKIM Selector + SMTP STARTTLS / TLS 1.3 Check)
        mail_row = QHBoxLayout()
        self.dkim_btn = QPushButton("Check DKIM Selectors")
        self.dkim_btn.clicked.connect(self._run_dkim)
        mail_row.addWidget(self.dkim_btn)
        self.smtp_host = QLineEdit()
        self.smtp_host.setPlaceholderText("SMTP Host (e.g. smtp.gmail.com)")
        self.smtp_port = QLineEdit("587")
        self.smtp_port.setFixedWidth(60)
        self.smtp_btn = QPushButton("Test SMTP STARTTLS / TLS 1.3")
        self.smtp_btn.clicked.connect(self._run_smtp)
        mail_row.addWidget(self.smtp_host, 1)
        mail_row.addWidget(self.smtp_port)
        mail_row.addWidget(self.smtp_btn)
        lay.addLayout(mail_row)

        self.mail_result_lbl = QLabel("")
        self.mail_result_lbl.setWordWrap(True)
        self.mail_result_lbl.setVisible(False)
        self.mail_result_lbl.setObjectName("infoBanner")
        lay.addWidget(self.mail_result_lbl)

        self.dns_table = QTableWidget(0, 4)
        self.dns_table.setHorizontalHeaderLabels(["Name", "Type", "TTL", "Value"])
        self.dns_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.dns_table.verticalHeader().setVisible(False)
        lay.addWidget(self.dns_table, 1)
        self.tabs.addTab(tab, "DNS Inspector")

    def _run_dns(self) -> None:
        q = self.dns_query.text().strip()
        srv = self.dns_srv.currentText().strip() or "1.1.1.1"
        types = [k for k, cb in self._dns_checks.items() if cb.isChecked()]
        self.dns_btn.setEnabled(False)
        self.dns_btn.setText("Querying...")
        self._run_bg(dns_lookup, self._on_dns_done, q, types, srv)

    def _on_dns_done(self, res: dict[str, Any]) -> None:
        self.dns_btn.setEnabled(True)
        self.dns_btn.setText("Query DNS")
        recs = res.get("records") or []
        self.dns_table.setRowCount(len(recs))
        for i, r in enumerate(recs):
            self.dns_table.setItem(i, 0, QTableWidgetItem(str(r.get("name", ""))))
            self.dns_table.setItem(i, 1, QTableWidgetItem(str(r.get("type", ""))))
            self.dns_table.setItem(i, 2, QTableWidgetItem(f"{r.get('ttl', 0)}s"))
            self.dns_table.setItem(i, 3, QTableWidgetItem(str(r.get("value", ""))))
        health = res.get("health") or []
        self.dns_health_lbl.setText("<b>Email / Domain Health:</b> " + " &nbsp;|&nbsp; ".join(health) if health else "")

    def _run_dkim(self) -> None:
        dom = self.dns_query.text().strip()
        srv = self.dns_srv.currentText().strip() or "1.1.1.1"
        if not dom:
            return
        self.dkim_btn.setEnabled(False)
        self.dkim_btn.setText("Checking DKIM...")
        self._run_bg(check_dkim_records, self._on_dkim_done, dom, None, srv)

    def _on_dkim_done(self, res: dict[str, Any]) -> None:
        self.dkim_btn.setEnabled(True)
        self.dkim_btn.setText("Check DKIM Selectors")
        self.mail_result_lbl.setVisible(True)
        found = res.get("found") or []
        details = "<br>".join(f"• <code>{f['qname']}</code> ({f['key_type']}): <code>{f['record'][:90]}...</code>" for f in found)
        self.mail_result_lbl.setText(f"<b>{res.get('summary', '')}</b>" + (f"<br>{details}" if details else ""))

    def _run_smtp(self) -> None:
        host = self.smtp_host.text().strip() or self.dns_query.text().strip()
        try:
            port = int(self.smtp_port.text().strip())
        except ValueError:
            port = 587
        if not host:
            return
        self.smtp_btn.setEnabled(False)
        self.smtp_btn.setText("Testing SMTP...")
        self._run_bg(check_smtp_starttls, self._on_smtp_done, host, port)

    def _on_smtp_done(self, res: dict[str, Any]) -> None:
        t = get_theme_tokens()
        self.smtp_btn.setEnabled(True)
        self.smtp_btn.setText("Test SMTP STARTTLS / TLS 1.3")
        self.mail_result_lbl.setVisible(True)
        if res.get("error"):
            self.mail_result_lbl.setText(f"<span style='color:{t.danger_fg};'>SMTP {res.get('host')}:{res.get('port')} failed: {res['error']}</span>")
            return
        tls_badge = f"<span style='color:{t.ok_fg};'><b>{res['tls_version']}</b> ({res['cipher']})</span>" if res.get("tls_version") else f"<span style='color:{t.warn_fg};'>No STARTTLS</span>"
        self.mail_result_lbl.setText(
            f"<b>SMTP {res['host']}:{res['port']}</b> · Banner: <code>{res.get('banner', '')}</code><br>"
            f"STARTTLS: {'Yes' if res.get('starttls_supported') else 'No'} · TLS: {tls_badge} · Cert CN: <code>{res.get('cert_cn') or '—'}</code>"
        )

    # ---------------- Tab 2: Traceroute ----------------
    def _build_trace_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        top = QHBoxLayout()
        self.trace_target = QLineEdit("1.1.1.1")
        self.trace_target.setPlaceholderText("Hostname or IP (e.g. 1.1.1.1 or 8.8.8.8)")
        self.trace_btn = QPushButton("Run Traceroute")
        self.trace_btn.clicked.connect(self._run_trace)
        top.addWidget(QLabel("Target:"))
        top.addWidget(self.trace_target, 1)
        top.addWidget(self.trace_btn)
        lay.addLayout(top)

        self.trace_status = QLabel("")
        lay.addWidget(self.trace_status)

        self.trace_table = QTableWidget(0, 4)
        self.trace_table.setHorizontalHeaderLabels(["Hop", "Router / IP", "RTT (ms)", "Network Scope"])
        self.trace_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.trace_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.trace_table.verticalHeader().setVisible(False)
        lay.addWidget(self.trace_table, 1)
        self.tabs.addTab(tab, "Traceroute")

    def _run_trace(self) -> None:
        t = self.trace_target.text().strip()
        self.trace_btn.setEnabled(False)
        self.trace_btn.setText("Tracing...")
        self.trace_status.setText("Tracing route (up to 20 hops)...")
        self._run_bg(run_traceroute, self._on_trace_done, t, 20)

    def _on_trace_done(self, res: dict[str, Any]) -> None:
        self.trace_btn.setEnabled(True)
        self.trace_btn.setText("Run Traceroute")
        t = get_theme_tokens()
        err = res.get("error", "")
        hops = res.get("hops") or []
        self.trace_status.setText(f"<span style='color:{t.danger_fg};'>{err}</span>" if err else f"Completed — {len(hops)} hop(s).")
        self.trace_table.setRowCount(len(hops))
        for i, h in enumerate(hops):
            self.trace_table.setItem(i, 0, QTableWidgetItem(str(h.get("hop", ""))))
            self.trace_table.setItem(i, 1, QTableWidgetItem(str(h.get("ip", "*"))))
            rtt = h.get("rtt_ms")
            self.trace_table.setItem(i, 2, QTableWidgetItem(f"{rtt:.2f} ms" if rtt is not None else "—"))
            self.trace_table.setItem(i, 3, QTableWidgetItem(str(h.get("scope", ""))))

    # ---------------- Tab 3: WHOIS & Public IP / CGNAT ----------------
    def _build_whois_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)

        cgnat_box = QFrame()
        cgnat_box.setFrameShape(QFrame.Shape.StyledPanel)
        cg_lay = QVBoxLayout(cgnat_box)
        cg_row = QHBoxLayout()
        self.cgnat_wan_input = QLineEdit()
        self.cgnat_wan_input.setPlaceholderText("Optional Router WAN IPv4 (auto-queries UPnP if blank)")
        cg_row.addWidget(self.cgnat_wan_input, 1)
        self.cgnat_btn = QPushButton("Check Public IP & Detect CGNAT / Double-NAT (Opt-in)")
        self.cgnat_btn.clicked.connect(self._run_cgnat)
        cg_row.addWidget(self.cgnat_btn)
        cg_lay.addLayout(cg_row)
        self.cgnat_lbl = QLabel("<small style='opacity:0.75;'>Offline by default. Click to compare your router's UPnP WAN IP against your public internet IP.</small>")
        self.cgnat_lbl.setWordWrap(True)
        cg_lay.addWidget(self.cgnat_lbl)
        lay.addWidget(cgnat_box)

        wrow = QHBoxLayout()
        self.whois_input = QLineEdit("1.1.1.1")
        self.whois_input.setPlaceholderText("IP address or domain name for TCP:43 WHOIS")
        self.whois_btn = QPushButton("WHOIS Lookup")
        self.whois_btn.clicked.connect(self._run_whois)
        wrow.addWidget(QLabel("WHOIS Query:"))
        wrow.addWidget(self.whois_input, 1)
        wrow.addWidget(self.whois_btn)
        lay.addLayout(wrow)

        self.whois_out = QPlainTextEdit()
        self.whois_out.setReadOnly(True)
        self.whois_out.setFont(QFont("Monospace", 9))
        lay.addWidget(self.whois_out, 1)
        self.tabs.addTab(tab, "WHOIS & CGNAT")

    def _run_cgnat(self) -> None:
        self.cgnat_btn.setEnabled(False)
        manual_wan = self.cgnat_wan_input.text().strip()
        self.cgnat_lbl.setText("Checking Router WAN IP and public IP...")

        def _do():
            wan_ip = manual_wan or get_upnp_external_ip(self._gateway_ip)
            return check_public_ip_and_cgnat(router_wan_ip=wan_ip)

        self._run_bg(_do, self._on_cgnat_done)

    def _on_cgnat_done(self, res: dict[str, Any]) -> None:
        self.cgnat_btn.setEnabled(True)
        pub = res.get("public_ip") or "Unavailable"
        rdns = res.get("rdns") or "—"
        wan = res.get("router_wan_ip") or "Not exposed via UPnP"
        status = res.get("cgnat_status") or res.get("error", "")
        self.cgnat_lbl.setText(
            f"<b>Public IP:</b> <code>{pub}</code> (rDNS: {rdns}) &nbsp;|&nbsp; "
            f"<b>Router WAN IP:</b> <code>{wan}</code><br>{status}"
        )

    def _run_whois(self) -> None:
        q = self.whois_input.text().strip()
        self.whois_btn.setEnabled(False)
        self.whois_out.setPlainText(f"Querying WHOIS for {q}...")
        self._run_bg(whois_lookup, self._on_whois_done, q)

    def _on_whois_done(self, res: dict[str, Any]) -> None:
        self.whois_btn.setEnabled(True)
        if res.get("error"):
            self.whois_out.setPlainText(f"WHOIS Error: {res['error']}")
        else:
            self.whois_out.setPlainText(f"# Server: {res.get('server', '')}\n\n{res.get('raw', '')}")

    # ---------------- Tab 4: CIDR & VLAN Subnet Calculator ----------------
    def _build_subnet_tab(self, initial_cidr: str) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        top = QHBoxLayout()
        self.cidr_input = QLineEdit(initial_cidr or "192.168.1.0/24")
        self.cidr_input.setPlaceholderText("e.g. 10.10.0.0/24, 172.16.0.0/22, fd00::/64")
        self.cidr_input.textChanged.connect(self._update_subnet)
        top.addWidget(QLabel("IPv4 / IPv6 CIDR:"))
        top.addWidget(self.cidr_input, 1)
        lay.addLayout(top)

        self.subnet_out = QPlainTextEdit()
        self.subnet_out.setReadOnly(True)
        self.subnet_out.setFont(QFont("Monospace", 10))
        lay.addWidget(self.subnet_out, 1)
        self.tabs.addTab(tab, "Subnet / VLAN Calc")
        self._update_subnet()

    def _update_subnet(self) -> None:
        res = calculate_subnet(self.cidr_input.text())
        if res.get("error"):
            self.subnet_out.setPlainText(res["error"])
            return
        lines = [
            f"CIDR Network      : {res['cidr']}  (IPv{res['version']})",
            f"Address Scope     : {res['scope']}",
            f"Network Address   : {res['network']}",
            f"Broadcast Address : {res['broadcast']}",
            f"Subnet Mask       : {res['netmask']}  (/{res['prefixlen']})",
            f"Wildcard Mask     : {res['wildcard']}",
            f"Usable Host Range : {res['first_usable']}  —  {res['last_usable']}",
            f"Usable Hosts      : {res['usable_hosts']:,}  (Total: {res['total_addresses']:,})",
        ]
        if res.get("splits"):
            lines.append("\nRecommended VLAN Subnet Splits:")
            for sp in res["splits"]:
                lines.append(f"  {sp['prefix']:<4} → {sp['count']:>3} subnets × {sp['hosts_each']:>5} hosts each  ({sp['example']})")
        self.subnet_out.setPlainText("\n".join(lines))

    # ---------------- Tab 5: LAN Latency & Jitter Monitor ----------------
    def _build_jitter_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        top = QHBoxLayout()
        self.jit_combo = QComboBox()
        self.jit_combo.setEditable(True)
        if self._gateway_ip:
            self.jit_combo.addItem(f"{self._gateway_ip} (Gateway)", self._gateway_ip)
        for d in self._dns_servers[:2]:
            self.jit_combo.addItem(f"{d} (DNS)", d)
        for h in self._hosts[:30]:
            self.jit_combo.addItem(f"{h.ip} — {h.display_name()[:24]}", h.ip)
        self.jit_combo.addItem("1.1.1.1 (Cloudflare Internet)", "1.1.1.1")
        self.jit_btn = QPushButton("Run 10-Sample Stability Test")
        self.jit_btn.clicked.connect(self._run_jitter)
        top.addWidget(QLabel("Target:"))
        top.addWidget(self.jit_combo, 1)
        top.addWidget(self.jit_btn)
        lay.addLayout(top)

        self.jit_stats = QLabel("Pick your gateway, DNS server, or any LAN host to measure RTT stability, RFC 3550 jitter, and packet loss.")
        self.jit_stats.setWordWrap(True)
        lay.addWidget(self.jit_stats)

        self.sparkline = _LatencySparkline()
        lay.addWidget(self.sparkline, 1)
        self.tabs.addTab(tab, "Latency & Jitter")

    def _run_jitter(self) -> None:
        idx = self.jit_combo.currentIndex()
        data = self.jit_combo.itemData(idx) if idx >= 0 and self.jit_combo.currentText() == self.jit_combo.itemText(idx) else None
        target = str(data or self.jit_combo.currentText()).split()[0].strip()
        if not target:
            return
        self.jit_btn.setEnabled(False)
        self.jit_btn.setText("Measuring (10 probes)...")
        self._run_bg(measure_latency_jitter, self._on_jitter_done, target, 10)

    def _on_jitter_done(self, res: dict[str, Any]) -> None:
        self.jit_btn.setEnabled(True)
        self.jit_btn.setText("Run 10-Sample Stability Test")
        self.sparkline.set_samples(res.get("samples") or [])
        t = get_theme_tokens()
        if res.get("avg_ms") is not None:
            self.jit_stats.setText(
                f"<b>{res['target']}</b> &nbsp;|&nbsp; "
                f"<b>Replies:</b> {res['received']}/{res['sent']} ({res['loss_pct']:.1f}% loss) &nbsp;|&nbsp; "
                f"<b>Min / Avg / Max:</b> {res['min_ms']:.2f} / {res['avg_ms']:.2f} / {res['max_ms']:.2f} ms &nbsp;|&nbsp; "
                f"<span style='color:{t.info_fg};'><b>Jitter:</b> {res['jitter_ms']:.2f} ms</span>"
            )
        else:
            self.jit_stats.setText(f"<span style='color:{t.danger_fg};'>100% packet loss to {res.get('target', '')} (ICMP unreachable or blocked).</span>")

    # ---------------- Tab 6: Local LAN-to-LAN Throughput Benchmark ----------------
    def _build_speedtest_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)

        srv_box = QFrame()
        srv_box.setFrameShape(QFrame.Shape.StyledPanel)
        sb_lay = QHBoxLayout(srv_box)
        self.srv_toggle_btn = QPushButton(f"Start Local SpeedTest Server (:{DEFAULT_SPEEDTEST_PORT})")
        self.srv_toggle_btn.clicked.connect(self._toggle_speed_server)
        self.srv_status_lbl = QLabel("Server stopped — start on this PC to test Wi-Fi/LAN speed from Android or another PC.")
        self.srv_status_lbl.setWordWrap(True)
        sb_lay.addWidget(self.srv_toggle_btn)
        sb_lay.addWidget(self.srv_status_lbl, 1)
        lay.addWidget(srv_box)

        row = QHBoxLayout()
        self.st_target = QLineEdit(self._gateway_ip or "127.0.0.1")
        self.st_target.setPlaceholderText("LANsCAN SpeedTest Server IP (or iperf3 server IP)")
        self.st_port = QLineEdit(str(DEFAULT_SPEEDTEST_PORT))
        self.st_port.setFixedWidth(74)
        self.st_btn = QPushButton("Run 3s LAN Speed Test")
        self.st_btn.clicked.connect(self._run_speedtest)
        row.addWidget(QLabel("Target IP:"))
        row.addWidget(self.st_target, 1)
        row.addWidget(QLabel("Port:"))
        row.addWidget(self.st_port)
        row.addWidget(self.st_btn)
        lay.addLayout(row)

        self.st_result_lbl = QLabel("Zero-cloud local LAN throughput benchmark (supports LANsCAN TCP stream on :5209 or iperf3 on :5201).")
        self.st_result_lbl.setWordWrap(True)
        self.st_result_lbl.setObjectName("infoBanner")
        lay.addWidget(self.st_result_lbl)

        # Opt-In WAN Speed Test & Bufferbloat Grader
        wan_box = QFrame()
        wan_box.setFrameShape(QFrame.Shape.StyledPanel)
        wb_lay = QVBoxLayout(wan_box)
        wb_top = QHBoxLayout()
        wb_top.addWidget(QLabel("<b>Opt-In WAN Internet Speed &amp; Bufferbloat Test</b> <small>(zero background traffic — only runs when clicked)</small>"))
        wb_top.addStretch(1)
        self.wan_btn = QPushButton("Run WAN Speed & Bufferbloat Test")
        self.wan_btn.clicked.connect(self._run_wan_speedtest)
        wb_top.addWidget(self.wan_btn)
        wb_lay.addLayout(wb_top)
        self.wan_result_lbl = QLabel("Compare your ISP internet speed & latency under load (Bufferbloat A+..F) against your local LAN speed above.")
        self.wan_result_lbl.setWordWrap(True)
        wb_lay.addWidget(self.wan_result_lbl)
        lay.addWidget(wan_box)
        lay.addStretch(1)
        self.tabs.addTab(tab, "LAN & WAN Speed")

    def _toggle_speed_server(self) -> None:
        if self._speed_srv and self._speed_srv.running:
            self._speed_srv.stop()
            self._speed_srv = None
            self.srv_toggle_btn.setText(f"Start Local SpeedTest Server (:{DEFAULT_SPEEDTEST_PORT})")
            self.srv_status_lbl.setText("Server stopped.")
            return
        t = get_theme_tokens()
        try:
            srv = LanSpeedTestServer(bind_host="0.0.0.0", port=DEFAULT_SPEEDTEST_PORT)
            p = srv.start()
            self._speed_srv = srv
            self.srv_toggle_btn.setText("Stop Local Server")
            self.srv_status_lbl.setText(f"<span style='color:{t.ok_fg};'><b>Listening on 0.0.0.0:{p}</b> — point your Android phone or another PC to this machine's LAN IP!</span>")
        except Exception as e:
            self.srv_status_lbl.setText(f"<span style='color:{t.danger_fg};'>Failed to bind port: {e}</span>")

    def _run_speedtest(self) -> None:
        ip = self.st_target.text().strip()
        try:
            port = int(self.st_port.text().strip())
        except ValueError:
            port = DEFAULT_SPEEDTEST_PORT
        if not ip:
            return
        self.st_btn.setEnabled(False)
        self.st_btn.setText("Benchmarking...")
        self.st_result_lbl.setText(f"Streaming 3s Upload + 3s Download against {ip}:{port}...")
        self._run_bg(run_lan_speed_test, self._on_speedtest_done, ip, port, 3.0)

    def _on_speedtest_done(self, res: dict[str, Any]) -> None:
        t = get_theme_tokens()
        self.st_btn.setEnabled(True)
        self.st_btn.setText("Run 3s LAN Speed Test")
        if res.get("error"):
            self.st_result_lbl.setText(f"<span style='color:{t.danger_fg};'>{res['error']}</span>")
            return
        rtt_s = f"{res['rtt_ms']:.2f} ms" if res.get("rtt_ms") is not None else "—"
        self.st_result_lbl.setText(
            f"<b>Target:</b> {res['server']} ({res.get('engine', 'TCP')})<br>"
            f"<span style='font-size:13pt;color:{t.info_fg};'><b>↓ Download: {res.get('download_mbps', 0):.1f} Mbps</b></span> &nbsp;&nbsp; "
            f"<span style='font-size:13pt;color:{t.ok_fg};'><b>↑ Upload: {res.get('upload_mbps', 0):.1f} Mbps</b></span> &nbsp;&nbsp; "
            f"<b>RTT:</b> {rtt_s}"
        )

    def _run_wan_speedtest(self) -> None:
        self.wan_btn.setEnabled(False)
        self.wan_btn.setText("Testing WAN & Bufferbloat...")
        self.wan_result_lbl.setText("Measuring idle latency, download throughput (10 MB), and loaded latency against speed.cloudflare.com...")
        self._run_bg(run_opt_in_wan_speedtest, self._on_wan_done, 10_000_000)

    def _on_wan_done(self, res: dict[str, Any]) -> None:
        t = get_theme_tokens()
        self.wan_btn.setEnabled(True)
        self.wan_btn.setText("Run WAN Speed & Bufferbloat Test")
        if res.get("error"):
            self.wan_result_lbl.setText(f"<span style='color:{t.danger_fg};'>WAN test failed: {res['error']}</span>")
            return
        idle_s = f"{res['idle_latency_ms']:.1f} ms" if res.get("idle_latency_ms") is not None else "—"
        load_s = f"{res['loaded_latency_ms']:.1f} ms" if res.get("loaded_latency_ms") is not None else "—"
        self.wan_result_lbl.setText(
            f"<span style='font-size:12pt;color:{t.info_fg};'><b>↓ WAN Download: {res.get('download_mbps', 0):.1f} Mbps</b></span> &nbsp;|&nbsp; "
            f"<b>Bufferbloat Grade: {res.get('bufferbloat_grade', '—')}</b> ({res.get('bufferbloat_note', '')})<br>"
            f"Idle RTT: {idle_s} · Loaded RTT: {load_s} · Duration: {res.get('duration_sec', 0)}s"
        )

    def closeEvent(self, event) -> None:
        if self._speed_srv:
            self._speed_srv.stop()
        super().closeEvent(event)
