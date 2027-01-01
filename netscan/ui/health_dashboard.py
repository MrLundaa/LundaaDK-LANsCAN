"""Network Health & Security Dashboard tab (Findings, TLS Certs, Firewall/OS, DNS Fix Generator)."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..models import HostRecord
from ..security import RISK_LEVEL_GUIDE, analyze_network_health
from .color_utils import contrast_text
from .theme import get_theme_tokens


class HealthDashboardWidget(QWidget):
    """Unified Network Health & Security dashboard for the scanned subnet."""

    jump_to_host_requested = Signal(str)  # ip
    jump_to_host_security_requested = Signal(str)  # ip -> jump directly to Security tab

    def __init__(self, get_colors_fn, parent=None) -> None:
        super().__init__(parent)
        self._get_colors = get_colors_fn
        self._health_data: dict = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(10)

        # ---- Top Summary KPI Cards ----
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.card_hosts = self._make_kpi_card("Active Hosts", "0", "#3b82f6")
        self.card_risks = self._make_kpi_card("Security Findings", "0", "#ef4444")
        self.card_certs = self._make_kpi_card("TLS Certs (Expiring)", "0", "#f59e0b")
        self.card_dns = self._make_kpi_card("rDNS Coverage", "—", "#10b981")
        self.card_dups = self._make_kpi_card("Multi-IP MACs", "0", "#8b5cf6")
        for c in (self.card_hosts, self.card_risks, self.card_certs, self.card_dns, self.card_dups):
            kpi_row.addWidget(c[0], 1)
        root.addLayout(kpi_row)

        # ---- Sub-tabs ----
        self.tabs = QTabWidget()

        # Tab 1: Security Findings + Plain-English Explanation Panel
        f_tab = QWidget()
        f_lay = QVBoxLayout(f_tab)
        f_lay.setContentsMargins(4, 6, 4, 4)
        f_lay.setSpacing(6)

        legend_lbl = QLabel(
            "<b>Risk Guide &amp; Scope:</b> "
            "<b>CRITICAL / HIGH</b> = exposed admin/unauth access or broken CA encryption · "
            "<b>MEDIUM</b> = legacy protocols or expiring certs worth reviewing · "
            "<b>LOW</b> = common LAN services (safe on private LAN, never expose to internet). "
            "<i>Checks cover only ports/protocols observed in your last scan mode — zero findings does not guarantee a host is compromise-free.</i>"
        )
        legend_lbl.setWordWrap(True)
        legend_lbl.setObjectName("infoBanner")
        f_lay.addWidget(legend_lbl)

        f_split = QSplitter(Qt.Orientation.Vertical)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(["Severity", "IP", "Host", "Port", "Category", "Finding & Summary"])
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.findings_table.setAlternatingRowColors(True)
        fh = self.findings_table.horizontalHeader()
        for c in range(5):
            fh.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        fh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.findings_table.itemSelectionChanged.connect(self._on_finding_selected)
        self.findings_table.doubleClicked.connect(self._on_finding_double_click)
        f_split.addWidget(self.findings_table)

        explain_wrap = QWidget()
        ew_lay = QVBoxLayout(explain_wrap)
        ew_lay.setContentsMargins(0, 4, 0, 0)
        ew_lay.setSpacing(4)
        ew_hdr = QHBoxLayout()
        ew_hdr.addWidget(QLabel("<b>What Is Going On & Recommended Action</b>"))
        ew_hdr.addStretch()
        self.jump_finding_btn = QPushButton("Inspect Host →")
        self.jump_finding_btn.setEnabled(False)
        self.jump_finding_btn.clicked.connect(self._on_jump_selected_finding)
        ew_hdr.addWidget(self.jump_finding_btn)
        ew_lay.addLayout(ew_hdr)

        self.finding_explain_box = QTextBrowser()
        self.finding_explain_box.setMinimumHeight(130)
        self.finding_explain_box.setFrameShape(QFrame.Shape.StyledPanel)
        ew_lay.addWidget(self.finding_explain_box, 1)
        f_split.addWidget(explain_wrap)
        f_split.setSizes([320, 210])

        f_lay.addWidget(f_split, 1)
        f_lay.addWidget(QLabel("<small style='opacity:0.7'>Tip: Click a finding to read what it means and how to fix it; double-click to inspect that host.</small>"))
        self.tabs.addTab(f_tab, "Security Findings")

        # Tab 2: TLS Certificates
        c_tab = QWidget()
        c_lay = QVBoxLayout(c_tab)
        c_lay.setContentsMargins(4, 6, 4, 4)
        self.certs_table = QTableWidget(0, 8)
        self.certs_table.setHorizontalHeaderLabels(["IP", "Host", "Port", "CN", "Issuer", "TLS", "Self-Signed", "Days Left / Expiry"])
        self.certs_table.verticalHeader().setVisible(False)
        self.certs_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.certs_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.certs_table.setAlternatingRowColors(True)
        ch = self.certs_table.horizontalHeader()
        for c in range(7):
            ch.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        ch.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        self.certs_table.doubleClicked.connect(self._on_cert_double_click)
        c_lay.addWidget(self.certs_table)
        self.tabs.addTab(c_tab, "TLS Certificates")

        # Tab 3: Firewall & OS Posture
        fw_tab = QWidget()
        fw_lay = QVBoxLayout(fw_tab)
        fw_lay.setContentsMargins(4, 6, 4, 4)
        self.fw_table = QTableWidget(0, 7)
        self.fw_table.setHorizontalHeaderLabels(["IP", "Host", "RTT", "OS Guess", "Firewall Posture", "Open / Filt / Closed", "Risk"])
        self.fw_table.verticalHeader().setVisible(False)
        self.fw_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.fw_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.fw_table.setAlternatingRowColors(True)
        fwh = self.fw_table.horizontalHeader()
        for c in (0, 1, 2, 5, 6):
            fwh.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        fwh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        fwh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.fw_table.doubleClicked.connect(self._on_fw_double_click)
        fw_lay.addWidget(self.fw_table)
        self.tabs.addTab(fw_tab, "Firewall && OS Posture")

        # Tab 4: DNS Health & Fix Generator + Duplicate MACs
        dns_tab = QWidget()
        dns_lay = QVBoxLayout(dns_tab)
        dns_lay.setContentsMargins(4, 6, 4, 4)
        dns_split = QSplitter(Qt.Orientation.Horizontal)

        # Left: DNS stats + mismatches + duplicate MACs
        left_w = QWidget()
        lw_lay = QVBoxLayout(left_w)
        lw_lay.setContentsMargins(0, 0, 4, 0)
        lw_lay.addWidget(QLabel("<b>DNS Resolver Summary & Duplicate MACs</b>"))
        self.dns_summary_text = QPlainTextEdit()
        self.dns_summary_text.setReadOnly(True)
        mono = QFont("Monospace", 9)
        mono.setStyleHint(QFont.StyleHint.TypeWriter)
        self.dns_summary_text.setFont(mono)
        lw_lay.addWidget(self.dns_summary_text, 1)
        dns_split.addWidget(left_w)

        # Right: Copy-pasteable DNS / PTR Rewrite Generator
        right_w = QWidget()
        rw_lay = QVBoxLayout(right_w)
        rw_lay.setContentsMargins(4, 0, 0, 0)
        gen_bar = QHBoxLayout()
        gen_bar.addWidget(QLabel("<b>Missing-PTR DNS Generator:</b>"))
        self.dns_fmt_combo = QComboBox()
        self.dns_fmt_combo.addItem("AdGuard Home Rewrites (YAML)", "adguard")
        self.dns_fmt_combo.addItem("/etc/hosts / Pi-hole", "hosts")
        self.dns_fmt_combo.addItem("dnsmasq host-record", "dnsmasq")
        self.dns_fmt_combo.currentIndexChanged.connect(self._update_dns_fix_box)
        gen_bar.addWidget(self.dns_fmt_combo)
        copy_btn = QPushButton("Copy")
        copy_btn.clicked.connect(self._copy_dns_fix)
        gen_bar.addWidget(copy_btn)
        rw_lay.addLayout(gen_bar)

        self.dns_fix_text = QPlainTextEdit()
        self.dns_fix_text.setReadOnly(True)
        self.dns_fix_text.setFont(mono)
        rw_lay.addWidget(self.dns_fix_text, 1)
        dns_split.addWidget(right_w)
        dns_split.setSizes([480, 520])
        dns_lay.addWidget(dns_split)

        self.tabs.addTab(dns_tab, "DNS Health && Fixes")

        # Tab 4: UPnP IGD Internet Port Forwards
        upnp_tab = QWidget()
        up_lay = QVBoxLayout(upnp_tab)
        up_lay.addWidget(QLabel(
            "<small>Active <b>WAN → LAN port forwards</b> discovered via your router's UPnP InternetGatewayDevice (IGD) table. "
            "Double-click any row to inspect the target internal host.</small>"
        ))
        self.upnp_table = QTableWidget(0, 6)
        self.upnp_table.setHorizontalHeaderLabels(["Protocol", "External Port", "Internal IP", "Host", "Internal Port", "Description"])
        self.upnp_table.verticalHeader().setVisible(False)
        self.upnp_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.upnp_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.upnp_table.setAlternatingRowColors(True)
        uh = self.upnp_table.horizontalHeader()
        for c in range(5):
            uh.setSectionResizeMode(c, QHeaderView.ResizeMode.ResizeToContents)
        uh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.upnp_table.doubleClicked.connect(lambda idx: self._jump_from_table(self.upnp_table, idx.row(), 2))
        up_lay.addWidget(self.upnp_table)
        self.tabs.addTab(upnp_tab, "UPnP WAN Forwards (0)")
        root.addWidget(self.tabs, 1)

    @staticmethod
    def _make_kpi_card(title: str, value: str, accent_hex: str) -> tuple[QFrame, QLabel, QLabel]:
        frame = QFrame()
        frame.setFrameShape(QFrame.Shape.StyledPanel)
        frame.setStyleSheet(f"QFrame {{ border-left: 5px solid {accent_hex}; padding: 4px; }}")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(10, 6, 10, 6)
        lay.setSpacing(2)
        t_lbl = QLabel(f"<span style='opacity:0.75; font-size: 9pt;'>{title}</span>")
        v_lbl = QLabel(value)
        f = QFont()
        f.setPointSize(15)
        f.setBold(True)
        v_lbl.setFont(f)
        lay.addWidget(t_lbl)
        lay.addWidget(v_lbl)
        return frame, t_lbl, v_lbl

    def update_data(self, hosts: list[HostRecord], dns_domain: str = "") -> None:
        health = analyze_network_health(hosts, dns_domain=dns_domain)
        self._health_data = health
        colors = self._get_colors()
        risk_colors = colors.get("risk", {})

        total = health["total_online"]
        findings = health["findings"]
        certs = health["certs"]
        expiring = sum(1 for c in certs if isinstance(c["days_left"], int) and c["days_left"] <= 30)
        ptr_present = total - health["missing_ptr_count"]
        pct_ptr = int((ptr_present / total) * 100) if total else 0

        self.card_hosts[2].setText(str(total))
        hi_cnt = sum(1 for f in findings if f["severity"] in ("critical", "high"))
        self.card_risks[2].setText(f"{len(findings)}" + (f" ({hi_cnt} high+)" if hi_cnt else ""))
        self.card_certs[2].setText(f"{len(certs)}" + (f" ({expiring} ≤30d)" if expiring else ""))
        self.card_dns[2].setText(f"{ptr_present}/{total} ({pct_ptr}%)")
        self.card_dups[2].setText(str(len(health["dup_macs"])))

        # 1) Populate Security Findings
        self.findings_table.setRowCount(len(findings))
        for r, f in enumerate(findings):
            sev = f["severity"]
            sev_item = QTableWidgetItem(sev.upper())
            sev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg_hex = risk_colors.get(sev, "#6b7280")
            sev_item.setBackground(QColor(bg_hex))
            sev_item.setForeground(QColor(contrast_text(bg_hex)))
            sev_item.setData(Qt.ItemDataRole.UserRole, f["ip"])

            self.findings_table.setItem(r, 0, sev_item)
            self.findings_table.setItem(r, 1, QTableWidgetItem(f["ip"]))
            self.findings_table.setItem(r, 2, QTableWidgetItem(f["name"]))
            self.findings_table.setItem(r, 3, QTableWidgetItem(str(f["port"]) if f.get("port") else "—"))
            self.findings_table.setItem(r, 4, QTableWidgetItem(f["category"]))
            self.findings_table.setItem(r, 5, QTableWidgetItem(f"{f['title']} — {f['detail']}"))
        self.tabs.setTabText(0, f"Security Findings ({len(findings)})")
        if findings:
            self.findings_table.selectRow(0)
            self._render_selected_finding(findings[0])
            self.jump_finding_btn.setEnabled(True)
        else:
            self.jump_finding_btn.setEnabled(False)
            self.finding_explain_box.setHtml(
                "<p><b>No security findings detected in the current scan scope.</b></p>"
                "<p>This result reflects only the hosts, ports, and unauthenticated checks included in your last scan mode "
                "(e.g., Quick and OT-Safe scan fewer ports than Full Smart or Security Audit). "
                "Zero findings does not guarantee a device or network is free of vulnerabilities or compromise.</p>"
            )

        # 2) Populate TLS Certs
        self.certs_table.setRowCount(len(certs))
        for r, c in enumerate(certs):
            ip_it = QTableWidgetItem(c["ip"])
            ip_it.setData(Qt.ItemDataRole.UserRole, c["ip"])
            self.certs_table.setItem(r, 0, ip_it)
            self.certs_table.setItem(r, 1, QTableWidgetItem(c["name"]))
            self.certs_table.setItem(r, 2, QTableWidgetItem(str(c["port"])))
            self.certs_table.setItem(r, 3, QTableWidgetItem(c["cn"] or "—"))
            self.certs_table.setItem(r, 4, QTableWidgetItem((c["issuer"] or "—")[:35]))
            self.certs_table.setItem(r, 5, QTableWidgetItem(c["tls_version"] or "—"))
            self.certs_table.setItem(r, 6, QTableWidgetItem("Yes" if c["self_signed"] else "No"))

            dl = c["days_left"]
            if isinstance(dl, int):
                txt = f"EXPIRED ({abs(dl)}d ago) — {c['not_after']}" if dl < 0 else f"{dl}d left — {c['not_after']}"
            else:
                txt = c["not_after"] or "—"
            tokens = get_theme_tokens()
            exp_it = QTableWidgetItem(txt)
            if isinstance(dl, int) and dl < 0:
                exp_it.setForeground(QColor(tokens.danger_fg))
            elif isinstance(dl, int) and dl <= 30:
                exp_it.setForeground(QColor(tokens.warn_fg))
            self.certs_table.setItem(r, 7, exp_it)
        self.tabs.setTabText(1, f"TLS Certificates ({len(certs)})")

        # Populate UPnP WAN Port Forwards tab (tab index 4; tab 3 is DNS Health & Fixes)
        fwds = health.get("upnp_forwards", [])
        self.upnp_table.setRowCount(len(fwds))
        for r, fw in enumerate(fwds):
            p_it = QTableWidgetItem(str(fw.get("protocol", "TCP")))
            ext_it = QTableWidgetItem(str(fw.get("external_port", "")))
            ip_it = QTableWidgetItem(str(fw.get("internal_client") or fw.get("host_ip", "")))
            ip_it.setData(Qt.ItemDataRole.UserRole, str(fw.get("internal_client") or fw.get("host_ip", "")))
            nm_it = QTableWidgetItem(str(fw.get("host_name", "")))
            int_it = QTableWidgetItem(str(fw.get("internal_port", "")))
            desc_it = QTableWidgetItem(str(fw.get("description", "") or "UPnP mapping"))
            self.upnp_table.setItem(r, 0, p_it)
            self.upnp_table.setItem(r, 1, ext_it)
            self.upnp_table.setItem(r, 2, ip_it)
            self.upnp_table.setItem(r, 3, nm_it)
            self.upnp_table.setItem(r, 4, int_it)
            self.upnp_table.setItem(r, 5, desc_it)
        self.tabs.setTabText(4, f"UPnP WAN Forwards ({len(fwds)})")

        # 3) Populate Firewall & OS Posture
        online = [h for h in hosts if h.diff_status != "offline"]
        self.fw_table.setRowCount(len(online))
        for r, h in enumerate(online):
            ip_it = QTableWidgetItem(h.ip)
            ip_it.setData(Qt.ItemDataRole.UserRole, h.ip)
            self.fw_table.setItem(r, 0, ip_it)
            self.fw_table.setItem(r, 1, QTableWidgetItem(h.display_name()))
            rtt_s = f"{h.rtt_ms:.1f} ms" if h.rtt_ms is not None else "—"
            self.fw_table.setItem(r, 2, QTableWidgetItem(rtt_s))
            os_s = f"{h.os_guess} ({h.os_accuracy}%)" if h.os_accuracy else (h.os_guess or "—")
            self.fw_table.setItem(r, 3, QTableWidgetItem(os_s))
            self.fw_table.setItem(r, 4, QTableWidgetItem(h.firewall_status or "—"))
            ps = h.port_states or {}
            p_counts = f"{ps.get('open', len(h.services))} / {ps.get('filtered', 0)} / {ps.get('closed', 0)}"
            self.fw_table.setItem(r, 5, QTableWidgetItem(p_counts))

            tokens = get_theme_tokens()
            rk_it = QTableWidgetItem("✓ CLEAN" if h.risk_level == "clean" else h.risk_level.upper())
            rk_it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if h.risk_level == "clean":
                rk_it.setBackground(QColor(tokens.ok_bg))
                rk_it.setForeground(QColor(tokens.ok_fg))
            else:
                rk_hex = risk_colors.get(h.risk_level, "#6b7280")
                rk_it.setBackground(QColor(rk_hex))
                rk_it.setForeground(QColor(contrast_text(rk_hex)))
            self.fw_table.setItem(r, 6, rk_it)

        # 4) Populate DNS Summary & Duplicate MACs
        lines: list[str] = [f"Local DNS Domain: {health['dns_domain']}", ""]
        lines.append("[Reverse DNS (PTR) Coverage per Resolver]")
        if health["resolver_counts"]:
            for k, cnt in sorted(health["resolver_counts"].items()):
                lines.append(f"  {k:<20}: {cnt} / {total} hosts")
        else:
            lines.append("  No PTR records returned.")
        lines.append("")

        if health["mismatches"]:
            lines.append(f"[DNS Resolver Mismatches ({len(health['mismatches'])})]")
            for m in health["mismatches"]:
                detail = " | ".join(f"{k}={','.join(v)}" for k, v in m["ptr"].items() if k != "sys")
                lines.append(f"  {m['ip']:<15} ({m['name']}): {detail}")
            lines.append("")

        if health["dup_macs"]:
            lines.append(f"[Multi-IP / Shared MAC Addresses ({len(health['dup_macs'])})]")
            for dm in health["dup_macs"]:
                lines.append(f"  {dm['mac']} ({dm['vendor'] or 'Unknown'}): {', '.join(dm['ips'])}")
        else:
            lines.append("[Multi-IP / Shared MAC Addresses]\n  None detected.")

        lines.append("")
        dhcp_srvs = health.get("dhcp_servers", [])
        if dhcp_srvs:
            warn = " ⚠ MULTIPLE/ROGUE DHCP ALERT!" if len(dhcp_srvs) > 1 else ""
            lines.append(f"[DHCP Servers Detected ({len(dhcp_srvs)}){warn}]")
            for d in dhcp_srvs:
                lines.append(
                    f"  {d.get('server_ip')}  offered={d.get('offered_ip')}  gw={d.get('router')}  dns={','.join(d.get('dns', []))}  domain={d.get('domain', '')}"
                )
        else:
            lines.append("[DHCP Servers]\n  Run Aggressive (Root) mode to check for active / rogue DHCP servers.")

        lines.append("")
        lldp_sw = health.get("lldp_switches", [])
        if lldp_sw:
            lines.append(f"[LLDP / CDP Switch Neighbors ({len(lldp_sw)})]")
            for sw in lldp_sw:
                lines.append(
                    f"  [{sw.get('protocol')}] {sw.get('system_name') or sw.get('host_name')} "
                    f"({sw.get('mgmt_ip') or sw.get('host_ip')}) port={sw.get('port_id', '')} {sw.get('platform') or sw.get('system_desc', '')[:60]}"
                )
        else:
            lines.append("[LLDP / CDP Switch Neighbors]\n  Run Aggressive (Root) mode to sniff Layer-2 LLDP/CDP switch frames.")

        self.dns_summary_text.setPlainText("\n".join(lines))
        self._update_dns_fix_box()

    def _update_dns_fix_box(self) -> None:
        if not self._health_data:
            self.dns_fix_text.setPlainText("")
            return
        fmt = self.dns_fmt_combo.currentData()
        key = {"adguard": "dns_fix_adguard", "hosts": "dns_fix_hosts", "dnsmasq": "dns_fix_dnsmasq"}.get(fmt, "dns_fix_hosts")
        txt = self._health_data.get(key, "")
        self.dns_fix_text.setPlainText(txt or "# All named hosts already have PTR records (or run a scan first).")

    def _copy_dns_fix(self) -> None:
        QApplication.clipboard().setText(self.dns_fix_text.toPlainText())

    def _on_finding_selected(self) -> None:
        findings = self._health_data.get("findings", [])
        rows = self.findings_table.selectionModel().selectedRows()
        if not rows:
            self.jump_finding_btn.setEnabled(False)
            return
        idx = rows[0].row()
        if 0 <= idx < len(findings):
            self._render_selected_finding(findings[idx])
            self.jump_finding_btn.setEnabled(True)

    def _render_selected_finding(self, f: dict) -> None:
        colors = self._get_colors()
        risk_colors = colors.get("risk", {})
        sev = f.get("severity", "info")
        s_hex = risk_colors.get(sev, "#6b7280")
        fg = contrast_text(s_hex)
        port_txt = f" · Port {f['port']}" if f.get("port") else ""
        host_txt = f"{html.escape(f.get('ip', ''))} ({html.escape(f.get('name', ''))})"
        title_txt = html.escape(f.get("title", ""))
        detail_txt = html.escape(f.get("detail", ""))
        explain_txt = html.escape(f.get("explanation") or f.get("detail", ""))
        impact_txt = html.escape(f.get("impact", ""))
        rec_txt = html.escape(f.get("recommendation", ""))
        guide_txt = html.escape(RISK_LEVEL_GUIDE.get(sev, ""))

        parts = [
            f"<div style='margin-bottom:6px;'>"
            f"<span style='background:{s_hex}; color:{fg}; padding:2px 7px; border-radius:4px; font-weight:bold;'>{sev.upper()}</span> "
            f"<b>{title_txt}</b> — <code>{host_txt}</code>{port_txt}"
            f"</div>",
        ]
        if detail_txt:
            parts.append(f"<p style='margin:4px 0;'><b>Observed:</b> {detail_txt}</p>")
        if explain_txt and explain_txt != detail_txt:
            parts.append(f"<p style='margin:5px 0;'><b>What is going on:</b> {explain_txt}</p>")
        if impact_txt:
            parts.append(f"<p style='margin:5px 0;'><b>Why it matters:</b> {impact_txt}</p>")
        if rec_txt:
            parts.append(f"<p style='margin:5px 0;'><b>What to do:</b> {rec_txt}</p>")
        if guide_txt:
            parts.append(f"<p style='margin:6px 0; opacity:0.7;'><small><b>{sev.upper()} level meaning:</b> {guide_txt}</small></p>")
        self.finding_explain_box.setHtml("".join(parts))

    def _on_jump_selected_finding(self) -> None:
        rows = self.findings_table.selectionModel().selectedRows()
        if not rows:
            return
        it = self.findings_table.item(rows[0].row(), 0)
        if it and it.data(Qt.ItemDataRole.UserRole):
            self.jump_to_host_security_requested.emit(it.data(Qt.ItemDataRole.UserRole))

    def _on_finding_double_click(self, idx) -> None:
        it = self.findings_table.item(idx.row(), 0)
        if it and it.data(Qt.ItemDataRole.UserRole):
            self.jump_to_host_security_requested.emit(it.data(Qt.ItemDataRole.UserRole))

    def _on_cert_double_click(self, idx) -> None:
        it = self.certs_table.item(idx.row(), 0)
        if it and it.data(Qt.ItemDataRole.UserRole):
            self.jump_to_host_requested.emit(it.data(Qt.ItemDataRole.UserRole))

    def _on_fw_double_click(self, idx) -> None:
        it = self.fw_table.item(idx.row(), 0)
        if it and it.data(Qt.ItemDataRole.UserRole):
            self.jump_to_host_requested.emit(it.data(Qt.ItemDataRole.UserRole))
