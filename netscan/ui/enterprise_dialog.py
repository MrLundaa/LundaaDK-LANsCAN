"""Enterprise Monitor & Explorer Dialog (PySide6).

Tabs:
1. Live mDNS / Bonjour Service & TXT Record Explorer
2. Real-Time Syslog (RFC 3164/5424) & SNMP Trap Receiver
3. NetFlow v5 / sFlow v5 Bandwidth Top-Talkers Collector
4. Opt-In Active Directory / LDAPv3 Computer Enrichment
5. Maintenance Windows & Smart Alert Quiet Hours
"""

from __future__ import annotations

import datetime
import time
from typing import Any, Callable

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..cve_engine import get_cve_pack_status, update_offline_cve_pack
from ..eol_engine import evaluate_eol_and_packages
from ..flow_collector import FlowTopTalkersCollector
from ..ha_mqtt import publish_home_assistant_discovery
from ..hypervisor_sync import apply_hypervisor_to_hosts, fetch_truenas_snapshot, query_proxmox_cluster
from ..ldap_enrich import enrich_hosts_with_ad, query_ad_computers
from ..models import HostRecord
from ..netbox_dcim import build_printable_asset_sheet_html, export_netbox_csv, sync_hosts_to_netbox
from ..network_env import detect_interfaces
from ..passive_ot import analyze_pcap_bytes, detect_promiscuous_hosts
from ..quarantine import execute_quarantine_action
from ..ssh_inspector import inspect_host_deep_inventory_ssh, inspect_host_deep_inventory_windows
from ..service_monitor import CriticalServiceMonitor
from ..storage import StorageManager
from ..trap_syslog import SyslogAndTrapReceiver
from .theme import get_theme_tokens


def _tone_col(kind: str) -> str:
    t = get_theme_tokens()
    if kind == "ok":
        return t.ok_fg
    if kind == "warn":
        return t.warn_fg
    if kind == "danger":
        return t.danger_fg
    return t.info_fg


class _LdapWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict[str, Any]) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        self.done.emit(query_ad_computers(**self._kwargs))


class _SidebarTabs(QWidget):
    """Grouped left-sidebar + stacked content navigation (replaces overflowing 12-tab horizontal bar)."""

    _GROUPS: dict[str, str] = {
        "mDNS / Bonjour Explorer": "Discovery & Telemetry",
        "Syslog & SNMP Traps": "Discovery & Telemetry",
        "NetFlow / sFlow Talkers": "Discovery & Telemetry",
        "Service Uptime (30s)": "Discovery & Telemetry",
        "AD / LDAP Enrichment": "Integrations & Inventory",
        "NetBox & Rack/QR DCIM": "Integrations & Inventory",
        "Hypervisor & Storage": "Integrations & Inventory",
        "Home Assistant MQTT": "Integrations & Inventory",
        "Maintenance & Quiet Hours": "Security & Operations",
        "Threat Intel & Quarantine": "Security & Operations",
        "Deep Asset & PCAP": "Security & Operations",
        "Field Pro & Plugins": "Security & Operations",
    }

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._pages: list[tuple[str, str, QWidget]] = []  # (group, title, widget)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.splitter = QSplitter(Qt.Orientation.Horizontal, self)
        lay.addWidget(self.splitter, 1)

        nav_wrap = QWidget()
        nav_lay = QVBoxLayout(nav_wrap)
        nav_lay.setContentsMargins(0, 0, 4, 0)
        nav_lay.setSpacing(6)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter enterprise tools...")
        self.search_edit.setAccessibleName("Filter enterprise monitor tools")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._rebuild_nav)
        nav_lay.addWidget(self.search_edit)

        self.nav_list = QListWidget()
        self.nav_list.setAccessibleName("Enterprise Monitor Tool Sections")
        self.nav_list.currentItemChanged.connect(self._on_nav_changed)
        nav_lay.addWidget(self.nav_list, 1)
        nav_wrap.setMinimumWidth(220)
        nav_wrap.setMaximumWidth(310)

        self.stack = QStackedWidget()
        self.splitter.addWidget(nav_wrap)
        self.splitter.addWidget(self.stack)
        self.splitter.setSizes([250, 810])

    def addTab(self, widget: QWidget, label: str) -> int:
        idx = self.stack.addWidget(widget)
        grp = self._GROUPS.get(label, "Tools")
        self._pages.append((grp, label, widget))
        self._rebuild_nav(select_page=0 if idx == 0 else self.stack.currentIndex())
        return idx

    def count(self) -> int:
        return self.stack.count()

    def currentIndex(self) -> int:
        return self.stack.currentIndex()

    def setCurrentIndex(self, index: int) -> None:
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            for row in range(self.nav_list.count()):
                it = self.nav_list.item(row)
                if it and it.data(Qt.ItemDataRole.UserRole) == index:
                    self.nav_list.setCurrentRow(row)
                    break

    def _rebuild_nav(self, _text: str = "", select_page: int | None = None) -> None:
        q = self.search_edit.text().strip().lower()
        target_idx = self.stack.currentIndex() if select_page is None else select_page
        self.nav_list.blockSignals(True)
        self.nav_list.clear()

        group_order = ("Discovery & Telemetry", "Integrations & Inventory", "Security & Operations", "Tools")
        by_group: dict[str, list[tuple[int, str]]] = {g: [] for g in group_order}
        for page_idx, (grp, label, _w) in enumerate(self._pages):
            if q and q not in label.lower() and q not in grp.lower():
                continue
            by_group.setdefault(grp, []).append((page_idx, label))

        selected_row = -1
        first_selectable_row = -1
        first_selectable_page = -1
        for grp in group_order:
            entries = by_group.get(grp) or []
            if not entries:
                continue
            hdr = QListWidgetItem(grp.upper())
            hdr.setFlags(Qt.ItemFlag.NoItemFlags)
            hf = QFont(self.font())
            hf.setBold(True)
            hdr.setFont(hf)
            hdr.setData(Qt.ItemDataRole.UserRole, -1)
            self.nav_list.addItem(hdr)
            for page_idx, label in entries:
                it = QListWidgetItem(f"  {label}")
                it.setData(Qt.ItemDataRole.UserRole, page_idx)
                self.nav_list.addItem(it)
                row_idx = self.nav_list.count() - 1
                if first_selectable_row < 0:
                    first_selectable_row = row_idx
                    first_selectable_page = page_idx
                if page_idx == target_idx:
                    selected_row = row_idx
        if selected_row >= 0:
            self.nav_list.setCurrentRow(selected_row)
        elif first_selectable_row >= 0:
            self.nav_list.setCurrentRow(first_selectable_row)
            self.stack.setCurrentIndex(first_selectable_page)
        self.nav_list.blockSignals(False)

    def _on_nav_changed(self, current: QListWidgetItem | None, _prev) -> None:
        if not current:
            return
        idx = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(idx, int) and 0 <= idx < self.stack.count():
            self.stack.setCurrentIndex(idx)


class EnterpriseMonitorDialog(QDialog):
    """Unified Enterprise Operations Hub: mDNS Explorer, Syslog/Traps, NetFlow/sFlow, AD/LDAP, Maintenance Windows."""

    def __init__(
        self,
        hosts: list[HostRecord],
        storage: StorageManager,
        on_hosts_enriched: Callable[[], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("LANsCAN — Enterprise Monitor & Service Explorer")
        self.resize(1100, 700)
        self._hosts = hosts
        self._storage = storage
        self._on_enriched = on_hosts_enriched
        self._trap_rx: SyslogAndTrapReceiver | None = None
        self._flow_rx: FlowTopTalkersCollector | None = None
        self._ldap_worker: _LdapWorker | None = None
        self._svc_mon = CriticalServiceMonitor(services=self._storage.get_watched_services(), interval_sec=30)

        layout = QVBoxLayout(self)
        self.tabs = _SidebarTabs(self)
        layout.addWidget(self.tabs, 1)

        self._build_mdns_tab()
        self._build_trap_syslog_tab()
        self._build_flow_tab()
        self._build_ldap_tab()
        self._build_maintenance_tab()
        self._build_service_monitor_tab()
        self._build_netbox_dcim_tab()
        self._build_hypervisor_tab()
        self._build_ha_mqtt_tab()
        self._build_threat_quarantine_tab()
        self._build_deep_inventory_pcap_tab()
        self._build_field_pro_plugins_tab()

        foot = QHBoxLayout()
        foot.addWidget(QLabel("<small style='opacity:0.75;'>100% pure-stdlib RFC protocols (mDNS / Syslog / SNMP Traps / NetFlow v5 / sFlow v5 / LDAPv3) — zero cloud dependencies.</small>"))
        foot.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        foot.addWidget(close_btn)
        layout.addLayout(foot)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1200)
        self._poll_timer.timeout.connect(self._refresh_live_collectors)
        self._poll_timer.start()

    # ---------------- Tab 1: mDNS / Bonjour Service Explorer ----------------
    def _build_mdns_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        bar = QHBoxLayout()
        self.mdns_search = QLineEdit()
        self.mdns_search.setPlaceholderText("Filter services (e.g. _airplay, _matter, _http, _smb, Apple, model=...)")
        self.mdns_search.textChanged.connect(self._populate_mdns_table)
        bar.addWidget(QLabel("<b>Filter:</b>"))
        bar.addWidget(self.mdns_search, 1)
        self.mdns_count_lbl = QLabel("")
        bar.addWidget(self.mdns_count_lbl)
        lay.addLayout(bar)

        self.mdns_table = QTableWidget(0, 5)
        self.mdns_table.setHorizontalHeaderLabels(["Service Type", "Instance Name", "Host / IP", "Port", "TXT Metadata"])
        md_hdr = self.mdns_table.horizontalHeader()
        for col in range(4):
            md_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        md_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.mdns_table.verticalHeader().setVisible(False)
        self.mdns_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        lay.addWidget(self.mdns_table, 1)
        self._populate_mdns_table()
        self.tabs.addTab(tab, "mDNS / Bonjour Explorer")

    def _populate_mdns_table(self) -> None:
        q = self.mdns_search.text().strip().lower()
        rows: list[tuple[str, str, str, str, str]] = []
        for h in self._hosts:
            for svc in (h.mdns.get("services") or []):
                stype = str(svc.get("type") or "")
                sname = str(svc.get("name") or "")
                port = str(svc.get("port") or "")
                kv = svc.get("kv") or {}
                txt = ", ".join(f"{k}={v}" for k, v in list(kv.items())[:10])
                host_s = f"{h.display_name()} ({h.ip})"
                blob = f"{stype} {sname} {host_s} {port} {txt}".lower()
                if q and q not in blob:
                    continue
                rows.append((stype, sname, host_s, port, txt))
        rows.sort(key=lambda r: (r[0].lower(), r[2].lower()))
        self.mdns_count_lbl.setText(f"<b>{len(rows)}</b> advertised service(s)")
        self.mdns_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            for c, val in enumerate(r):
                self.mdns_table.setItem(i, c, QTableWidgetItem(val))

    # ---------------- Tab 2: Syslog & SNMP Trap Receiver ----------------
    def _build_trap_syslog_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        bar = QHBoxLayout()
        bar.addWidget(QLabel("Syslog UDP:"))
        self.syslog_port_spin = QSpinBox()
        self.syslog_port_spin.setRange(0, 65535)
        self.syslog_port_spin.setValue(5514)
        bar.addWidget(self.syslog_port_spin)

        bar.addWidget(QLabel("SNMP Trap UDP:"))
        self.trap_port_spin = QSpinBox()
        self.trap_port_spin.setRange(0, 65535)
        self.trap_port_spin.setValue(1162)
        bar.addWidget(self.trap_port_spin)

        self.trap_btn = QPushButton("Start Syslog & Trap Receiver")
        self.trap_btn.clicked.connect(self._toggle_trap_rx)
        bar.addWidget(self.trap_btn)
        bar.addStretch(1)
        lay.addLayout(bar)

        self.trap_status_lbl = QLabel("Point your switch, router, UPS, or NAS Syslog/SNMP Trap target to this machine's IP and port.")
        lay.addWidget(self.trap_status_lbl)

        self.trap_table = QTableWidget(0, 5)
        self.trap_table.setHorizontalHeaderLabels(["Time", "Kind", "Source IP", "Severity", "Alert Message"])
        self.trap_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.trap_table.verticalHeader().setVisible(False)
        lay.addWidget(self.trap_table, 1)
        self.tabs.addTab(tab, "Syslog & SNMP Traps")

    def _toggle_trap_rx(self) -> None:
        if self._trap_rx and self._trap_rx.running:
            self._trap_rx.stop()
            self._trap_rx = None
            self.trap_btn.setText("Start Syslog & Trap Receiver")
            self.trap_status_lbl.setText("Receiver stopped.")
            return
        rx = SyslogAndTrapReceiver(
            syslog_port=self.syslog_port_spin.value(),
            trap_port=self.trap_port_spin.value(),
        )
        rx.start()
        self._trap_rx = rx
        self.trap_btn.setText("Stop Receiver")
        self.trap_status_lbl.setText(
            f"<span style='color:{_tone_col('ok')};'><b>Listening:</b> Syslog UDP/{rx.syslog_port} · SNMP Traps UDP/{rx.trap_port}</span>"
        )

    # ---------------- Tab 3: NetFlow v5 / sFlow v5 Top-Talkers ----------------
    def _build_flow_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        bar = QHBoxLayout()
        bar.addWidget(QLabel("NetFlow v5 UDP:"))
        self.nf_port_spin = QSpinBox()
        self.nf_port_spin.setRange(0, 65535)
        self.nf_port_spin.setValue(2055)
        bar.addWidget(self.nf_port_spin)

        bar.addWidget(QLabel("sFlow v5 UDP:"))
        self.sf_port_spin = QSpinBox()
        self.sf_port_spin.setRange(0, 65535)
        self.sf_port_spin.setValue(6343)
        bar.addWidget(self.sf_port_spin)

        self.flow_btn = QPushButton("Start Flow Collector")
        self.flow_btn.clicked.connect(self._toggle_flow_rx)
        bar.addWidget(self.flow_btn)
        bar.addStretch(1)
        lay.addLayout(bar)

        self.flow_status_lbl = QLabel("Point your router/switch NetFlow v5 (:2055) or sFlow v5 (:6343) export here to see live Top Bandwidth Talkers.")
        lay.addWidget(self.flow_status_lbl)

        self.flow_table = QTableWidget(0, 5)
        self.flow_table.setHorizontalHeaderLabels(["Host IP", "TX Bytes", "RX Bytes", "Total (MB)", "Packets"])
        self.flow_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.flow_table.verticalHeader().setVisible(False)
        lay.addWidget(self.flow_table, 1)
        self.tabs.addTab(tab, "NetFlow / sFlow Talkers")

    def _toggle_flow_rx(self) -> None:
        if self._flow_rx and self._flow_rx.running:
            self._flow_rx.stop()
            self._flow_rx = None
            self.flow_btn.setText("Start Flow Collector")
            self.flow_status_lbl.setText("Flow collector stopped.")
            return
        fc = FlowTopTalkersCollector(netflow_port=self.nf_port_spin.value(), sflow_port=self.sf_port_spin.value())
        fc.start()
        self._flow_rx = fc
        self.flow_btn.setText("Stop Flow Collector")
        self.flow_status_lbl.setText(
            f"<span style='color:{_tone_col('ok')};'><b>Listening:</b> NetFlow v5 UDP/{fc.netflow_port} · sFlow v5 UDP/{fc.sflow_port}</span>"
        )

    def _refresh_live_collectors(self) -> None:
        if self._trap_rx and self._trap_rx.running:
            st = self._trap_rx.status_dict()
            rec = st["recent"]
            self.trap_table.setRowCount(len(rec))
            for i, a in enumerate(rec):
                self.trap_table.setItem(i, 0, QTableWidgetItem(str(a.get("timestamp", ""))))
                self.trap_table.setItem(i, 1, QTableWidgetItem(str(a.get("kind", ""))))
                self.trap_table.setItem(i, 2, QTableWidgetItem(str(a.get("src_ip", ""))))
                self.trap_table.setItem(i, 3, QTableWidgetItem(str(a.get("severity", "")).upper()))
                self.trap_table.setItem(i, 4, QTableWidgetItem(str(a.get("message", ""))))
            if st["bind_errors"]:
                self.trap_status_lbl.setText(f"<span style='color:{_tone_col('warn')};'>Bind warning: {', '.join(st['bind_errors'])}</span>")

        if self._flow_rx and self._flow_rx.running:
            st = self._flow_rx.status_dict()
            talkers = st["top_talkers"]
            self.flow_table.setRowCount(len(talkers))
            for i, r in enumerate(talkers):
                self.flow_table.setItem(i, 0, QTableWidgetItem(str(r["ip"])))
                self.flow_table.setItem(i, 1, QTableWidgetItem(f"{r['tx_bytes']:,}"))
                self.flow_table.setItem(i, 2, QTableWidgetItem(f"{r['rx_bytes']:,}"))
                self.flow_table.setItem(i, 3, QTableWidgetItem(f"{r['total_mb']:.2f} MB"))
                self.flow_table.setItem(i, 4, QTableWidgetItem(f"{r['packets']:,}"))
            self.flow_status_lbl.setText(
                f"<span style='color:{_tone_col('ok')};'><b>Active:</b> {st['packets_received']} flow packet(s) · {st['flows_recorded']} flows decoded</span>"
            )

    # ---------------- Tab 4: Active Directory / LDAP Enrichment ----------------
    def _build_ldap_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        r1 = QHBoxLayout()
        self.ldap_srv = QLineEdit()
        self.ldap_srv.setPlaceholderText("Domain Controller IP (e.g. 10.10.0.10)")
        self.ldap_port = QSpinBox()
        self.ldap_port.setRange(1, 65535)
        self.ldap_port.setValue(389)
        self.ldap_ssl = QCheckBox("LDAPS (TLS)")
        r1.addWidget(QLabel("AD / LDAP Server:"))
        r1.addWidget(self.ldap_srv, 2)
        r1.addWidget(QLabel("Port:"))
        r1.addWidget(self.ldap_port)
        r1.addWidget(self.ldap_ssl)
        lay.addLayout(r1)

        r2 = QHBoxLayout()
        self.ldap_base = QLineEdit()
        self.ldap_base.setPlaceholderText("Base DN (e.g. DC=corp,DC=local)")
        self.ldap_bind = QLineEdit()
        self.ldap_bind.setPlaceholderText("Bind DN / user@domain (read-only)")
        self.ldap_pass = QLineEdit()
        self.ldap_pass.setPlaceholderText("Password (not stored)")
        self.ldap_pass.setEchoMode(QLineEdit.Password)
        self.ldap_btn = QPushButton("Query & Enrich Hosts")
        self.ldap_btn.clicked.connect(self._run_ldap)
        r2.addWidget(self.ldap_base, 2)
        r2.addWidget(self.ldap_bind, 2)
        r2.addWidget(self.ldap_pass, 1)
        r2.addWidget(self.ldap_btn)
        lay.addLayout(r2)

        self.ldap_status = QLabel("Read-only RFC 4511 LDAPv3 query for `(objectClass=computer)` — enriches Windows hosts with AD OS, OU, and Description.")
        lay.addWidget(self.ldap_status)

        self.ldap_table = QTableWidget(0, 4)
        self.ldap_table.setHorizontalHeaderLabels(["Computer (CN)", "FQDN", "Operating System", "OU / Description"])
        self.ldap_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.ldap_table.verticalHeader().setVisible(False)
        lay.addWidget(self.ldap_table, 1)
        self.tabs.addTab(tab, "AD / LDAP Enrichment")

    def _run_ldap(self) -> None:
        self.ldap_btn.setEnabled(False)
        self.ldap_btn.setText("Querying...")
        self._ldap_worker = _LdapWorker({
            "server_ip": self.ldap_srv.text().strip(),
            "base_dn": self.ldap_base.text().strip(),
            "bind_dn": self.ldap_bind.text().strip(),
            "password": self.ldap_pass.text(),
            "port": self.ldap_port.value(),
            "use_ssl": self.ldap_ssl.isChecked(),
        })
        self._ldap_worker.done.connect(self._on_ldap_done)
        self._ldap_worker.start()

    def _on_ldap_done(self, res: dict[str, Any]) -> None:
        self.ldap_btn.setEnabled(True)
        self.ldap_btn.setText("Query & Enrich Hosts")
        if res.get("error"):
            self.ldap_status.setText(f"<span style='color:{_tone_col('danger')};'>LDAP error: {res['error']}</span>")
            return
        comps = res.get("computers") or []
        matched = enrich_hosts_with_ad(self._hosts, comps)
        self.ldap_status.setText(f"<span style='color:{_tone_col('ok')};'><b>Found {len(comps)} AD computer(s) · Enriched {matched} discovered host(s)!</b></span>")
        self.ldap_table.setRowCount(len(comps))
        for i, c in enumerate(comps):
            self.ldap_table.setItem(i, 0, QTableWidgetItem(str(c.get("cn", ""))))
            self.ldap_table.setItem(i, 1, QTableWidgetItem(str(c.get("dns_hostname", ""))))
            self.ldap_table.setItem(i, 2, QTableWidgetItem(str(c.get("os", ""))))
            meta = " · ".join(x for x in (c.get("ou"), c.get("description")) if x)
            self.ldap_table.setItem(i, 3, QTableWidgetItem(meta))
        if matched > 0 and self._on_enriched:
            self._on_enriched()

    # ---------------- Tab 5: Maintenance Windows & Quiet Hours ----------------
    def _build_maintenance_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        cfg = self._storage.get_maintenance_config()

        qrow = QHBoxLayout()
        self.quiet_cb = QCheckBox("Enable Global Alert Quiet Hours (suppresses Watchdog webhooks during planned reboots)")
        self.quiet_cb.setChecked(bool(cfg.get("quiet_enabled")))
        qrow.addWidget(self.quiet_cb)
        qrow.addWidget(QLabel("Start (HH:MM):"))
        self.quiet_start = QLineEdit(str(cfg.get("quiet_start") or "02:00"))
        self.quiet_start.setFixedWidth(72)
        qrow.addWidget(self.quiet_start)
        qrow.addWidget(QLabel("End (HH:MM):"))
        self.quiet_end = QLineEdit(str(cfg.get("quiet_end") or "04:00"))
        self.quiet_end.setFixedWidth(72)
        qrow.addWidget(self.quiet_end)
        save_q_btn = QPushButton("Save Quiet Hours")
        save_q_btn.clicked.connect(self._save_quiet_hours)
        qrow.addWidget(save_q_btn)
        qrow.addStretch(1)
        lay.addLayout(qrow)

        srow = QHBoxLayout()
        srow.addWidget(QLabel("<b>Snooze Host Maintenance:</b>"))
        self.snooze_combo = QComboBox()
        self.snooze_combo.setEditable(True)
        for h in self._hosts:
            self.snooze_combo.addItem(f"{h.ip} — {h.display_name()[:24]}", h.ip)
        srow.addWidget(self.snooze_combo, 2)
        self.snooze_mins = QComboBox()
        self.snooze_mins.addItem("1 Hour", 60)
        self.snooze_mins.addItem("4 Hours", 240)
        self.snooze_mins.addItem("24 Hours", 1440)
        self.snooze_mins.addItem("Unsnooze (Clear)", 0)
        srow.addWidget(self.snooze_mins)
        snooze_btn = QPushButton("Apply Snooze")
        snooze_btn.clicked.connect(self._apply_snooze)
        srow.addWidget(snooze_btn)
        lay.addLayout(srow)

        self.snooze_table = QTableWidget(0, 2)
        self.snooze_table.setHorizontalHeaderLabels(["Host Key (IP / MAC)", "Alerts Silenced Until"])
        self.snooze_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.snooze_table.verticalHeader().setVisible(False)
        lay.addWidget(self.snooze_table, 1)
        self._refresh_snooze_table()
        self.tabs.addTab(tab, "Maintenance & Quiet Hours")

    def _save_quiet_hours(self) -> None:
        cfg = self._storage.get_maintenance_config()
        cfg["quiet_enabled"] = self.quiet_cb.isChecked()
        cfg["quiet_start"] = self.quiet_start.text().strip() or "02:00"
        cfg["quiet_end"] = self.quiet_end.text().strip() or "04:00"
        self._storage.save_maintenance_config(cfg)
        QMessageBox.information(self, "Saved", f"Quiet Hours saved ({cfg['quiet_start']} – {cfg['quiet_end']}).")

    def _apply_snooze(self) -> None:
        idx = self.snooze_combo.currentIndex()
        data = self.snooze_combo.itemData(idx) if idx >= 0 and self.snooze_combo.currentText() == self.snooze_combo.itemText(idx) else None
        key = str(data or self.snooze_combo.currentText()).split()[0].strip()
        mins = int(self.snooze_mins.currentData() or 0)
        if not key:
            return
        self._storage.snooze_host_alerts(key, mins)
        self._refresh_snooze_table()

    def _refresh_snooze_table(self) -> None:
        now = time.time()
        snoozed = self._storage.get_maintenance_config().get("snoozed_hosts") or {}
        active = [(k, v) for k, v in snoozed.items() if float(v) > now]
        self.snooze_table.setRowCount(len(active))
        for i, (k, until) in enumerate(active):
            dt_s = datetime.datetime.fromtimestamp(float(until)).isoformat(timespec="seconds")
            self.snooze_table.setItem(i, 0, QTableWidgetItem(k))
            self.snooze_table.setItem(i, 1, QTableWidgetItem(dt_s))

    def closeEvent(self, event) -> None:
        self._poll_timer.stop()
        if self._ldap_worker and self._ldap_worker.isRunning():
            self._ldap_worker.quit()
            self._ldap_worker.wait(1500)
        if self._trap_rx:
            self._trap_rx.stop()
        if self._flow_rx:
            self._flow_rx.stop()
        self._svc_mon.stop()
        super().closeEvent(event)

    # ---------------- Tab 6: 30s Critical Service Uptime Monitor ----------------
    def _build_service_monitor_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        add_row = QHBoxLayout()
        self.svc_name = QLineEdit()
        self.svc_name.setPlaceholderText("Service Name (e.g. Proxmox UI, AdGuard DNS)")
        self.svc_target = QLineEdit()
        self.svc_target.setPlaceholderText("http://10.10.0.10:8006  |  tcp://10.10.0.50:445  |  dns://10.10.0.10")
        add_btn = QPushButton("Add Watch")
        add_btn.clicked.connect(self._add_watched_service)
        check_btn = QPushButton("Check All Now")
        check_btn.clicked.connect(self._check_services_now)
        add_row.addWidget(self.svc_name, 1)
        add_row.addWidget(self.svc_target, 2)
        add_row.addWidget(add_btn)
        add_row.addWidget(check_btn)
        lay.addLayout(add_row)

        self.svc_table = QTableWidget(0, 5)
        self.svc_table.setHorizontalHeaderLabels(["Service", "Target", "Status", "Latency", "Uptime %"])
        self.svc_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.svc_table.verticalHeader().setVisible(False)
        lay.addWidget(self.svc_table, 1)

        rem_row = QHBoxLayout()
        rem_btn = QPushButton("Remove Selected")
        rem_btn.clicked.connect(self._remove_watched_service)
        rem_row.addWidget(rem_btn)
        rem_row.addStretch(1)
        lay.addLayout(rem_row)
        self._refresh_service_table()
        self.tabs.addTab(tab, "Service Uptime (30s)")

    def _add_watched_service(self) -> None:
        tgt = self.svc_target.text().strip()
        if not tgt:
            return
        name = self.svc_name.text().strip() or tgt
        cur = self._storage.get_watched_services()
        cur.append({"name": name, "target": tgt})
        self._storage.save_watched_services(cur)
        self._svc_mon.set_services(cur)
        self.svc_name.clear()
        self.svc_target.clear()
        self._check_services_now()

    def _remove_watched_service(self) -> None:
        row = self.svc_table.currentRow()
        cur = self._storage.get_watched_services()
        if 0 <= row < len(cur):
            cur.pop(row)
            self._storage.save_watched_services(cur)
            self._svc_mon.set_services(cur)
            self._refresh_service_table()

    def _check_services_now(self) -> None:
        self._svc_mon.check_all_once()
        self._refresh_service_table()

    def _refresh_service_table(self) -> None:
        snap = self._svc_mon.snapshot()
        self.svc_table.setRowCount(len(snap))
        for i, s in enumerate(snap):
            st_lbl = "UP · " + s["status"] if s["up"] is True else ("DOWN · " + s["status"] if s["up"] is False else "Pending")
            lat_s = f"{s['latency_ms']:.1f} ms" if s.get("latency_ms") is not None else "—"
            up_s = f"{s['uptime_pct']:.1f}%" if s.get("uptime_pct") is not None else "—"
            self.svc_table.setItem(i, 0, QTableWidgetItem(s["name"]))
            self.svc_table.setItem(i, 1, QTableWidgetItem(s["target"]))
            self.svc_table.setItem(i, 2, QTableWidgetItem(st_lbl))
            self.svc_table.setItem(i, 3, QTableWidgetItem(lat_s))
            self.svc_table.setItem(i, 4, QTableWidgetItem(up_s))

    # ---------------- Tab 7: NetBox Sync & Mini-DCIM Rack / QR Labels ----------------
    def _build_netbox_dcim_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)

        # Mini-DCIM Per-Host Physical Location / Rack-U / Serial / Warranty Editor
        lay.addWidget(QLabel("<b>Mini-DCIM Physical Hardware &amp; Rack Asset Metadata:</b>"))
        r1 = QHBoxLayout()
        self.dcim_host = QComboBox()
        for h in self._hosts:
            self.dcim_host.addItem(f"{h.ip} — {h.display_name()[:24]}", (h.mac or h.ip).lower())
        self.dcim_host.currentIndexChanged.connect(self._load_dcim_fields)
        r1.addWidget(self.dcim_host, 2)
        self.dcim_loc = QLineEdit()
        self.dcim_loc.setPlaceholderText("Location (e.g. Garage Rack)")
        self.dcim_rack = QLineEdit()
        self.dcim_rack.setPlaceholderText("Rack-U (e.g. U4)")
        self.dcim_serial = QLineEdit()
        self.dcim_serial.setPlaceholderText("Serial #")
        self.dcim_warranty = QLineEdit()
        self.dcim_warranty.setPlaceholderText("Warranty (e.g. 2028-06)")
        save_dcim = QPushButton("Save Asset")
        save_dcim.clicked.connect(self._save_dcim_fields)
        r1.addWidget(self.dcim_loc, 1)
        r1.addWidget(self.dcim_rack, 1)
        r1.addWidget(self.dcim_serial, 1)
        r1.addWidget(self.dcim_warranty, 1)
        r1.addWidget(save_dcim)
        lay.addLayout(r1)

        # Export & NetBox Sync Controls
        r2 = QHBoxLayout()
        nb_csv_btn = QPushButton("Export NetBox IPAM CSV...")
        nb_csv_btn.clicked.connect(self._export_netbox_csv)
        qr_btn = QPushButton("Generate Printable Rack & QR Asset Labels (.html)...")
        qr_btn.clicked.connect(self._export_qr_labels)
        r2.addWidget(nb_csv_btn)
        r2.addWidget(qr_btn)
        r2.addStretch(1)
        lay.addLayout(r2)

        r3 = QHBoxLayout()
        r3.addWidget(QLabel("<b>Opt-In NetBox REST Sync:</b>"))
        self.nb_url = QLineEdit()
        self.nb_url.setPlaceholderText("https://netbox.local")
        self.nb_tok = QLineEdit()
        self.nb_tok.setPlaceholderText("NetBox API Token (not stored)")
        self.nb_tok.setEchoMode(QLineEdit.Password)
        nb_sync_btn = QPushButton("Sync Active Hosts to NetBox")
        nb_sync_btn.clicked.connect(self._sync_netbox)
        r3.addWidget(self.nb_url, 2)
        r3.addWidget(self.nb_tok, 2)
        r3.addWidget(nb_sync_btn)
        lay.addLayout(r3)

        self.dcim_status = QLabel("Assign physical Rack-U, Location, Serial & Warranty to your devices, export NetBox CSV, or print QR asset labels.")
        lay.addWidget(self.dcim_status)
        lay.addStretch(1)
        self._load_dcim_fields()
        self.tabs.addTab(tab, "NetBox & Rack/QR DCIM")

    def _load_dcim_fields(self) -> None:
        key = str(self.dcim_host.currentData() or "")
        m = self._storage.get_asset_metadata_map().get(key) or {}
        self.dcim_loc.setText(m.get("location", ""))
        self.dcim_rack.setText(m.get("rack_u", ""))
        self.dcim_serial.setText(m.get("serial", ""))
        self.dcim_warranty.setText(m.get("warranty_until", ""))

    def _save_dcim_fields(self) -> None:
        key = str(self.dcim_host.currentData() or "")
        if not key:
            return
        self._storage.save_host_asset_metadata(key, {
            "location": self.dcim_loc.text(),
            "rack_u": self.dcim_rack.text(),
            "serial": self.dcim_serial.text(),
            "warranty_until": self.dcim_warranty.text(),
        })
        self.dcim_status.setText(f"<span style='color:{_tone_col('ok')};'>Saved physical asset metadata for {self.dcim_host.currentText()}.</span>")

    def _export_netbox_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export NetBox IPAM CSV", "lanscan-netbox.csv", "CSV (*.csv)")
        if not path:
            return
        cnt = export_netbox_csv(self._hosts, path, asset_meta=self._storage.get_asset_metadata_map())
        self.dcim_status.setText(f"<span style='color:{_tone_col('ok')};'>Exported {cnt} host(s) in NetBox CSV format to {path}</span>")

    def _export_qr_labels(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Printable Rack & QR Asset Labels", "lanscan-rack-qr-labels.html", "HTML (*.html)")
        if not path:
            return
        html_txt = build_printable_asset_sheet_html(self._hosts, asset_meta=self._storage.get_asset_metadata_map())
        with open(path, "w", encoding="utf-8") as f:
            f.write(html_txt)
        self.dcim_status.setText(f"<span style='color:{_tone_col('ok')};'>Saved printable QR Asset Label Sheet to {path} (open in browser & press Ctrl+P).</span>")

    def _sync_netbox(self) -> None:
        res = sync_hosts_to_netbox(self._hosts, self.nb_url.text().strip(), self.nb_tok.text().strip())
        if res.get("error") and res.get("synced", 0) == 0:
            self.dcim_status.setText(f"<span style='color:{_tone_col('danger')};'>NetBox sync failed: {res['error']}</span>")
        else:
            self.dcim_status.setText(f"<span style='color:{_tone_col('ok')};'>NetBox Sync: {res['synced']} synced · {res['failed']} failed {res.get('error', '')}</span>")

    # ---------------- Tab 8: Hypervisor & Storage Health (Proxmox VE) ----------------
    def _build_hypervisor_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        hv_cfg = self._storage.get_hypervisor_config()
        r1 = QHBoxLayout()
        self.hv_provider = QComboBox()
        self.hv_provider.addItem("Proxmox VE", "proxmox")
        self.hv_provider.addItem("TrueNAS SCALE", "truenas")
        r1.addWidget(self.hv_provider)
        self.hv_url = QLineEdit(hv_cfg.get("proxmox_url", ""))
        self.hv_url.setPlaceholderText("https://10.10.0.200:8006 (Proxmox) or https://10.10.0.20 (TrueNAS)")
        r1.addWidget(self.hv_url, 2)
        self.hv_token = QLineEdit()
        self.hv_token.setPlaceholderText("Read-only API Token (never stored on disk)")
        self.hv_token.setEchoMode(QLineEdit.Password)
        r1.addWidget(self.hv_token, 2)
        poll_btn = QPushButton("Poll & Nest VMs")
        poll_btn.clicked.connect(self._poll_proxmox_hypervisor)
        r1.addWidget(poll_btn)
        lay.addLayout(r1)

        self.hv_status_lbl = QLabel(
            "Monitors Proxmox storage pools (alerts at >=85% / >=95% before disks fill up!), host RAM/CPU, and auto-nests VMs & LXCs in Topology."
        )
        self.hv_status_lbl.setWordWrap(True)
        lay.addWidget(self.hv_status_lbl)

        self.hv_storage_table = QTableWidget(0, 6)
        self.hv_storage_table.setHorizontalHeaderLabels(["Node", "Storage Pool", "Type", "Used / Total", "Free", "Usage %"])
        self.hv_storage_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.hv_storage_table.verticalHeader().setVisible(False)
        self.hv_storage_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        lay.addWidget(self.hv_storage_table, 1)

        self.hv_guest_table = QTableWidget(0, 5)
        self.hv_guest_table.setHorizontalHeaderLabels(["VMID", "Type", "Name", "Node", "Status"])
        self.hv_guest_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.hv_guest_table.verticalHeader().setVisible(False)
        self.hv_guest_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        lay.addWidget(self.hv_guest_table, 1)
        self.tabs.addTab(tab, "Hypervisor & Storage")

    def _poll_proxmox_hypervisor(self) -> None:
        url = self.hv_url.text().strip()
        tok = self.hv_token.text().strip()
        prov = str(self.hv_provider.currentData() or "proxmox")
        snap = fetch_truenas_snapshot(url, tok) if prov == "truenas" else query_proxmox_cluster(url, tok)
        if snap.get("error"):
            self.hv_status_lbl.setText(f"<span style='color:{_tone_col('danger')};'>{prov.title()} error: {snap['error']}</span>")
            return
        self._storage.save_hypervisor_config({"proxmox_url": url})
        res = apply_hypervisor_to_hosts(self._hosts, snap)
        storages = snap.get("storages") or []
        self.hv_storage_table.setRowCount(len(storages))
        for i, st in enumerate(storages):
            self.hv_storage_table.setItem(i, 0, QTableWidgetItem(str(st.get("node", ""))))
            self.hv_storage_table.setItem(i, 1, QTableWidgetItem(str(st.get("storage", ""))))
            self.hv_storage_table.setItem(i, 2, QTableWidgetItem(str(st.get("plugintype", ""))))
            self.hv_storage_table.setItem(i, 3, QTableWidgetItem(f"{st.get('used_gb', 0):.1f} / {st.get('total_gb', 0):.1f} GB"))
            self.hv_storage_table.setItem(i, 4, QTableWidgetItem(f"{st.get('free_gb', 0):.1f} GB"))
            pct = float(st.get("used_pct", 0.0))
            flag = " [CRIT!]" if pct >= 95 else (" [WARN]" if pct >= 85 else "")
            self.hv_storage_table.setItem(i, 5, QTableWidgetItem(f"{pct:.1f}%{flag}"))

        guests = snap.get("guests") or []
        self.hv_guest_table.setRowCount(len(guests))
        for i, g in enumerate(guests):
            self.hv_guest_table.setItem(i, 0, QTableWidgetItem(str(g.get("vmid", ""))))
            self.hv_guest_table.setItem(i, 1, QTableWidgetItem(str(g.get("type", "")).upper()))
            self.hv_guest_table.setItem(i, 2, QTableWidgetItem(str(g.get("name", ""))))
            self.hv_guest_table.setItem(i, 3, QTableWidgetItem(str(g.get("node", ""))))
            self.hv_guest_table.setItem(i, 4, QTableWidgetItem(str(g.get("status", ""))))

        alerts = snap.get("alerts") or []
        if alerts:
            self.hv_status_lbl.setText(
                f"<span style='color:{_tone_col('warn')};'><b>Matched {res['matched']} guest(s) · {len(alerts)} Storage/RAM Alert(s):</b> "
                + "; ".join(a["detail"] for a in alerts[:3]) + "</span>"
            )
        else:
            self.hv_status_lbl.setText(
                f"<span style='color:{_tone_col('ok')};'>Proxmox healthy — matched {res['matched']} VM/LXC guest(s), {len(storages)} storage pool(s), 0 alerts.</span>"
            )
        if self._on_enriched:
            self._on_enriched()

    # ---------------- Tab 9: Home Assistant MQTT Auto-Discovery ----------------
    def _build_ha_mqtt_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        mcfg = self._storage.get_mqtt_config()

        r1 = QHBoxLayout()
        r1.addWidget(QLabel("<b>MQTT Broker:</b>"))
        self.mqtt_host = QLineEdit(mcfg.get("host", ""))
        self.mqtt_host.setPlaceholderText("e.g. 10.10.0.218 (Home Assistant Mosquitto)")
        r1.addWidget(self.mqtt_host, 2)
        r1.addWidget(QLabel("Port:"))
        self.mqtt_port = QSpinBox()
        self.mqtt_port.setRange(1, 65535)
        self.mqtt_port.setValue(int(mcfg.get("port", 1883)))
        r1.addWidget(self.mqtt_port)
        r1.addWidget(QLabel("Prefix:"))
        self.mqtt_prefix = QLineEdit(mcfg.get("discovery_prefix", "homeassistant"))
        r1.addWidget(self.mqtt_prefix, 1)
        lay.addLayout(r1)

        r2 = QHBoxLayout()
        r2.addWidget(QLabel("Username:"))
        self.mqtt_user = QLineEdit(mcfg.get("username", ""))
        self.mqtt_user.setPlaceholderText("Optional MQTT user")
        r2.addWidget(self.mqtt_user, 1)
        r2.addWidget(QLabel("Password:"))
        self.mqtt_pass = QLineEdit()
        self.mqtt_pass.setPlaceholderText("Optional MQTT password (not stored)")
        self.mqtt_pass.setEchoMode(QLineEdit.Password)
        r2.addWidget(self.mqtt_pass, 1)
        pub_btn = QPushButton("Publish to Home Assistant Now")
        pub_btn.clicked.connect(self._publish_ha_mqtt)
        r2.addWidget(pub_btn)
        lay.addLayout(r2)

        self.mqtt_status_lbl = QLabel(
            "Pure-stdlib OASIS MQTT 3.1.1 Auto-Discovery: publishes every scanned device as a Home Assistant "
            "<b>device_tracker</b> (home / not_home) plus 5 hub sensors (Online Hosts, Security Grade, Findings, Down Services)."
        )
        self.mqtt_status_lbl.setWordWrap(True)
        lay.addWidget(self.mqtt_status_lbl)
        lay.addStretch(1)
        self.tabs.addTab(tab, "Home Assistant MQTT")

    def _publish_ha_mqtt(self) -> None:
        host = self.mqtt_host.text().strip()
        port = self.mqtt_port.value()
        prefix = self.mqtt_prefix.text().strip() or "homeassistant"
        user = self.mqtt_user.text().strip()
        pw = self.mqtt_pass.text()
        self._storage.save_mqtt_config({
            "host": host,
            "port": port,
            "username": user,
            "discovery_prefix": prefix,
        })
        res = publish_home_assistant_discovery(
            hosts=self._hosts,
            broker_host=host,
            broker_port=port,
            username=user,
            password=pw,
            discovery_prefix=prefix,
            watched_services=self._svc_mon.snapshot(),
        )
        if res.get("ok"):
            self.mqtt_status_lbl.setText(
                f"<span style='color:{_tone_col('ok')};'>Published {res['published_messages']} MQTT messages for "
                f"{res['tracked_hosts']} device(s) + 5 Hub sensors to {res['broker']}!</span>"
            )
        else:
            self.mqtt_status_lbl.setText(f"<span style='color:{_tone_col('danger')};'>MQTT publish failed: {res.get('error')}</span>")

    # ---------------- Tab 10: Threat Intel (CISA KEV) & Authorized Quarantine ----------------
    def _build_threat_quarantine_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)

        # 1) Offline CISA KEV & CVE Pack Updater
        lay.addWidget(QLabel("<b>1. Offline CISA KEV &amp; Vulnerability Pack (100% Opt-In Update):</b>"))
        r_kev = QHBoxLayout()
        st = get_cve_pack_status()
        self.kev_status_lbl = QLabel(
            f"Loaded: <b>{st['source']}</b> · Version: <code>{st['catalog_version']}</code> · "
            f"<b>{st['kev_count']}</b> Known Exploited CVEs"
            + (f" (updated {st['updated_at']})" if st.get("updated_at") else "")
        )
        self.kev_status_lbl.setWordWrap(True)
        r_kev.addWidget(self.kev_status_lbl, 1)
        kev_btn = QPushButton("Update Offline CISA KEV Pack Now")
        kev_btn.clicked.connect(self._update_kev_pack)
        r_kev.addWidget(kev_btn)
        lay.addLayout(r_kev)

        # 2) Authorized Infrastructure Quarantine (Zero ARP Spoofing)
        lay.addWidget(QLabel("<br><b>2. Opt-In Authorized Host Quarantine / Release (Zero ARP Spoofing):</b>"))
        q1 = QHBoxLayout()
        q1.addWidget(QLabel("Provider:"))
        self.q_prov = QComboBox()
        self.q_prov.addItem("SNMPv2c Switch Port (ifAdminStatus)", "snmp")
        self.q_prov.addItem("UniFi Controller (block-sta / unblock-sta)", "unifi")
        self.q_prov.addItem("AdGuard Home (disallowed_clients)", "adguard")
        self.q_prov.addItem("OPNsense Firewall Alias", "opnsense")
        q1.addWidget(self.q_prov, 1)
        self.q_target = QLineEdit()
        self.q_target.setPlaceholderText("Target IP or MAC to isolate")
        q1.addWidget(self.q_target, 1)
        self.q_endpoint = QLineEdit()
        self.q_endpoint.setPlaceholderText("Switch IP or Controller URL")
        q1.addWidget(self.q_endpoint, 2)
        lay.addLayout(q1)

        q2 = QHBoxLayout()
        self.q_param = QLineEdit()
        self.q_param.setPlaceholderText("ifIndex (SNMP) / Site (UniFi) / Alias (OPNsense)")
        q2.addWidget(self.q_param, 1)
        self.q_user = QLineEdit()
        self.q_user.setPlaceholderText("RW Community (SNMP) / User / API Key")
        q2.addWidget(self.q_user, 1)
        self.q_secret = QLineEdit()
        self.q_secret.setPlaceholderText("Password / API Secret (never stored)")
        self.q_secret.setEchoMode(QLineEdit.Password)
        q2.addWidget(self.q_secret, 1)
        lay.addLayout(q2)

        q3 = QHBoxLayout()
        self.q_confirm = QLineEdit()
        self.q_confirm.setPlaceholderText("MANDATORY: Re-type exact Target IP/MAC to confirm")
        q3.addWidget(self.q_confirm, 2)
        btn_iso = QPushButton("Quarantine / Isolate Host")
        btn_iso.setProperty("btnVariant", "danger")
        btn_iso.clicked.connect(lambda: self._run_quarantine(True))
        btn_rel = QPushButton("Release / Unblock Host")
        btn_rel.clicked.connect(lambda: self._run_quarantine(False))
        q3.addWidget(btn_iso)
        q3.addWidget(btn_rel)
        lay.addLayout(q3)

        self.q_status_lbl = QLabel(
            "Every quarantine or release action requires exact target confirmation, uses native infrastructure APIs (zero ARP spoofing), and logs to the Event Timeline."
        )
        self.q_status_lbl.setWordWrap(True)
        lay.addWidget(self.q_status_lbl)
        lay.addStretch(1)
        self.tabs.addTab(tab, "Threat Intel & Quarantine")

    def _update_kev_pack(self) -> None:
        res = update_offline_cve_pack()
        if res.get("ok"):
            self.kev_status_lbl.setText(
                f"<span style='color:{_tone_col('ok')};'>Updated CISA KEV offline pack ({res['kev_count']} CVEs, v{res.get('catalog_version', '')}, sha256:{res.get('sha256', '')}).</span>"
            )
        else:
            self.kev_status_lbl.setText(f"<span style='color:{_tone_col('danger')};'>KEV update failed: {res.get('error')}</span>")

    def _run_quarantine(self, isolate: bool) -> None:
        prov = str(self.q_prov.currentData() or "snmp")
        tgt = self.q_target.text().strip()
        ep = self.q_endpoint.text().strip()
        extra = self.q_param.text().strip()
        kwargs: dict[str, Any] = {
            "base_url": ep,
            "switch_ip": ep,
            "username": self.q_user.text().strip(),
            "community": self.q_user.text().strip(),
            "password": self.q_secret.text(),
            "site": extra or "default",
            "alias_name": extra or "LANsCAN_Quarantine",
            "if_index": int(extra) if extra.isdigit() else 0,
        }
        res = execute_quarantine_action(prov, tgt, self.q_confirm.text().strip(), quarantine=isolate, **kwargs)
        if res.get("ok"):
            ev_type = "HOST_QUARANTINED" if isolate else "HOST_RELEASED"
            self._storage.append_custom_timeline_event(
                event_type=ev_type,
                severity="high" if isolate else "low",
                ip=tgt,
                name=tgt,
                detail=str(res.get("detail") or ev_type),
            )
            self.q_status_lbl.setText(f"<span style='color:{_tone_col('ok')};'><b>{ev_type}:</b> {res.get('detail')}</span>")
            self.q_confirm.clear()
        else:
            self.q_status_lbl.setText(f"<span style='color:{_tone_col('danger')};'>Action blocked/failed: {res.get('error')}</span>")

    # ---------------- Tab 11: Deep Asset/Disk Inventory & Passive SPAN/PCAP ----------------
    def _build_deep_inventory_pcap_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.addWidget(QLabel("<b>1. Opt-In Deep Software, Patch, BIOS Serial &amp; Disk/ZFS Health Audit (SSH Keys / WinRM — Zero Stored Passwords):</b>"))
        r1 = QHBoxLayout()
        self.inv_host = QComboBox()
        for h in self._hosts:
            self.inv_host.addItem(f"{h.ip} — {h.display_name()[:24]}", h.ip)
        r1.addWidget(self.inv_host, 2)
        self.inv_user = QLineEdit()
        self.inv_user.setPlaceholderText("SSH/WinRM User (optional)")
        r1.addWidget(self.inv_user, 1)
        btn_ssh = QPushButton("Audit Linux (SSH Keys)")
        btn_ssh.clicked.connect(lambda: self._run_deep_inventory("linux"))
        btn_win = QPushButton("Audit Windows (WinRM/SSH)")
        btn_win.clicked.connect(lambda: self._run_deep_inventory("windows"))
        r1.addWidget(btn_ssh)
        r1.addWidget(btn_win)
        lay.addLayout(r1)

        self.inv_result_lbl = QLabel("Pulls installed package counts, pending updates, BIOS serial (auto-saved to Mini-DCIM), and mounted disk/ZFS alerts (>=85% / >=95%).")
        self.inv_result_lbl.setWordWrap(True)
        lay.addWidget(self.inv_result_lbl)

        lay.addWidget(QLabel("<br><b>2. Offline SPAN / TAP PCAP Passive Analyzer (802.1Q VLANs, p0f OS FP &amp; JA4 TLS):</b>"))
        r2 = QHBoxLayout()
        btn_pcap = QPushButton("Analyze .pcap Capture File...")
        btn_pcap.clicked.connect(self._analyze_pcap_file)
        r2.addWidget(btn_pcap)
        r2.addStretch(1)
        lay.addLayout(r2)

        self.pcap_table = QTableWidget(0, 6)
        self.pcap_table.setHorizontalHeaderLabels(["Source IP", "MAC", "VLANs", "p0f Passive OS", "JA4 TLS Fingerprints", "SNI Hostnames"])
        self.pcap_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.pcap_table.verticalHeader().setVisible(False)
        self.pcap_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        lay.addWidget(self.pcap_table, 1)
        self.tabs.addTab(tab, "Deep Asset & PCAP")

    def _run_deep_inventory(self, kind: str) -> None:
        ip = str(self.inv_host.currentData() or "")
        if not ip:
            return
        user = self.inv_user.text().strip()
        res = inspect_host_deep_inventory_ssh(ip, username=user) if kind == "linux" else inspect_host_deep_inventory_windows(ip, username=user)
        if res.get("error"):
            self.inv_result_lbl.setText(f"<span style='color:{_tone_col('danger')};'>Inventory error: {res['error']}</span>")
            return
        # Auto-populate Mini-DCIM serial if discovered
        if res.get("serial_number"):
            h_obj = next((x for x in self._hosts if x.ip == ip), None)
            key = (h_obj.mac or ip).lower() if h_obj else ip
            cur = self._storage.get_asset_metadata_map().get(key) or {}
            if not cur.get("serial"):
                cur["serial"] = res["serial_number"]
                self._storage.save_host_asset_metadata(key, cur)
        eol_res = evaluate_eol_and_packages(
            f"{res.get('hardware_model') or ''} {res.get('hardware_vendor') or ''}",
            packages=res.get("sample_packages") or [],
            pending_update_count=int(res.get("pending_update_count", 0)),
        )
        alerts = res.get("disk_alerts") or []
        alert_html = (f"<br><span style='color:{_tone_col('warn')};'><b>Disk Alerts:</b> " + " | ".join(alerts[:4]) + "</span>") if alerts else ""
        pkg_cves = eol_res.get("package_cves") or []
        cve_html = (f"<br><span style='color:{_tone_col('danger')};'><b>Package CVEs:</b> " + ", ".join(c["cve"] for c in pkg_cves[:4]) + "</span>") if pkg_cves else ""
        self.inv_result_lbl.setText(
            f"<span style='color:{_tone_col('ok')};'><b>{ip}</b></span> — "
            f"HW: <b>{res.get('hardware_model') or '—'}</b> (SN: <code>{res.get('serial_number') or '—'}</code>) · "
            f"Packages: <b>{res.get('package_count', 0)}</b> · Pending Updates: <b>{res.get('pending_update_count', 0)}</b> · "
            f"Lifecycle Grade: <b>{eol_res['grade']}</b> · "
            f"Disks: <b>{len(res.get('disks') or [])}</b> · ZFS Pools: <b>{len(res.get('zfs_pools') or [])}</b>{alert_html}{cve_html}"
        )

    def _analyze_pcap_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open SPAN/TAP PCAP Capture", "", "PCAP Files (*.pcap *.cap)")
        if not path:
            return
        with open(path, "rb") as f:
            res = analyze_pcap_bytes(f.read(25_000_000))
        if res.get("error"):
            QMessageBox.warning(self, "PCAP Analysis", str(res["error"]))
            return
        rows = list((res.get("hosts") or {}).values())
        self.pcap_table.setRowCount(len(rows))
        for i, h in enumerate(rows):
            self.pcap_table.setItem(i, 0, QTableWidgetItem(str(h.get("ip", ""))))
            self.pcap_table.setItem(i, 1, QTableWidgetItem(str(h.get("mac", ""))))
            self.pcap_table.setItem(i, 2, QTableWidgetItem(", ".join(str(v) for v in (h.get("vlans") or [])) or "—"))
            self.pcap_table.setItem(i, 3, QTableWidgetItem(str(h.get("os_guess") or "—")))
            self.pcap_table.setItem(i, 4, QTableWidgetItem(", ".join((h.get("ja4") or [])[:2]) or "—"))
            self.pcap_table.setItem(i, 5, QTableWidgetItem(", ".join((h.get("snis") or [])[:3]) or "—"))

    # ---------------- Tab 12: Field Pro Tools & Declarative Plugins ----------------
    def _build_field_pro_plugins_tab(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        from ..storage import CONFIG_DIR, is_portable_mode
        mode_s = f"PORTABLE USB MODE ({CONFIG_DIR})" if is_portable_mode() else f"Standard Install ({CONFIG_DIR})"
        lay.addWidget(QLabel(f"<b>Field Sysadmin Pro Tools &amp; Zero-Code JSON Discovery Plugins</b> · Storage: <code>{mode_s}</code>"))

        # Row 1: Cross-Router SNMP ARP MAC Resolver + Safe SNMP Printer-MIB Supplies
        r1 = QHBoxLayout()
        self.pro_target_ip = QLineEdit()
        self.pro_target_ip.setPlaceholderText("Target Router / Printer / SMB Host IP (e.g. 10.10.0.1)")
        self.pro_snmp_comm = QLineEdit("public")
        self.pro_snmp_comm.setFixedWidth(110)
        self.pro_snmp_comm.setPlaceholderText("SNMP comm")
        btn_arp = QPushButton("Cross-Router SNMP ARP")
        btn_arp.clicked.connect(self._run_cross_router_arp)
        btn_prt = QPushButton("Printer Toner & Pages (SNMP)")
        btn_prt.clicked.connect(self._run_printer_supplies)
        btn_smb = QPushButton("Audit SMB2 Signing")
        btn_smb.clicked.connect(self._run_smb_posture)
        btn_prom = QPushButton("Promiscuous Sniffer Check")
        btn_prom.clicked.connect(self._run_promiscuous_check)
        r1.addWidget(self.pro_target_ip, 2)
        r1.addWidget(self.pro_snmp_comm)
        r1.addWidget(btn_arp)
        r1.addWidget(btn_prt)
        r1.addWidget(btn_smb)
        r1.addWidget(btn_prom)
        lay.addLayout(r1)

        # Row 2: Declarative JSON Plugin Manager
        r2 = QHBoxLayout()
        btn_plug_refresh = QPushButton("Reload JSON Plugins")
        btn_plug_refresh.clicked.connect(self._refresh_plugins_list)
        btn_plug_sample = QPushButton("Create Sample Plugin Template")
        btn_plug_sample.clicked.connect(self._create_sample_plugin)
        r2.addWidget(QLabel("<b>Declarative JSON Discovery Plugins (zero arbitrary code execution):</b>"))
        r2.addStretch(1)
        r2.addWidget(btn_plug_sample)
        r2.addWidget(btn_plug_refresh)
        lay.addLayout(r2)

        self.pro_output = QTextEdit()
        self.pro_output.setReadOnly(True)
        lay.addWidget(self.pro_output, 1)
        self.tabs.addTab(tab, "Field Pro & Plugins")
        self._refresh_plugins_list()

    def _run_cross_router_arp(self) -> None:
        from ..sysadmin_pro import apply_cross_router_macs, query_router_snmp_arp_table
        ip = self.pro_target_ip.text().strip()
        if not ip:
            QMessageBox.information(self, "Cross-Router SNMP ARP", "Enter your router or Layer-3 switch IP first.")
            return
        res = query_router_snmp_arp_table(ip, community=self.pro_snmp_comm.text().strip() or "public")
        if not res.get("ok"):
            self.pro_output.setPlainText(f"Cross-Router SNMP ARP query failed: {res.get('error')}")
            return
        filled = apply_cross_router_macs(self._hosts, res["ip_to_mac"])
        if filled and callable(self._on_enriched):
            self._on_enriched()
        lines = [f"Router {ip} SNMP ARP Table: {res['count']} entries retrieved; filled missing MACs on {filled} scanned host(s)."]
        for k, v in list(res["ip_to_mac"].items())[:40]:
            lines.append(f"  {k:16s} -> {v}")
        self.pro_output.setPlainText("\n".join(lines))

    def _run_printer_supplies(self) -> None:
        from ..sysadmin_pro import query_printer_snmp_supplies
        ip = self.pro_target_ip.text().strip()
        if not ip:
            QMessageBox.information(self, "SNMP Printer-MIB", "Enter a network printer IP first (uses safe UDP 161 only).")
            return
        res = query_printer_snmp_supplies(ip, community=self.pro_snmp_comm.text().strip() or "public")
        if not res.get("ok"):
            self.pro_output.setPlainText(f"Printer-MIB query failed: {res.get('error')}")
            return
        lines = [f"Safe SNMP Printer-MIB Report for {ip} (UDP 161 — zero raw print port contact)"]
        if res.get("serial_number"):
            lines.append(f"Serial Number: {res['serial_number']}")
        if res.get("page_count") is not None:
            lines.append(f"Lifetime Page Count: {res['page_count']:,}")
        for sup in res.get("supplies") or []:
            pct_s = f"{sup['pct']}%" if sup.get("pct") is not None else "OK"
            lines.append(f"  • {sup['name']}: {pct_s} [{sup['status'].upper()}]")
        if res.get("alerts"):
            lines.append("\nAlerts:")
            for a in res["alerts"]:
                lines.append(f"  ! {a}")
        self.pro_output.setPlainText("\n".join(lines))

    def _run_smb_posture(self) -> None:
        from ..sysadmin_pro import evaluate_smb_share_risks, probe_smb2_signing_posture
        ip = self.pro_target_ip.text().strip()
        if not ip:
            QMessageBox.information(self, "SMB2 Audit", "Enter a target SMB host IP first.")
            return
        posture = probe_smb2_signing_posture(ip)
        host = next((h for h in self._hosts if h.ip == ip), None)
        shares = list(host.smb_shares) if host else []
        findings = evaluate_smb_share_risks(shares, signing_required=posture.get("signing_required"))
        lines = [
            f"SMB2 Posture for {ip}: SMB2={posture.get('smb2')} | Dialect={posture.get('dialect') or '—'} | Signing Required={posture.get('signing_required')}",
            f"Known Shares: {', '.join(shares) if shares else 'None enumerated'}",
        ]
        if findings:
            lines.append("\nSecurity Advisories:")
            for f in findings:
                lines.append(f"  [{f['severity'].upper()}] {f['title']} — {f['recommendation']}")
        else:
            lines.append("\nNo high-risk SMB share or signing issues detected.")
        self.pro_output.setPlainText("\n".join(lines))

    def _run_promiscuous_check(self) -> None:
        ifaces = detect_interfaces()
        if not ifaces:
            self.pro_output.setPlainText("No active network interface detected.")
            return
        iface = ifaces[0]
        ips = [h.ip for h in self._hosts if h.diff_status != "offline" and h.ip != iface.ip]
        res = detect_promiscuous_hosts(iface.name, iface.ip, ips, timeout=2.0)
        if not res.get("ok"):
            self.pro_output.setPlainText(f"Promiscuous Sniffer Check: {res.get('error')}")
            return
        suspects = res.get("suspects") or []
        if not suspects:
            self.pro_output.setPlainText(f"ALL CLEAR: Tested {res.get('tested_count', 0)} host(s) on {iface.name} — no promiscuous packet sniffers detected.")
        else:
            lines = [f"WARNING: {len(suspects)} host(s) responded to non-broadcast promiscuous ARP probe on {iface.name}:"]
            for s in suspects:
                lines.append(f"  ! {s['ip']} ({s['mac']}) — {s['reason']}")
            self.pro_output.setPlainText("\n".join(lines))

    def _refresh_plugins_list(self) -> None:
        from ..plugin_sdk import get_plugins_dir, load_plugins
        pdir = get_plugins_dir()
        plugs = load_plugins(pdir)
        lines = [f"Plugins Directory: {pdir}", f"Active Valid JSON Plugins: {len(plugs)}"]
        for p in plugs:
            lines.append(f"  • {p.get('name')} (id={p.get('id')}, v{p.get('version', '1.0')}, {len(p.get('rules') or [])} rule(s))")
        if not plugs:
            lines.append("  (No active JSON plugins yet — click 'Create Sample Plugin Template' to generate a starter file.)")
        self.pro_output.setPlainText("\n".join(lines))

    def _create_sample_plugin(self) -> None:
        from ..plugin_sdk import save_sample_plugin
        path = save_sample_plugin()
        self.pro_output.setPlainText(
            f"Created starter declarative JSON plugin template at:\n  {path}\n\n"
            "Edit the file and change '\"enabled\": false' to '\"enabled\": true', then click 'Reload JSON Plugins'."
        )
