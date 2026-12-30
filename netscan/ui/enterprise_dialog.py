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

from PySide6.QtCore import QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..flow_collector import FlowTopTalkersCollector
from ..ldap_enrich import enrich_hosts_with_ad, query_ad_computers
from ..models import HostRecord
from ..storage import StorageManager
from ..trap_syslog import SyslogAndTrapReceiver


class _LdapWorker(QThread):
    done = Signal(dict)

    def __init__(self, kwargs: dict[str, Any]) -> None:
        super().__init__()
        self._kwargs = kwargs

    def run(self) -> None:
        self.done.emit(query_ad_computers(**self._kwargs))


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
        self.resize(1040, 680)
        self._hosts = hosts
        self._storage = storage
        self._on_enriched = on_hosts_enriched
        self._trap_rx: SyslogAndTrapReceiver | None = None
        self._flow_rx: FlowTopTalkersCollector | None = None
        self._ldap_worker: _LdapWorker | None = None

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)

        self._build_mdns_tab()
        self._build_trap_syslog_tab()
        self._build_flow_tab()
        self._build_ldap_tab()
        self._build_maintenance_tab()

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
        self.mdns_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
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
            f"<span style='color:#4ade80;'><b>Listening:</b> Syslog UDP/{rx.syslog_port} · SNMP Traps UDP/{rx.trap_port}</span>"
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
            f"<span style='color:#4ade80;'><b>Listening:</b> NetFlow v5 UDP/{fc.netflow_port} · sFlow v5 UDP/{fc.sflow_port}</span>"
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
                self.trap_status_lbl.setText(f"<span style='color:#f59e0b;'>Bind warning: {', '.join(st['bind_errors'])}</span>")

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
                f"<span style='color:#4ade80;'><b>Active:</b> {st['packets_received']} flow packet(s) · {st['flows_recorded']} flows decoded</span>"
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
            self.ldap_status.setText(f"<span style='color:#ef4444;'>LDAP error: {res['error']}</span>")
            return
        comps = res.get("computers") or []
        matched = enrich_hosts_with_ad(self._hosts, comps)
        self.ldap_status.setText(f"<span style='color:#4ade80;'><b>Found {len(comps)} AD computer(s) · Enriched {matched} discovered host(s)!</b></span>")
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
        if self._trap_rx:
            self._trap_rx.stop()
        if self._flow_rx:
            self._flow_rx.stop()
        super().closeEvent(event)
