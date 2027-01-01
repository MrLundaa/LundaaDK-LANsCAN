"""Self-Hosted 24/7 LANsCAN Web Dashboard & Background Monitoring Agent (Pure Python Stdlib).

Launch with:
    lanscan --web [--host 127.0.0.1] [--port 8765] [--target auto] [--interval 300] [--token SECRET]

Serves:
- Live interactive dark Web Dashboard (KPIs, Security Grade, Hosts table, Event Timeline,
  Visual /24 IPAM Heatmap, Inline SVG Topology, and 1-click "Scan Now")
- Local JSON REST API: /api/status, /api/hosts, /api/events, /api/health, POST /api/scan
- Safe by default: binds to 127.0.0.1 unless --host 0.0.0.0 is explicitly requested;
  supports optional Bearer / ?token= authentication.
"""

from __future__ import annotations

import datetime
import hmac
import html
import json
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __app_name__, __version__
from .cve_engine import get_cve_pack_status, update_offline_cve_pack
from .diagram_export import build_topology_vsdx_bytes, export_topology_drawio, export_topology_mermaid
from .engine import NetworkScanner
from .exporters import _build_topology_svg, compute_security_grade
from .flow_collector import FlowTopTalkersCollector
from .ha_mqtt import publish_home_assistant_discovery
from .hypervisor_sync import apply_hypervisor_to_hosts, query_proxmox_cluster
from .models import HostRecord, ScanConfig
from .network_env import detect_interfaces
from .passive_sensor import PassiveTrafficSensor
from .prometheus_exporter import render_prometheus_metrics
from .report_scheduler import ReportScheduler
from .security import analyze_network_health
from .service_monitor import CriticalServiceMonitor
from .storage import StorageManager
from .trap_syslog import SyslogAndTrapReceiver
from .wan_diagnostics import IspOutageMonitor
from .watchdog import (
    _NoRedirectHandler,
    build_watchdog_snapshot,
    evaluate_watchdog_alerts,
    is_in_quiet_hours,
    send_webhook_alert,
    validate_remote_http_url,
)


def push_sync_snapshot(
    hub_url: str,
    site_name: str,
    target: str,
    gateway: str,
    hosts: list[HostRecord],
    auth_token: str = "",
    timeout: float = 6.0,
) -> tuple[bool, str]:
    """Push a local scan snapshot to a central LANsCAN `--web` Hub (`/api/nodes/sync`) for Multi-Site / VLAN visibility."""
    base = (hub_url or "").strip().rstrip("/")
    if not base:
        return False, "Empty hub URL"
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    err = validate_remote_http_url(base, label="Hub URL")
    if err:
        return False, err
    if any(ch in (auth_token or "") for ch in ("\r", "\n")):
        return False, "Bearer token contains invalid line breaks."
    grade, _, _ = compute_security_grade(hosts)
    body = json.dumps({
        "site_name": site_name or target or "remote-node",
        "target": target,
        "gateway": gateway,
        "grade": grade,
        "hosts": [h.to_dict() for h in hosts],
    }, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": f"LANsCAN-Sync/{__version__}"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token.strip()}"
    req = urllib.request.Request(f"{base}/api/nodes/sync", data=body, headers=headers, method="POST")
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(req, timeout=timeout) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except Exception as e:
        return False, str(e)


class WebAgentState:
    """Thread-safe state shared between background Watchdog scanner, Passive Sensor, ISP Monitor, and HTTP dashboard."""

    def __init__(
        self,
        storage: StorageManager,
        target_range: str = "auto",
        mode: str = "full",
        interval_sec: int = 300,
        auth_token: str = "",
        enable_passive: bool = False,
        enable_isp_monitor: bool = False,
        sync_to: str = "",
        site_name: str = "",
        sync_token: str = "",
        syslog_port: int = 0,
        trap_port: int = 0,
        netflow_port: int = 0,
        sflow_port: int = 0,
        report_schedule: str = "",
        report_dir: str = "",
        smtp_config: dict[str, Any] | None = None,
        proxmox_url: str = "",
        proxmox_token: str = "",
        mqtt_config: dict[str, Any] | None = None,
        span_iface: str = "",
    ) -> None:
        self.storage = storage
        self.target_range = target_range
        self.mode = mode
        self.interval_sec = max(0, int(interval_sec))
        self.auth_token = auth_token.strip()
        self.enable_passive = bool(enable_passive)
        self.enable_isp_monitor = bool(enable_isp_monitor)
        self.sync_to = sync_to.strip()
        self.site_name = site_name.strip()
        self.sync_token = sync_token.strip()
        self.proxmox_url = (proxmox_url or "").strip()
        self.proxmox_token = (proxmox_token or "").strip()
        self.mqtt_config = dict(mqtt_config) if isinstance(mqtt_config, dict) else None
        self.span_iface = (span_iface or "").strip()
        self.hypervisor_snapshot: dict[str, Any] = {}
        self.last_mqtt_status: dict[str, Any] = {}
        self.lock = threading.Lock()
        self.hosts: list[HostRecord] = []
        self.scanning = False
        self.last_scan_at = ""
        self.last_error = ""
        self.gateway_ip = ""
        self.resolved_target = target_range
        self._stop_event = threading.Event()
        self.passive_sensor: PassiveTrafficSensor | None = None
        self.span_monitor: Any = None
        self.isp_monitor: IspOutageMonitor | None = None
        from .web_rbac import RbacManager
        self.rbac = RbacManager()
        self.trap_receiver: SyslogAndTrapReceiver | None = None
        self.flow_collector: FlowTopTalkersCollector | None = None
        self.report_scheduler: ReportScheduler | None = None
        self.service_monitor = CriticalServiceMonitor(
            services=self.storage.get_watched_services(),
            interval_sec=30,
            on_transition=self._on_service_transition,
        )

        # Load remembered baseline immediately so dashboard has data before first scan completes
        ifaces = detect_interfaces()
        iface = ifaces[0] if ifaces else None
        if iface:
            self.gateway_ip = iface.gateway
            if self.target_range.lower() == "auto":
                self.resolved_target = iface.range_str
        rem = self.storage.get_network_baseline(self.resolved_target, self.gateway_ip)
        if rem:
            self.hosts = rem[1]

        if self.enable_passive:
            self.passive_sensor = PassiveTrafficSensor(
                network_label=self.resolved_target,
                known_hosts=self.hosts,
                on_event=self._on_passive_event,
            )
        if self.span_iface:
            from .passive_ot import LiveSpanMonitor
            self.span_monitor = LiveSpanMonitor(
                interface=self.span_iface,
                on_event=lambda ev: self.storage.append_custom_timeline_event(
                    event_type=str(ev.get("type", "SPAN_NEW_VLAN")),
                    severity=str(ev.get("severity", "low")),
                    ip=str(ev.get("ip", "")),
                    name=f"VLAN {ev.get('vlan_id', '')}".strip(),
                    detail=str(ev.get("detail", "")),
                    network=self.resolved_target,
                ),
            )
        if self.enable_isp_monitor:
            self.isp_monitor = IspOutageMonitor(on_transition=self._on_isp_transition)
        if syslog_port > 0 or trap_port > 0:
            self.trap_receiver = SyslogAndTrapReceiver(
                syslog_port=syslog_port,
                trap_port=trap_port,
                on_alert=self._on_trap_or_syslog_alert,
            )
        if netflow_port > 0 or sflow_port > 0:
            self.flow_collector = FlowTopTalkersCollector(
                netflow_port=netflow_port,
                sflow_port=sflow_port,
            )
        if report_schedule:
            self.report_scheduler = ReportScheduler(
                schedule=report_schedule,
                get_hosts_fn=self._snapshot_for_report,
                output_dir=report_dir or None,
                smtp_config=smtp_config,
            )

    def _snapshot_for_report(self) -> tuple[list[HostRecord], str, str]:
        with self.lock:
            return list(self.hosts), self.resolved_target, self.gateway_ip

    def _in_quiet_window(self) -> bool:
        m = self.storage.get_maintenance_config()
        return bool(m.get("quiet_enabled")) and is_in_quiet_hours(str(m.get("quiet_start") or ""), str(m.get("quiet_end") or ""))

    def _on_service_transition(self, event_type: str, severity: str, name: str, detail: str) -> None:
        self.storage.append_custom_timeline_event(
            event_type=event_type,
            severity=severity,
            ip=name,
            name=name,
            detail=detail,
            network=self.resolved_target,
        )
        wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
        if wh_url and not self._in_quiet_window():
            send_webhook_alert(wh_url, f"LANsCAN Service Monitor — {event_type}: {name}", [f"• {detail}"], severity)

    def _on_trap_or_syslog_alert(self, rec: dict[str, Any]) -> None:
        sev = str(rec.get("severity", "low")).lower()
        if sev in ("critical", "high"):
            self.storage.append_custom_timeline_event(
                event_type=str(rec.get("kind", "SYSLOG")),
                severity=sev,
                ip=str(rec.get("src_ip", "")),
                name=str(rec.get("source_tag") or rec.get("trap_name") or rec.get("src_ip", "")),
                detail=str(rec.get("message", "")),
                network=self.resolved_target,
            )
            wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
            if wh_url and not self._in_quiet_window():
                send_webhook_alert(
                    wh_url,
                    f"LANsCAN {rec.get('kind')} Alert — {rec.get('src_ip')}",
                    [f"• {rec.get('message')}"],
                    sev,
                )

    def _on_passive_event(self, ev: dict[str, Any]) -> None:
        self.storage.append_custom_timeline_event(
            event_type=str(ev.get("event_type", "HOST_JOINED")),
            severity=str(ev.get("severity", "medium")),
            ip=str(ev.get("ip", "")),
            name=str(ev.get("name", "")),
            detail=str(ev.get("detail", "")),
            mac=str(ev.get("mac", "")),
            network=str(ev.get("network", self.resolved_target)),
        )
        wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
        if wh_url:
            send_webhook_alert(
                wh_url,
                f"LANsCAN Passive Sensor — {ev.get('event_type')}",
                [f"• {ev.get('ip')} ({ev.get('mac') or 'no MAC'}) — {ev.get('detail')}"],
                str(ev.get("severity", "medium")),
            )

    def _on_isp_transition(self, event_type: str, severity: str, detail: str) -> None:
        self.storage.append_custom_timeline_event(
            event_type=event_type,
            severity=severity,
            ip="WAN",
            name="Internet / ISP",
            detail=detail,
            network=self.resolved_target,
        )
        wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
        if wh_url and event_type == "ISP_RESTORED":
            send_webhook_alert(wh_url, "LANsCAN ISP Outage Recovered", [f"• {detail}"], "medium")

    def run_scan_once(self) -> list[HostRecord]:
        with self.lock:
            if self.scanning:
                return list(self.hosts)
            self.scanning = True
            self.last_error = ""

        try:
            ifaces = detect_interfaces()
            iface = ifaces[0] if ifaces else None
            target = self.target_range
            if target.lower() == "auto" and iface:
                target = iface.range_str
            gw = iface.gateway if iface else self.gateway_ip
            self.resolved_target = target
            self.gateway_ip = gw

            cfg = ScanConfig(
                target_range=target,
                interface=iface.name if iface else "",
                local_ip=iface.ip if iface else "",
                local_mac=iface.mac if iface else "",
                local_hostname=iface.local_hostname if iface else "",
                gateway_ip=gw,
                prefixlen=iface.prefixlen if iface else 24,
                dns_servers=list(iface.dns_servers) if iface else [],
                dns_domain=iface.dns_domain if iface else "",
                mode=self.mode,
            )
            scanner = NetworkScanner()
            t0 = time.monotonic()
            results = scanner.run_scan(cfg)
            dur = time.monotonic() - t0

            self.storage.apply_annotations(results)
            rem = self.storage.get_network_baseline(target, gw)
            base_meta = rem[0] if rem else {}
            baseline = rem[1] if rem else []
            base_mode = str(base_meta.get("scan_mode") or "")
            if baseline:
                results = self.storage.compute_diff(
                    results,
                    baseline,
                    include_offline=True,
                    current_mode=self.mode,
                    baseline_mode=base_mode,
                )
                self.storage.record_timeline_events(target, results, baseline, gateway_ip=gw)
                self.storage.touch_network_scan_time(target, gw)
            elif results:
                self.storage.save_network_baseline(target, gw, results, scan_mode=self.mode)
                self.storage.record_timeline_events(target, results, [], gateway_ip=gw)

            self.storage.record_uptime_sample(target, results, gateway_ip=gw)
            ip_conflicts = self.storage.record_ip_history(results, target_range=target, gateway_ip=gw)
            for cf in ip_conflicts:
                self.storage.append_custom_timeline_event(
                    event_type="IP_CONFLICT",
                    severity="critical",
                    ip=cf["ip"],
                    name=cf["ip"],
                    detail=cf["detail"],
                    network=self.storage.make_network_id(target, gw) or target,
                )
            self.storage.save_scan_snapshot(target, self.mode, dur, results, cfg.dns_servers)

            wh_url = self.storage.get_watchdog_config().get("webhook_url", "")
            mcfg = self.storage.get_maintenance_config()
            in_quiet = bool(mcfg.get("quiet_enabled")) and is_in_quiet_hours(
                str(mcfg.get("quiet_start") or ""),
                str(mcfg.get("quiet_end") or ""),
            )
            prev_snap = self.storage.get_watchdog_snapshot(target, gw)
            alerts = evaluate_watchdog_alerts(
                results,
                baseline,
                snoozed_hosts=mcfg.get("snoozed_hosts"),
                quiet_enabled=False,
                previous_snapshot=prev_snap,
                report_new_hosts=bool(baseline),
            )
            if wh_url and alerts and not in_quiet:
                lines = [f"• {a['title']} ({a['detail']})" for a in alerts[:12]]
                sev = "critical" if any(a["severity"] == "critical" for a in alerts) else "high"
                send_webhook_alert(wh_url, f"LANsCAN Agent Alert — {target}", lines, sev)
            if not in_quiet or not alerts:
                self.storage.save_watchdog_snapshot(target, gw, build_watchdog_snapshot(results))

            with self.lock:
                self.hosts = results
                self.last_scan_at = datetime.datetime.now().isoformat(timespec="seconds")

            if self.proxmox_url and self.proxmox_token:
                hv_snap = query_proxmox_cluster(self.proxmox_url, self.proxmox_token)
                with self.lock:
                    self.hypervisor_snapshot = hv_snap
                if not hv_snap.get("error"):
                    apply_hypervisor_to_hosts(results, hv_snap)
                    for halert in (hv_snap.get("alerts") or []):
                        self.storage.append_custom_timeline_event(
                            event_type=str(halert.get("event_type", "HYPERVISOR_ALERT")),
                            severity=str(halert.get("severity", "high")),
                            ip=str(hv_snap.get("host_ip") or "proxmox"),
                            name=str(halert.get("target") or "Proxmox"),
                            detail=str(halert.get("detail") or ""),
                            network=self.resolved_target,
                        )
                    if wh_url and hv_snap.get("alerts") and not self._in_quiet_window():
                        alines = [f"• [{a['severity'].upper()}] {a['target']}: {a['detail']}" for a in hv_snap["alerts"][:8]]
                        hsev = "critical" if any(a["severity"] == "critical" for a in hv_snap["alerts"]) else "high"
                        send_webhook_alert(wh_url, "LANsCAN Hypervisor / Storage Alert", alines, hsev)

            if self.mqtt_config and self.mqtt_config.get("host"):
                mres = publish_home_assistant_discovery(
                    hosts=results,
                    broker_host=str(self.mqtt_config.get("host") or ""),
                    broker_port=int(self.mqtt_config.get("port") or 1883),
                    username=str(self.mqtt_config.get("username") or ""),
                    password=str(self.mqtt_config.get("password") or ""),
                    discovery_prefix=str(self.mqtt_config.get("discovery_prefix") or "homeassistant"),
                    watched_services=self.service_monitor.snapshot(),
                )
                with self.lock:
                    self.last_mqtt_status = mres

            if self.passive_sensor:
                self.passive_sensor.seed_known_hosts(results)
            if self.sync_to:
                push_sync_snapshot(
                    self.sync_to,
                    site_name=self.site_name or target,
                    target=target,
                    gateway=gw,
                    hosts=results,
                    auth_token=self.sync_token or self.auth_token,
                )
            return results
        except Exception as e:
            with self.lock:
                self.last_error = str(e)
            return list(self.hosts)
        finally:
            with self.lock:
                self.scanning = False

    def start_background_loop(self) -> None:
        if self.passive_sensor:
            self.passive_sensor.start()
        if self.span_monitor:
            self.span_monitor.start()
        if self.isp_monitor:
            self.isp_monitor.start()
        if self.trap_receiver:
            self.trap_receiver.start()
        if self.flow_collector:
            self.flow_collector.start()
        if self.report_scheduler:
            self.report_scheduler.start()
        self.service_monitor.start()

        def _loop() -> None:
            self.run_scan_once()
            if self.interval_sec <= 0:
                return
            while not self._stop_event.wait(self.interval_sec):
                self.run_scan_once()

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self) -> None:
        self._stop_event.set()
        if self.passive_sensor:
            self.passive_sensor.stop()
        if self.span_monitor:
            self.span_monitor.stop()
        if self.isp_monitor:
            self.isp_monitor.stop()
        if self.trap_receiver:
            self.trap_receiver.stop()
        if self.flow_collector:
            self.flow_collector.stop()
        if self.report_scheduler:
            self.report_scheduler.stop()
        self.service_monitor.stop()


def build_web_dashboard_html(state: WebAgentState) -> str:
    """Render the self-contained live Web Dashboard HTML (auto-refreshes via local /api endpoints)."""
    with state.lock:
        hosts = list(state.hosts)
        scanning = state.scanning
        last_scan = state.last_scan_at or "Initializing..."
        target = state.resolved_target
        gw = state.gateway_ip
        err = state.last_error

    online = [h for h in hosts if h.diff_status != "offline"]
    offline = [h for h in hosts if h.diff_status == "offline"]
    grade, gcol, gdesc = compute_security_grade(hosts)
    health = analyze_network_health(hosts)
    events = state.storage.get_timeline_events(limit=40)
    uptimes = state.storage.get_host_uptime_map(target, gateway_ip=gw)
    topo_svg = _build_topology_svg(hosts, gateway_ip=gw)

    host_rows = []
    for h in online:
        up_pct = uptimes.get((h.mac or h.ip).lower())
        up_s = f"{up_pct:.0f}%" if up_pct is not None else "—"
        ports = ", ".join(str(p) for p in h.open_ports_list()[:8]) or "—"
        host_rows.append(
            f"<tr><td><code>{html.escape(h.ip)}</code></td>"
            f"<td><b>{html.escape(h.display_name())}</b></td>"
            f"<td>{html.escape(h.category)}</td>"
            f"<td><code>{html.escape(h.mac or '—')}</code><br><small>{html.escape(h.vendor or '')}</small></td>"
            f"<td><small>{html.escape(h.switch_port or '—')}</small></td>"
            f"<td><code>{html.escape(ports)}</code></td>"
            f"<td>{up_s}</td>"
            f"<td><span class='pill p-{h.risk_level}'>{h.risk_level.upper()}</span></td></tr>"
        )

    ev_rows = []
    for ev in events:
        ev_rows.append(
            f"<tr><td><code>{html.escape(ev.get('timestamp', ''))}</code></td>"
            f"<td><span class='pill p-{html.escape(ev.get('severity', 'low'))}'>{html.escape(ev.get('event_type', ''))}</span></td>"
            f"<td><code>{html.escape(ev.get('ip', ''))}</code> ({html.escape(ev.get('name', ''))})</td>"
            f"<td>{html.escape(ev.get('detail', ''))}</td></tr>"
        )

    remote_sites = state.storage.list_remote_sites()
    site_rows = []
    for s in remote_sites:
        site_rows.append(
            f"<tr><td><b>{html.escape(str(s.get('site_name', '')))}</b></td>"
            f"<td><code>{html.escape(str(s.get('target', '')))}</code></td>"
            f"<td>{int(s.get('host_count', 0))} online</td>"
            f"<td>{int(s.get('risk_count', 0))}</td>"
            f"<td><b>{html.escape(str(s.get('grade', '—')))}</b></td>"
            f"<td><code>{html.escape(str(s.get('last_sync_at', '')))}</code></td></tr>"
        )
    sites_section = (
        f"<h2>Synced Multi-Site / VLAN Nodes ({len(site_rows)})</h2>"
        f"<div class='card'><table><thead><tr><th>Site / VLAN</th><th>Subnet</th><th>Online</th><th>Risk Alerts</th><th>Grade</th><th>Last Sync</th></tr></thead>"
        f"<tbody>{''.join(site_rows)}</tbody></table></div>"
    ) if site_rows else ""

    passive_badge = (
        f" | Passive Sensor: <b style='color:#22c55e;'>ACTIVE</b> ({state.passive_sensor.status_dict()['packets_observed']} obs)"
        if state.passive_sensor else ""
    )
    isp_badge = ""
    if state.isp_monitor:
        ist = state.isp_monitor.status_dict()
        icol = "#22c55e" if ist["online"] else "#ef4444"
        isp_badge = f" | ISP: <b style='color:{icol};'>{'ONLINE' if ist['online'] else 'OUTAGE'}</b>"

    err_banner = f"<div class='card' style='border-color:#ef4444;color:#fca5a5;'>Last scan error: {html.escape(err)}</div>" if err else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b1120">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="LANsCAN Hub">
<link rel="manifest" href="/manifest.json">
<title>{__app_name__} v{__version__} — 24/7 LAN Agent Dashboard</title>
<style>
  body{{margin:0;padding:22px;font-family:system-ui,sans-serif;background:#0b1120;color:#f8fafc;line-height:1.45}}
  .wrap{{max-width:1320px;margin:0 auto}}
  h1{{margin:0 0 6px;font-size:24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}}
  h2{{margin:22px 0 8px;font-size:16px;color:#38bdf8;border-bottom:1px solid #1e293b;padding-bottom:5px}}
  .meta{{color:#94a3b8;font-size:13px;margin-bottom:14px}}
  .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-bottom:16px}}
  .card{{background:#111c32;border:1px solid #1e293b;border-radius:10px;padding:12px 14px;overflow-x:auto}}
  .grade{{display:inline-flex;align-items:center;justify-content:center;width:46px;height:46px;border-radius:10px;font-size:22px;font-weight:900;color:#fff}}
  table{{width:100%;border-collapse:collapse;font-size:12.5px}}
  th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid #1e293b;vertical-align:top}}
  th{{background:#0f172a;color:#94a3b8;font-size:11px;text-transform:uppercase}}
  code{{font-family:monospace;color:#bae6fd}}
  .btn{{background:#2563eb;color:#fff;border:none;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer}}
  .pill{{display:inline-block;padding:2px 7px;border-radius:999px;font-size:10px;font-weight:700;color:#fff}}
  .p-critical{{background:#ef4444}} .p-high{{background:#f97316}} .p-medium{{background:#f59e0b}} .p-low{{background:#38bdf8}} .p-clean{{background:#22c55e}}
</style></head><body><div class="wrap">
  <h1>
    <span>{__app_name__} v{__version__} — 24/7 LAN Dashboard</span>
    <span>
      <button class="btn" onclick="fetch('/api/scan'+location.search,{{method:'POST'}}).then(()=>setTimeout(()=>location.reload(),1500))">
        {"Scanning..." if scanning else "Scan Now"}
      </button>
      <button class="btn" style="background:#0f172a;border:1px solid #334155;" onclick="location.reload()">Refresh</button>
    </span>
  </h1>
  <div class="meta">Target: <code>{html.escape(target)}</code> | Gateway: <code>{html.escape(gw or 'Auto')}</code> | Last scan: <b>{html.escape(last_scan)}</b> | Auto-interval: {state.interval_sec}s{passive_badge}{isp_badge}</div>
  {err_banner}
  <div class="kpis">
    <div class="card" style="display:flex;align-items:center;gap:12px;"><div class="grade" style="background:{gcol};">{grade}</div><div><b>Security Grade</b><br><small style="color:#94a3b8;">{html.escape(gdesc)}</small></div></div>
    <div class="card"><small style="color:#94a3b8;">ONLINE HOSTS</small><div style="font-size:26px;font-weight:800;">{len(online)}</div><small style="color:#94a3b8;">{len(offline)} offline baseline</small></div>
    <div class="card"><small style="color:#94a3b8;">SECURITY &amp; CVE ALERTS</small><div style="font-size:26px;font-weight:800;color:{'#ef4444' if health['findings'] else '#22c55e'};">{len(health['findings'])}</div></div>
    <div class="card"><small style="color:#94a3b8;">TIMELINE EVENTS</small><div style="font-size:26px;font-weight:800;color:#38bdf8;">{len(events)}</div></div>
  </div>
  <h2>Active Hosts ({len(online)})</h2>
  <div class="card"><table><thead><tr><th>IP</th><th>Name</th><th>Category</th><th>MAC / Vendor</th><th>Switch Port</th><th>Open Ports</th><th>Uptime</th><th>Risk</th></tr></thead><tbody>{''.join(host_rows) or '<tr><td colspan="8">No hosts scanned yet.</td></tr>'}</tbody></table></div>
  {sites_section}
  <h2>Visual Network Topology</h2>
  <div class="card">
    <div style="margin-bottom:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      <a class="btn" style="text-decoration:none;font-size:12px;padding:6px 10px;" href="/api/topology.drawio">Export Draw.io (.drawio)</a>
      <a class="btn" style="text-decoration:none;font-size:12px;padding:6px 10px;background:#0f172a;border:1px solid #334155;" href="/api/topology.mmd">Export Mermaid (.mmd)</a>
      <a class="btn" style="text-decoration:none;font-size:12px;padding:6px 10px;background:#0f172a;border:1px solid #334155;" href="/api/topology.vsdx">Export Visio (.vsdx)</a>
      <span style="font-size:12px;color:#94a3b8;margin-left:auto;">Android Hub Companion: open LANsCAN Android → Settings → <b>Hub Companion Sync</b> and enter this Hub URL.</span>
    </div>
    {topo_svg or '<p>No active hosts yet.</p>'}
  </div>
  <h2>Chronological Network Event Timeline (Latest {len(ev_rows)})</h2>
  <div class="card"><table><thead><tr><th>Time</th><th>Event</th><th>Host</th><th>Details</th></tr></thead><tbody>{''.join(ev_rows) or '<tr><td colspan="4">No timeline events recorded yet.</td></tr>'}</tbody></table></div>
  <h2>Visual /24 IPAM Quick Map</h2>
  <div class="card" style="display:grid;grid-template-columns:repeat(16,minmax(18px,1fr));gap:3px;font-size:10px;text-align:center;">
    {''.join(
        f"<div title='{html.escape(h_by_last[i].ip + ' — ' + h_by_last[i].display_name()) if i in h_by_last else '.' + str(i) + ' (free)'}' "
        f"style='padding:3px 1px;border-radius:4px;background:{'#ef4444' if i in h_by_last and h_by_last[i].risk_level in ('critical','high') else ('#2563eb' if i in h_by_last else '#0f172a')};"
        f"color:{'#fff' if i in h_by_last else '#475569'};'>.{i}</div>"
        for h_by_last in [{int(h.ip.split('.')[-1]): h for h in online if h.ip.count('.') == 3 and h.ip.split('.')[-1].isdigit()}]
        for i in range(1, 255)
    )}
  </div>
</div><script>if('serviceWorker' in navigator){{navigator.serviceWorker.register('/sw.js').catch(()=>{{}});}}</script></body></html>"""


def create_web_server(
    state: WebAgentState,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for the LANsCAN 24/7 Web Dashboard & REST API."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _authorized(self, required_role: str = "viewer") -> bool:
            # 1) Legacy single Bearer token (always grants full admin access for Hub Companion / API scripts)
            if state.auth_token:
                auth = self.headers.get("Authorization", "")
                if hmac.compare_digest(auth, f"Bearer {state.auth_token}"):
                    return True
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                if hmac.compare_digest(qs.get("token", [""])[0], state.auth_token):
                    return True
            # 2) Optional Multi-User RBAC (HTTP Basic or signed HttpOnly session cookie)
            rbac = getattr(state, "rbac", None)
            if rbac is not None and rbac.enabled():
                user = rbac.authenticate_basic(self.headers.get("Authorization", ""))
                if not user:
                    for part in (self.headers.get("Cookie") or "").split(";"):
                        if "=" in part and part.strip().startswith("lanscan_sess="):
                            user = rbac.verify_session_cookie(part.split("=", 1)[1].strip())
                            break
                return rbac.has_role(user, required_role)
            return not bool(state.auth_token)

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'",
            )

        def _send_json(self, obj: Any, code: int = 200) -> None:
            raw = json.dumps(obj, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._authorized():
                self._send_json({"error": "Unauthorized"}, 401)
                return
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/index.html"):
                body = build_web_dashboard_html(state).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/status":
                with state.lock:
                    self._send_json({
                        "app": __app_name__,
                        "version": __version__,
                        "target": state.resolved_target,
                        "gateway": state.gateway_ip,
                        "scanning": state.scanning,
                        "last_scan_at": state.last_scan_at,
                        "host_count": len(state.hosts),
                        "error": state.last_error,
                        "hypervisor_connected": bool(state.hypervisor_snapshot and not state.hypervisor_snapshot.get("error")),
                        "mqtt_ok": bool(state.last_mqtt_status.get("ok")) if state.last_mqtt_status else False,
                    })
            elif path == "/api/pair-info":
                with state.lock:
                    self._send_json({
                        "app": __app_name__,
                        "version": __version__,
                        "target": state.resolved_target,
                        "gateway": state.gateway_ip,
                        "host_count": len(state.hosts),
                        "last_scan_at": state.last_scan_at,
                        "auth_required": bool(state.auth_token),
                    })
            elif path == "/api/hypervisor":
                with state.lock:
                    self._send_json(state.hypervisor_snapshot or {"connected": False, "nodes": [], "storages": [], "guests": [], "alerts": []})
            elif path == "/api/topology.drawio":
                with state.lock:
                    hosts = list(state.hosts)
                    gw = state.gateway_ip
                    tgt = state.resolved_target
                ov = state.storage.get_topology_overrides(f"{tgt}@{gw}".strip("@"))
                body = export_topology_drawio(hosts, gateway_ip=gw, overrides=ov).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="lanscan-topology.drawio"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/topology.mmd":
                with state.lock:
                    hosts = list(state.hosts)
                    gw = state.gateway_ip
                    tgt = state.resolved_target
                ov = state.storage.get_topology_overrides(f"{tgt}@{gw}".strip("@"))
                body = export_topology_mermaid(hosts, gateway_ip=gw, overrides=ov).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="lanscan-topology.mmd"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/topology.vsdx":
                with state.lock:
                    hosts = list(state.hosts)
                    gw = state.gateway_ip
                    tgt = state.resolved_target
                ov = state.storage.get_topology_overrides(f"{tgt}@{gw}".strip("@"))
                body = build_topology_vsdx_bytes(hosts, gateway_ip=gw, overrides=ov)
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "application/vnd.ms-visio.drawing")
                self.send_header("Content-Disposition", 'attachment; filename="lanscan-topology.vsdx"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/hosts":
                with state.lock:
                    self._send_json([h.to_dict() for h in state.hosts])
            elif path == "/api/events":
                self._send_json(state.storage.get_timeline_events(limit=200))
            elif path == "/api/health":
                with state.lock:
                    hosts = list(state.hosts)
                grade, _, desc = compute_security_grade(hosts)
                hdata = analyze_network_health(hosts)
                self._send_json({"grade": grade, "summary": desc, **hdata})
            elif path == "/api/passive":
                self._send_json(state.passive_sensor.status_dict() if state.passive_sensor else {"running": False})
            elif path == "/api/span":
                self._send_json(state.span_monitor.status_dict() if state.span_monitor else {"running": False, "interface": "", "hosts": [], "vlans": []})
            elif path == "/api/plugins":
                from .plugin_sdk import get_plugins_dir, load_plugins
                plugs = load_plugins()
                self._send_json({
                    "plugins_dir": get_plugins_dir(),
                    "count": len(plugs),
                    "plugins": [{"id": p.get("id"), "name": p.get("name"), "version": p.get("version", ""), "rules": len(p.get("rules") or [])} for p in plugs],
                })
            elif path == "/api/isp":
                self._send_json(state.isp_monitor.status_dict() if state.isp_monitor else {"running": False})
            elif path == "/metrics":
                with state.lock:
                    hosts = list(state.hosts)
                    tgt = state.resolved_target
                    gw = state.gateway_ip
                prom_text = render_prometheus_metrics(
                    hosts=hosts,
                    target_range=tgt,
                    uptimes=state.storage.get_host_uptime_map(tgt, gateway_ip=gw),
                    passive_status=state.passive_sensor.status_dict() if state.passive_sensor else None,
                    isp_status=state.isp_monitor.status_dict() if state.isp_monitor else None,
                    remote_sites=state.storage.list_remote_sites(),
                    trap_syslog_stats=state.trap_receiver.status_dict() if state.trap_receiver else None,
                    flow_top_talkers=state.flow_collector.get_top_talkers(25) if state.flow_collector else None,
                    watched_services=state.service_monitor.snapshot(),
                    hypervisor_status=state.hypervisor_snapshot or None,
                ).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(prom_text)))
                self.end_headers()
                self.wfile.write(prom_text)
            elif path == "/api/alerts-stream":
                self._send_json(state.trap_receiver.status_dict() if state.trap_receiver else {"running": False, "recent": []})
            elif path == "/api/flows":
                self._send_json(state.flow_collector.status_dict() if state.flow_collector else {"running": False, "top_talkers": []})
            elif path == "/api/reports":
                self._send_json(state.report_scheduler.status_dict() if state.report_scheduler else {"running": False})
            elif path == "/api/services":
                self._send_json(state.service_monitor.snapshot())
            elif path == "/api/nodes":
                self._send_json(state.storage.list_remote_sites())
            elif path == "/api/ip-history":
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                ip_q = (qs.get("ip") or [""])[0].strip()
                with state.lock:
                    tgt = state.resolved_target
                    gw = state.gateway_ip
                    scanned = bool(state.last_scan_at)
                hist = state.storage.get_ip_history(ip_q, target_range=tgt, gateway_ip=gw)
                if not hist and not scanned:
                    hist = state.storage.get_ip_history(ip_q)
                self._send_json({"ip": ip_q or "all", "history": hist})
            elif path == "/api/ip-conflicts":
                with state.lock:
                    tgt = state.resolved_target
                    gw = state.gateway_ip
                    scanned = bool(state.last_scan_at)
                confs = state.storage.detect_ip_conflicts(24, target_range=tgt, gateway_ip=gw)
                if not confs and not scanned:
                    confs = state.storage.detect_ip_conflicts(24)
                self._send_json(confs)
            elif path == "/manifest.json":
                self._send_json({
                    "name": f"{__app_name__} 24/7 Hub",
                    "short_name": "LANsCAN",
                    "start_url": "/",
                    "display": "standalone",
                    "background_color": "#0b1120",
                    "theme_color": "#2563eb",
                    "description": "Self-hosted 24/7 LANsCAN Network Monitor & Security Hub (Zero Cloud)",
                })
            elif path == "/sw.js":
                sw_js = b"self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('fetch',()=>{});"
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(sw_js)))
                self.end_headers()
                self.wfile.write(sw_js)
            elif path == "/api/eol":
                from .eol_engine import evaluate_host_lifecycle
                with state.lock:
                    hosts = list(state.hosts)
                self._send_json([evaluate_host_lifecycle(h) for h in hosts if h.diff_status != "offline"])
            elif path == "/api/audit-log":
                rbac = getattr(state, "rbac", None)
                self._send_json(rbac.get_audit_log(150) if rbac else [])
            elif path == "/api/cve-pack":
                self._send_json(get_cve_pack_status())
            else:
                self._send_json({"error": "Not found"}, 404)

        def do_POST(self) -> None:
            if not self._authorized(required_role="operator"):
                self._send_json({"error": "Unauthorized"}, 401)
                return
            path = urllib.parse.urlparse(self.path).path
            rbac = getattr(state, "rbac", None)
            if path == "/api/scan":
                if rbac:
                    rbac.record_audit("operator", "TRIGGER_SCAN", f"Triggered scan on {state.resolved_target}")
                threading.Thread(target=state.run_scan_once, daemon=True).start()
                self._send_json({"status": "scan_started"}, 202)
            elif path == "/api/cve-pack/update":
                if not self._authorized(required_role="admin"):
                    self._send_json({"error": "Admin role required"}, 403)
                    return
                res = update_offline_cve_pack()
                if rbac:
                    rbac.record_audit("admin", "UPDATE_CVE_PACK", str(res.get("kev_count", 0)) + " CVEs")
                self._send_json(res, 200 if res.get("ok") else 500)
            elif path == "/api/nodes/sync":
                try:
                    clen = max(0, min(int(self.headers.get("Content-Length", "0")), 4_000_000))
                    raw = self.rfile.read(clen) if clen > 0 else b""
                    payload = json.loads(raw.decode("utf-8", errors="ignore"))
                    if not isinstance(payload, dict):
                        self._send_json({"error": "JSON object expected"}, 400)
                        return
                    rec = state.storage.save_remote_site_snapshot(str(payload.get("site_name") or "remote-node"), payload)
                    self._send_json({"status": "synced", "site": rec["site_name"], "host_count": rec["host_count"]}, 200)
                except Exception as e:
                    self._send_json({"error": str(e)}, 400)
            else:
                self._send_json({"error": "Not found"}, 404)

    return ThreadingHTTPServer((host, port), _Handler)
