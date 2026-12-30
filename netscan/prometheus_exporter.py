"""Prometheus / OpenMetrics `/metrics` Exporter for LANsCAN `--web` Agent (Pure Python Stdlib).

Exposes live LAN inventory, security grade, CVE/risk finding counts, per-host status/RTT/uptime,
passive traffic sensor counters, ISP reachability, Syslog/SNMP Trap counts, NetFlow/sFlow
bandwidth totals, and synced remote VLAN/site node counts in standard Prometheus text format.
"""

from __future__ import annotations

from typing import Any

from .exporters import compute_security_grade
from .models import HostRecord
from .security import analyze_network_health


_GRADE_SCORE = {"A+": 100, "A": 95, "B": 82, "C": 68, "D": 50, "F": 25}


def _esc_label(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_prometheus_metrics(
    hosts: list[HostRecord],
    target_range: str = "",
    uptimes: dict[str, float] | None = None,
    passive_status: dict[str, Any] | None = None,
    isp_status: dict[str, Any] | None = None,
    remote_sites: list[dict[str, Any]] | None = None,
    trap_syslog_stats: dict[str, Any] | None = None,
    flow_top_talkers: list[dict[str, Any]] | None = None,
    watched_services: list[dict[str, Any]] | None = None,
    hypervisor_status: dict[str, Any] | None = None,
) -> str:
    """Render Prometheus exposition format (0.0.4) text for scraping by Prometheus / Grafana."""
    online = [h for h in hosts if h.diff_status != "offline"]
    offline = [h for h in hosts if h.diff_status == "offline"]
    grade, _, _ = compute_security_grade(hosts)
    health = analyze_network_health(hosts)
    up_map = uptimes or {}

    lines: list[str] = [
        "# HELP lanscan_hosts_online Number of currently online hosts discovered on the LAN.",
        "# TYPE lanscan_hosts_online gauge",
        f'lanscan_hosts_online{{network="{_esc_label(target_range)}"}} {len(online)}',
        "# HELP lanscan_hosts_offline Number of remembered baseline hosts currently offline.",
        "# TYPE lanscan_hosts_offline gauge",
        f'lanscan_hosts_offline{{network="{_esc_label(target_range)}"}} {len(offline)}',
        "# HELP lanscan_security_grade_score Numeric security posture score (0-100) derived from LANsCAN grade.",
        "# TYPE lanscan_security_grade_score gauge",
        f'lanscan_security_grade_score{{network="{_esc_label(target_range)}",grade="{_esc_label(grade)}"}} {_GRADE_SCORE.get(grade, 75)}',
    ]

    # Category counts
    cat_counts: dict[str, int] = {}
    for h in online:
        cat_counts[h.category] = cat_counts.get(h.category, 0) + 1
    lines.append("# HELP lanscan_hosts_by_category Online hosts grouped by device category.")
    lines.append("# TYPE lanscan_hosts_by_category gauge")
    for cat, cnt in sorted(cat_counts.items()):
        lines.append(f'lanscan_hosts_by_category{{category="{_esc_label(cat)}"}} {cnt}')

    # Security findings by severity
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in (health.get("findings") or []):
        sev = str(f.get("severity") or "low").lower()
        if sev in sev_counts:
            sev_counts[sev] += 1
    lines.append("# HELP lanscan_security_findings_total Active LAN security & CVE findings by severity.")
    lines.append("# TYPE lanscan_security_findings_total gauge")
    for sev, cnt in sev_counts.items():
        lines.append(f'lanscan_security_findings_total{{severity="{sev}"}} {cnt}')

    # Per-host metrics
    lines.append("# HELP lanscan_host_up Whether a discovered host is online (1) or offline baseline (0).")
    lines.append("# TYPE lanscan_host_up gauge")
    lines.append("# HELP lanscan_host_rtt_ms Last measured round-trip latency in milliseconds.")
    lines.append("# TYPE lanscan_host_rtt_ms gauge")
    lines.append("# HELP lanscan_host_open_ports Count of open TCP ports on the host.")
    lines.append("# TYPE lanscan_host_open_ports gauge")
    lines.append("# HELP lanscan_host_uptime_pct Cumulative observed uptime percentage (0-100).")
    lines.append("# TYPE lanscan_host_uptime_pct gauge")
    for h in hosts:
        lbl = (
            f'ip="{_esc_label(h.ip)}",name="{_esc_label(h.display_name()[:40])}",'
            f'mac="{_esc_label(h.mac)}",category="{_esc_label(h.category)}"'
        )
        is_up = 0 if h.diff_status == "offline" else 1
        lines.append(f"lanscan_host_up{{{lbl}}} {is_up}")
        if h.rtt_ms is not None:
            lines.append(f"lanscan_host_rtt_ms{{{lbl}}} {h.rtt_ms:.2f}")
        lines.append(f"lanscan_host_open_ports{{{lbl}}} {len(h.open_ports_list())}")
        hid = (h.mac or h.ip).lower()
        if hid in up_map:
            lines.append(f"lanscan_host_uptime_pct{{{lbl}}} {up_map[hid]:.1f}")

    # Passive sensor metrics
    if passive_status:
        lines.append("# HELP lanscan_passive_packets_total Total passive ARP/mDNS/SSDP observations processed.")
        lines.append("# TYPE lanscan_passive_packets_total counter")
        lines.append(f"lanscan_passive_packets_total {int(passive_status.get('packets_observed', 0))}")

    # ISP monitor metrics
    if isp_status and isp_status.get("running"):
        lines.append("# HELP lanscan_isp_online WAN ISP reachability state (1=online, 0=outage).")
        lines.append("# TYPE lanscan_isp_online gauge")
        lines.append(f"lanscan_isp_online {1 if isp_status.get('online', True) else 0}")
        if isp_status.get("last_rtt_ms") is not None:
            lines.append("# HELP lanscan_isp_rtt_ms Latest WAN TCP/443 round-trip latency in ms.")
            lines.append("# TYPE lanscan_isp_rtt_ms gauge")
            lines.append(f"lanscan_isp_rtt_ms {float(isp_status['last_rtt_ms']):.2f}")

    # Synced multi-site nodes
    if remote_sites is not None:
        lines.append("# HELP lanscan_remote_sites_total Number of synced remote VLAN/branch nodes.")
        lines.append("# TYPE lanscan_remote_sites_total gauge")
        lines.append(f"lanscan_remote_sites_total {len(remote_sites)}")
        for s in remote_sites:
            sn = _esc_label(str(s.get("site_name", "node")))
            lines.append(f'lanscan_remote_site_hosts_online{{site="{sn}"}} {int(s.get("host_count", 0))}')

    # Syslog & SNMP Trap counters
    if trap_syslog_stats:
        lines.append("# HELP lanscan_syslog_messages_total Total Syslog UDP messages received.")
        lines.append("# TYPE lanscan_syslog_messages_total counter")
        lines.append(f"lanscan_syslog_messages_total {int(trap_syslog_stats.get('syslog_count', 0))}")
        lines.append("# HELP lanscan_snmp_traps_total Total SNMP Traps received.")
        lines.append("# TYPE lanscan_snmp_traps_total counter")
        lines.append(f"lanscan_snmp_traps_total {int(trap_syslog_stats.get('trap_count', 0))}")

    # NetFlow / sFlow bandwidth top-talkers
    if flow_top_talkers:
        lines.append("# HELP lanscan_netflow_bytes_total Observed flow bytes per host IP.")
        lines.append("# TYPE lanscan_netflow_bytes_total counter")
        for row in flow_top_talkers[:25]:
            lines.append(f'lanscan_netflow_bytes_total{{ip="{_esc_label(str(row.get("ip", "")))}"}} {int(row.get("total_bytes", 0))}')

    # 30-second Critical Service synthetic checks
    if watched_services:
        lines.append("# HELP lanscan_service_up Synthetic HTTP/TCP/DNS service monitor status (1=up, 0=down).")
        lines.append("# TYPE lanscan_service_up gauge")
        lines.append("# HELP lanscan_service_latency_ms Latest synthetic service probe latency in ms.")
        lines.append("# TYPE lanscan_service_latency_ms gauge")
        for s in watched_services:
            if s.get("up") is None:
                continue
            slbl = f'name="{_esc_label(str(s.get("name", "")))}",target="{_esc_label(str(s.get("target", "")))}"'
            lines.append(f"lanscan_service_up{{{slbl}}} {1 if s.get('up') else 0}")
            if s.get("latency_ms") is not None:
                lines.append(f"lanscan_service_latency_ms{{{slbl}}} {float(s['latency_ms']):.2f}")

    # Hypervisor storage pool & node RAM health telemetry
    if hypervisor_status and not hypervisor_status.get("error"):
        storages = hypervisor_status.get("storages") or []
        if storages:
            lines.append("# HELP lanscan_hypervisor_storage_used_pct Proxmox/Hypervisor storage pool utilization percent (0-100).")
            lines.append("# TYPE lanscan_hypervisor_storage_used_pct gauge")
            for st in storages:
                slbl = f'node="{_esc_label(str(st.get("node", "")))}",storage="{_esc_label(str(st.get("storage", "")))}"'
                lines.append(f"lanscan_hypervisor_storage_used_pct{{{slbl}}} {float(st.get('used_pct', 0.0)):.1f}")
        nodes = hypervisor_status.get("nodes") or []
        if nodes:
            lines.append("# HELP lanscan_hypervisor_ram_used_pct Proxmox/Hypervisor node memory utilization percent (0-100).")
            lines.append("# TYPE lanscan_hypervisor_ram_used_pct gauge")
            for nd in nodes:
                nlbl = f'node="{_esc_label(str(nd.get("node", "")))}"'
                lines.append(f"lanscan_hypervisor_ram_used_pct{{{nlbl}}} {float(nd.get('mem_pct', 0.0)):.1f}")

    return "\n".join(lines) + "\n"
