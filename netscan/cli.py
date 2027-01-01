"""Headless CLI & automation runner for LANsCAN (zero GUI / Qt imports required)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from typing import Any

from . import __app_name__, __author__, __license__, __version__
from .engine import NetworkScanner
from .exporters import export_csv, export_json, export_markdown
from .models import RISK_ORDER, HostRecord, ScanConfig
from .network_env import detect_interfaces
from .storage import StorageManager
from .tools import send_wake_on_lan


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lanscan",
        description=f"{__app_name__} v{__version__} — Multi-layer local network scanner & security auditor",
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"{__app_name__} {__version__} by {__author__} ({__license__})",
    )

    cli = parser.add_argument_group("Headless CLI & Automation Mode (no GUI required)")
    cli.add_argument(
        "--scan",
        metavar="TARGET",
        help="Run headless scan on CIDR/range (e.g. 10.10.0.0/24, 10.10.0.1-254, or 'auto' to auto-detect subnet).",
    )
    cli.add_argument(
        "--mode",
        choices=("quick", "full", "ot_safe", "aggressive", "audit", "deep"),
        default="full",
        help="Scan mode for --scan (default: full; use ot_safe for fragile PLCs/IoT).",
    )
    cli.add_argument(
        "--privileged",
        action="store_true",
        help="Enable privileged ARP/SYN/OS/UDP/DHCP/LLDP discovery (Linux root/pkexec).",
    )
    cli.add_argument(
        "--format",
        choices=("table", "json", "csv", "md"),
        default="table",
        help="Output format for --scan (default: table).",
    )
    cli.add_argument(
        "--out",
        metavar="PATH",
        help="Write scan output to file path instead of stdout.",
    )
    cli.add_argument(
        "--diff",
        action="store_true",
        help="Compare scan results against the remembered baseline for this network.",
    )
    cli.add_argument(
        "--accept-baseline",
        action="store_true",
        help="Save scan results as the new trusted per-network baseline.",
    )
    cli.add_argument(
        "--fail-on-changes",
        action="store_true",
        help="Exit with code 2 if NEW, CHANGED, or OFFLINE hosts are detected (implies --diff).",
    )
    cli.add_argument(
        "--fail-on-risk",
        choices=("low", "medium", "high", "critical"),
        help="Exit with code 3 if any online host meets or exceeds this risk level.",
    )
    cli.add_argument(
        "--wol",
        metavar="MAC",
        help="Send a Wake-on-LAN magic packet to the given MAC address and exit.",
    )
    cli.add_argument(
        "--broadcast",
        default="255.255.255.255",
        help="Broadcast IP for --wol (default: 255.255.255.255).",
    )
    cli.add_argument(
        "--list-profiles",
        action="store_true",
        help="List saved Subnet / VLAN profiles and exit.",
    )
    cli.add_argument(
        "--list-networks",
        action="store_true",
        help="List remembered networks with baselines and exit.",
    )
    cli.add_argument(
        "--web",
        action="store_true",
        help="Launch the 24/7 self-hosted LANsCAN Web Dashboard & Watchdog Agent.",
    )
    cli.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for --web (default: 127.0.0.1; use 0.0.0.0 for LAN/Docker).",
    )
    cli.add_argument(
        "--port",
        type=int,
        default=8765,
        help="HTTP port for --web (default: 8765).",
    )
    cli.add_argument(
        "--target",
        default="auto",
        help="Target CIDR/range for --web agent (default: auto).",
    )
    cli.add_argument(
        "--interval",
        type=int,
        default=300,
        help="Auto-rescan interval in seconds for --web agent (default: 300).",
    )
    cli.add_argument(
        "--token",
        default="",
        help="Optional Bearer / ?token= auth secret for --web dashboard & API.",
    )
    cli.add_argument(
        "--passive-sniffer",
        action="store_true",
        help="Enable real-time zero-packet Passive Traffic Sensor (ARP/mDNS/SSDP) standalone or inside --web.",
    )
    cli.add_argument(
        "--isp-monitor",
        action="store_true",
        help="Enable opt-in WAN ISP outage monitor inside --web (logs ISP_OUTAGE/ISP_RESTORED to Timeline).",
    )
    cli.add_argument(
        "--sync-to",
        metavar="HUB_URL",
        default="",
        help="Push scan results to a central LANsCAN --web Hub (e.g. http://10.10.0.5:8765) for Multi-Site/VLAN visibility.",
    )
    cli.add_argument(
        "--site-name",
        default="",
        help="Site or VLAN label used with --sync-to (e.g. 'Office-VLAN20').",
    )
    cli.add_argument(
        "--sync-token",
        default="",
        help="Optional Bearer token for authenticating to --sync-to Hub.",
    )
    cli.add_argument(
        "--syslog-port",
        type=int,
        default=0,
        help="Enable built-in Syslog UDP receiver inside --web (e.g. 5514 or 514).",
    )
    cli.add_argument(
        "--trap-port",
        type=int,
        default=0,
        help="Enable built-in SNMP Trap UDP receiver inside --web (e.g. 1162 or 162).",
    )
    cli.add_argument(
        "--netflow-port",
        type=int,
        default=0,
        help="Enable NetFlow v5 UDP bandwidth collector inside --web (e.g. 2055).",
    )
    cli.add_argument(
        "--sflow-port",
        type=int,
        default=0,
        help="Enable sFlow v5 UDP bandwidth collector inside --web (e.g. 6343).",
    )
    cli.add_argument(
        "--report-schedule",
        choices=("", "hourly", "daily", "weekly"),
        default="",
        help="Auto-generate scheduled Executive HTML/JSON audit reports inside --web.",
    )
    cli.add_argument(
        "--report-dir",
        default="",
        help="Directory for scheduled reports (default: ~/.config/netscan/scheduled_reports).",
    )
    cli.add_argument("--smtp-host", default="", help="Optional SMTP host for emailing scheduled reports.")
    cli.add_argument("--smtp-port", type=int, default=587, help="SMTP port (default: 587).")
    cli.add_argument("--smtp-user", default="", help="Optional SMTP username.")
    cli.add_argument("--smtp-pass", default="", help="Optional SMTP password.")
    cli.add_argument("--smtp-to", default="", help="Optional recipient email for scheduled reports.")
    cli.add_argument("--proxmox-url", default="", help="Optional read-only Proxmox VE URL (e.g. https://10.10.0.200:8006) for VM nesting & storage alerts.")
    cli.add_argument("--proxmox-token", default="", help="Optional Proxmox read-only PVEAPIToken (user@pam!id=uuid).")
    cli.add_argument("--mqtt-host", default="", help="Optional MQTT broker host for Home Assistant MQTT Auto-Discovery.")
    cli.add_argument("--mqtt-port", type=int, default=1883, help="MQTT broker port (default: 1883).")
    cli.add_argument("--mqtt-user", default="", help="Optional MQTT broker username.")
    cli.add_argument("--mqtt-pass", default="", help="Optional MQTT broker password.")
    cli.add_argument("--mqtt-prefix", default="homeassistant", help="Home Assistant MQTT discovery prefix (default: homeassistant).")
    cli.add_argument("--export-diagram", metavar="PATH", default="", help="Export editable topology diagram (.drawio, .mmd, or .vsdx) after --scan.")
    cli.add_argument("--update-cve-db", action="store_true", help="Opt-in download of the latest public CISA KEV offline vulnerability pack and exit.")
    cli.add_argument("--ip-history", metavar="IP", nargs="?", const="ALL", default="", help="Show historical MAC/hostname lease holders for an IP (or all IPs) and exit.")
    cli.add_argument("--ip-conflicts", action="store_true", help="List any IPs with multiple MACs observed within the last 24h and exit.")
    cli.add_argument("--analyze-pcap", metavar="PCAP_PATH", default="", help="Passively analyze a .pcap SPAN/TAP capture (802.1Q VLANs, p0f OS FP, JA4 TLS) and exit.")
    cli.add_argument("--portable", action="store_true", help="Zero-install Portable USB Mode: store all configs, baselines & reports in ./lanscan_data/.")
    cli.add_argument("--span-iface", metavar="IFACE", default="", help="Enable live continuous SPAN/TAP mirror interface streaming (802.1Q VLAN, p0f, JA4) inside --web.")
    cli.add_argument("--router-arp-snmp", metavar="ROUTER_IP", default="", help="Query a router/L3 switch SNMP ARP table (ipNetToMediaPhysAddress) for cross-VLAN MACs and exit.")
    cli.add_argument("--printer-supplies", metavar="PRINTER_IP", default="", help="Safely query SNMP Printer-MIB (UDP 161 only) for toner/ink levels & page counts and exit.")
    cli.add_argument("--snmp-community", default="public", help="Read-only SNMPv2c community for --router-arp-snmp / --printer-supplies (default: public).")
    cli.add_argument("--list-plugins", action="store_true", help="List loaded declarative JSON discovery plugins and exit.")
    cli.add_argument("--create-sample-plugin", action="store_true", help="Create a starter declarative JSON discovery plugin template and exit.")
    cli.add_argument("--eol-report", action="store_true", help="Run offline OS/software End-of-Life (EOL) audit on remembered baseline hosts and exit.")
    cli.add_argument("--web-add-user", metavar="USER:ROLE:PASS", default="", help="Create/update a Web Hub 2.0 RBAC user (roles: viewer, operator, admin) and exit.")
    cli.add_argument(
        "--mcp",
        action="store_true",
        help="Run the local Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.",
    )
    cli.add_argument(
        "--speedtest-server",
        action="store_true",
        help="Run a local LANsCAN TCP throughput benchmark server (default port 5209).",
    )
    cli.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress progress messages on stderr.",
    )
    return parser


def has_cli_action(args: argparse.Namespace) -> bool:
    return bool(
        args.scan
        or args.wol
        or args.list_profiles
        or args.list_networks
        or args.web
        or args.mcp
        or args.speedtest_server
        or args.passive_sniffer
        or args.update_cve_db
        or bool(args.ip_history)
        or args.ip_conflicts
        or bool(args.analyze_pcap)
        or bool(args.router_arp_snmp)
        or bool(args.printer_supplies)
        or args.list_plugins
        or args.create_sample_plugin
        or args.eol_report
        or bool(args.web_add_user)
    )


def _format_table(hosts: list[HostRecord], storage: StorageManager) -> str:
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for h in hosts:
        ports = ",".join(str(p) for p in h.open_ports_list()[:6])
        if len(h.open_ports_list()) > 6:
            ports += f"+{len(h.open_ports_list()) - 6}"
        rows.append((
            h.ip,
            h.display_name()[:28],
            storage.get_category_short_label(h.category)[:14],
            (h.mac or "—")[:17],
            (ports or "—")[:24],
            h.risk_level.upper(),
            h.diff_status.upper(),
        ))

    headers = ("IP", "NAME", "CATEGORY", "MAC", "PORTS", "RISK", "STATUS")
    widths = [len(col) for col in headers]
    for r in rows:
        for i, val in enumerate(r):
            widths[i] = max(widths[i], len(val))

    def fmt_row(vals: tuple[str, ...]) -> str:
        return "  ".join(v.ljust(widths[i]) for i, v in enumerate(vals))

    lines = [fmt_row(headers), "  ".join("-" * w for w in widths)]
    for r in rows:
        lines.append(fmt_row(r))
    return "\n".join(lines) + "\n"


def _render_output(
    hosts: list[HostRecord],
    fmt: str,
    storage: StorageManager,
    target_range: str,
    dns_servers: list[str],
    out_path: str | None = None,
) -> str:
    all_cats = storage.get_all_categories()
    if fmt == "table":
        text = _format_table(hosts, storage)
        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(text)
        return text

    if out_path:
        dest = out_path
        tmp_path = None
    else:
        fd, tmp_path = tempfile.mkstemp(prefix="lanscan_cli_", suffix=f".{fmt}")
        os.close(fd)
        dest = tmp_path

    try:
        if fmt == "json":
            export_json(hosts, dest, meta={"target_range": target_range, "dns_servers": dns_servers})
        elif fmt == "csv":
            export_csv(hosts, dest, category_labels=dict(all_cats))
        elif fmt == "md":
            export_markdown(hosts, dest, target_range=target_range, dns_servers=dns_servers, categories=all_cats)
        with open(dest, "r", encoding="utf-8") as f:
            return f.read()
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def run_cli(args: argparse.Namespace) -> int:
    storage = StorageManager()

    if args.mcp:
        from .mcp_server import serve_mcp_stdio
        return serve_mcp_stdio()

    if args.update_cve_db:
        from .cve_engine import update_offline_cve_pack
        res = update_offline_cve_pack()
        if res.get("ok"):
            print(f"Updated offline CISA KEV pack: {res['kev_count']} CVEs (v{res.get('catalog_version', '')}) -> {res['path']}")
            return 0
        print(f"Failed to update CISA KEV pack: {res.get('error')}", file=sys.stderr)
        return 1

    if args.ip_conflicts:
        confs = storage.detect_ip_conflicts(24)
        if not confs:
            print("No IP conflicts detected in the last 24 hours.")
            return 0
        for c in confs:
            print(f"CONFLICT: {c['detail']}")
        return 2

    if args.ip_history:
        ip_q = "" if args.ip_history == "ALL" else args.ip_history
        print(json.dumps(storage.get_ip_history(ip_q), indent=2, ensure_ascii=False))
        return 0

    if args.analyze_pcap:
        from .passive_ot import analyze_pcap_bytes
        try:
            with open(args.analyze_pcap, "rb") as pf:
                raw_pcap = pf.read()
            res = analyze_pcap_bytes(raw_pcap)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if not res.get("error") else 1
        except Exception as e:
            print(f"PCAP analysis failed: {e}", file=sys.stderr)
            return 1

    if args.list_plugins:
        from .plugin_sdk import get_plugins_dir, load_plugins
        plugs = load_plugins()
        print(json.dumps({"plugins_dir": get_plugins_dir(), "count": len(plugs), "plugins": [
            {"id": p.get("id"), "name": p.get("name"), "version": p.get("version", ""), "rules": len(p.get("rules") or [])}
            for p in plugs
        ]}, indent=2, ensure_ascii=False))
        return 0

    if args.create_sample_plugin:
        from .plugin_sdk import save_sample_plugin
        path = save_sample_plugin()
        print(f"Created sample declarative JSON plugin (edit and set enabled=true): {path}")
        return 0

    if args.router_arp_snmp:
        from .sysadmin_pro import query_router_snmp_arp_table
        res = query_router_snmp_arp_table(args.router_arp_snmp, community=args.snmp_community)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.printer_supplies:
        from .sysadmin_pro import query_printer_snmp_supplies
        res = query_printer_snmp_supplies(args.printer_supplies, community=args.snmp_community)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.web_add_user:
        from .web_rbac import RbacManager
        parts = args.web_add_user.split(":", 2)
        if len(parts) != 3:
            print("Expected format USER:ROLE:PASS (roles: viewer, operator, admin)", file=sys.stderr)
            return 1
        rbac = RbacManager()
        if rbac.add_user(parts[0], parts[2], parts[1]):
            print(f"Added Web Hub RBAC user '{parts[0].lower()}' with role '{parts[1].lower()}'.")
            return 0
        print("Invalid username, password, or role (allowed: viewer, operator, admin).", file=sys.stderr)
        return 1

    if args.eol_report:
        from .eol_engine import evaluate_host_lifecycle
        ifaces = detect_interfaces()
        net_lbl = ifaces[0].range_str if ifaces else ""
        gw = ifaces[0].gateway if ifaces else ""
        rem = storage.get_network_baseline(net_lbl, gw) if net_lbl else None
        hosts = rem[1] if rem else []
        rep = [evaluate_host_lifecycle(h) for h in hosts]
        print(json.dumps({"host_count": len(rep), "hosts": rep}, indent=2, ensure_ascii=False))
        return 0

    if args.speedtest_server:
        from .speedtest import DEFAULT_SPEEDTEST_PORT, LanSpeedTestServer
        st_port = args.port if args.port != 8765 else DEFAULT_SPEEDTEST_PORT
        srv = LanSpeedTestServer(bind_host=args.host, port=st_port)
        actual = srv.start()
        print(f"LANsCAN Local SpeedTest Server listening on {args.host}:{actual} (Ctrl+C to stop)...")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            srv.stop()
        return 0

    if args.web:
        from .web_server import WebAgentState, create_web_server
        smtp_cfg = {
            "host": args.smtp_host,
            "port": args.smtp_port,
            "user": args.smtp_user,
            "password": args.smtp_pass,
            "to": args.smtp_to,
        } if args.smtp_host and args.smtp_to else None
        agent = WebAgentState(
            storage=storage,
            target_range=args.target,
            mode=args.mode,
            interval_sec=args.interval,
            auth_token=args.token,
            enable_passive=bool(args.passive_sniffer),
            enable_isp_monitor=bool(args.isp_monitor),
            sync_to=args.sync_to,
            site_name=args.site_name,
            sync_token=args.sync_token,
            syslog_port=args.syslog_port,
            trap_port=args.trap_port,
            netflow_port=args.netflow_port,
            sflow_port=args.sflow_port,
            report_schedule=args.report_schedule,
            report_dir=args.report_dir,
            smtp_config=smtp_cfg,
            proxmox_url=args.proxmox_url,
            proxmox_token=args.proxmox_token,
            span_iface=args.span_iface,
            mqtt_config={
                "host": args.mqtt_host,
                "port": args.mqtt_port,
                "username": args.mqtt_user,
                "password": args.mqtt_pass,
                "discovery_prefix": args.mqtt_prefix,
            } if args.mqtt_host else None,
        )
        httpd = create_web_server(agent, host=args.host, port=args.port)
        agent.start_background_loop()
        extras = []
        if args.passive_sniffer:
            extras.append("passive-sensor=ON")
        if args.isp_monitor:
            extras.append("isp-monitor=ON")
        if args.sync_to:
            extras.append(f"sync-to={args.sync_to}")
        extra_s = (", " + ", ".join(extras)) if extras else ""
        print(
            f"{__app_name__} v{__version__} 24/7 Web Dashboard running at http://{args.host}:{args.port}/ "
            f"(target={args.target}, interval={args.interval}s{extra_s}; Ctrl+C to stop)"
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            agent.stop()
            httpd.shutdown()
        return 0

    if args.passive_sniffer and not args.scan:
        from .passive_sensor import PassiveTrafficSensor
        ifaces = detect_interfaces()
        net_lbl = ifaces[0].range_str if ifaces else "LAN"
        rem = storage.get_network_baseline(net_lbl, ifaces[0].gateway if ifaces else "")
        known = rem[1] if rem else []

        def _on_ev(ev: dict[str, Any]) -> None:
            storage.append_custom_timeline_event(
                event_type=str(ev.get("event_type", "HOST_JOINED")),
                severity=str(ev.get("severity", "medium")),
                ip=str(ev.get("ip", "")),
                name=str(ev.get("name", "")),
                detail=str(ev.get("detail", "")),
                mac=str(ev.get("mac", "")),
                network=net_lbl,
            )
            print(f"[{ev['timestamp']}] {ev['event_type']} {ev['ip']} ({ev.get('mac') or '—'}) — {ev['detail']}", flush=True)

        sensor = PassiveTrafficSensor(network_label=net_lbl, known_hosts=known, on_event=_on_ev)
        sensor.start()
        print(f"{__app_name__} v{__version__} Passive Traffic Sensor watching {net_lbl} (ARP/mDNS/SSDP; Ctrl+C to stop)")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            sensor.stop()
        return 0

    if args.wol:
        try:
            norm = send_wake_on_lan(args.wol, broadcast_ip=args.broadcast)
            print(f"Sent Wake-on-LAN magic packet to {norm} via {args.broadcast}:9")
            return 0
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

    if args.list_profiles:
        profs = storage.get_subnet_profiles()
        if not profs:
            print("No saved subnet/VLAN profiles.")
            return 0
        for p in profs:
            gw = f" (GW {p['gateway_ip']})" if p.get("gateway_ip") else ""
            print(f"- {p['name']}: {p['target_range']}{gw} [mode={p.get('mode', 'full')}]")
        return 0

    if args.list_networks:
        nets = storage.list_remembered_networks()
        if not nets:
            print("No remembered network baselines yet.")
            return 0
        for n in nets:
            print(
                f"- {n.get('name') or n.get('target_range')}: {n.get('target_range')} "
                f"({n.get('host_count', 0)} hosts, updated {n.get('last_updated', '')})"
            )
        return 0

    # Resolve target & active interface metadata
    ifaces = detect_interfaces()
    active_iface = ifaces[0] if ifaces else None
    target = (args.scan or "").strip()
    if target.lower() == "auto":
        if not active_iface:
            print("Error: Could not auto-detect an active LAN interface.", file=sys.stderr)
            return 1
        target = active_iface.range_str

    gw = active_iface.gateway if active_iface else ""
    dns_servers = list(active_iface.dns_servers) if active_iface else []
    cfg = ScanConfig(
        target_range=target,
        interface=active_iface.name if active_iface else "",
        local_ip=active_iface.ip if active_iface else "",
        local_mac=active_iface.mac if active_iface else "",
        local_hostname=active_iface.local_hostname if active_iface else "",
        gateway_ip=gw,
        prefixlen=active_iface.prefixlen if active_iface else 24,
        dns_servers=dns_servers,
        dns_domain=active_iface.dns_domain if active_iface else "",
        mode=args.mode,
        privileged=bool(args.privileged or args.mode == "aggressive"),
    )

    def on_progress(pct: int, msg: str) -> None:
        if not args.quiet:
            print(f"[{pct:3d}%] {msg}", file=sys.stderr)

    start = time.monotonic()
    scanner = NetworkScanner()
    try:
        hosts = scanner.run_scan(cfg, on_progress=on_progress)
    except Exception as e:
        print(f"Scan failed: {e}", file=sys.stderr)
        return 1
    duration = time.monotonic() - start

    storage.apply_annotations(hosts)
    use_diff = bool(args.diff or args.fail_on_changes)
    changes_found = False

    if use_diff:
        baseline = storage.get_network_baseline(target, gw)
        if baseline:
            base_meta, base_hosts = baseline
            hosts = storage.compute_diff(
                hosts,
                base_hosts,
                current_mode=args.mode,
                baseline_mode=str(base_meta.get("scan_mode") or ""),
            )
            changes_found = any(h.diff_status in ("new", "changed", "offline") for h in hosts)
            if not changes_found:
                storage.touch_network_scan_time(target, gw)
        else:
            if not args.quiet:
                print(f"Note: No existing baseline found for {target}; saving initial baseline.", file=sys.stderr)
            if hosts:
                storage.save_network_baseline(target, gw, hosts, scan_mode=args.mode)

    if args.accept_baseline:
        active_hosts = [h for h in hosts if h.diff_status != "offline"]
        storage.save_network_baseline(target, gw, active_hosts, scan_mode=args.mode)
        if not args.quiet:
            print(f"Saved trusted baseline for {target} ({len(active_hosts)} hosts).", file=sys.stderr)

    storage.record_ip_history(hosts, target_range=target, gateway_ip=gw)
    storage.save_scan_snapshot(
        target_range=target,
        mode=args.mode,
        duration_sec=duration,
        hosts=hosts,
        dns_servers=dns_servers,
    )

    if args.sync_to:
        from .web_server import push_sync_snapshot
        ok, msg = push_sync_snapshot(
            args.sync_to,
            site_name=args.site_name or target,
            target=target,
            gateway=gw,
            hosts=hosts,
            auth_token=args.sync_token or args.token,
        )
        if not args.quiet:
            print(f"Sync to {args.sync_to}: {'OK' if ok else 'FAILED'} ({msg})", file=sys.stderr)

    if args.proxmox_url and args.proxmox_token:
        from .hypervisor_sync import apply_hypervisor_to_hosts, query_proxmox_cluster
        hv = query_proxmox_cluster(args.proxmox_url, args.proxmox_token)
        if not hv.get("error"):
            res_hv = apply_hypervisor_to_hosts(hosts, hv)
            if not args.quiet:
                print(
                    f"Proxmox sync: matched {res_hv['matched']} guest(s), {res_hv['storages']} pool(s), {res_hv['alerts']} alert(s).",
                    file=sys.stderr,
                )

    if args.mqtt_host:
        from .ha_mqtt import publish_home_assistant_discovery
        mres = publish_home_assistant_discovery(
            hosts=hosts,
            broker_host=args.mqtt_host,
            broker_port=args.mqtt_port,
            username=args.mqtt_user,
            password=args.mqtt_pass,
            discovery_prefix=args.mqtt_prefix,
        )
        if not args.quiet:
            print(
                f"Home Assistant MQTT ({args.mqtt_host}:{args.mqtt_port}): "
                f"{'OK (' + str(mres['published_messages']) + ' msgs)' if mres['ok'] else 'FAILED: ' + mres['error']}",
                file=sys.stderr,
            )

    if args.export_diagram:
        from .diagram_export import export_topology_drawio, export_topology_mermaid, export_topology_vsdx
        dpath = args.export_diagram
        ov = storage.get_topology_overrides(f"{target}@{gw}".strip("@"))
        low = dpath.lower()
        if low.endswith(".vsdx"):
            export_topology_vsdx(hosts, dpath, gateway_ip=gw, overrides=ov)
        elif low.endswith(".mmd") or low.endswith(".mermaid"):
            with open(dpath, "w", encoding="utf-8") as df:
                df.write(export_topology_mermaid(hosts, gateway_ip=gw, overrides=ov))
        else:
            with open(dpath, "w", encoding="utf-8") as df:
                df.write(export_topology_drawio(hosts, gateway_ip=gw, overrides=ov))
        if not args.quiet:
            print(f"Exported editable topology diagram to {dpath}", file=sys.stderr)

    rendered = _render_output(
        hosts=hosts,
        fmt=args.format,
        storage=storage,
        target_range=target,
        dns_servers=dns_servers,
        out_path=args.out,
    )
    if args.out:
        if not args.quiet:
            print(f"Wrote {len(hosts)} host(s) to {args.out} ({duration:.1f}s).", file=sys.stderr)
    else:
        sys.stdout.write(rendered)

    if args.fail_on_changes and changes_found:
        if not args.quiet:
            new_c = sum(1 for h in hosts if h.diff_status == "new")
            chg_c = sum(1 for h in hosts if h.diff_status == "changed")
            off_c = sum(1 for h in hosts if h.diff_status == "offline")
            print(f"ALERT: Network changes detected (new={new_c}, changed={chg_c}, offline={off_c}).", file=sys.stderr)
        return 2

    if args.fail_on_risk:
        thresh = RISK_ORDER.get(args.fail_on_risk, 3)
        violators = [
            h for h in hosts
            if h.diff_status != "offline" and RISK_ORDER.get(h.risk_level, 0) >= thresh
        ]
        if violators:
            if not args.quiet:
                print(
                    f"ALERT: {len(violators)} host(s) met or exceeded risk threshold '{args.fail_on_risk}'.",
                    file=sys.stderr,
                )
            return 3

    return 0
