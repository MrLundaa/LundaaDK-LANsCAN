"""Local Model Context Protocol (MCP) JSON-RPC 2.0 Stdio Server for LANsCAN (Pure Python Stdlib).

Launch with:
    lanscan --mcp

Exposes read-only local LAN visibility & diagnostic tools to any MCP-compatible AI assistant
or CLI automation agent with zero external dependencies and 100% local privacy.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __app_name__, __version__
from .engine import NetworkScanner
from .models import ScanConfig
from .net_tools import calculate_subnet, check_dkim_records, check_smtp_starttls, dns_lookup
from .network_env import detect_interfaces
from .security import analyze_network_health
from .spy_check import analyze_hidden_cameras
from .storage import StorageManager


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_hosts",
        "description": "List all hosts from the latest remembered LANsCAN baseline/snapshot.",
        "inputSchema": {"type": "object", "properties": {"target_range": {"type": "string"}}},
    },
    {
        "name": "get_security_findings",
        "description": "Return all active security findings, offline CVE alerts, and UPnP WAN port forwards.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_event_timeline",
        "description": "Return chronological LAN event timeline (joins, leaves, MAC/port changes, risk escalations).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
    },
    {
        "name": "run_lan_scan",
        "description": "Run a live LAN scan (quick or full) on the specified CIDR/range or 'auto'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "CIDR, IP range, or 'auto'"},
                "mode": {"type": "string", "enum": ["quick", "full"]},
            },
        },
    },
    {
        "name": "check_hidden_cameras",
        "description": "Audit the latest scanned hosts for hidden cameras and covert IoT spy devices.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "calculate_subnet",
        "description": "Calculate IPv4/IPv6 CIDR network, broadcast, usable host range, and VLAN splits.",
        "inputSchema": {"type": "object", "properties": {"cidr": {"type": "string"}}, "required": ["cidr"]},
    },
    {
        "name": "dns_lookup",
        "description": "Run multi-record DNS lookup (A, AAAA, MX, TXT, NS, SOA, PTR) + SPF/DMARC health check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "server": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "list_remote_sites",
        "description": "List all remote VLAN / branch sites synced to this LANsCAN Hub.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "check_mail_security",
        "description": "Run DKIM selector check for a domain and optional SMTP STARTTLS/TLS 1.3 test.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "smtp_host": {"type": "string"},
                "smtp_port": {"type": "integer"},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "get_prometheus_metrics",
        "description": "Export current LANsCAN inventory & security posture in Prometheus / OpenMetrics text format.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "export_topology_mermaid",
        "description": "Export the current LAN topology (including custom switch/Wi-Fi/hypervisor links) as a Mermaid flowchart.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_ip_history",
        "description": "Return per-IP historical MAC/hostname lease holders and any 24h IP-conflict alerts.",
        "inputSchema": {"type": "object", "properties": {"ip": {"type": "string"}}},
    },
    {
        "name": "get_cve_pack_status",
        "description": "Return status and count of the loaded offline CISA KEV & CVE vulnerability pack.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_eol_report",
        "description": "Run offline OS/software End-of-Life (EOL) lifecycle audit across remembered hosts.",
        "inputSchema": {"type": "object", "properties": {"target_range": {"type": "string"}}},
    },
    {
        "name": "list_plugins",
        "description": "List active declarative JSON discovery plugins loaded from the LANsCAN plugins directory.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _load_latest_hosts(storage: StorageManager, target_range: str = "") -> list[Any]:
    nets = storage.list_remembered_networks()
    if target_range:
        rem = storage.get_network_baseline(target_range, "")
        if rem:
            return rem[1]
        for net in nets:
            if str(net.get("target_range", "")).strip() == target_range.strip():
                rem = storage.get_network_baseline(net.get("target_range", ""), net.get("gateway_ip", ""))
                if rem:
                    return rem[1]
    if nets:
        rem = storage.get_network_baseline(nets[0].get("target_range", ""), nets[0].get("gateway_ip", ""))
        if rem:
            return rem[1]
    return []


def handle_mcp_request(req: dict[str, Any], storage: StorageManager | None = None) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request and return the response dict (or None for notifications)."""
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}
    st = storage or StorageManager()

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": f"{__app_name__}-mcp", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if name == "list_hosts":
                hosts = _load_latest_hosts(st, str(args.get("target_range") or ""))
                payload: Any = [
                    {
                        "ip": h.ip,
                        "name": h.display_name(),
                        "category": h.category,
                        "mac": h.mac,
                        "vendor": h.vendor,
                        "switch_port": h.switch_port,
                        "open_ports": h.open_ports_list(),
                        "risk_level": h.risk_level,
                        "summary": h.summary,
                    }
                    for h in hosts
                ]
            elif name == "get_security_findings":
                hosts = _load_latest_hosts(st)
                payload = analyze_network_health(hosts)
            elif name == "get_event_timeline":
                lim = int(args.get("limit") or 50)
                payload = st.get_timeline_events(limit=lim)
            elif name == "run_lan_scan":
                target = str(args.get("target") or "auto")
                mode = str(args.get("mode") or "quick")
                ifaces = detect_interfaces()
                iface = ifaces[0] if ifaces else None
                if target.lower() == "auto" and iface:
                    target = iface.range_str
                cfg = ScanConfig(
                    target_range=target,
                    interface=iface.name if iface else "",
                    local_ip=iface.ip if iface else "",
                    gateway_ip=iface.gateway if iface else "",
                    prefixlen=iface.prefixlen if iface else 24,
                    dns_servers=list(iface.dns_servers) if iface else [],
                    mode=mode,
                )
                hosts = NetworkScanner().run_scan(cfg)
                st.save_network_baseline(target, cfg.gateway_ip, hosts, scan_mode=mode)
                payload = {"target": target, "host_count": len(hosts), "hosts": [h.to_dict() for h in hosts]}
            elif name == "check_hidden_cameras":
                hosts = _load_latest_hosts(st)
                payload = analyze_hidden_cameras(hosts)
            elif name == "calculate_subnet":
                payload = calculate_subnet(str(args.get("cidr") or ""))
            elif name == "dns_lookup":
                payload = dns_lookup(str(args.get("target") or ""), server=str(args.get("server") or "1.1.1.1"))
            elif name == "list_remote_sites":
                payload = st.list_remote_sites()
            elif name == "check_mail_security":
                dom = str(args.get("domain") or "")
                dkim = check_dkim_records(dom)
                smtp_h = str(args.get("smtp_host") or "")
                smtp_res = check_smtp_starttls(smtp_h, int(args.get("smtp_port") or 587)) if smtp_h else None
                payload = {"dkim": dkim, "smtp": smtp_res}
            elif name == "get_prometheus_metrics":
                from .prometheus_exporter import render_prometheus_metrics
                hosts = _load_latest_hosts(st)
                payload = render_prometheus_metrics(hosts, remote_sites=st.list_remote_sites())
            elif name == "export_topology_mermaid":
                from .diagram_export import export_topology_mermaid
                hosts = _load_latest_hosts(st)
                nets = st.list_remembered_networks()
                gw = nets[0].get("gateway_ip", "") if nets else ""
                tr = nets[0].get("target_range", "") if nets else ""
                ov = st.get_topology_overrides(f"{tr}@{gw}".strip("@"))
                payload = export_topology_mermaid(hosts, gateway_ip=gw, overrides=ov)
            elif name == "get_ip_history":
                ip_q = str(args.get("ip") or "").strip()
                payload = {
                    "ip": ip_q or "all",
                    "history": st.get_ip_history(ip_q),
                    "conflicts_24h": st.detect_ip_conflicts(24),
                }
            elif name == "get_cve_pack_status":
                from .cve_engine import get_cve_pack_status
                payload = get_cve_pack_status()
            elif name == "get_eol_report":
                from .eol_engine import evaluate_host_lifecycle
                hosts = _load_latest_hosts(st, str(args.get("target_range") or ""))
                payload = [evaluate_host_lifecycle(h) for h in hosts if h.diff_status != "offline"]
            elif name == "list_plugins":
                from .plugin_sdk import get_plugins_dir, load_plugins
                plugs = load_plugins()
                payload = {
                    "plugins_dir": get_plugins_dir(),
                    "count": len(plugs),
                    "plugins": [{"id": p.get("id"), "name": p.get("name"), "version": p.get("version", ""), "rules": len(p.get("rules") or [])} for p in plugs],
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Unsupported method: {method}"},
    }


def serve_mcp_stdio() -> int:
    """Run the MCP JSON-RPC 2.0 server over stdin/stdout until EOF."""
    storage = StorageManager()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_request(req, storage=storage)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
