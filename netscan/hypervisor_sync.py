"""Opt-In Read-Only Hypervisor & Container Auto-Topology Connector (Pure Python Stdlib).

Supports:
- Proxmox VE REST API (`https://<host>:8006/api2/json/...`) via read-only `PVEAPIToken`
  (extracts nodes, RAM/CPU utilization, storage pools with 85%/95% full alerts, and
   QEMU VMs + LXC containers with MAC/IP extraction for automatic Topology nesting).
- Read-only SSH Docker / Podman container inventory using existing SSH keys (`BatchMode=yes`).
- Zero stored passwords, zero third-party dependencies, 100% local & opt-in.
"""

from __future__ import annotations

import datetime
import json
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .models import HostRecord

_MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
_IP_CIDR_RE = re.compile(r"\bip=(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?")


def normalize_pve_token(token: str) -> str:
    """Normalize a Proxmox API token string into the exact `PVEAPIToken=...` Authorization header value."""
    tok = (token or "").strip()
    if not tok:
        return ""
    if tok.lower().startswith("pveapitoken="):
        return "PVEAPIToken=" + tok.split("=", 1)[1].strip()
    return f"PVEAPIToken={tok}"


def parse_pve_net_config(config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Extract lowercase MAC addresses and IPv4 addresses from Proxmox VM/LXC `net0..net9` config fields."""
    macs: list[str] = []
    ips: list[str] = []
    if not isinstance(config, dict):
        return macs, ips
    for k, v in config.items():
        if not str(k).startswith("net") or not isinstance(v, str):
            continue
        for m in _MAC_RE.findall(v):
            ml = m.lower()
            if ml not in macs:
                macs.append(ml)
        for ip in _IP_CIDR_RE.findall(v):
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    return macs, ips


def _pve_get_json(base_url: str, path: str, auth_header: str, timeout: float = 6.0, verify_tls: bool = False) -> Any:
    url = base_url.rstrip("/") + path
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": auth_header,
            "Accept": "application/json",
            "User-Agent": "LANsCAN-Hypervisor/1.6",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(2_000_000).decode("utf-8", errors="ignore")
        parsed = json.loads(raw)
        return parsed.get("data")


def parse_proxmox_resources(
    resources: list[dict[str, Any]],
    guest_configs: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    host_ip: str = "",
) -> dict[str, Any]:
    """Parse raw Proxmox `/api2/json/cluster/resources` payload + optional per-guest configs into structured telemetry."""
    nodes: list[dict[str, Any]] = []
    storages: list[dict[str, Any]] = []
    guests: list[dict[str, Any]] = []
    cfgs = guest_configs or {}

    for item in resources or []:
        if not isinstance(item, dict):
            continue
        rtype = str(item.get("type") or "").lower()
        if rtype == "node":
            mem = float(item.get("mem") or 0)
            maxmem = float(item.get("maxmem") or 0)
            disk = float(item.get("disk") or 0)
            maxdisk = float(item.get("maxdisk") or 0)
            nodes.append({
                "node": str(item.get("node") or ""),
                "status": str(item.get("status") or "unknown"),
                "cpu_pct": round(float(item.get("cpu") or 0) * 100.0, 1),
                "maxcpu": int(item.get("maxcpu") or 0),
                "mem_used_gb": round(mem / (1024 ** 3), 2),
                "mem_total_gb": round(maxmem / (1024 ** 3), 2),
                "mem_pct": round((mem / maxmem) * 100.0, 1) if maxmem > 0 else 0.0,
                "root_disk_pct": round((disk / maxdisk) * 100.0, 1) if maxdisk > 0 else 0.0,
                "uptime_sec": int(item.get("uptime") or 0),
            })
        elif rtype == "storage":
            used = float(item.get("disk") or 0)
            total = float(item.get("maxdisk") or 0)
            used_pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
            storages.append({
                "node": str(item.get("node") or ""),
                "storage": str(item.get("storage") or ""),
                "plugintype": str(item.get("plugintype") or ""),
                "status": str(item.get("status") or "unknown"),
                "used_gb": round(used / (1024 ** 3), 2),
                "total_gb": round(total / (1024 ** 3), 2),
                "free_gb": round(max(0.0, total - used) / (1024 ** 3), 2),
                "used_pct": used_pct,
                "content": str(item.get("content") or ""),
            })
        elif rtype in ("qemu", "lxc"):
            node = str(item.get("node") or "")
            vmid = int(item.get("vmid") or 0)
            cfg = cfgs.get((node, rtype, vmid)) or {}
            macs, ips = parse_pve_net_config(cfg)
            mem = float(item.get("mem") or 0)
            maxmem = float(item.get("maxmem") or 0)
            guests.append({
                "vmid": vmid,
                "name": str(item.get("name") or f"{rtype}-{vmid}"),
                "type": rtype,
                "node": node,
                "status": str(item.get("status") or "unknown"),
                "cpu_pct": round(float(item.get("cpu") or 0) * 100.0, 1),
                "mem_used_mb": round(mem / (1024 ** 2), 1),
                "mem_max_mb": round(maxmem / (1024 ** 2), 1),
                "macs": macs,
                "ips": ips,
                "template": bool(item.get("template", 0)),
            })

    nodes.sort(key=lambda x: x["node"])
    storages.sort(key=lambda x: (-x["used_pct"], x["node"], x["storage"]))
    guests.sort(key=lambda x: x["vmid"])

    parsed_out = {
        "hypervisor_type": "proxmox",
        "host_ip": host_ip,
        "synced_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "nodes": nodes,
        "storages": storages,
        "guests": [g for g in guests if not g.get("template")],
        "error": "",
    }
    parsed_out["alerts"] = evaluate_hypervisor_health(parsed_out)
    return parsed_out


def evaluate_hypervisor_health(
    snapshot: dict[str, Any],
    storage_warn_pct: float = 85.0,
    storage_crit_pct: float = 95.0,
    ram_warn_pct: float = 90.0,
) -> list[dict[str, Any]]:
    """Evaluate Proxmox / hypervisor nodes and storage pools for imminent disk-full or OOM risk."""
    alerts: list[dict[str, Any]] = []
    if not isinstance(snapshot, dict):
        return alerts

    for st in snapshot.get("storages") or []:
        pct = float(st.get("used_pct") or 0.0)
        name = f"{st.get('node', '')}:{st.get('storage', '')}".strip(":")
        status = str(st.get("status") or "").lower()
        if status and status not in ("available", "active", "online"):
            alerts.append({
                "severity": "high",
                "event_type": "HYPERVISOR_STORAGE_DOWN",
                "target": name,
                "detail": f"Storage pool '{name}' status is '{status}' ({st.get('free_gb', 0)} GB free).",
            })
        elif pct >= storage_crit_pct:
            alerts.append({
                "severity": "critical",
                "event_type": "HYPERVISOR_STORAGE_CRITICAL",
                "target": name,
                "detail": (
                    f"Storage pool '{name}' is {pct:.1f}% full "
                    f"({st.get('used_gb', 0):.1f}/{st.get('total_gb', 0):.1f} GB, only {st.get('free_gb', 0):.1f} GB free) "
                    "— VMs and pmxcfs risk crashing on ENOSPC!"
                ),
            })
        elif pct >= storage_warn_pct:
            alerts.append({
                "severity": "high",
                "event_type": "HYPERVISOR_STORAGE_WARNING",
                "target": name,
                "detail": (
                    f"Storage pool '{name}' is {pct:.1f}% full "
                    f"({st.get('used_gb', 0):.1f}/{st.get('total_gb', 0):.1f} GB, {st.get('free_gb', 0):.1f} GB free)."
                ),
            })

    for nd in snapshot.get("nodes") or []:
        nname = str(nd.get("node") or "node")
        if str(nd.get("status") or "").lower() not in ("online", "up", ""):
            alerts.append({
                "severity": "critical",
                "event_type": "HYPERVISOR_NODE_DOWN",
                "target": nname,
                "detail": f"Hypervisor node '{nname}' reports status '{nd.get('status')}'.",
            })
        ram_pct = float(nd.get("mem_pct") or 0.0)
        if ram_pct >= ram_warn_pct:
            alerts.append({
                "severity": "high" if ram_pct < 96.0 else "critical",
                "event_type": "HYPERVISOR_RAM_HIGH",
                "target": nname,
                "detail": (
                    f"Hypervisor '{nname}' RAM usage is {ram_pct:.1f}% "
                    f"({nd.get('mem_used_gb', 0):.1f}/{nd.get('mem_total_gb', 0):.1f} GB) — OOM-killer risk."
                ),
            })
        rd_pct = float(nd.get("root_disk_pct") or 0.0)
        if rd_pct >= storage_warn_pct:
            alerts.append({
                "severity": "critical" if rd_pct >= storage_crit_pct else "high",
                "event_type": "HYPERVISOR_ROOT_DISK_HIGH",
                "target": nname,
                "detail": f"Hypervisor '{nname}' root filesystem is {rd_pct:.1f}% full.",
            })

    return alerts


def query_proxmox_cluster(
    base_url: str,
    api_token: str,
    verify_tls: bool = False,
    fetch_guest_configs: bool = True,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Read-only Proxmox VE cluster query via official `/api2/json/cluster/resources` API."""
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return {"error": "Proxmox URL is required (e.g. https://10.10.0.200:8006).", "nodes": [], "storages": [], "guests": [], "alerts": []}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed_u = urllib.parse.urlparse(url)
    host_ip = parsed_u.hostname or ""
    if not parsed_u.port and parsed_u.scheme == "https":
        url = f"{parsed_u.scheme}://{host_ip}:8006"

    auth = normalize_pve_token(api_token)
    if not auth:
        return {"error": "Proxmox API token is required (format: user@pam!tokenid=secret-uuid).", "nodes": [], "storages": [], "guests": [], "alerts": []}

    try:
        resources = _pve_get_json(url, "/api2/json/cluster/resources", auth, timeout=timeout, verify_tls=verify_tls)
        if not isinstance(resources, list):
            return {"error": "Unexpected Proxmox API response (check PVEAuditor permissions).", "nodes": [], "storages": [], "guests": [], "alerts": []}
    except urllib.error.HTTPError as e:
        code, reason = e.code, e.reason
        try:
            e.close()
        except Exception:
            pass
        return {"error": f"Proxmox API HTTP {code}: {reason}", "nodes": [], "storages": [], "guests": [], "alerts": []}
    except Exception as e:
        return {"error": f"Could not reach Proxmox API: {e}", "nodes": [], "storages": [], "guests": [], "alerts": []}

    guest_configs: dict[tuple[str, str, int], dict[str, Any]] = {}
    if fetch_guest_configs:
        for item in resources:
            if not isinstance(item, dict):
                continue
            rtype = str(item.get("type") or "").lower()
            if rtype not in ("qemu", "lxc") or item.get("template"):
                continue
            node = str(item.get("node") or "")
            vmid = int(item.get("vmid") or 0)
            if not node or not vmid:
                continue
            try:
                cfg = _pve_get_json(
                    url,
                    f"/api2/json/nodes/{urllib.parse.quote(node)}/{rtype}/{vmid}/config",
                    auth,
                    timeout=min(timeout, 3.0),
                    verify_tls=verify_tls,
                )
                if isinstance(cfg, dict):
                    guest_configs[(node, rtype, vmid)] = cfg
            except Exception:
                continue

    return parse_proxmox_resources(resources, guest_configs=guest_configs, host_ip=host_ip)


def query_docker_containers_ssh(
    host_ip: str,
    username: str = "",
    port: int = 22,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Opt-in read-only Docker/Podman container discovery over SSH using existing keys (`BatchMode=yes`)."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "OpenSSH client (`ssh`) not found on PATH.", "containers": []}
    target = f"{username.strip()}@{host_ip.strip()}" if username.strip() else host_ip.strip()
    remote_cmd = (
        "(docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || "
        "podman ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || true)"
    )
    cmd = [
        ssh_bin, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5", "-p", str(port), target, remote_cmd,
    ]
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        containers: list[dict[str, str]] = []
        for ln in (proc.stdout or "").splitlines():
            parts = ln.strip().split("|")
            if len(parts) >= 4:
                containers.append({
                    "id": parts[0][:12],
                    "name": parts[1],
                    "image": parts[2],
                    "status": parts[3],
                    "ports": parts[4] if len(parts) > 4 else "",
                })
        return {"host_ip": host_ip, "containers": containers, "error": "" if proc.returncode == 0 else (proc.stderr or "").strip()}
    except Exception as e:
        return {"host_ip": host_ip, "containers": [], "error": str(e)}


def apply_hypervisor_to_hosts(
    hosts: list[HostRecord],
    snapshot: dict[str, Any],
    override_topology_links: dict[str, dict[str, str]] | None = None,
) -> dict[str, int]:
    """Attach Proxmox hypervisor metadata & auto-nest discovered VMs/LXCs under their parent hypervisor host.

    Matches guests to LANsCAN HostRecords by MAC address (primary), configured IPv4 (secondary),
    or exact hostname match (tertiary). Returns match counts.
    """
    if not snapshot or snapshot.get("error"):
        return {"matched": 0, "storages": 0, "alerts": 0}

    hv_ip = str(snapshot.get("host_ip") or "").strip()
    by_mac: dict[str, HostRecord] = {h.mac.lower(): h for h in hosts if h.mac}
    by_ip: dict[str, HostRecord] = {h.ip: h for h in hosts if h.ip}
    by_name: dict[str, HostRecord] = {}
    for h in hosts:
        for nm in (h.custom_label, h.best_name, h.local_hostname):
            nml = (nm or "").strip().lower().split(".")[0]
            if nml and nml not in by_name:
                by_name[nml] = h

    # Annotate the hypervisor host itself
    hv_host = by_ip.get(hv_ip) if hv_ip else None
    if hv_host:
        running = sum(1 for g in (snapshot.get("guests") or []) if g.get("status") == "running")
        total_g = len(snapshot.get("guests") or [])
        hv_host.hypervisor = {
            "role": "hypervisor",
            "type": snapshot.get("hypervisor_type", "proxmox"),
            "nodes": snapshot.get("nodes") or [],
            "storages": snapshot.get("storages") or [],
            "guest_count": total_g,
            "running_guests": running,
            "alerts": snapshot.get("alerts") or [],
        }

    matched = 0
    for g in snapshot.get("guests") or []:
        target_h: HostRecord | None = None
        for mac in g.get("macs") or []:
            if mac.lower() in by_mac:
                target_h = by_mac[mac.lower()]
                break
        if target_h is None:
            for gip in g.get("ips") or []:
                if gip in by_ip:
                    target_h = by_ip[gip]
                    break
        if target_h is None:
            gname = str(g.get("name") or "").strip().lower().split(".")[0]
            if gname and gname in by_name:
                target_h = by_name[gname]

        if target_h is None or target_h is hv_host:
            continue

        matched += 1
        gtype = "VM" if g.get("type") == "qemu" else "LXC"
        vmid = g.get("vmid", "")
        node = g.get("node", "")
        badge = f"{gtype} {vmid}" + (f" ({node})" if node else "")
        target_h.hypervisor = {
            "role": "guest",
            "type": snapshot.get("hypervisor_type", "proxmox"),
            "guest_type": g.get("type", ""),
            "vmid": vmid,
            "guest_name": g.get("name", ""),
            "node": node,
            "status": g.get("status", ""),
            "parent_ip": hv_ip,
        }
        if hv_ip:
            target_h.upstream_switch_ip = hv_ip
            target_h.upstream_port_name = badge
            if override_topology_links is not None:
                override_topology_links[target_h.ip] = {
                    "parent_ip": hv_ip,
                    "link_type": "vm",
                    "port_label": badge,
                }

    return {
        "matched": matched,
        "storages": len(snapshot.get("storages") or []),
        "alerts": len(snapshot.get("alerts") or []),
    }


# ------------------------------------------------------------------
# Extended Hybrid Cloud & Infrastructure Connectors (Pure Stdlib)
# TrueNAS SCALE · Kubernetes / k3s · Tailscale / Headscale · Hyper-V
# ------------------------------------------------------------------
def parse_truenas_pools_and_vms(
    pools_json: list[dict[str, Any]],
    vms_json: list[dict[str, Any]] | None = None,
    host_ip: str = "",
) -> dict[str, Any]:
    """Parse TrueNAS SCALE `/api/v2.0/pool` & `/api/v2.0/vm` JSON into storage health alerts & VM guests."""
    storages: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    for p in pools_json or []:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "pool")
        status = str(p.get("status") or "UNKNOWN").upper()
        healthy = bool(p.get("healthy", status == "ONLINE"))
        size = int(p.get("size") or 0)
        alloc = int(p.get("allocated") or 0)
        pct = round((alloc / size) * 100.0, 1) if size > 0 else 0.0
        storages.append({"node": host_ip or "truenas", "storage": name, "used_pct": pct, "status": status, "healthy": healthy})
        if not healthy or status != "ONLINE":
            alerts.append({"severity": "critical", "node": host_ip or "truenas", "detail": f"TrueNAS ZFS pool '{name}' status is {status}"})
        elif pct >= 95.0:
            alerts.append({"severity": "critical", "node": host_ip or "truenas", "detail": f"TrueNAS pool '{name}' is {pct}% full"})
        elif pct >= 85.0:
            alerts.append({"severity": "medium", "node": host_ip or "truenas", "detail": f"TrueNAS pool '{name}' is {pct}% full"})

    guests: list[dict[str, Any]] = []
    for v in vms_json or []:
        if not isinstance(v, dict):
            continue
        macs: list[str] = []
        for dev in v.get("devices") or []:
            if isinstance(dev, dict):
                m = str((dev.get("attributes") or {}).get("mac") or "").strip().lower()
                if m:
                    macs.append(m)
        guests.append({
            "type": "truenas_vm",
            "vmid": str(v.get("id") or ""),
            "name": str(v.get("name") or ""),
            "status": str((v.get("status") or {}).get("state") or "").lower(),
            "macs": macs,
            "ips": [],
            "parent_ip": host_ip,
        })
    return {"provider": "truenas", "host_ip": host_ip, "storages": storages, "guests": guests, "alerts": alerts, "error": ""}


def fetch_truenas_snapshot(base_url: str, api_key: str, verify_tls: bool = False, timeout: float = 6.0) -> dict[str, Any]:
    """Read-only TrueNAS SCALE REST API query (`/api/v2.0/pool` & `/api/v2.0/vm`)."""
    url = (base_url or "").strip().rstrip("/")
    if not url or not (api_key or "").strip():
        return {"error": "TrueNAS URL and read-only API key are required.", "storages": [], "guests": [], "alerts": []}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    import urllib.parse
    hip = urllib.parse.urlparse(url).hostname or ""
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"Authorization": f"Bearer {api_key.strip()}", "Accept": "application/json"}
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{url}/api/v2.0/pool", headers=hdrs), timeout=timeout, context=ctx) as r1:
            pools = json.loads(r1.read(2_000_000).decode("utf-8", errors="ignore"))
        vms: list[dict[str, Any]] = []
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{url}/api/v2.0/vm", headers=hdrs), timeout=timeout, context=ctx) as r2:
                vms = json.loads(r2.read(2_000_000).decode("utf-8", errors="ignore"))
        except Exception:
            pass
        return parse_truenas_pools_and_vms(pools if isinstance(pools, list) else [], vms if isinstance(vms, list) else [], host_ip=hip)
    except Exception as e:
        return {"error": str(e), "storages": [], "guests": [], "alerts": []}


def parse_k8s_nodes_and_services(
    nodes_doc: dict[str, Any],
    services_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse Kubernetes / k3s `/api/v1/nodes` and `/api/v1/services` JSON into nodes & exposed endpoints."""
    nodes: list[dict[str, Any]] = []
    for item in (nodes_doc or {}).get("items") or []:
        meta = item.get("metadata") or {}
        st = item.get("status") or {}
        ip = ""
        for a in st.get("addresses") or []:
            if a.get("type") == "InternalIP":
                ip = str(a.get("address") or "")
                break
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in (st.get("conditions") or []))
        ni = st.get("nodeInfo") or {}
        nodes.append({
            "name": str(meta.get("name") or ""),
            "ip": ip,
            "ready": ready,
            "kubelet": str(ni.get("kubeletVersion") or ""),
            "os_image": str(ni.get("osImage") or ""),
        })

    services: list[dict[str, Any]] = []
    for item in (services_doc or {}).get("items") or []:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        stype = str(spec.get("type") or "ClusterIP")
        if stype not in ("LoadBalancer", "NodePort"):
            continue
        ing = [str(x.get("ip") or x.get("hostname") or "") for x in ((item.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []]
        ports = [int(p.get("port") or 0) for p in (spec.get("ports") or []) if p.get("port")]
        services.append({
            "namespace": str(meta.get("namespace") or "default"),
            "name": str(meta.get("name") or ""),
            "type": stype,
            "external_ips": [x for x in ing if x],
            "ports": ports,
        })
    return {"provider": "kubernetes", "nodes": nodes, "services": services, "error": ""}


def parse_tailscale_status_json(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse `tailscale status --json` into Tailscale/Headscale mesh VPN peer records."""
    peers: list[dict[str, Any]] = []
    for _k, p in (doc or {}).get("Peer", {}).items():
        if not isinstance(p, dict):
            continue
        ips = [str(x) for x in (p.get("TailscaleIPs") or []) if "." in str(x)]
        peers.append({
            "hostname": str(p.get("HostName") or p.get("DNSName") or "").rstrip("."),
            "dns_name": str(p.get("DNSName") or "").rstrip("."),
            "ip": ips[0] if ips else "",
            "os": str(p.get("OS") or ""),
            "online": bool(p.get("Online", False)),
            "exit_node": bool(p.get("ExitNodeOption", False) or p.get("ExitNode", False)),
        })
    return peers


def parse_hyperv_vms_output(raw_json_or_lines: str, parent_ip: str = "") -> list[dict[str, Any]]:
    """Parse Windows Hyper-V PowerShell `Get-VM | ConvertTo-Json` into nested VM guest records."""
    raw = (raw_json_or_lines or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        rows = parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        return []
    guests: list[dict[str, Any]] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        name = str(r.get("Name") or "").strip()
        if not name:
            continue
        state = str(r.get("State") or "").lower()
        macs = []
        for nic in (r.get("NetworkAdapters") or []):
            if isinstance(nic, dict):
                raw_m = str(nic.get("MacAddress") or "").strip().lower()
                if len(raw_m) == 12:
                    raw_m = ":".join(raw_m[i : i + 2] for i in range(0, 12, 2))
                if raw_m:
                    macs.append(raw_m)
        guests.append({
            "type": "hyperv_vm",
            "vmid": str(r.get("Id") or name)[:12],
            "name": name,
            "status": "running" if state in ("2", "running") else state,
            "macs": macs,
            "ips": [],
            "parent_ip": parent_ip,
        })
    return guests
