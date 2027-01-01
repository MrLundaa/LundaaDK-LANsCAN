"""Export scan results to Markdown, CSV, JSON, and Self-Contained Executive HTML / Print-to-PDF Reports."""

from __future__ import annotations

import csv
import datetime
import html as _html
import json
from typing import Any

from .models import CATEGORIES, CATEGORY_LABELS, DEFAULT_COLORS, DISCOVERY_LABELS, HostRecord
from .security import analyze_network_health


def export_json(hosts: list[HostRecord], path: str, meta: dict[str, Any] | None = None) -> None:
    payload = {
        "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "meta": meta or {},
        "host_count": len(hosts),
        "hosts": [h.to_dict() for h in hosts],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def export_csv(hosts: list[HostRecord], path: str, category_labels: dict[str, str] | None = None) -> None:
    labels_map = {**CATEGORY_LABELS, **(category_labels or {})}
    fieldnames = [
        "ip", "status", "risk_level", "risk_score", "display_name", "custom_label", "best_name", "category",
        "mac", "vendor", "switch_port", "rtt_ms", "os_guess", "firewall_status", "ipv6",
        "ptr_records", "mdns", "discovery_sources",
        "open_ports", "summary", "security_findings", "notes", "diff_details",
    ]
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for h in hosts:
            ptrs = sorted({v for vals in h.ptr.values() for v in vals})
            writer.writerow({
                "ip": h.ip,
                "status": h.diff_status,
                "risk_level": h.risk_level,
                "risk_score": h.risk_score,
                "display_name": h.display_name(),
                "custom_label": h.custom_label,
                "best_name": h.best_name,
                "category": labels_map.get(h.category, h.category),
                "mac": h.mac,
                "vendor": h.vendor,
                "switch_port": h.switch_port,
                "rtt_ms": "" if h.rtt_ms is None else f"{h.rtt_ms:.1f}",
                "os_guess": h.os_guess,
                "firewall_status": h.firewall_status,
                "ipv6": "; ".join(h.ipv6_addrs),
                "ptr_records": "; ".join(ptrs),
                "mdns": h.avahi or "; ".join(h.mdns.get("hostnames", [])),
                "discovery_sources": "; ".join(DISCOVERY_LABELS.get(t, t) for t in h.discovery_tags),
                "open_ports": ", ".join(str(p) for p in h.open_ports_list()),
                "summary": h.summary,
                "security_findings": "; ".join(f"[{f['severity'].upper()}] {f['title']}" for f in h.security_findings),
                "notes": h.notes,
                "diff_details": h.diff_details,
            })


def export_markdown(
    hosts: list[HostRecord],
    path: str,
    target_range: str = "",
    dns_servers: list[str] | None = None,
    categories: list[tuple[str, str]] | None = None,
) -> None:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    online = [h for h in hosts if h.diff_status != "offline"]
    offline = [h for h in hosts if h.diff_status == "offline"]
    dns_mismatches = [h for h in online if h.dns_mismatch]

    lines: list[str] = [
        f"# Network Scan Report",
        "",
        f"- **Generated:** {now}",
        f"- **Target Range:** `{target_range or 'LAN'}`",
        f"- **Active Hosts:** {len(online)}" + (f" ({len(offline)} offline from baseline)" if offline else ""),
    ]
    if dns_servers:
        lines.append(f"- **DNS Resolvers Checked:** {', '.join(f'`{s}`' for s in dns_servers)}")
    lines.append("")

    # Group by category (including any user custom categories)
    grouped: dict[str, list[HostRecord]] = {}
    for h in online:
        grouped.setdefault(h.category, []).append(h)

    ordered_cats = list(categories or CATEGORIES)
    known_keys = {k for k, _ in ordered_cats}
    for extra_k in sorted(grouped.keys()):
        if extra_k not in known_keys:
            ordered_cats.append((extra_k, extra_k.replace("custom_", "").replace("_", " ").title()))

    section_num = 1
    for cat_key, cat_title in ordered_cats:
        items = grouped.get(cat_key, [])
        if not items:
            continue
        lines.append(f"## {section_num}. {cat_title} ({len(items)})")
        lines.append("")
        lines.append("| IP | Name | MAC | Vendor | Open Ports | Notes / Services |")
        lines.append("|---|---|---|---|---|---|")
        for h in items:
            name = h.display_name().replace("|", "\\|")
            if h.diff_status == "new":
                name = f"**[NEW]** {name}"
            vendor = (h.vendor or "—").replace("|", "\\|")
            ports = ", ".join(f"`{p}`" for p in h.open_ports_list()) or "—"
            note_parts = [x for x in [h.summary, h.notes] if x]
            notes = " — ".join(note_parts).replace("|", "\\|") or "—"
            lines.append(f"| `{h.ip}` | {name} | `{h.mac or '—'}` | {vendor} | {ports} | {notes} |")
        lines.append("")
        section_num += 1

    if offline:
        lines.append(f"## Offline Hosts (Compared to Baseline) ({len(offline)})")
        lines.append("")
        lines.append("| IP | Name | MAC | Vendor |")
        lines.append("|---|---|---|---|")
        for h in offline:
            lines.append(f"| `{h.ip}` | {h.display_name().replace('|', '\\|')} | `{h.mac or '—'}` | {h.vendor or '—'} |")
        lines.append("")

    sec_hosts = [h for h in online if h.security_findings]
    if sec_hosts:
        lines.append("## Security Findings & Explanations")
        lines.append("")
        for h in sec_hosts:
            for f in h.security_findings:
                port_s = f" (port {f['port']})" if f.get("port") else ""
                lines.append(f"- **[{f['severity'].upper()}] `{h.ip}` ({h.display_name()}) — {f['title']}{port_s}**")
                if f.get("explanation"):
                    lines.append(f"  - *What is going on:* {f['explanation']}")
                elif f.get("detail"):
                    lines.append(f"  - *Observed:* {f['detail']}")
                if f.get("impact"):
                    lines.append(f"  - *Why it matters:* {f['impact']}")
                if f.get("recommendation"):
                    lines.append(f"  - *What to do:* {f['recommendation']}")
        lines.append("")

    if dns_mismatches:
        lines.append(f"## Observations: Reverse DNS Discrepancies ({len(dns_mismatches)} hosts)")
        lines.append("")
        lines.append("The following hosts returned different PTR records across your queried DNS servers:")
        lines.append("")
        for h in dns_mismatches:
            detail = ", ".join(f"{k}: `{', '.join(v)}`" for k, v in h.ptr.items() if k != "sys")
            lines.append(f"- `{h.ip}` ({h.display_name()}): {detail}")
        lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def compute_security_grade(hosts: list[HostRecord]) -> tuple[str, str, str]:
    """Compute an executive security grade (A+ to F) with color and plain-English summary."""
    online = [h for h in hosts if h.diff_status != "offline"]
    crit = sum(1 for h in online for f in h.security_findings if f.get("severity") == "critical")
    high = sum(1 for h in online for f in h.security_findings if f.get("severity") == "high")
    med = sum(1 for h in online for f in h.security_findings if f.get("severity") == "medium")
    if crit >= 2:
        return "F", "#ef4444", f"{crit} critical & {high} high-severity exposures require immediate remediation."
    if crit == 1:
        return "D", "#f97316", f"1 critical & {high} high-severity exposure(s) found — remediate promptly."
    if high >= 3:
        return "C", "#f59e0b", f"{high} high-severity findings detected across the LAN."
    if high >= 1 or med >= 4:
        return "B", "#38bdf8", f"Generally healthy LAN with {high} high and {med} medium finding(s) to review."
    if med >= 1:
        return "A-", "#22c55e", f"Strong LAN posture — only {med} minor/medium observation(s)."
    return "A+", "#10b981", "Excellent LAN security posture — zero critical, high, or medium risks detected."


def _build_topology_svg(hosts: list[HostRecord], gateway_ip: str = "") -> str:
    """Render a crisp, self-contained inline vector SVG network topology map."""
    online = [h for h in hosts if h.diff_status != "offline"]
    if not online:
        return ""
    gw = next((h for h in online if gateway_ip and h.ip == gateway_ip), None) or next(
        (h for h in online if h.category == "router_gw"), None
    )
    infra = [h for h in online if h is not gw and h.category in ("switch_ap", "router_gw", "dns_server")]
    all_clients = [h for h in online if h is not gw and h not in infra]
    clients = all_clients[:36]
    omitted_clients = max(0, len(all_clients) - len(clients))
    cat_cols = DEFAULT_COLORS["categories"]

    cols = max(1, min(6, len(clients)))
    rows = (len(clients) + cols - 1) // cols if clients else 0
    width = max(920, max(len(infra), cols) * 165 + 80)
    height = 310 + rows * 72 + (58 if omitted_clients else 40)
    cx_mid = width / 2.0

    parts: list[str] = [
        f'<svg role="img" aria-label="Logical LAN topology" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {int(width)} {int(height)}" '
        f'style="width:100%;height:auto;background:#0b1120;border-radius:10px;border:1px solid #1e293b;">'
    ]

    def _node(x: float, y: float, h: HostRecord, w: float = 148, hh: float = 48) -> None:
        cc = cat_cols.get(h.category, "#64748b")
        rc = DEFAULT_COLORS["risk"].get(h.risk_level, cc)
        stroke = rc if h.risk_level in ("critical", "high", "medium") else cc
        name = _html.escape(h.display_name()[:18])
        ip_s = _html.escape(h.ip)
        sub = _html.escape((h.upstream_port_name or h.vendor or h.category)[:19])
        parts.append(
            f'<g><rect x="{x - w/2:.1f}" y="{y - hh/2:.1f}" width="{w}" height="{hh}" rx="6" '
            f'fill="#111c32" stroke="{stroke}" stroke-width="1.8"/>'
            f'<rect x="{x - w/2:.1f}" y="{y - hh/2:.1f}" width="5" height="{hh}" rx="2" fill="{cc}"/>'
            f'<text x="{x - w/2 + 11:.1f}" y="{y - 6:.1f}" fill="#f8fafc" font-size="10.5" font-weight="700" font-family="system-ui,sans-serif">{name}</text>'
            f'<text x="{x - w/2 + 11:.1f}" y="{y + 7:.1f}" fill="#94a3b8" font-size="9" font-family="monospace">{ip_s}</text>'
            f'<text x="{x - w/2 + 11:.1f}" y="{y + 18:.1f}" fill="#64748b" font-size="8" font-family="system-ui,sans-serif">{sub}</text></g>'
        )

    # Internet -> Gateway
    parts.append(
        f'<ellipse cx="{cx_mid:.1f}" cy="34" rx="64" ry="18" fill="#1e293b" stroke="#38bdf8" stroke-width="1.8"/>'
        f'<text x="{cx_mid:.1f}" y="38" text-anchor="middle" fill="#38bdf8" font-size="10.5" font-weight="700" font-family="system-ui,sans-serif">Internet / WAN</text>'
    )
    gw_y = 108.0
    parts.append(f'<line x1="{cx_mid:.1f}" y1="52" x2="{cx_mid:.1f}" y2="{gw_y - 24:.1f}" stroke="#38bdf8" stroke-width="2"/>')
    if gw:
        _node(cx_mid, gw_y, gw)
    else:
        parts.append(
            f'<rect x="{cx_mid - 74:.1f}" y="{gw_y - 24:.1f}" width="148" height="48" rx="6" fill="#1e293b" stroke="#64748b" stroke-dasharray="4 3"/>'
            f'<text x="{cx_mid:.1f}" y="{gw_y + 4:.1f}" text-anchor="middle" fill="#cbd5e1" font-size="10" font-family="system-ui,sans-serif">Gateway ({_html.escape(gateway_ip or "LAN")})</text>'
        )

    # Infra tier
    infra_pos: dict[str, tuple[float, float]] = {}
    infra_y = 205.0
    if infra:
        sp = min(175.0, (width - 80) / max(1, len(infra)))
        sx = cx_mid - ((len(infra) - 1) * sp) / 2.0
        for i, ih in enumerate(infra):
            ix = sx + i * sp
            infra_pos[ih.ip] = (ix, infra_y)
            dash = ' stroke-dasharray="5 3"' if ih.category == "router_gw" else ""
            col = "#f59e0b" if ih.category == "router_gw" else "#0ea5e9"
            parts.append(f'<line x1="{cx_mid:.1f}" y1="{gw_y + 24:.1f}" x2="{ix:.1f}" y2="{infra_y - 24:.1f}" stroke="{col}" stroke-width="1.6"{dash}/>')
            _node(ix, infra_y, ih)

    # Client grid (connect directly to mapped SNMP switch if known, else Gateway/first switch!)
    start_y = 305.0
    sp_x = min(162.0, (width - 60) / max(1, cols))
    for idx, ch in enumerate(clients):
        r = idx // cols
        c = idx % cols
        row_cnt = min(cols, len(clients) - r * cols)
        rx = cx_mid - ((row_cnt - 1) * sp_x) / 2.0 + c * sp_x
        ry = start_y + r * 70.0
        if ch.upstream_switch_ip and ch.upstream_switch_ip in infra_pos:
            px, py = infra_pos[ch.upstream_switch_ip]
            ecol = "#22c55e"
        elif ch.upstream_switch_ip and gw and ch.upstream_switch_ip == gw.ip:
            px, py = cx_mid, gw_y
            ecol = "#22c55e"
        else:
            px, py = (infra_pos[infra[0].ip] if infra else (cx_mid, gw_y))
            ecol = "#334155"
        parts.append(f'<line x1="{px:.1f}" y1="{py + 24:.1f}" x2="{rx:.1f}" y2="{ry - 24:.1f}" stroke="{ecol}" stroke-width="1.2"/>')
        _node(rx, ry, ch)

    if omitted_clients > 0:
        parts.append(
            f'<text x="{cx_mid:.1f}" y="{height - 14:.1f}" text-anchor="middle" fill="#94a3b8" '
            f'font-size="11" font-family="system-ui,sans-serif">{omitted_clients} additional host(s) omitted from SVG map</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def build_executive_html(
    hosts: list[HostRecord],
    target_range: str = "",
    gateway_ip: str = "",
    dns_servers: list[str] | None = None,
    dns_domain: str = "",
    categories: list[tuple[str, str]] | None = None,
) -> str:
    """Generate a self-contained dark/print-ready Executive Security & Inventory HTML report (zero external CDN)."""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    online = [h for h in hosts if h.diff_status != "offline"]
    offline = [h for h in hosts if h.diff_status == "offline"]
    health = analyze_network_health(hosts, dns_domain=dns_domain)
    grade, grade_color, grade_desc = compute_security_grade(hosts)
    suppressed_total = sum(len(h.suppressed_findings) for h in online)
    mapped_ports_cnt = sum(1 for h in online if h.switch_port)

    labels_map = {**CATEGORY_LABELS, **dict(categories or [])}
    cat_counts: dict[str, int] = {}
    for h in online:
        cat_counts[h.category] = cat_counts.get(h.category, 0) + 1
    cat_bars = []
    max_cnt = max(cat_counts.values(), default=1)
    for ck, cnt in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        col = DEFAULT_COLORS["categories"].get(ck, "#64748b")
        pct = int((cnt / max_cnt) * 100)
        cat_bars.append(
            f'<div class="bar-row"><span class="bar-lbl">{_html.escape(labels_map.get(ck, ck))}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{col};"></div></div>'
            f'<span class="bar-val">{cnt}</span></div>'
        )

    topo_svg = _build_topology_svg(hosts, gateway_ip=gateway_ip)

    # Security findings rows
    sec_rows = []
    for f in health["findings"]:
        sev = f["severity"].upper()
        scol = DEFAULT_COLORS["risk"].get(f["severity"], "#64748b")
        port_s = f":{f['port']}" if f.get("port") else "—"
        sec_rows.append(
            f'<tr><td><span class="pill" style="background:{scol};">{sev}</span></td>'
            f'<td><code>{_html.escape(f["ip"])}</code><br><small>{_html.escape(f["name"])}</small></td>'
            f'<td><code>{port_s}</code></td>'
            f'<td><b>{_html.escape(f["title"])}</b><br><small>{_html.escape(f["explanation"][:220])}</small></td>'
            f'<td><small>{_html.escape(f.get("recommendation", "")[:180])}</small></td></tr>'
        )

    # UPnP WAN Port Forwards
    upnp_rows = []
    for fwd in health["upnp_forwards"]:
        upnp_rows.append(
            f'<tr><td><code>{_html.escape(str(fwd.get("protocol", "TCP")))}</code></td>'
            f'<td><b>:{fwd.get("external_port", "")}</b></td>'
            f'<td><code>{_html.escape(str(fwd.get("internal_client", "")))}:{fwd.get("internal_port", "")}</code></td>'
            f'<td>{_html.escape(str(fwd.get("description", "")))}</td></tr>'
        )

    # TLS Certs
    cert_rows = []
    for c in health["certs"]:
        days = c.get("days_left")
        d_txt = f"{days}d" if isinstance(days, int) else "—"
        d_col = "#ef4444" if isinstance(days, int) and days < 0 else ("#f59e0b" if isinstance(days, int) and days <= 30 else "#22c55e")
        cert_rows.append(
            f'<tr><td><code>{_html.escape(c["ip"])}:{c["port"]}</code> ({_html.escape(c["name"])})</td>'
            f'<td>{_html.escape(c.get("cn") or "—")}</td>'
            f'<td>{_html.escape(c.get("issuer") or "—")}</td>'
            f'<td>{_html.escape(c.get("tls_version") or "—")}</td>'
            f'<td style="color:{d_col};font-weight:700;">{d_txt}</td></tr>'
        )

    # Full Host Inventory
    inv_rows = []
    for h in online:
        cc = DEFAULT_COLORS["categories"].get(h.category, "#64748b")
        rc = DEFAULT_COLORS["risk"].get(h.risk_level, "#22c55e")
        ports_s = ", ".join(str(p) for p in h.open_ports_list()[:10]) or "—"
        if len(h.open_ports_list()) > 10:
            ports_s += f" (+{len(h.open_ports_list()) - 10})"
        inv_rows.append(
            f'<tr><td><code>{_html.escape(h.ip)}</code></td>'
            f'<td><b>{_html.escape(h.display_name())}</b></td>'
            f'<td><span class="pill" style="background:{cc};">{_html.escape(labels_map.get(h.category, h.category))}</span></td>'
            f'<td><code>{_html.escape(h.mac or "—")}</code><br><small>{_html.escape(h.vendor or "—")}</small></td>'
            f'<td><small>{_html.escape(h.switch_port or "—")}</small></td>'
            f'<td><code>{_html.escape(ports_s)}</code></td>'
            f'<td><span class="pill" style="background:{rc};">{h.risk_level.upper()}</span></td>'
            f'<td><small>{_html.escape(h.summary or h.os_guess or "—")}</small></td></tr>'
        )

    dns_meta = ", ".join(dns_servers or []) or "System Default"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LANsCAN Executive Network Audit — {_html.escape(target_range or "LAN")}</title>
<style>
  :root {{ --bg:#0b1120; --card:#111c32; --border:#1e293b; --fg:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.45; }}
  .wrap {{ max-width:1280px; margin:0 auto; }}
  h1,h2,h3 {{ margin:0 0 10px 0; }}
  h1 {{ font-size:26px; display:flex; align-items:center; justify-content:space-between; }}
  h2 {{ font-size:17px; margin-top:26px; padding-bottom:6px; border-bottom:1px solid var(--border); color:var(--accent); }}
  .meta {{ color:var(--muted); font-size:13px; margin-bottom:18px; }}
  .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi-val {{ font-size:28px; font-weight:800; }}
  .kpi-lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }}
  .grade {{ display:inline-flex; align-items:center; justify-content:center; width:54px; height:54px; border-radius:12px; font-size:26px; font-weight:900; color:#fff; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; margin-top:8px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ background:#0f172a; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.04em; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:11.5px; color:#bae6fd; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:10.5px; font-weight:700; color:#fff; white-space:nowrap; }}
  .bar-row {{ display:flex; align-items:center; gap:10px; margin:6px 0; font-size:12.5px; }}
  .bar-lbl {{ width:170px; color:var(--muted); }}
  .bar-track {{ flex:1; height:10px; background:#0f172a; border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .bar-val {{ width:32px; text-align:right; font-weight:700; }}
  .print-btn {{ background:#0ea5e9; color:#fff; border:none; border-radius:8px; padding:8px 14px; font-weight:700; cursor:pointer; font-size:13px; }}
  @media print {{
    body {{ background:#ffffff !important; color:#0f172a !important; padding:12px; }}
    .card {{ background:#f8fafc !important; border-color:#cbd5e1 !important; break-inside:avoid; }}
    th {{ background:#e2e8f0 !important; color:#1e293b !important; }}
    td,th {{ border-color:#cbd5e1 !important; }}
    code {{ color:#0369a1 !important; }}
    .print-btn {{ display:none !important; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <h1>
    <span>LANsCAN Executive Network Security &amp; Asset Audit</span>
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </h1>
  <div class="meta">
    Generated: <b>{_html.escape(now)}</b> &nbsp;|&nbsp;
    Target: <code>{_html.escape(target_range or "LAN")}</code> &nbsp;|&nbsp;
    Gateway: <code>{_html.escape(gateway_ip or "Auto")}</code> &nbsp;|&nbsp;
    DNS: <code>{_html.escape(dns_meta)}</code>
  </div>

  <div class="kpi-grid">
    <div class="card" style="display:flex;align-items:center;gap:14px;">
      <div class="grade" style="background:{grade_color};">{grade}</div>
      <div><div class="kpi-lbl">Security Grade</div><div style="font-size:12px;color:var(--muted);margin-top:3px;">{_html.escape(grade_desc)}</div></div>
    </div>
    <div class="card"><div class="kpi-lbl">Active Hosts</div><div class="kpi-val">{len(online)}</div><small style="color:var(--muted);">{len(offline)} offline from baseline</small></div>
    <div class="card"><div class="kpi-lbl">Active Findings</div><div class="kpi-val" style="color:{'#ef4444' if health['findings'] else '#22c55e'};">{len(health['findings'])}</div><small style="color:var(--muted);">{suppressed_total} authorized/suppressed</small></div>
    <div class="card"><div class="kpi-lbl">UPnP WAN Forwards</div><div class="kpi-val" style="color:{'#f97316' if health['upnp_forwards'] else '#22c55e'};">{len(health['upnp_forwards'])}</div><small style="color:var(--muted);">Internet-exposed mappings</small></div>
    <div class="card"><div class="kpi-lbl">Switch Ports Mapped</div><div class="kpi-val" style="color:#38bdf8;">{mapped_ports_cnt}</div><small style="color:var(--muted);">Via SNMP Bridge MIB</small></div>
  </div>

  <h2>1. Visual Network Topology</h2>
  <div class="card">{topo_svg or "<p>No active hosts to graph.</p>"}</div>

  <h2>2. Asset Breakdown by Category</h2>
  <div class="card">{''.join(cat_bars) or '<p>No active hosts.</p>'}</div>

  <h2>3. Prioritized Security Findings &amp; Offline CVE Alerts ({len(health['findings'])})</h2>
  <div class="card">
    {('<table><thead><tr><th>Severity</th><th>Host</th><th>Port</th><th>Finding &amp; Explanation</th><th>Recommended Fix</th></tr></thead><tbody>' + ''.join(sec_rows) + '</tbody></table>') if sec_rows else '<p style="color:#22c55e;"><b>No active security issues or CVE alerts detected.</b></p>'}
  </div>

  {('<h2>4. Active UPnP IGD Internet Port Forwards (' + str(len(upnp_rows)) + ')</h2><div class="card"><table><thead><tr><th>Proto</th><th>WAN Port</th><th>Internal Target</th><th>Description</th></tr></thead><tbody>' + ''.join(upnp_rows) + '</tbody></table></div>') if upnp_rows else ''}

  {('<h2>TLS Certificate Expiry Audit (' + str(len(cert_rows)) + ')</h2><div class="card"><table><thead><tr><th>Endpoint</th><th>Common Name</th><th>Issuer</th><th>TLS</th><th>Days Left</th></tr></thead><tbody>' + ''.join(cert_rows) + '</tbody></table></div>') if cert_rows else ''}

  <h2>Full Active Host Inventory ({len(online)})</h2>
  <div class="card">
    <table>
      <thead><tr><th>IP</th><th>Name</th><th>Category</th><th>MAC / Vendor</th><th>Switch Port</th><th>Open Ports</th><th>Risk</th><th>Services / Summary</th></tr></thead>
      <tbody>{''.join(inv_rows)}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""


def export_executive_html(
    hosts: list[HostRecord],
    path: str,
    target_range: str = "",
    gateway_ip: str = "",
    dns_servers: list[str] | None = None,
    dns_domain: str = "",
    categories: list[tuple[str, str]] | None = None,
) -> None:
    """Write a self-contained Executive HTML / Print-to-PDF Audit Report to `path`."""
    content = build_executive_html(
        hosts,
        target_range=target_range,
        gateway_ip=gateway_ip,
        dns_servers=dns_servers,
        dns_domain=dns_domain,
        categories=categories,
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
