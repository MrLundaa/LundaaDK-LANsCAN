"""Export scan results to Markdown, CSV, and JSON."""

from __future__ import annotations

import csv
import datetime
import json
from typing import Any

from .models import CATEGORIES, CATEGORY_LABELS, DISCOVERY_LABELS, HostRecord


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
        "mac", "vendor", "rtt_ms", "os_guess", "firewall_status", "ipv6",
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
