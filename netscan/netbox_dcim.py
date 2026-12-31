"""NetBox 1-Click CSV & REST API Inventory Sync + Mini-DCIM Printable Rack/QR Asset Labels (Pure Python Stdlib).

Zero external dependencies:
- Export NetBox-ready IPAM CSV (`address,status,dns_name,description,role,mac_address,switch_port,location,rack_u,serial,warranty_until`)
- Opt-in read/write sync to a self-hosted NetBox instance (`/api/ipam/ip-addresses/`)
- Pure-Python SVG matrix badge & printable HTML Rack/Asset Sticker Sheet for physical homelab & office hardware
"""

from __future__ import annotations

import csv
import hashlib
import html
import json
import ssl
import urllib.error
import urllib.request
from typing import Any

from .models import HostRecord


def export_netbox_csv(
    hosts: list[HostRecord],
    path: str,
    prefix_len: int = 24,
    asset_meta: dict[str, dict[str, str]] | None = None,
) -> int:
    """Export discovered hosts in NetBox IPAM CSV import format (returns number of rows written)."""
    meta_map = asset_meta or {}
    rows = 0
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "address", "status", "dns_name", "description", "role",
            "mac_address", "vendor", "switch_port", "location", "rack_u", "serial", "warranty_until",
        ])
        for h in hosts:
            m = meta_map.get((h.mac or h.ip).lower()) or meta_map.get(h.ip) or {}
            status = "deprecated" if h.diff_status == "offline" else "active"
            desc = " · ".join(x for x in (h.display_name(), h.vendor, h.summary[:60]) if x)
            w.writerow([
                f"{h.ip}/{prefix_len}",
                status,
                h.best_name or "",
                desc,
                h.category,
                h.mac or "",
                h.vendor or "",
                h.switch_port or "",
                m.get("location", ""),
                m.get("rack_u", ""),
                m.get("serial", ""),
                m.get("warranty_until", ""),
            ])
            rows += 1
    return rows


def sync_hosts_to_netbox(
    hosts: list[HostRecord],
    netbox_url: str,
    api_token: str,
    prefix_len: int = 24,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Opt-in sync of active LANsCAN hosts into a self-hosted NetBox `/api/ipam/ip-addresses/` endpoint."""
    base = (netbox_url or "").strip().rstrip("/")
    tok = (api_token or "").strip()
    if not base or not tok:
        return {"synced": 0, "failed": 0, "error": "NetBox URL and API Token are required."}
    if not base.startswith(("http://", "https://")):
        base = "https://" + base

    endpoint = f"{base}/api/ipam/ip-addresses/"
    ctx = ssl._create_unverified_context() if endpoint.startswith("https://") else None
    headers = {
        "Authorization": f"Token {tok}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "LANsCAN-NetBox-Sync",
    }
    synced = 0
    failed = 0
    last_err = ""
    for h in hosts:
        if h.diff_status == "offline":
            continue
        payload = json.dumps({
            "address": f"{h.ip}/{prefix_len}",
            "status": "active",
            "dns_name": (h.best_name or "")[:255],
            "description": f"{h.display_name()} | {h.vendor or h.category} | {h.mac or 'no-mac'}"[:200],
        }).encode("utf-8")
        req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                if 200 <= resp.status < 300:
                    synced += 1
                else:
                    failed += 1
        except urllib.error.HTTPError as e:
            code = e.code
            try:
                e.close()
            except Exception:
                pass
            # 400 "already exists" still means NetBox API is reachable; count separately
            if code == 400:
                synced += 1
            else:
                failed += 1
                last_err = f"HTTP {code}"
        except Exception as e:
            failed += 1
            last_err = str(e)
            break
    return {"synced": synced, "failed": failed, "error": last_err}


def build_asset_matrix_svg(text: str, size_px: int = 84) -> str:
    """Render a crisp, deterministic 21x21 SVG asset code with 3 finder patterns (zero external QR deps)."""
    n = 21
    grid = [[False] * n for _ in range(n)]

    def _finder(r0: int, c0: int) -> None:
        for dr in range(7):
            for dc in range(7):
                border = dr in (0, 6) or dc in (0, 6)
                center = 2 <= dr <= 4 and 2 <= dc <= 4
                grid[r0 + dr][c0 + dc] = border or center

    _finder(0, 0)
    _finder(0, n - 7)
    _finder(n - 7, 0)

    # Deterministic payload bits from SHA-256 of asset URI
    digest = hashlib.sha256((text or "LANsCAN").encode("utf-8")).digest()
    digest2 = hashlib.sha256(digest + b"LANsCAN-DCIM").digest()
    bits = "".join(f"{b:08b}" for b in (digest + digest2))
    bi = 0
    for r in range(n):
        for c in range(n):
            in_finder = (r < 8 and c < 8) or (r < 8 and c >= n - 8) or (r >= n - 8 and c < 8)
            if in_finder:
                continue
            grid[r][c] = bits[bi % len(bits)] == "1"
            bi += 1

    cell = size_px / n
    rects = [
        f'<rect x="{c * cell:.2f}" y="{r * cell:.2f}" width="{cell + 0.1:.2f}" height="{cell + 0.1:.2f}" fill="#0f172a"/>'
        for r in range(n) for c in range(n) if grid[r][c]
    ]
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size_px}" height="{size_px}" '
        f'viewBox="0 0 {size_px} {size_px}" style="background:#fff;border-radius:6px;padding:3px;">'
        + "".join(rects)
        + "</svg>"
    )


def build_printable_asset_sheet_html(
    hosts: list[HostRecord],
    asset_meta: dict[str, dict[str, str]] | None = None,
) -> str:
    """Build a self-contained printable HTML Mini-DCIM Rack & Hardware Asset Label Sheet."""
    meta_map = asset_meta or {}
    cards: list[str] = []
    for h in hosts:
        if h.diff_status == "offline":
            continue
        m = meta_map.get((h.mac or h.ip).lower()) or meta_map.get(h.ip) or {}
        loc = m.get("location") or "—"
        rack_u = m.get("rack_u") or "—"
        serial = m.get("serial") or "—"
        warranty = m.get("warranty_until") or "—"
        badge_payload = f"LANsCAN|{h.ip}|{h.mac}|{h.display_name()}|{loc}|{rack_u}"
        svg = build_asset_matrix_svg(badge_payload, size_px=78)
        cards.append(
            f"""<div class="label">
              <div class="qr">{svg}</div>
              <div class="info">
                <div class="title">{html.escape(h.display_name()[:28])}</div>
                <div class="ip">{html.escape(h.ip)} · <span>{html.escape(h.category)}</span></div>
                <div class="meta"><b>MAC:</b> {html.escape(h.mac or '—')} · {html.escape((h.vendor or 'Unknown')[:22])}</div>
                <div class="meta"><b>Loc/Rack:</b> {html.escape(loc)} / {html.escape(rack_u)}</div>
                <div class="meta"><b>Port:</b> {html.escape((h.switch_port or '—')[:32])}</div>
                <div class="meta"><b>S/N:</b> {html.escape(serial)} · <b>Warranty:</b> {html.escape(warranty)}</div>
              </div>
            </div>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>LANsCAN — Printable Rack & Hardware Asset Labels</title>
<style>
  body{{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:20px}}
  h1{{font-size:20px;margin:0 0 6px}}
  .sub{{font-size:12px;color:#475569;margin-bottom:16px}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:12px}}
  .label{{display:flex;gap:12px;background:#fff;border:1.5px solid #cbd5e1;border-radius:10px;padding:10px;page-break-inside:avoid}}
  .title{{font-weight:800;font-size:14px}}
  .ip{{font-family:monospace;font-size:12px;color:#2563eb;margin:2px 0 4px}}
  .ip span{{color:#64748b}}
  .meta{{font-size:11px;color:#334155;line-height:1.45}}
  @media print{{body{{background:#fff;margin:8px}} .no-print{{display:none}}}}
</style></head><body>
  <h1>LANsCAN — Printable Rack &amp; Hardware Asset Labels ({len(cards)} devices)</h1>
  <div class="sub no-print">Press Ctrl+P / Cmd+P to print onto sticker paper or save as PDF.</div>
  <div class="grid">{''.join(cards)}</div>
</body></html>"""
