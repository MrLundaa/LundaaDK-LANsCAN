"""Editable Network Topology Diagram Exporters — Draw.io (.drawio), Mermaid (.mmd), and Visio (.vsdx).

100% clean-room pure Python stdlib implementation (zero external dependencies):
- Preserves custom drag-and-drop node positions, manual parent/Switch/AP/Hypervisor links,
  Wired (LAN) vs. Wireless (Wi-Fi) vs. Hypervisor VM/LXC link styles, port labels, and risk highlights.
"""

from __future__ import annotations

import html
import io
import math
import re
import zipfile
from typing import Any

from .models import DEFAULT_COLORS, HostRecord


def build_topology_graph_model(
    hosts: list[HostRecord],
    gateway_ip: str = "",
    overrides: dict[str, Any] | None = None,
    category_colors: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compute a normalized editable topology graph (nodes + edges + coordinates) from scan results & overrides."""
    active = [h for h in hosts if h.diff_status != "offline"]
    ov = overrides or {}
    ov_links = ov.get("links") or {}
    ov_pos = ov.get("positions") or {}
    cat_cols = {**DEFAULT_COLORS.get("categories", {}), **(category_colors or {})}
    risk_cols = DEFAULT_COLORS.get("risk", {})

    gw_host = next((h for h in active if gateway_ip and h.ip == gateway_ip), None)
    if gw_host is None:
        gw_host = next((h for h in active if h.category == "router_gw"), None)
    gw_key = gw_host.ip if gw_host else "__GW__"

    def _resolve_link(h: HostRecord) -> tuple[str, str, str]:
        rec = ov_links.get(h.ip)
        if isinstance(rec, dict):
            return (
                str(rec.get("parent_ip") or gw_key),
                str(rec.get("link_type") or "lan"),
                str(rec.get("port_label") or ""),
            )
        if h.hypervisor and h.hypervisor.get("role") == "guest" and h.hypervisor.get("parent_ip"):
            gtype = "VM" if h.hypervisor.get("guest_type") == "qemu" else "LXC"
            lbl = f"{gtype} {h.hypervisor.get('vmid', '')}".strip()
            return str(h.hypervisor["parent_ip"]), "vm", lbl
        if h.upstream_switch_ip:
            return h.upstream_switch_ip, "lan", h.upstream_port_name or ""
        likely_wifi = h.category in ("mobile", "smarthome", "tv_streaming", "audio_av", "camera_sec")
        return gw_key, ("wifi" if likely_wifi else "lan"), ""

    infra_hosts = [
        h for h in active
        if h is not gw_host and (
            h.category in ("switch_ap", "router_gw", "dns_server")
            or (h.hypervisor and h.hypervisor.get("role") == "hypervisor")
        )
    ]
    client_hosts = [h for h in active if h is not gw_host and h not in infra_hosts]
    client_hosts.sort(key=lambda h: (_resolve_link(h)[0], h.category, h.ip))

    nodes: list[dict[str, Any]] = [
        {
            "id": "__WAN__",
            "ip": "WAN",
            "label": "Internet / WAN",
            "subtitle": "External Network",
            "category": "wan",
            "risk": "clean",
            "color": "#38bdf8",
            "border": "#38bdf8",
            "x": 0.0,
            "y": 0.0,
            "w": 150.0,
            "h": 46.0,
            "shape": "ellipse",
        }
    ]
    node_ids: set[str] = {"__WAN__"}

    def _add_host_node(h: HostRecord, dx: float, dy: float) -> None:
        sp = ov_pos.get(h.ip)
        x = float(sp[0]) if isinstance(sp, (list, tuple)) and len(sp) == 2 else dx
        y = float(sp[1]) if isinstance(sp, (list, tuple)) and len(sp) == 2 else dy
        ccol = cat_cols.get(h.category, "#38bdf8")
        rcol = risk_cols.get(h.risk_level, ccol)
        border = rcol if h.risk_level in ("critical", "high", "medium") else ccol
        sub = h.summary[:34] if h.summary else (h.vendor[:34] or h.category)
        if h.hypervisor and h.hypervisor.get("role") == "hypervisor":
            sub = f"Hypervisor · {h.hypervisor.get('running_guests', 0)}/{h.hypervisor.get('guest_count', 0)} guests"
        nodes.append({
            "id": h.ip,
            "ip": h.ip,
            "label": h.display_name()[:26],
            "subtitle": sub,
            "category": h.category,
            "risk": h.risk_level,
            "color": ccol,
            "border": border,
            "x": round(x, 1),
            "y": round(y, 1),
            "w": 190.0,
            "h": 62.0,
            "shape": "rect",
            "hypervisor_role": (h.hypervisor or {}).get("role", ""),
        })
        node_ids.add(h.ip)

    # Tier 1: Gateway
    if gw_host:
        _add_host_node(gw_host, 0.0, 120.0)
    else:
        nodes.append({
            "id": "__GW__",
            "ip": gateway_ip or "Gateway",
            "label": f"Gateway ({gateway_ip or 'LAN'})",
            "subtitle": "Default Router",
            "category": "router_gw",
            "risk": "clean",
            "color": "#2563eb",
            "border": "#64748b",
            "x": 0.0,
            "y": 120.0,
            "w": 190.0,
            "h": 58.0,
            "shape": "rect",
        })
        node_ids.add("__GW__")

    # Tier 2: Switches, APs, DNS, Hypervisors
    if infra_hosts:
        spacing = 225.0
        start_x = -((len(infra_hosts) - 1) * spacing) / 2.0
        for idx, h in enumerate(infra_hosts):
            _add_host_node(h, start_x + idx * spacing, 265.0)

    # Tier 3: Clients / VMs / LXCs
    client_y0 = 420.0 if infra_hosts else 270.0
    cols = max(4, min(8, int(math.ceil(math.sqrt(max(1, len(client_hosts)) * 1.5)))))
    col_gap, row_gap = 215.0, 96.0
    for idx, h in enumerate(client_hosts):
        row = idx // cols
        col_i = idx % cols
        row_cnt = min(cols, len(client_hosts) - row * cols)
        sx = -((row_cnt - 1) * col_gap) / 2.0
        _add_host_node(h, sx + col_i * col_gap, client_y0 + row * row_gap)

    # Shift coordinates to strictly positive canvas space for Draw.io / Visio compatibility
    min_x = min(n["x"] - n["w"] / 2.0 for n in nodes)
    min_y = min(n["y"] - n["h"] / 2.0 for n in nodes)
    pad = 60.0
    for n in nodes:
        n["x"] = round(n["x"] - min_x + pad, 1)
        n["y"] = round(n["y"] - min_y + pad, 1)

    edges: list[dict[str, str]] = [
        {"source": "__WAN__", "target": gw_key, "link_type": "wan", "label": "WAN", "color": "#38bdf8"}
    ]
    for h in active:
        if h is gw_host:
            continue
        parent_ip, ltype, plbl = _resolve_link(h)
        if parent_ip not in node_ids:
            parent_ip = gw_key
        if h.category == "router_gw":
            ecol = "#f59e0b"
        elif ltype == "wifi":
            ecol = "#a855f7"
        elif ltype == "vm":
            ecol = "#8b5cf6"
        else:
            ecol = "#22c55e" if (plbl or parent_ip != gw_key) else "#38bdf8"
        edges.append({
            "source": parent_ip,
            "target": h.ip,
            "link_type": ltype,
            "label": plbl or ("Wi-Fi" if ltype == "wifi" else ""),
            "color": ecol,
        })
        if h.upnp_forwards:
            edges.append({
                "source": "__WAN__",
                "target": h.ip,
                "link_type": "wan_fwd",
                "label": f"UPnP ({len(h.upnp_forwards)})",
                "color": "#f97316",
            })

    return {"nodes": nodes, "edges": edges, "gateway_key": gw_key}


def export_topology_drawio(
    hosts: list[HostRecord],
    gateway_ip: str = "",
    overrides: dict[str, Any] | None = None,
    category_colors: dict[str, str] | None = None,
) -> str:
    """Generate a standard editable diagrams.net / Draw.io `.drawio` mxGraph XML document."""
    model = build_topology_graph_model(hosts, gateway_ip=gateway_ip, overrides=overrides, category_colors=category_colors)
    cells: list[str] = ['      <mxCell id="0"/>', '      <mxCell id="1" parent="0"/>']
    id_map: dict[str, str] = {}

    for idx, n in enumerate(model["nodes"], start=2):
        cid = f"n{idx}"
        id_map[n["id"]] = cid
        x = round(n["x"] - n["w"] / 2.0, 1)
        y = round(n["y"] - n["h"] / 2.0, 1)
        if n["shape"] == "ellipse":
            style = (
                f"ellipse;whiteSpace=wrap;html=1;fillColor=#1e293b;strokeColor={n['border']};"
                "strokeWidth=2;fontColor=#38bdf8;fontStyle=1;fontSize=12;"
            )
            val = html.escape(n["label"])
        else:
            style = (
                f"rounded=1;whiteSpace=wrap;html=1;arcSize=12;fillColor=#111c32;strokeColor={n['border']};"
                "strokeWidth=2;fontColor=#f8fafc;align=left;spacingLeft=10;fontSize=11;"
            )
            val = html.escape(
                f"<b>{html.escape(n['label'])}</b><br/>"
                f"<font color='#94a3b8'>{html.escape(n['ip'])}</font><br/>"
                f"<font color='#64748b' style='font-size:9px'>{html.escape(n['subtitle'])}</font>"
            )
        cells.append(
            f'      <mxCell id="{cid}" value="{val}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{n["w"]}" height="{n["h"]}" as="geometry"/>'
            f"</mxCell>"
        )

    edge_idx = len(model["nodes"]) + 10
    for e in model["edges"]:
        src = id_map.get(e["source"])
        tgt = id_map.get(e["target"])
        if not src or not tgt:
            continue
        edge_idx += 1
        dashed = "dashed=1;" if e["link_type"] in ("wifi", "wan_fwd", "vm") else ""
        style = (
            f"edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;"
            f"strokeColor={e['color']};strokeWidth=1.8;{dashed}fontColor=#cbd5e1;fontSize=10;"
        )
        lbl = html.escape(e["label"])
        cells.append(
            f'      <mxCell id="e{edge_idx}" value="{lbl}" style="{style}" edge="1" parent="1" source="{src}" target="{tgt}">'
            f'<mxGeometry relative="1" as="geometry"/>'
            f"</mxCell>"
        )

    max_x = max((n["x"] + n["w"] for n in model["nodes"]), default=1200) + 120
    max_y = max((n["y"] + n["h"] for n in model["nodes"]), default=800) + 120
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="LANsCAN" agent="LANsCAN" version="1.6.0">\n'
        '  <diagram id="lanscan-topology" name="LANsCAN Network Topology">\n'
        f'    <mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
        f'fold="1" page="1" pageScale="1" pageWidth="{int(max_x)}" pageHeight="{int(max_y)}" background="#0b1120">\n'
        "      <root>\n"
        + "\n".join(cells)
        + "\n      </root>\n"
        "    </mxGraphModel>\n"
        "  </diagram>\n"
        "</mxfile>\n"
    )


def _mermaid_id(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_]", "_", raw)
    return ("h_" + s) if (not s or s[0].isdigit()) else s


def _mermaid_label(text: str) -> str:
    return (text or "").replace('"', "'").replace("[", "(").replace("]", ")").replace("\n", " ")


def export_topology_mermaid(
    hosts: list[HostRecord],
    gateway_ip: str = "",
    overrides: dict[str, Any] | None = None,
    category_colors: dict[str, str] | None = None,
) -> str:
    """Generate a clean Mermaid `flowchart TD` diagram ready for GitHub, Obsidian, Notion, or Confluence."""
    model = build_topology_graph_model(hosts, gateway_ip=gateway_ip, overrides=overrides, category_colors=category_colors)
    lines: list[str] = [
        "flowchart TD",
        "    classDef wan fill:#1e293b,stroke:#38bdf8,color:#38bdf8,stroke-width:2px;",
        "    classDef infra fill:#0f172a,stroke:#0ea5e9,color:#f8fafc,stroke-width:2px;",
        "    classDef hypervisor fill:#1e1b4b,stroke:#8b5cf6,color:#f8fafc,stroke-width:2px;",
        "    classDef riskHigh fill:#3f1219,stroke:#ef4444,color:#fecaca,stroke-width:2.5px;",
        "    classDef client fill:#111c32,stroke:#334155,color:#e2e8f0;",
    ]
    id_map: dict[str, str] = {}
    for n in model["nodes"]:
        mid = _mermaid_id(n["id"])
        id_map[n["id"]] = mid
        if n["shape"] == "ellipse":
            lines.append(f'    {mid}(["{_mermaid_label(n["label"])}"]):::wan')
            continue
        lbl = f'{_mermaid_label(n["label"])} ({_mermaid_label(n["ip"])})'
        cls = "client"
        if n["risk"] in ("critical", "high"):
            cls = "riskHigh"
        elif n.get("hypervisor_role") == "hypervisor":
            cls = "hypervisor"
        elif n["category"] in ("router_gw", "switch_ap", "dns_server"):
            cls = "infra"
        lines.append(f'    {mid}["{lbl}"]:::{cls}')

    for e in model["edges"]:
        s = id_map.get(e["source"])
        t = id_map.get(e["target"])
        if not s or not t:
            continue
        lbl = _mermaid_label(e["label"])
        is_dashed = e["link_type"] in ("wifi", "wan_fwd", "vm")
        if lbl:
            arrow = f"-. {lbl} .->" if is_dashed else f"-- {lbl} -->"
        else:
            arrow = "-.->" if is_dashed else "-->"
        lines.append(f"    {s} {arrow} {t}")

    return "\n".join(lines) + "\n"


def build_topology_vsdx_bytes(
    hosts: list[HostRecord],
    gateway_ip: str = "",
    overrides: dict[str, Any] | None = None,
    category_colors: dict[str, str] | None = None,
) -> bytes:
    """Build a valid ECMA-376 OpenXML Microsoft Visio (`.vsdx`) archive in memory using pure stdlib `zipfile`."""
    model = build_topology_graph_model(hosts, gateway_ip=gateway_ip, overrides=overrides, category_colors=category_colors)

    # Convert pixel coordinates to Visio inches (96 px = 1 inch), flipping Y-axis (Visio origin is bottom-left)
    scale = 1.0 / 96.0
    max_x_in = max((n["x"] + n["w"] / 2.0) * scale for n in model["nodes"]) + 1.0
    max_y_in = max((n["y"] + n["h"] / 2.0) * scale for n in model["nodes"]) + 1.0
    page_w = max(11.0, round(max_x_in, 2))
    page_h = max(8.5, round(max_y_in, 2))

    shapes_xml: list[str] = []
    connects_xml: list[str] = []
    sid_map: dict[str, int] = {}
    pos_in_map: dict[str, tuple[float, float]] = {}

    next_id = 1
    for n in model["nodes"]:
        sid = next_id
        next_id += 1
        sid_map[n["id"]] = sid
        cx = round(n["x"] * scale, 3)
        cy = round(page_h - (n["y"] * scale), 3)
        w = round(n["w"] * scale, 3)
        h = round(n["h"] * scale, 3)
        pos_in_map[n["id"]] = (cx, cy)
        txt = html.escape(f"{n['label']}\n{n['ip']}" if n["ip"] != "WAN" else n["label"])
        fill = "#1E293B" if n["shape"] == "ellipse" else "#111C32"
        stroke = n["border"].upper()
        shapes_xml.append(
            f'    <Shape ID="{sid}" Type="Shape" NameU="Node_{sid}">\n'
            f'      <Cell N="PinX" V="{cx}"/><Cell N="PinY" V="{cy}"/>\n'
            f'      <Cell N="Width" V="{w}"/><Cell N="Height" V="{h}"/>\n'
            f'      <Cell N="LocPinX" V="{round(w / 2.0, 3)}"/><Cell N="LocPinY" V="{round(h / 2.0, 3)}"/>\n'
            f'      <Cell N="FillForegnd" V="{fill}"/><Cell N="LineColor" V="{stroke}"/>\n'
            f'      <Section N="Character"><Row IX="0"><Cell N="Color" V="#F8FAFC"/><Cell N="Size" V="0.11"/></Row></Section>\n'
            f'      <Section N="Geometry" IX="0">\n'
            f'        <Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>\n'
            f'        <Row T="LineTo" IX="2"><Cell N="X" V="{w}"/><Cell N="Y" V="0"/></Row>\n'
            f'        <Row T="LineTo" IX="3"><Cell N="X" V="{w}"/><Cell N="Y" V="{h}"/></Row>\n'
            f'        <Row T="LineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="{h}"/></Row>\n'
            f'        <Row T="LineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>\n'
            f'      </Section>\n'
            f'      <Text>{txt}</Text>\n'
            f"    </Shape>"
        )

    for e in model["edges"]:
        s_sid = sid_map.get(e["source"])
        t_sid = sid_map.get(e["target"])
        if not s_sid or not t_sid:
            continue
        eid = next_id
        next_id += 1
        bx, by = pos_in_map[e["source"]]
        ex, ey = pos_in_map[e["target"]]
        dx = round(ex - bx, 3)
        dy = round(ey - by, 3)
        lpat = "2" if e["link_type"] in ("wifi", "wan_fwd", "vm") else "1"
        elbl = html.escape(e["label"])
        shapes_xml.append(
            f'    <Shape ID="{eid}" Type="Shape" NameU="Link_{eid}">\n'
            f'      <Cell N="ObjType" V="2"/>\n'
            f'      <Cell N="BeginX" V="{bx}"/><Cell N="BeginY" V="{by}"/>\n'
            f'      <Cell N="EndX" V="{ex}"/><Cell N="EndY" V="{ey}"/>\n'
            f'      <Cell N="LineColor" V="{e["color"].upper()}"/><Cell N="LinePattern" V="{lpat}"/>\n'
            f'      <Section N="Geometry" IX="0">\n'
            f'        <Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>\n'
            f'        <Row T="LineTo" IX="2"><Cell N="X" V="{dx}"/><Cell N="Y" V="{dy}"/></Row>\n'
            f'      </Section>\n'
            + (f"      <Text>{elbl}</Text>\n" if elbl else "")
            + "    </Shape>"
        )
        connects_xml.append(
            f'    <Connect FromSheet="{eid}" FromCell="BeginX" ToSheet="{s_sid}" ToCell="PinX"/>'
        )
        connects_xml.append(
            f'    <Connect FromSheet="{eid}" FromCell="EndX" ToSheet="{t_sid}" ToCell="PinX"/>'
        )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
        '  <Default Extension="xml" ContentType="application/xml"/>\n'
        '  <Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>\n'
        '  <Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>\n'
        '  <Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/>\n'
        "</Types>\n"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>\n'
        "</Relationships>\n"
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        '  <DocumentProperties><Title>LANsCAN Network Topology</Title><Creator>LANsCAN</Creator></DocumentProperties>\n'
        "</VisioDocument>\n"
    )
    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>\n'
        "</Relationships>\n"
    )
    pages_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Pages xmlns="http://schemas.microsoft.com/office/visio/2012/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        '  <Page ID="0" NameU="LANsCAN Topology" Name="LANsCAN Topology">\n'
        f'    <PageSheet><Cell N="PageWidth" V="{page_w}"/><Cell N="PageHeight" V="{page_h}"/></PageSheet>\n'
        '    <Rel r:id="rId1"/>\n'
        "  </Page>\n"
        "</Pages>\n"
    )
    pages_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/>\n'
        "</Relationships>\n"
    )
    page1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">\n'
        "  <Shapes>\n"
        + "\n".join(shapes_xml)
        + "\n  </Shapes>\n"
        "  <Connects>\n"
        + "\n".join(connects_xml)
        + "\n  </Connects>\n"
        "</PageContents>\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("visio/document.xml", doc_xml)
        zf.writestr("visio/_rels/document.xml.rels", doc_rels)
        zf.writestr("visio/pages/pages.xml", pages_xml)
        zf.writestr("visio/pages/_rels/pages.xml.rels", pages_rels)
        zf.writestr("visio/pages/page1.xml", page1_xml)
    return buf.getvalue()


def export_topology_vsdx(
    hosts: list[HostRecord],
    out_path: str,
    gateway_ip: str = "",
    overrides: dict[str, Any] | None = None,
    category_colors: dict[str, str] | None = None,
) -> str:
    """Write a `.vsdx` Visio topology diagram file to `out_path` and return the saved path."""
    data = build_topology_vsdx_bytes(hosts, gateway_ip=gateway_ip, overrides=overrides, category_colors=category_colors)
    with open(out_path, "wb") as f:
        f.write(data)
    return out_path
