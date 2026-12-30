"""Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Engine (Pure Python Stdlib).

Uses Inverse Distance Weighting (IDW) over normalized [0..1] x [0..1] floorplan
coordinates so users can upload any PNG/JPG floorplan (or use the blank room grid),
tap rooms to record live Wi-Fi RSSI dBm + optional LAN speed, and render a smooth
color-graded signal & dead-zone heatmap regardless of router/AP vendor.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass
class HeatmapSample:
    x: float           # Normalized 0.0 .. 1.0 (left -> right)
    y: float           # Normalized 0.0 .. 1.0 (top -> bottom)
    rssi_dbm: int      # Typically -30 (excellent) to -95 (dead zone)
    label: str = ""
    speed_mbps: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "x": round(self.x, 4),
            "y": round(self.y, 4),
            "rssi_dbm": int(self.rssi_dbm),
            "label": self.label,
            "speed_mbps": round(self.speed_mbps, 1),
        }


def rssi_quality_label(dbm: float) -> str:
    if dbm >= -55:
        return "Excellent"
    if dbm >= -67:
        return "Good"
    if dbm >= -75:
        return "Fair"
    if dbm >= -84:
        return "Weak"
    return "Dead Zone"


def rssi_to_rgba(dbm: float, alpha: int = 165) -> tuple[int, int, int, int]:
    """Map Wi-Fi RSSI (-35 dBm .. -90 dBm) to a smooth Green -> Yellow -> Orange -> Red RGBA color."""
    clamped = max(-90.0, min(-35.0, float(dbm)))
    # t = 1.0 at -35 dBm (best), 0.0 at -90 dBm (worst)
    t = (clamped - (-90.0)) / 55.0
    if t >= 0.65:
        # Green (#22c55e) <-> Lime-Yellow (#eab308)
        u = (t - 0.65) / 0.35
        r = int(234 + (34 - 234) * u)
        g = int(179 + (197 - 179) * u)
        b = int(8 + (94 - 8) * u)
    elif t >= 0.35:
        # Orange (#f97316) <-> Yellow (#eab308)
        u = (t - 0.35) / 0.30
        r = int(249 + (234 - 249) * u)
        g = int(115 + (179 - 115) * u)
        b = int(22 + (8 - 22) * u)
    else:
        # Red (#ef4444) <-> Orange (#f97316)
        u = t / 0.35
        r = int(239 + (249 - 239) * u)
        g = int(68 + (115 - 68) * u)
        b = int(68 + (22 - 68) * u)
    return (max(0, min(255, r)), max(0, min(255, g)), max(0, min(255, b)), max(0, min(255, alpha)))


def interpolate_heatmap_grid(
    samples: list[HeatmapSample],
    cols: int = 56,
    rows: int = 40,
    power: float = 2.2,
) -> list[list[float]]:
    """Interpolate a 2D RSSI grid using Inverse Distance Weighting (IDW)."""
    if not samples or cols <= 0 or rows <= 0:
        return []
    grid: list[list[float]] = []
    eps = 1e-6
    for r in range(rows):
        ny = (r + 0.5) / rows
        row_vals: list[float] = []
        for c in range(cols):
            nx = (c + 0.5) / cols
            num = 0.0
            den = 0.0
            exact: float | None = None
            for s in samples:
                dx = nx - s.x
                dy = ny - s.y
                d2 = dx * dx + dy * dy
                if d2 < eps:
                    exact = float(s.rssi_dbm)
                    break
                w = 1.0 / (math.pow(d2, power * 0.5))
                num += w * float(s.rssi_dbm)
                den += w
            row_vals.append(exact if exact is not None else (num / den if den > 0 else -75.0))
        grid.append(row_vals)
    return grid


def summarize_heatmap(samples: list[HeatmapSample], grid: list[list[float]] | None = None) -> dict[str, Any]:
    """Compute coverage breakdown (Strong / Fair / Dead-Zone %) and plain-English Wi-Fi placement advice."""
    if not samples:
        return {
            "sample_count": 0,
            "avg_dbm": 0.0,
            "min_dbm": 0,
            "max_dbm": 0,
            "strong_pct": 0.0,
            "fair_pct": 0.0,
            "weak_pct": 0.0,
            "advice": "Tap rooms on the floorplan to record Wi-Fi signal samples.",
        }

    g = grid if grid is not None else interpolate_heatmap_grid(samples, cols=32, rows=24)
    flat = [v for row in g for v in row] if g else [float(s.rssi_dbm) for s in samples]
    total = max(1, len(flat))
    strong = sum(1 for v in flat if v >= -65.0)
    fair = sum(1 for v in flat if -75.0 <= v < -65.0)
    weak = total - strong - fair

    rssis = [s.rssi_dbm for s in samples]
    avg_dbm = round(sum(rssis) / len(rssis), 1)
    worst = min(samples, key=lambda s: s.rssi_dbm)
    strong_pct = round(strong * 100.0 / total, 1)
    fair_pct = round(fair * 100.0 / total, 1)
    weak_pct = round(weak * 100.0 / total, 1)

    if weak_pct >= 25.0:
        spot = worst.label or f"({worst.x:.2f}, {worst.y:.2f})"
        advice = f"Significant Wi-Fi dead zone ({weak_pct:.0f}% weak area, worst {worst.rssi_dbm} dBm near {spot}) — consider adding a wired Access Point or mesh node nearby."
    elif weak_pct >= 10.0:
        advice = f"Good overall coverage ({strong_pct:.0f}% strong) with minor edge fade ({weak_pct:.0f}% weak). Elevating or centering the AP can smooth corners."
    else:
        advice = f"Excellent whole-floor Wi-Fi coverage ({strong_pct:.0f}% strong, avg {avg_dbm} dBm)."

    return {
        "sample_count": len(samples),
        "avg_dbm": avg_dbm,
        "min_dbm": min(rssis),
        "max_dbm": max(rssis),
        "strong_pct": strong_pct,
        "fair_pct": fair_pct,
        "weak_pct": weak_pct,
        "advice": advice,
    }
