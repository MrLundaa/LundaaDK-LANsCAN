"""Continuous Watchdog Engine, Maintenance Windows, Diff Evaluator, & Webhook Alerter (Discord/Slack/ntfy/Gotify/JSON)."""

from __future__ import annotations

import datetime
import json
import time
import urllib.request
from typing import Any

from .models import HostRecord


def _parse_hhmm(hhmm: str) -> int | None:
    parts = (hhmm or "").strip().split(":")
    if len(parts) != 2:
        return None
    try:
        h, m = int(parts[0]), int(parts[1])
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h * 60 + m
    except ValueError:
        pass
    return None


def is_in_quiet_hours(
    start_hhmm: str,
    end_hhmm: str,
    now_dt: datetime.datetime | None = None,
) -> bool:
    """Return True if current local time falls inside the configured quiet window (supports overnight wrap e.g. 23:00-06:00)."""
    s = _parse_hhmm(start_hhmm)
    e = _parse_hhmm(end_hhmm)
    if s is None or e is None or s == e:
        return False
    dt = now_dt or datetime.datetime.now()
    cur = dt.hour * 60 + dt.minute
    if s < e:
        return s <= cur < e
    return cur >= s or cur < e


def is_host_snoozed(
    host_ip: str,
    host_mac: str,
    snoozed_map: dict[str, float] | None,
    now_ts: float | None = None,
) -> bool:
    """Return True if this host IP or MAC is currently inside an active maintenance snooze window."""
    if not snoozed_map:
        return False
    ts = now_ts if now_ts is not None else time.time()
    for key in (host_ip.strip().lower(), (host_mac or "").strip().lower()):
        if not key:
            continue
        until = snoozed_map.get(key)
        if until is not None and float(until) > ts:
            return True
    return False


def evaluate_watchdog_alerts(
    current_hosts: list[HostRecord],
    previous_hosts: list[HostRecord] | None = None,
    snoozed_hosts: dict[str, float] | None = None,
    quiet_start: str = "",
    quiet_end: str = "",
    quiet_enabled: bool = False,
    now_dt: datetime.datetime | None = None,
) -> list[dict[str, str]]:
    """Detect actionable Watchdog alerts, respecting per-host maintenance snoozes & global quiet hours."""
    if quiet_enabled and is_in_quiet_hours(quiet_start, quiet_end, now_dt=now_dt):
        return []
    alerts: list[dict[str, str]] = []
    online = [h for h in current_hosts if h.diff_status != "offline"]
    prev_by_ip = {h.ip: h for h in (previous_hosts or []) if h.diff_status != "offline"}
    prev_macs = {h.mac.lower() for h in (previous_hosts or []) if h.mac}
    now_ts = (now_dt.timestamp() if now_dt else time.time())

    for h in online:
        if is_host_snoozed(h.ip, h.mac, snoozed_hosts, now_ts=now_ts):
            continue
        # 1) New unknown host joined
        if previous_hosts and h.ip not in prev_by_ip and (not h.mac or h.mac.lower() not in prev_macs):
            alerts.append({
                "severity": "medium",
                "title": f"New device joined: {h.display_name()} ({h.ip})",
                "detail": f"Vendor: {h.vendor or 'Unknown'} · MAC: {h.mac or 'N/A'} · Category: {h.category}",
            })
        # 2) MAC address changed on an existing IP
        prev = prev_by_ip.get(h.ip)
        if prev and prev.mac and h.mac and prev.mac.lower() != h.mac.lower():
            alerts.append({
                "severity": "high",
                "title": f"MAC changed on {h.ip} ({h.display_name()})",
                "detail": f"{prev.mac} -> {h.mac} ({h.vendor or 'Unknown'})",
            })
        # 3) Critical / High active (non-suppressed) security findings
        for f in h.security_findings:
            sev = str(f.get("severity", "")).lower()
            if sev in ("critical", "high"):
                alerts.append({
                    "severity": sev,
                    "title": f"[{sev.upper()}] {f.get('title', 'Security alert')} on {h.ip}",
                    "detail": f"{h.display_name()} — {f.get('detail', '')}",
                })
    return alerts


def send_webhook_alert(
    webhook_url: str,
    title: str,
    lines: list[str],
    severity: str = "high",
) -> tuple[bool, str]:
    """Push Watchdog alerts to Discord, Slack, Telegram, Pushover, Teams, Home Assistant, ntfy.sh, Gotify, or JSON."""
    url = (webhook_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return False, "Invalid webhook URL (must start with http:// or https://)"

    body_text = "\n".join(lines[:15])
    url_l = url.lower()
    headers = {"User-Agent": "LANsCAN-Watchdog/1.6"}

    try:
        if "discord.com/api/webhooks" in url_l or "discordapp.com/api/webhooks" in url_l:
            color = 0xEF4444 if severity == "critical" else (0xF97316 if severity == "high" else 0xF59E0B)
            payload = json.dumps({
                "username": "LANsCAN Watchdog",
                "embeds": [{"title": title, "description": body_text[:3800], "color": color}],
            }).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif "hooks.slack.com" in url_l:
            payload = json.dumps({"text": f"*{title}*\n{body_text}"}).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif "api.telegram.org/bot" in url_l:
            import urllib.parse as _up
            parsed = _up.urlparse(url)
            qs = _up.parse_qs(parsed.query)
            chat_id = (qs.get("chat_id") or [""])[0]
            clean_url = _up.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
            if not clean_url.lower().endswith("/sendmessage"):
                clean_url = clean_url.rstrip("/") + "/sendMessage"
            url = clean_url
            payload = json.dumps({
                "chat_id": chat_id,
                "text": f"{title}\n{body_text}"[:4000],
            }).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif "api.pushover.net/1/messages.json" in url_l:
            import urllib.parse as _up
            parsed = _up.urlparse(url)
            qs = _up.parse_qs(parsed.query)
            url = _up.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
            payload = _up.urlencode({
                "token": (qs.get("token") or [""])[0],
                "user": (qs.get("user") or [""])[0],
                "title": title[:250],
                "message": body_text[:1024],
                "priority": "1" if severity in ("critical", "high") else "0",
            }).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif "webhook.office.com" in url_l or "powerplatform.com" in url_l:
            payload = json.dumps({
                "@type": "MessageCard",
                "summary": title,
                "themeColor": "EF4444" if severity == "critical" else "F97316",
                "title": title,
                "text": body_text.replace("\n", "<br>"),
            }).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif "ntfy.sh" in url_l or "/ntfy/" in url_l:
            payload = body_text.encode("utf-8")
            headers["Title"] = title[:120]
            headers["Priority"] = "urgent" if severity == "critical" else ("high" if severity == "high" else "default")
            headers["Tags"] = "shield,warning"
        elif "/message" in url_l and "token=" in url_l:
            # Gotify webhook
            payload = json.dumps({
                "title": title,
                "message": body_text,
                "priority": 8 if severity in ("critical", "high") else 5,
            }).encode("utf-8")
            headers["Content-Type"] = "application/json"
        else:
            payload = json.dumps({
                "source": "LANsCAN",
                "severity": severity,
                "title": title,
                "message": body_text,
                "alerts": lines,
            }).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)
