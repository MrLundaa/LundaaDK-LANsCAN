"""Continuous Watchdog Engine, Maintenance Windows, Diff Evaluator, & Webhook Alerter (Discord/Slack/ntfy/Gotify/JSON)."""

from __future__ import annotations

import datetime
import ipaddress
import json
import time
import urllib.parse
import urllib.request

from .models import HostRecord


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_local_or_private_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return False
    if h == "localhost" or h.endswith((".local", ".lan", ".internal")):
        return True
    try:
        addr = ipaddress.ip_address(h)
        if addr.version == 4:
            # RFC1918, loopback, link-local, or CGNAT/Tailscale 100.64.0.0/10
            return bool(
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr in ipaddress.IPv4Network("100.64.0.0/10")
            )
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def validate_remote_http_url(raw_url: str, label: str = "URL") -> str | None:
    """Allow HTTPS anywhere and HTTP only for private LAN/VPN/local hosts; reject embedded credentials."""
    url = (raw_url or "").strip()
    if not url:
        return None
    if any(ch in url for ch in ("\r", "\n")):
        return f"{label} contains invalid line breaks."
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return f"Invalid {label}."
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return f"{label} must use HTTP or HTTPS."
    if parsed.username is not None or parsed.password is not None:
        return f"{label} must not embed credentials in the URL."
    host = (parsed.hostname or "").strip()
    if not host:
        return f"{label} must contain a host."
    if scheme == "https":
        return None
    if _is_local_or_private_host(host):
        return None
    return f"Remote {label}s must use HTTPS. HTTP is allowed only for a local/private LAN or VPN address."


def build_watchdog_snapshot(hosts: list[HostRecord]) -> dict[str, list[str]]:
    """Build a deduplication snapshot of currently active hosts and HIGH/CRITICAL finding keys."""
    host_keys: set[str] = set()
    finding_keys: set[str] = set()
    for h in hosts:
        if h.diff_status == "offline":
            continue
        hkey = (h.mac or h.ip).strip().lower()
        if hkey:
            host_keys.add(hkey)
        for f in h.security_findings:
            sev = str(f.get("severity", "")).lower()
            if sev in ("critical", "high"):
                cat = str(f.get("category", "")).strip().lower()
                title = str(f.get("title", "")).strip().lower()
                finding_keys.add(f"{hkey}|{cat}|{title}")
    return {
        "hosts": sorted(host_keys),
        "findings": sorted(finding_keys),
    }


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
    previous_snapshot: dict[str, list[str]] | None = None,
    report_new_hosts: bool | None = None,
) -> list[dict[str, str]]:
    """Detect actionable Watchdog alerts, respecting snoozes, quiet hours, and deduplication snapshots."""
    if quiet_enabled and is_in_quiet_hours(quiet_start, quiet_end, now_dt=now_dt):
        return []
    alerts: list[dict[str, str]] = []
    online = [h for h in current_hosts if h.diff_status != "offline"]
    prev_by_ip = {h.ip: h for h in (previous_hosts or []) if h.diff_status != "offline"}
    prev_macs = {h.mac.lower() for h in (previous_hosts or []) if h.mac}
    seen_hosts = {str(x).lower() for x in (previous_snapshot or {}).get("hosts", []) if x}
    seen_findings = {str(x).lower() for x in (previous_snapshot or {}).get("findings", []) if x}
    should_report_new = bool(previous_hosts) if report_new_hosts is None else bool(report_new_hosts)
    now_ts = (now_dt.timestamp() if now_dt else time.time())

    for h in online:
        if is_host_snoozed(h.ip, h.mac, snoozed_hosts, now_ts=now_ts):
            continue
        hkey = (h.mac or h.ip).strip().lower()
        # 1) New unknown host joined
        if should_report_new and h.ip not in prev_by_ip and (not h.mac or h.mac.lower() not in prev_macs) and hkey not in seen_hosts:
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
                cat = str(f.get("category", "")).strip().lower()
                title = str(f.get("title", "")).strip().lower()
                fkey = f"{hkey}|{cat}|{title}"
                if fkey in seen_findings:
                    continue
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
    err = validate_remote_http_url(url, label="Webhook URL")
    if err:
        return False, err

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
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(req, timeout=6.0) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)
