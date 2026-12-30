"""Scheduled Automated Executive Audit Reports & Optional SMTP STARTTLS Mailer (Pure Python Stdlib).

Generates timestamped Executive HTML & JSON audit reports on a configurable schedule
(daily / weekly / hourly) inside `--web` and saves them locally — with optional opt-in
SMTP STARTTLS delivery (zero cloud relay).
"""

from __future__ import annotations

import datetime
import email.message
import os
import smtplib
import ssl
import threading
from typing import Any, Callable

from .exporters import export_executive_html, export_json
from .models import HostRecord
from .storage import CONFIG_DIR

DEFAULT_REPORTS_DIR = os.path.join(CONFIG_DIR, "scheduled_reports")

SCHEDULE_INTERVALS_SEC: dict[str, int] = {
    "hourly": 3600,
    "daily": 86400,
    "weekly": 7 * 86400,
}


def generate_scheduled_report_files(
    hosts: list[HostRecord],
    target_range: str,
    gateway_ip: str = "",
    output_dir: str | None = None,
) -> dict[str, str]:
    """Write timestamped Executive HTML and JSON snapshots into `output_dir`."""
    out_dir = output_dir or DEFAULT_REPORTS_DIR
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = os.path.join(out_dir, f"lanscan_audit_{ts}.html")
    json_path = os.path.join(out_dir, f"lanscan_audit_{ts}.json")
    export_executive_html(hosts, html_path, target_range=target_range, gateway_ip=gateway_ip)
    export_json(hosts, json_path, meta={"target_range": target_range, "gateway_ip": gateway_ip})
    return {"timestamp": ts, "html_path": html_path, "json_path": json_path}


def send_report_via_smtp(
    smtp_host: str,
    smtp_port: int,
    to_addr: str,
    subject: str,
    html_body: str,
    from_addr: str = "",
    username: str = "",
    password: str = "",
    timeout: float = 12.0,
) -> tuple[bool, str]:
    """Opt-in SMTP STARTTLS email delivery for scheduled Executive Audit Reports."""
    if not smtp_host or not to_addr:
        return False, "SMTP host and recipient address are required."
    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr or username or "lanscan@localhost"
    msg["To"] = to_addr
    msg.set_content("Your LANsCAN Executive Audit Report is attached as HTML.")
    msg.add_alternative(html_body, subtype="html")
    try:
        with smtplib.SMTP(smtp_host, int(smtp_port), timeout=timeout) as srv:
            srv.ehlo()
            if srv.has_extn("starttls"):
                srv.starttls(context=ssl.create_default_context())
                srv.ehlo()
            if username and password:
                srv.login(username, password)
            srv.send_message(msg)
        return True, f"Report emailed to {to_addr}"
    except Exception as e:
        return False, str(e)


class ReportScheduler:
    """Background scheduled report generator for `--web` Agent."""

    def __init__(
        self,
        schedule: str,
        get_hosts_fn: Callable[[], tuple[list[HostRecord], str, str]],
        output_dir: str | None = None,
        smtp_config: dict[str, Any] | None = None,
    ) -> None:
        self.schedule = (schedule or "").strip().lower()
        self.interval_sec = SCHEDULE_INTERVALS_SEC.get(self.schedule, 0)
        self.get_hosts_fn = get_hosts_fn
        self.output_dir = output_dir or DEFAULT_REPORTS_DIR
        self.smtp_config = smtp_config or {}
        self._stop = threading.Event()
        self.running = False
        self.last_generated_at = ""
        self.last_html_path = ""
        self.last_error = ""

    def run_once(self) -> dict[str, Any]:
        try:
            hosts, target, gw = self.get_hosts_fn()
            if not hosts:
                return {"skipped": True, "reason": "No hosts scanned yet"}
            files = generate_scheduled_report_files(hosts, target_range=target, gateway_ip=gw, output_dir=self.output_dir)
            self.last_generated_at = datetime.datetime.now().isoformat(timespec="seconds")
            self.last_html_path = files["html_path"]
            self.last_error = ""
            if self.smtp_config.get("host") and self.smtp_config.get("to"):
                with open(files["html_path"], "r", encoding="utf-8", errors="ignore") as f:
                    html_txt = f.read()
                ok, msg = send_report_via_smtp(
                    smtp_host=str(self.smtp_config["host"]),
                    smtp_port=int(self.smtp_config.get("port") or 587),
                    to_addr=str(self.smtp_config["to"]),
                    subject=f"LANsCAN Scheduled Audit Report — {target}",
                    html_body=html_txt,
                    from_addr=str(self.smtp_config.get("from") or ""),
                    username=str(self.smtp_config.get("user") or ""),
                    password=str(self.smtp_config.get("password") or ""),
                )
                if not ok:
                    self.last_error = f"SMTP warning: {msg}"
            return files
        except Exception as e:
            self.last_error = str(e)
            return {"error": str(e)}

    def start(self) -> None:
        if self.running or self.interval_sec <= 0:
            return
        self._stop.clear()
        self.running = True

        def _loop() -> None:
            while not self._stop.wait(self.interval_sec):
                self.run_once()

        threading.Thread(target=_loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "schedule": self.schedule,
            "output_dir": self.output_dir,
            "last_generated_at": self.last_generated_at,
            "last_html_path": self.last_html_path,
            "last_error": self.last_error,
        }
