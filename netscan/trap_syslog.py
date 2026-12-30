"""Built-In Syslog (RFC 3164 / RFC 5424) & SNMP Trap (v1 / v2c) Receiver (Pure Python Stdlib).

Listens on configurable UDP ports (default unprivileged 5514 for Syslog, 1162 for SNMP Traps;
or 514 / 162 when permitted) to capture instant hardware alerts pushed by switches, routers,
UPS appliances, NAS units, and servers (port linkDown, auth failures, RAID/PSU faults).
"""

from __future__ import annotations

import datetime
import re
import socket
import threading
from typing import Any, Callable

from .snmp_portmap import _decode_oid, _read_tlv, parse_snmp_getresponse, _encode_int, _encode_seq, _encode_str

SYSLOG_SEVERITIES: dict[int, tuple[str, str]] = {
    0: ("EMERGENCY", "critical"),
    1: ("ALERT", "critical"),
    2: ("CRITICAL", "critical"),
    3: ("ERROR", "high"),
    4: ("WARNING", "medium"),
    5: ("NOTICE", "low"),
    6: ("INFO", "low"),
    7: ("DEBUG", "low"),
}

SNMP_GENERIC_TRAPS: dict[int, tuple[str, str]] = {
    0: ("coldStart", "medium"),
    1: ("warmStart", "medium"),
    2: ("linkDown", "high"),
    3: ("linkUp", "low"),
    4: ("authenticationFailure", "high"),
    5: ("egpNeighborLoss", "high"),
    6: ("enterpriseSpecific", "medium"),
}

_WELL_KNOWN_TRAP_OIDS: dict[str, tuple[str, str]] = {
    "1.3.6.1.6.3.1.1.5.1": ("coldStart", "medium"),
    "1.3.6.1.6.3.1.1.5.2": ("warmStart", "medium"),
    "1.3.6.1.6.3.1.1.5.3": ("linkDown", "high"),
    "1.3.6.1.6.3.1.1.5.4": ("linkUp", "low"),
    "1.3.6.1.6.3.1.1.5.5": ("authenticationFailure", "high"),
}

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)


def parse_syslog_packet(data: bytes, src_ip: str = "") -> dict[str, Any]:
    """Parse an RFC 3164 or RFC 5424 Syslog UDP datagram into a structured alert dict."""
    text = (data or b"").decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " ")
    facility = 1
    sev_num = 6
    body = text
    m = _PRI_RE.match(text)
    if m:
        pri = int(m.group(1))
        facility = pri >> 3
        sev_num = pri & 0x07
        body = m.group(2).strip()

    sev_name, lanscan_sev = SYSLOG_SEVERITIES.get(sev_num, ("INFO", "low"))
    # RFC 5424 starts with version digit e.g. "1 2026-12-30T..."
    app_hint = ""
    if body.startswith("1 "):
        parts = body.split(" ", 6)
        if len(parts) >= 7:
            app_hint = f"{parts[2]} {parts[3]}".strip()
            body = parts[6].strip()
    else:
        # RFC 3164 optional timestamp "Dec 30 21:00:00 host tag: msg"
        m3164 = re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+(.*)$", body)
        if m3164:
            app_hint = m3164.group(1)
            body = m3164.group(2).strip()

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "kind": "SYSLOG",
        "src_ip": src_ip,
        "facility": facility,
        "severity_code": sev_num,
        "severity_label": sev_name,
        "severity": lanscan_sev,
        "source_tag": app_hint,
        "message": body[:320],
    }


def parse_snmp_trap_packet(data: bytes, src_ip: str = "") -> dict[str, Any] | None:
    """Parse an SNMPv1 Trap-PDU (0xA4) or SNMPv2c Trap2-PDU (0xA7) packet into a structured alert dict."""
    try:
        tag, msg, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        _, ver_raw, pos = _read_tlv(msg, 0)
        ver = int.from_bytes(ver_raw, "big") if ver_raw else 0
        _, comm_raw, pos = _read_tlv(msg, pos)
        community = comm_raw.decode("utf-8", errors="ignore")
        pdu_tag, pdu_val, _ = _read_tlv(msg, pos)

        trap_name = "SNMP Trap"
        severity = "medium"
        details: list[str] = []

        if pdu_tag == 0xA4:
            # SNMPv1 Trap-PDU: enterprise OID, agent-addr, generic-trap, specific-trap, time-stamp, varbinds
            _, ent_raw, ppos = _read_tlv(pdu_val, 0)
            ent_oid = _decode_oid(ent_raw)
            _, agent_raw, ppos = _read_tlv(pdu_val, ppos)
            agent_ip = socket.inet_ntoa(agent_raw) if len(agent_raw) == 4 else src_ip
            _, gen_raw, ppos = _read_tlv(pdu_val, ppos)
            gen_code = int.from_bytes(gen_raw, "big") if gen_raw else 6
            _, spec_raw, ppos = _read_tlv(pdu_val, ppos)
            spec_code = int.from_bytes(spec_raw, "big") if spec_raw else 0
            trap_name, severity = SNMP_GENERIC_TRAPS.get(gen_code, (f"trap-{gen_code}", "medium"))
            details.append(f"enterprise={ent_oid} spec={spec_code}")
            if agent_ip and not src_ip:
                src_ip = agent_ip
        elif pdu_tag == 0xA7:
            # SNMPv2c Trap2-PDU: reuse GetResponse parser by rewriting PDU tag to 0xA2
            synth = _encode_seq(0x30, _encode_int(1) + _encode_str(community) + _encode_seq(0xA2, pdu_val))
            vbs = parse_snmp_getresponse(synth)
            for oid, val in vbs:
                if oid == "1.3.6.1.6.3.1.1.4.1.0":
                    val_s = str(val)
                    trap_name, severity = _WELL_KNOWN_TRAP_OIDS.get(val_s, (val_s, "medium"))
                else:
                    details.append(f"{oid}={val}")
        else:
            return None

        return {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "kind": "SNMP_TRAP",
            "src_ip": src_ip,
            "snmp_version": "v1" if ver == 0 else "v2c",
            "community": community,
            "trap_name": trap_name,
            "severity": severity,
            "message": f"{trap_name}" + (f" · {'; '.join(details[:4])}" if details else ""),
        }
    except Exception:
        return None


class SyslogAndTrapReceiver:
    """Thread-safe dual UDP listener for Syslog and SNMP Traps."""

    def __init__(
        self,
        syslog_port: int = 5514,
        trap_port: int = 1162,
        bind_host: str = "0.0.0.0",
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.syslog_port = int(syslog_port)
        self.trap_port = int(trap_port)
        self.bind_host = bind_host
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.running = False
        self.syslog_count = 0
        self.trap_count = 0
        self.recent_alerts: list[dict[str, Any]] = []
        self.bind_errors: list[str] = []

    def ingest_syslog(self, data: bytes, src_ip: str) -> dict[str, Any]:
        rec = parse_syslog_packet(data, src_ip=src_ip)
        with self._lock:
            self.syslog_count += 1
            self.recent_alerts.insert(0, rec)
            del self.recent_alerts[300:]
        if self.on_alert:
            try:
                self.on_alert(rec)
            except Exception:
                pass
        return rec

    def ingest_trap(self, data: bytes, src_ip: str) -> dict[str, Any] | None:
        rec = parse_snmp_trap_packet(data, src_ip=src_ip)
        if not rec:
            return None
        with self._lock:
            self.trap_count += 1
            self.recent_alerts.insert(0, rec)
            del self.recent_alerts[300:]
        if self.on_alert:
            try:
                self.on_alert(rec)
            except Exception:
                pass
        return rec

    def _udp_loop(self, port: int, kind: str) -> None:
        if port <= 0:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.bind_host, port))
            sock.settimeout(1.0)
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if kind == "syslog":
                    self.ingest_syslog(data, addr[0])
                else:
                    self.ingest_trap(data, addr[0])
        except OSError as e:
            with self._lock:
                self.bind_errors.append(f"{kind}:{port} ({e})")
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.bind_errors.clear()
        self.running = True
        if self.syslog_port > 0:
            threading.Thread(target=self._udp_loop, args=(self.syslog_port, "syslog"), daemon=True).start()
        if self.trap_port > 0:
            threading.Thread(target=self._udp_loop, args=(self.trap_port, "trap"), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "syslog_port": self.syslog_port,
                "trap_port": self.trap_port,
                "syslog_count": self.syslog_count,
                "trap_count": self.trap_count,
                "bind_errors": list(self.bind_errors),
                "recent": list(self.recent_alerts[:80]),
            }
