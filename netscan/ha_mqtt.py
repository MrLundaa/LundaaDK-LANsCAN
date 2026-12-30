"""Home Assistant MQTT Auto-Discovery Publisher (Pure Python Stdlib OASIS MQTT 3.1.1).

Zero external dependencies (no paho-mqtt required). Publishes:
- Per-host Home Assistant `device_tracker` entities (`home` / `not_home`) with rich JSON attributes
  (IP, MAC, vendor, category, switch port, hypervisor parent, risk level, open ports).
- Hub summary `sensor` entities: Online Hosts, Offline Hosts, Security Grade, Security Findings,
  and Down Services.
"""

from __future__ import annotations

import json
import re
import socket
import struct
from typing import Any

from . import __version__
from .exporters import compute_security_grade
from .models import HostRecord
from .security import analyze_network_health

_CONNACK_ERRORS = {
    1: "Unacceptable MQTT protocol version",
    2: "Client identifier rejected",
    3: "MQTT broker unavailable",
    4: "Bad username or password",
    5: "Not authorized by MQTT broker",
}


def encode_remaining_length(length: int) -> bytes:
    """Encode an integer using the OASIS MQTT 3.1.1 variable-byte remaining-length format."""
    if length < 0:
        raise ValueError("Remaining length cannot be negative")
    out = bytearray()
    val = length
    while True:
        encoded = val % 128
        val //= 128
        if val > 0:
            encoded |= 0x80
        out.append(encoded)
        if val == 0:
            break
    return bytes(out)


def _encode_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def build_mqtt_connect_packet(
    client_id: str = "lanscan-hub",
    username: str = "",
    password: str = "",
    keepalive: int = 60,
) -> bytes:
    """Construct a standard OASIS MQTT 3.1.1 CONNECT packet."""
    flags = 0x02  # Clean Session
    payload = _encode_utf8(client_id)
    if username:
        flags |= 0x80
        payload += _encode_utf8(username)
        if password:
            flags |= 0x40
            payload += _encode_utf8(password)
    var_hdr = _encode_utf8("MQTT") + bytes([0x04, flags]) + struct.pack("!H", keepalive)
    body = var_hdr + payload
    return b"\x10" + encode_remaining_length(len(body)) + body


def build_mqtt_publish_packet(topic: str, payload: str | bytes, retain: bool = True) -> bytes:
    """Construct a standard OASIS MQTT 3.1.1 QoS 0 PUBLISH packet."""
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    body = _encode_utf8(topic) + data
    hdr_byte = 0x31 if retain else 0x30
    return bytes([hdr_byte]) + encode_remaining_length(len(body)) + body


class Mqtt311Client:
    """Minimal synchronous pure-stdlib MQTT 3.1.1 QoS-0 publisher."""

    def __init__(
        self,
        host: str,
        port: int = 1883,
        username: str = "",
        password: str = "",
        client_id: str = "lanscan-hub",
        timeout: float = 5.0,
    ) -> None:
        self.host = (host or "").strip()
        self.port = int(port or 1883)
        self.username = username or ""
        self.password = password or ""
        self.client_id = client_id or "lanscan-hub"
        self.timeout = float(timeout)
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        if not self.host:
            raise ValueError("MQTT broker host is required.")
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        pkt = build_mqtt_connect_packet(
            client_id=self.client_id,
            username=self.username,
            password=self.password,
        )
        sock.sendall(pkt)
        resp = sock.recv(4)
        if len(resp) < 4 or resp[0] != 0x20:
            sock.close()
            raise ConnectionError("Invalid MQTT CONNACK response from broker.")
        rc = resp[3]
        if rc != 0:
            sock.close()
            raise PermissionError(_CONNACK_ERRORS.get(rc, f"MQTT CONNACK rejected (code {rc})"))
        self._sock = sock

    def publish(self, topic: str, payload: str | bytes, retain: bool = True) -> None:
        if not self._sock:
            raise RuntimeError("MQTT client is not connected.")
        self._sock.sendall(build_mqtt_publish_packet(topic, payload, retain=retain))

    def disconnect(self) -> None:
        if self._sock:
            try:
                self._sock.sendall(b"\xe0\x00")
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def __enter__(self) -> "Mqtt311Client":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.disconnect()


def _slugify_host_id(host: HostRecord) -> str:
    raw = (host.mac or host.ip or "host").lower()
    return re.sub(r"[^a-z0-9]+", "_", raw).strip("_") or "host"


def build_ha_discovery_messages(
    hosts: list[HostRecord],
    discovery_prefix: str = "homeassistant",
    base_topic: str = "lanscan",
    watched_services: list[dict[str, Any]] | None = None,
) -> list[tuple[str, str, bool]]:
    """Build `(topic, payload, retain)` tuples for Home Assistant MQTT Discovery & live entity states."""
    prefix = (discovery_prefix or "homeassistant").strip().strip("/") or "homeassistant"
    base = (base_topic or "lanscan").strip().strip("/") or "lanscan"
    msgs: list[tuple[str, str, bool]] = []

    hub_device = {
        "identifiers": ["lanscan_hub"],
        "name": "LANsCAN Network Monitor",
        "manufacturer": "LANsCAN (MrLundaa)",
        "model": "LANsCAN Hub",
        "sw_version": __version__,
    }

    online = [h for h in hosts if h.diff_status != "offline"]
    offline = [h for h in hosts if h.diff_status == "offline"]
    grade, _, _ = compute_security_grade(hosts)
    health = analyze_network_health(hosts)
    down_svcs = sum(1 for s in (watched_services or []) if s.get("up") is False)

    # 1) Hub summary sensors
    hub_sensors = [
        ("online_hosts", "LANsCAN Online Hosts", str(len(online)), "mdi:lan-connect", "hosts"),
        ("offline_hosts", "LANsCAN Offline Hosts", str(len(offline)), "mdi:lan-disconnect", "hosts"),
        ("security_grade", "LANsCAN Security Grade", str(grade), "mdi:shield-check", ""),
        ("security_findings", "LANsCAN Security Findings", str(len(health.get("findings") or [])), "mdi:shield-alert", "findings"),
        ("down_services", "LANsCAN Down Services", str(down_svcs), "mdi:server-network-off", "services"),
    ]
    for key, name, val, icon, unit in hub_sensors:
        state_topic = f"{base}/hub/{key}"
        cfg: dict[str, Any] = {
            "name": name,
            "unique_id": f"lanscan_hub_{key}",
            "state_topic": state_topic,
            "icon": icon,
            "device": hub_device,
        }
        if unit:
            cfg["unit_of_measurement"] = unit
        msgs.append((f"{prefix}/sensor/lanscan_hub_{key}/config", json.dumps(cfg, ensure_ascii=False), True))
        msgs.append((state_topic, val, True))

    # 2) Per-host device_tracker entities
    for h in hosts:
        slug = _slugify_host_id(h)
        state_topic = f"{base}/device/{slug}/state"
        attr_topic = f"{base}/device/{slug}/attributes"
        cfg_topic = f"{prefix}/device_tracker/lanscan_{slug}/config"
        tracker_cfg = {
            "name": h.display_name(),
            "unique_id": f"lanscan_dev_{slug}",
            "state_topic": state_topic,
            "json_attributes_topic": attr_topic,
            "payload_home": "home",
            "payload_not_home": "not_home",
            "source_type": "router",
            "device": hub_device,
        }
        state_val = "not_home" if h.diff_status == "offline" else "home"
        attrs = {
            "ip": h.ip,
            "mac": h.mac,
            "vendor": h.vendor,
            "category": h.category,
            "risk_level": h.risk_level,
            "switch_port": h.switch_port,
            "upstream_switch_ip": h.upstream_switch_ip,
            "open_ports": h.open_ports_list()[:20],
            "summary": h.summary[:120],
        }
        if h.hypervisor:
            attrs["hypervisor"] = h.hypervisor
        msgs.append((cfg_topic, json.dumps(tracker_cfg, ensure_ascii=False), True))
        msgs.append((state_topic, state_val, True))
        msgs.append((attr_topic, json.dumps(attrs, ensure_ascii=False), True))

    return msgs


def publish_home_assistant_discovery(
    hosts: list[HostRecord],
    broker_host: str,
    broker_port: int = 1883,
    username: str = "",
    password: str = "",
    discovery_prefix: str = "homeassistant",
    base_topic: str = "lanscan",
    watched_services: list[dict[str, Any]] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Connect to an MQTT broker and publish all Home Assistant discovery configs & live states."""
    msgs = build_ha_discovery_messages(
        hosts=hosts,
        discovery_prefix=discovery_prefix,
        base_topic=base_topic,
        watched_services=watched_services,
    )
    try:
        with Mqtt311Client(
            host=broker_host,
            port=broker_port,
            username=username,
            password=password,
            timeout=timeout,
        ) as cli:
            for topic, payload, retain in msgs:
                cli.publish(topic, payload, retain=retain)
        return {
            "ok": True,
            "published_messages": len(msgs),
            "tracked_hosts": len(hosts),
            "broker": f"{broker_host}:{broker_port}",
            "error": "",
        }
    except Exception as e:
        return {
            "ok": False,
            "published_messages": 0,
            "tracked_hosts": len(hosts),
            "broker": f"{broker_host}:{broker_port}",
            "error": str(e),
        }
