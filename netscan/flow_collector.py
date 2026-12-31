"""NetFlow v5 & sFlow v5 Bandwidth Top-Talkers Collector (Pure Python Stdlib).

Listens on UDP 2055 (NetFlow v5) and/or UDP 6343 (sFlow v5) to decode live router/switch
flow exports and identify which LAN hosts and ports are consuming the most bandwidth.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from typing import Any


_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP"}


def parse_netflow_v5(data: bytes) -> list[dict[str, Any]]:
    """Decode a NetFlow v5 UDP packet (24-byte header + N x 48-byte flow records)."""
    if not data or len(data) < 24:
        return []
    ver, count = struct.unpack("!HH", data[:4])
    if ver != 5 or count <= 0:
        return []
    flows: list[dict[str, Any]] = []
    max_rec = min(count, (len(data) - 24) // 48)
    for i in range(max_rec):
        off = 24 + i * 48
        rec = data[off : off + 48]
        src_ip = socket.inet_ntoa(rec[0:4])
        dst_ip = socket.inet_ntoa(rec[4:8])
        pkts, octets = struct.unpack("!II", rec[16:24])
        src_port, dst_port = struct.unpack("!HH", rec[32:36])
        proto = rec[38]
        flows.append({
            "kind": "netflow_v5",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": _PROTO_NAMES.get(proto, str(proto)),
            "packets": pkts,
            "bytes": octets,
        })
    return flows


def parse_sflow_v5(data: bytes) -> list[dict[str, Any]]:
    """Decode raw Ethernet/IPv4 packet header samples inside an sFlow v5 datagram (RFC 3176 / sFlow.org)."""
    if not data or len(data) < 28:
        return []
    try:
        ver, addr_type = struct.unpack("!II", data[:8])
        if ver != 5:
            return []
        # Skip agent IP (4 bytes for IPv4, 16 for IPv6) + sub_agent_id(4) + seq(4) + uptime(4) + num_samples(4)
        pos = 8 + (4 if addr_type == 1 else 16) + 12
        if pos + 4 > len(data):
            return []
        num_samples = struct.unpack("!I", data[pos : pos + 4])[0]
        pos += 4
        flows: list[dict[str, Any]] = []
        for _ in range(min(num_samples, 64)):
            if pos + 8 > len(data):
                break
            sample_fmt, sample_len = struct.unpack("!II", data[pos : pos + 8])
            pos += 8
            sample_end = min(len(data), pos + sample_len)
            # Standard Flow Sample (format == 1)
            if sample_fmt == 1 and pos + 32 <= sample_end:
                _seq, _src_id, sampling_rate, _pool, _drops, _in_if, _out_if, num_recs = struct.unpack(
                    "!IIIIIIII", data[pos : pos + 32]
                )
                rpos = pos + 32
                sampling_rate = max(1, sampling_rate)
                for _ in range(min(num_recs, 16)):
                    if rpos + 8 > sample_end:
                        break
                    rfmt, rlen = struct.unpack("!II", data[rpos : rpos + 8])
                    rpos += 8
                    rend = min(sample_end, rpos + rlen)
                    # Raw Packet Header record (format == 1)
                    if rfmt == 1 and rpos + 16 <= rend:
                        hdr_proto, frame_len, _stripped, hdr_len = struct.unpack("!IIII", data[rpos : rpos + 16])
                        hstart = rpos + 16
                        # Ethernet (hdr_proto == 1), skip 14-byte Ethernet header (+4 if 802.1Q VLAN tag)
                        if hdr_proto == 1 and hstart + 34 <= rend and hdr_len >= 34:
                            eth_type = struct.unpack("!H", data[hstart + 12 : hstart + 14])[0]
                            ip_off = hstart + 14
                            if eth_type == 0x8100 and ip_off + 4 <= rend:
                                eth_type = struct.unpack("!H", data[ip_off + 2 : ip_off + 4])[0]
                                ip_off += 4
                            if eth_type == 0x0800 and ip_off + 20 <= rend:
                                ihl = (data[ip_off] & 0x0F) * 4
                                proto = data[ip_off + 9]
                                src_ip = socket.inet_ntoa(data[ip_off + 12 : ip_off + 16])
                                dst_ip = socket.inet_ntoa(data[ip_off + 16 : ip_off + 20])
                                sp = dp = 0
                                if proto in (6, 17) and ip_off + ihl + 4 <= rend:
                                    sp, dp = struct.unpack("!HH", data[ip_off + ihl : ip_off + ihl + 4])
                                flows.append({
                                    "kind": "sflow_v5",
                                    "src_ip": src_ip,
                                    "dst_ip": dst_ip,
                                    "src_port": sp,
                                    "dst_port": dp,
                                    "proto": _PROTO_NAMES.get(proto, str(proto)),
                                    "packets": sampling_rate,
                                    "bytes": frame_len * sampling_rate,
                                })
                    rpos = rend
            pos = sample_end
        return flows
    except Exception:
        return []


class FlowTopTalkersCollector:
    """Aggregates NetFlow v5 and sFlow v5 packets into live Top Bandwidth Talkers."""

    MAX_HOSTS = 4096
    MAX_CONVERSATIONS = 8192

    def __init__(
        self,
        netflow_port: int = 2055,
        sflow_port: int = 6343,
        bind_host: str = "0.0.0.0",
    ) -> None:
        self.netflow_port = int(netflow_port)
        self.sflow_port = int(sflow_port)
        self.bind_host = bind_host
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.running = False
        self.packets_received = 0
        self.flows_recorded = 0
        self._host_bytes: dict[str, dict[str, int]] = {}
        self._conversations: dict[tuple[str, str, int, str], int] = {}
        self.started_at = 0.0

    def ingest_flows(self, flows: list[dict[str, Any]]) -> None:
        if not flows:
            return
        with self._lock:
            self.packets_received += 1
            for f in flows:
                b = int(f.get("bytes", 0))
                p = int(f.get("packets", 0))
                src = str(f.get("src_ip") or "")
                dst = str(f.get("dst_ip") or "")
                dp = int(f.get("dst_port", 0))
                proto = str(f.get("proto") or "")
                self.flows_recorded += 1
                if src:
                    ent = self._host_bytes.setdefault(src, {"tx_bytes": 0, "rx_bytes": 0, "packets": 0})
                    ent["tx_bytes"] += b
                    ent["packets"] += p
                if dst:
                    ent = self._host_bytes.setdefault(dst, {"tx_bytes": 0, "rx_bytes": 0, "packets": 0})
                    ent["rx_bytes"] += b
                    ent["packets"] += p
                if src and dst:
                    key = (src, dst, dp, proto)
                    self._conversations[key] = self._conversations.get(key, 0) + b
            # Bound in-memory maps for 24/7 operation on low-RAM hosts (e.g., Raspberry Pi)
            if len(self._host_bytes) > self.MAX_HOSTS:
                keep_h = sorted(
                    self._host_bytes.items(),
                    key=lambda kv: kv[1]["tx_bytes"] + kv[1]["rx_bytes"],
                    reverse=True,
                )[: self.MAX_HOSTS // 2]
                self._host_bytes = dict(keep_h)
            if len(self._conversations) > self.MAX_CONVERSATIONS:
                keep_c = sorted(self._conversations.items(), key=lambda kv: kv[1], reverse=True)[: self.MAX_CONVERSATIONS // 2]
                self._conversations = dict(keep_c)

    def get_top_talkers(self, limit: int = 15) -> list[dict[str, Any]]:
        with self._lock:
            rows = []
            for ip, st in self._host_bytes.items():
                tot = st["tx_bytes"] + st["rx_bytes"]
                rows.append({
                    "ip": ip,
                    "tx_bytes": st["tx_bytes"],
                    "rx_bytes": st["rx_bytes"],
                    "total_bytes": tot,
                    "total_mb": round(tot / (1024 * 1024), 2),
                    "packets": st["packets"],
                })
            rows.sort(key=lambda r: r["total_bytes"], reverse=True)
            return rows[:limit]

    def get_top_conversations(self, limit: int = 15) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._conversations.items(), key=lambda kv: kv[1], reverse=True)[:limit]
            return [
                {
                    "src_ip": k[0],
                    "dst_ip": k[1],
                    "dst_port": k[2],
                    "proto": k[3],
                    "bytes": v,
                    "mb": round(v / (1024 * 1024), 2),
                }
                for k, v in items
            ]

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
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                flows = parse_netflow_v5(data) if kind == "netflow" else parse_sflow_v5(data)
                self.ingest_flows(flows)
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.running = True
        self.started_at = time.time()
        if self.netflow_port > 0:
            threading.Thread(target=self._udp_loop, args=(self.netflow_port, "netflow"), daemon=True).start()
        if self.sflow_port > 0:
            threading.Thread(target=self._udp_loop, args=(self.sflow_port, "sflow"), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.running = False

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "netflow_port": self.netflow_port,
                "sflow_port": self.sflow_port,
                "packets_received": self.packets_received,
                "flows_recorded": self.flows_recorded,
                "top_talkers": self.get_top_talkers(15),
                "top_conversations": self.get_top_conversations(15),
            }
