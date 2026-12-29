"""Security auditing, firewall posture evaluation, risk scoring, NSE scanning, and Network Health analysis."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any, Callable

from .models import HostRecord, RISK_ORDER


def _find_nmap() -> str:
    found = shutil.which("nmap")
    if found:
        return found
    if sys.platform == "win32":
        for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if os.path.exists(p):
                return p
    return ""


def evaluate_host_security(host: HostRecord, extra_findings: list[dict[str, Any]] | None = None) -> None:
    """Evaluate all security findings, firewall posture, risk score & risk level for a host."""
    findings: list[dict[str, Any]] = list(extra_findings or [])
    seen_keys: set[tuple[str, int | None]] = {(f["title"], f.get("port")) for f in findings}

    def add(severity: str, category: str, title: str, detail: str, port: int | None = None) -> None:
        key = (title, port)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append({
                "severity": severity,
                "category": category,
                "title": title,
                "detail": detail,
                "port": port,
            })

    open_ports = {s.port for s in host.services}

    # 1) Plaintext / legacy risky ports
    if 23 in open_ports:
        add("high", "Plaintext Protocol", "Telnet open (unencrypted)", "Port 23 transmits credentials and traffic in plaintext.", 23)
    if 21 in open_ports:
        add("medium", "Plaintext Protocol", "FTP service open", "Port 21 is unencrypted FTP; prefer SFTP/SSH.", 21)
    if 3389 in open_ports:
        add("low", "Remote Access", "RDP exposed on LAN", "Remote Desktop Protocol (3389) is open.", 3389)
    if 5900 in open_ports and not any(f.get("port") == 5900 for f in findings):
        add("low", "Remote Access", "VNC service exposed", "VNC (5900) is open; verify strong password & encryption.", 5900)

    # 2) HTTP / TLS checks on every service
    for s in host.services:
        # TLS cert audit
        if s.tls:
            days = s.tls.get("days_left")
            cn = s.tls.get("cn", "")
            ver = s.tls.get("tls_version", "")
            if isinstance(days, int):
                if days < 0:
                    add("high", "TLS Certificate", f"Expired TLS certificate ({abs(days)}d ago)", f"CN={cn or '(none)'}, expired {s.tls.get('not_after', '')}", s.port)
                elif days <= 30:
                    add("medium", "TLS Certificate", f"TLS certificate expiring soon ({days}d left)", f"CN={cn or '(none)'}, expires {s.tls.get('not_after', '')}", s.port)
            if ver in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"):
                add("high", "Weak Crypto", f"Deprecated TLS version ({ver})", f"Port {s.port} negotiated insecure {ver}.", s.port)

        # Unencrypted HTTP admin / login portals
        if s.http and s.http.get("scheme") == "http":
            title_l = (s.http.get("title", "") + " " + s.http.get("location", "")).lower()
            auth_h = s.http.get("auth", "")
            if (auth_h and "basic" in auth_h.lower()) or any(k in title_l for k in ("login", "signin", "sign in", "admin")):
                # Only warn if it doesn't immediately redirect to HTTPS
                loc = (s.http.get("location") or "").lower()
                if not loc.startswith("https://"):
                    add(
                        "low",
                        "Web Security",
                        "Unencrypted HTTP login / auth endpoint",
                        f"HTTP on port {s.port} exposes login or Basic Auth without HTTPS.",
                        s.port,
                    )

    # 3) SMB / NFS exposure
    if host.smb:
        if host.smb.get("guest_disk_shares"):
            shares_s = ", ".join(host.smb["guest_disk_shares"][:5])
            add("medium", "File Sharing", "SMB guest / anonymous disk shares", f"Accessible without password: {shares_s}", 445)
        if host.smb.get("smbv1"):
            add("high", "Legacy Protocol", "SMBv1 enabled", "Legacy SMBv1 is vulnerable to EternalBlue and lacks modern security.", 445)

    if host.nfs_exports:
        world = [e for e in host.nfs_exports if re.search(r"(\s\*|\s0\.0\.0\.0/0|\(everyone\))", e)]
        if world:
            add("high", "File Sharing", "World-mountable NFS export", f"Exports open to all hosts: {'; '.join(world[:3])}", 2049)
        else:
            add("info", "File Sharing", f"NFS exports present ({len(host.nfs_exports)})", "; ".join(host.nfs_exports[:3]), 2049)

    # 4) SNMP default community string
    if host.snmp:
        comm = host.snmp.get("community", "public")
        sev = "high" if comm == "private" else "low"
        add(sev, "SNMP Exposure", f"SNMP responds to default community '{comm}'", host.snmp.get("sysDescr", "")[:100], 161)

    # 4b) Unauthenticated DBs / Caches / rsync / Kubelet / Rogue DHCP
    for db in host.db_info:
        if db.get("unauth"):
            eng = db.get("engine", "Database")
            sev = "critical" if eng == "etcd" else "high"
            add(sev, "Unauthenticated Service", f"Unauthenticated {eng} exposed", f"{eng} {db.get('version','')} responded without auth on port {db.get('port')}.", db.get("port"))
    if host.rsync_modules:
        add("medium", "File Sharing", f"Anonymous rsync modules ({len(host.rsync_modules)})", ", ".join(host.rsync_modules[:5]), 873)
    if 10250 in open_ports:
        add("medium", "Container Security", "Kubernetes Kubelet API exposed", "Port 10250 (Kubelet) is reachable on LAN; verify anonymous-auth is disabled.", 10250)
    if host.dhcp_server_info and int(host.dhcp_server_info.get("total_dhcp_servers", 1)) > 1:
        add(
            "critical",
            "Rogue DHCP Alert",
            f"Multiple DHCP servers detected ({host.dhcp_server_info['total_dhcp_servers']})",
            f"Server {host.ip} offered IP {host.dhcp_server_info.get('offered_ip','')} (router {host.dhcp_server_info.get('router','')}). Verify no rogue DHCP server is active!",
            67,
        )

    # 5) NSE script findings (SSH password auth, SMBv1, weak ciphers, CVEs)
    for script_id, out in host.nse_scripts.items():
        low_out = out.lower()
        if script_id == "ssh-auth-methods" and "password" in low_out:
            add("low", "SSH Hardening", "SSH password authentication enabled", "Consider enforcing SSH key-only authentication.", 22)
        elif script_id == "smb-protocols" and "nt lm 0.12" in low_out:
            add("high", "Legacy Protocol", "SMBv1 protocol enabled (NSE)", "Disable SMBv1 and require SMBv2/v3.", 445)
        elif script_id == "smb-security-mode" and "message_signing: disabled" in low_out:
            add("low", "SMB Hardening", "SMB message signing disabled", "SMB signing is not required on port 445.", 445)
        elif script_id == "ssl-enum-ciphers" and any(k in low_out for k in ("tlsv1.0:", "tlsv1.1:", "sslv3:")):
            add("high", "Weak Crypto", "Weak SSL/TLS protocol supported (NSE)", "Server supports deprecated SSLv3/TLS 1.0/1.1.", 443)
        elif "vulnerable" in low_out and "not vulnerable" not in low_out:
            add("critical", "Vulnerability (NSE)", f"NSE script flagged: {script_id}", out.strip()[:220], None)

    # 6) Reverse DNS mismatch warning (informational)
    if host.dns_mismatch:
        add("info", "DNS Health", "Reverse DNS mismatch across resolvers", "Different local DNS servers returned conflicting PTR records.", 53)

    # Sort findings by severity (critical -> high -> medium -> low -> info)
    sev_weight = {"critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 5), f.get("port") or 0))

    score = sum(sev_weight.get(f["severity"], 0) for f in findings)
    score = min(100, score)

    highest = "clean"
    for f in findings:
        s = f["severity"]
        if s in RISK_ORDER and RISK_ORDER[s] > RISK_ORDER[highest]:
            highest = s

    host.security_findings = findings
    host.risk_score = score
    host.risk_level = highest


def classify_firewall_posture(host: HostRecord) -> str:
    """Derive human-readable firewall posture from nmap open/closed/filtered counts."""
    ps = host.port_states or {}
    op = ps.get("open", len(host.services))
    cl = ps.get("closed", 0)
    fl = ps.get("filtered", 0)
    total = op + cl + fl
    if total == 0:
        if not host.alive_probe and host.mac:
            return "Stealth / ICMP Blocked"
        return ""
    if fl > 0 and cl == 0:
        if op == 0:
            return f"Strict Drop ({fl} filtered)"
        return f"Active Firewall ({op} open, {fl} filtered)"
    if fl > 0 and fl > cl:
        return f"Filtering ({fl} filtered, {cl} closed)"
    if fl > 0:
        return f"Partial Filter ({fl} filtered)"
    if cl > 0 and op > 0:
        return f"Unfiltered / RST ({op} open, {cl} closed)"
    if cl > 0 and op == 0:
        return f"No Open Ports ({cl} closed)"
    return ""


def run_nse_scripts(
    ips: list[str],
    ports_by_ip: dict[str, list[int]],
    include_vulns: bool,
    run_subprocess_fn: Callable[[list[str], float], tuple[int, str, str]],
) -> dict[str, dict[str, str]]:
    """Run targeted Nmap NSE security scripts safely (excluding raw printer ports)."""
    nmap_bin = _find_nmap()
    if not ips or not nmap_bin:
        return {}

    # Collect union of relevant ports across target IPs
    all_ports: set[int] = set()
    for ip in ips:
        for p in ports_by_ip.get(ip, []):
            if p not in {515, 631, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107}:
                all_ports.add(p)
    if not all_ports:
        return {}

    scripts = "ssh-auth-methods,smb-security-mode,smb-protocols,ssl-enum-ciphers,http-security-headers"
    if include_vulns:
        scripts += ",vuln"

    port_str = ",".join(str(p) for p in sorted(all_ports)[:80])
    fd, xml_path = tempfile.mkstemp(prefix="lanscan_nse_", suffix=".xml")
    os.close(fd)
    results: dict[str, dict[str, str]] = {}
    try:
        cmd = [
            nmap_bin, "-sT", "-Pn", "-n", "-T4",
            "--exclude-ports", "515,9100-9107",
            "--script", scripts,
            "--script-timeout", "12s",
            "-p", port_str,
            "-oX", xml_path,
        ] + ips
        run_subprocess_fn(cmd, 180.0)
        if not os.path.exists(xml_path) or os.path.getsize(xml_path) == 0:
            return {}
        tree = ET.parse(xml_path)
        for host_el in tree.getroot().findall("host"):
            addr = host_el.find("address[@addrtype='ipv4']")
            if addr is None:
                continue
            ip = addr.attrib["addr"]
            h_scripts: dict[str, str] = {}
            for sc in host_el.findall(".//script"):
                sid = sc.attrib.get("id", "")
                out = sc.attrib.get("output", "").strip()
                if sid and out:
                    if sid in h_scripts:
                        if out not in h_scripts[sid]:
                            h_scripts[sid] += "\n" + out
                    else:
                        h_scripts[sid] = out
            if h_scripts:
                results[ip] = h_scripts
    except Exception:
        pass
    finally:
        try:
            os.remove(xml_path)
        except Exception:
            pass
    return results


# ------------------------------------------------------------------
# Network Health & Security Summary Aggregation
# ------------------------------------------------------------------
def analyze_network_health(hosts: list[HostRecord], dns_domain: str = "") -> dict[str, Any]:
    """Compute unified security, TLS cert, firewall, DNS health, and duplicate-MAC data."""
    online = [h for h in hosts if h.diff_status != "offline"]
    domain = (dns_domain or "lan").strip(".")

    # 1) All security findings
    all_findings: list[dict[str, Any]] = []
    for h in online:
        for f in h.security_findings:
            if f.get("severity") == "info" and f.get("category") == "DNS Health":
                continue
            all_findings.append({
                "ip": h.ip,
                "name": h.display_name(),
                "severity": f["severity"],
                "category": f["category"],
                "title": f["title"],
                "detail": f["detail"],
                "port": f.get("port"),
            })
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    all_findings.sort(key=lambda x: (sev_rank.get(x["severity"], 5), int(ipaddress.IPv4Address(x["ip"]))))

    # 2) All TLS certificates
    certs: list[dict[str, Any]] = []
    for h in online:
        for s in h.services:
            if s.tls:
                certs.append({
                    "ip": h.ip,
                    "name": h.display_name(),
                    "port": s.port,
                    "cn": s.tls.get("cn", ""),
                    "issuer": s.tls.get("issuer", ""),
                    "not_after": s.tls.get("not_after", ""),
                    "days_left": s.tls.get("days_left"),
                    "self_signed": bool(s.tls.get("self_signed", False)),
                    "tls_version": s.tls.get("tls_version", ""),
                })
    certs.sort(key=lambda c: (c["days_left"] if isinstance(c["days_left"], int) else 99999, c["ip"]))

    # 3) DNS Health & Generic PTR / Rewrite Generator
    resolver_counts: dict[str, int] = {}
    mismatches: list[dict[str, Any]] = []
    missing_ptr: list[HostRecord] = []
    for h in online:
        if not h.ptr:
            missing_ptr.append(h)
        for k, vals in h.ptr.items():
            if vals:
                resolver_counts[k] = resolver_counts.get(k, 0) + 1
        if h.dns_mismatch:
            mismatches.append({"ip": h.ip, "name": h.display_name(), "ptr": h.ptr})

    # Generate clean, generic DNS rewrite suggestions for hosts missing PTR
    hosts_lines: list[str] = []
    dnsmasq_lines: list[str] = []
    adguard_lines: list[str] = []
    for h in missing_ptr:
        raw_name = h.custom_label or h.best_name or ""
        slug = re.sub(r"[^a-zA-Z0-9\-]+", "-", raw_name.lower()).strip("-")
        if not slug or slug in ("unnamed", "proxmox-vm-lxc", "unifi-device", "nest-device", "nintendo-device"):
            continue
        fqdn = f"{slug}.{domain}"
        hosts_lines.append(f"{h.ip:<15} {fqdn} {slug}")
        dnsmasq_lines.append(f"host-record={fqdn},{h.ip}")
        adguard_lines.append(f"  - domain: {fqdn}\n    answer: {h.ip}")

    # 4) Duplicate MACs / Multi-IP interfaces + DHCP Servers + LLDP/CDP Switches
    by_mac: dict[str, list[HostRecord]] = {}
    dhcp_servers: list[dict[str, Any]] = []
    lldp_switches: list[dict[str, Any]] = []
    for h in online:
        if h.mac:
            by_mac.setdefault(h.mac.lower(), []).append(h)
        if h.dhcp_server_info:
            dhcp_servers.append(h.dhcp_server_info)
        for l_it in h.lldp_info:
            lldp_switches.append({"host_ip": h.ip, "host_name": h.display_name(), **l_it})
    dup_macs = [
        {"mac": mac, "vendor": hs[0].vendor, "ips": [x.ip for x in hs], "names": [x.display_name() for x in hs]}
        for mac, hs in by_mac.items()
        if len(hs) > 1
    ]

    return {
        "total_online": len(online),
        "findings": all_findings,
        "certs": certs,
        "resolver_counts": resolver_counts,
        "mismatches": mismatches,
        "missing_ptr_count": len(missing_ptr),
        "dup_macs": dup_macs,
        "dhcp_servers": dhcp_servers,
        "lldp_switches": lldp_switches,
        "dns_domain": domain,
        "dns_fix_hosts": "\n".join(hosts_lines),
        "dns_fix_dnsmasq": "\n".join(dnsmasq_lines),
        "dns_fix_adguard": "rewrites:\n" + "\n".join(adguard_lines) if adguard_lines else "",
    }
