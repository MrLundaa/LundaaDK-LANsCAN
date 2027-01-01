"""100% Offline OS/Application End-of-Life (EOL) & Deep-Package Lifecycle Risk Engine (Pure Stdlib).

Evaluates scanned OS guesses, service banners, Windows builds, and deep SSH/WinRM installed
software packages against standard public vendor lifecycle dates (zero cloud lookups required).
"""

from __future__ import annotations

import datetime
import re
from typing import Any

from .cve_engine import assess_openssh_regresshion
from .models import HostRecord

# Standard public vendor End-of-Life dates (YYYY-MM-DD)
# Clean-room curated facts (dates are non-copyrightable historical facts)
BUILTIN_EOL_RULES: list[dict[str, str]] = [
    {"product": "Windows 7", "pattern": r"\bwindows\s*7\b|build\s*760[01]", "eol": "2020-01-14", "upgrade": "Upgrade to Windows 11 or isolate on an offline VLAN."},
    {"product": "Windows 8.1", "pattern": r"\bwindows\s*8\.1\b|build\s*9600", "eol": "2023-01-10", "upgrade": "Upgrade to a supported Windows release."},
    {"product": "Windows 8", "pattern": r"\bwindows\s*8(?!\.1)\b|build\s*9200", "eol": "2016-01-12", "upgrade": "Upgrade to a supported Windows release."},
    {"product": "Windows 10 (Home/Pro)", "pattern": r"\bwindows\s*10\b|build\s*1904[1-5]", "eol": "2025-10-14", "upgrade": "Upgrade to Windows 11 or enroll in Extended Security Updates (ESU)."},
    {"product": "Windows Server 2012 / R2", "pattern": r"server\s*2012", "eol": "2023-10-10", "upgrade": "Migrate workloads to Windows Server 2022/2025."},
    {"product": "Windows Server 2016", "pattern": r"server\s*2016", "eol": "2027-01-12", "upgrade": "Plan migration to Windows Server 2022/2025."},
    {"product": "Ubuntu 18.04 LTS", "pattern": r"ubuntu[\s/-]*(?:18\.04|bionic\b)|\bbionic\s+beaver\b", "eol": "2023-05-31", "upgrade": "Upgrade to Ubuntu 24.04 LTS."},
    {"product": "Ubuntu 20.04 LTS", "pattern": r"ubuntu[\s/-]*(?:20\.04|focal\b)|\bfocal\s+fossa\b", "eol": "2025-05-31", "upgrade": "Upgrade to Ubuntu 24.04 LTS."},
    {"product": "Ubuntu 22.04 LTS", "pattern": r"ubuntu[\s/-]*(?:22\.04|jammy\b)|\bjammy\s+jellyfish\b", "eol": "2027-04-01", "upgrade": "Plan upgrade to Ubuntu 24.04 LTS."},
    {"product": "Debian 8 or earlier (Jessie/Wheezy)", "pattern": r"\bdebian(?:\s+gnu/linux)?[\s/]+(?:[1-8]\b|jessie\b|wheezy\b|squeeze\b|lenny\b)|\+deb[1-8]u\d*\b", "eol": "2018-06-30", "upgrade": "Upgrade to Debian 12 (Bookworm) or 13."},
    {"product": "Debian 9 (Stretch)", "pattern": r"\bdebian(?:\s+gnu/linux)?[\s/]+(?:9\b|stretch\b)|\+deb9u\d*\b", "eol": "2022-06-30", "upgrade": "Upgrade to Debian 12 (Bookworm) or 13."},
    {"product": "Debian 10 (Buster)", "pattern": r"\bdebian(?:\s+gnu/linux)?[\s/]+(?:10\b|buster\b)|\+deb10u\d*\b", "eol": "2024-06-30", "upgrade": "Upgrade to Debian 12 (Bookworm) or 13."},
    {"product": "Debian 11 (Bullseye)", "pattern": r"\bdebian(?:\s+gnu/linux)?[\s/]+(?:11\b|bullseye\b)|\+deb11u\d*\b", "eol": "2026-08-31", "upgrade": "Upgrade to Debian 12/13."},
    {"product": "CentOS 7", "pattern": r"centos[\s/-]*7\b", "eol": "2024-06-30", "upgrade": "Migrate to Rocky Linux 9, AlmaLinux 9, or Debian 12."},
    {"product": "CentOS 8", "pattern": r"centos[\s/-]*8\b", "eol": "2021-12-31", "upgrade": "Migrate to Rocky Linux 9 or AlmaLinux 9."},
    {"product": "Proxmox VE 6", "pattern": r"proxmox.*?\b6\.\d|pve-manager[/\s=]+6\.", "eol": "2022-07-31", "upgrade": "Upgrade to Proxmox VE 8.x."},
    {"product": "Proxmox VE 7", "pattern": r"proxmox.*?\b7\.\d|pve-manager[/\s=]+7\.", "eol": "2024-07-31", "upgrade": "Upgrade to Proxmox VE 8.x."},
    {"product": "VMware ESXi 6.5 / 6.7", "pattern": r"esxi[\s/-]*6\.[57]", "eol": "2022-10-15", "upgrade": "Upgrade hypervisor to ESXi 8.x or Proxmox VE 8.x."},
    {"product": "VMware ESXi 7.0", "pattern": r"esxi[\s/-]*7\.0", "eol": "2025-10-02", "upgrade": "Upgrade hypervisor to ESXi 8.x or Proxmox VE 8.x."},
    {"product": "MikroTik RouterOS v6", "pattern": r"routeros[\s/-]*6\.|mikrotik.*?6\.\d", "eol": "2025-12-31", "upgrade": "Upgrade to MikroTik RouterOS v7."},
    {"product": "OpenSSL 1.1.1", "pattern": r"openssl[/\s=]+1\.1\.1", "eol": "2023-09-11", "upgrade": "Upgrade to OpenSSL 3.x."},
    {"product": "PHP 7.x", "pattern": r"\bphp[/\s=]+7\.\d", "eol": "2022-11-28", "upgrade": "Upgrade to PHP 8.3+."},
    {"product": "PHP 8.0", "pattern": r"\bphp[/\s=]+8\.0\b", "eol": "2023-11-26", "upgrade": "Upgrade to PHP 8.3+."},
    {"product": "PHP 8.1", "pattern": r"\bphp[/\s=]+8\.1\b", "eol": "2025-12-31", "upgrade": "Upgrade to PHP 8.3+."},
]

# High-impact deep-inventory package vulnerability checks (matched against SSH/WinRM installed packages)
DEEP_PACKAGE_CVE_RULES: list[dict[str, str]] = [
    {"pkg_regex": r"openssh-server=.*?(?:8\.[5-9]|9\.[0-7])", "cve": "CVE-2024-6387", "severity": "high", "title": "OpenSSH regreSSHion (CVE-2024-6387) [CISA KEV]", "recommendation": "Update openssh-server to 9.8p1+ or distro-patched release."},
    {"pkg_regex": r"openssl=1\.1\.1", "cve": "EOL-OPENSSL-111", "severity": "high", "title": "End-of-Life OpenSSL 1.1.1 installed", "recommendation": "Upgrade OS/OpenSSL to 3.0+ LTS."},
    {"pkg_regex": r"apache2=2\.4\.(?:49|50)\b", "cve": "CVE-2021-41773", "severity": "critical", "title": "Apache 2.4.49/2.4.50 Path Traversal & RCE (CVE-2021-41773) [CISA KEV]", "recommendation": "Upgrade apache2 immediately to 2.4.59+."},
    {"pkg_regex": r"sudo=1\.(?:8\.\d+|9\.[0-4]|9\.5p1)\b", "cve": "CVE-2021-3156", "severity": "high", "title": "Sudo Baron Samedit heap overflow (CVE-2021-3156)", "recommendation": "Upgrade sudo package immediately."},
]


def evaluate_eol_and_packages(
    text_blob: str,
    packages: list[str] | None = None,
    pending_update_count: int = 0,
    today: datetime.date | None = None,
) -> dict[str, Any]:
    """Evaluate OS/software EOL status & installed package CVEs offline.

    Returns {'grade': 'A'..'F', 'eol_hits': [...], 'package_cves': [...], 'findings': [...]}.
    """
    ref_day = today or datetime.date.today()
    combined = (text_blob or "") + "\n" + "\n".join(packages or [])
    eol_hits: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    penalty = 0

    seen_prod: set[str] = set()
    win10_ltsc = bool(
        re.search(r"\bwindows\s*10\b|build\s*1904[1-5]", combined, re.IGNORECASE)
        and re.search(r"\b(?:LTSC|LTSB|IoT(?:\s+Enterprise)?)\b", combined, re.IGNORECASE)
    )
    for rule in BUILTIN_EOL_RULES:
        if rule["product"] in seen_prod:
            continue
        if rule["product"].startswith("Windows 10") and win10_ltsc:
            continue
        if re.search(rule["pattern"], combined, re.IGNORECASE):
            seen_prod.add(rule["product"])
            eol_dt = datetime.date.fromisoformat(rule["eol"])
            days_left = (eol_dt - ref_day).days
            if days_left < 0:
                status = "eol_expired"
                sev = "high"
                penalty += 35
                findings.append({
                    "severity": sev,
                    "category": "OS / Software Lifecycle (EOL)",
                    "title": f"End-of-Life software detected: {rule['product']} (EOL {rule['eol']})",
                    "detail": f"{rule['product']} reached End-of-Life {-days_left} day(s) ago and no longer receives standard security patches.",
                    "explanation": "Unsupported operating systems and runtimes accumulate unpatched remotely exploitable vulnerabilities.",
                    "impact": "High compromise & lateral-movement risk on your network.",
                    "recommendation": rule["upgrade"],
                })
            elif days_left <= 180:
                status = "eol_soon"
                sev = "medium"
                penalty += 15
                findings.append({
                    "severity": sev,
                    "category": "OS / Software Lifecycle (EOL)",
                    "title": f"Approaching End-of-Life: {rule['product']} ({days_left} days left)",
                    "detail": f"{rule['product']} reaches End-of-Life on {rule['eol']}.",
                    "explanation": "Planning upgrades ahead of vendor End-of-Life prevents emergency migrations.",
                    "impact": "Future security patches will stop once the EOL date passes.",
                    "recommendation": rule["upgrade"],
                })
            else:
                status = "supported"
            eol_hits.append({
                "product": rule["product"],
                "eol_date": rule["eol"],
                "days_left": days_left,
                "status": status,
                "upgrade": rule["upgrade"],
            })

    pkg_cves: list[dict[str, str]] = []
    pkg_list = list(packages or [])
    pkg_blob = "\n".join(pkg_list)
    if pkg_blob:
        for pr in DEEP_PACKAGE_CVE_RULES:
            if pr["cve"] == "CVE-2024-6387":
                matched_sev: str | None = None
                for pkg_line in pkg_list:
                    if not re.search(r"openssh-server=", pkg_line, re.IGNORECASE):
                        continue
                    reg = assess_openssh_regresshion(pkg_line)
                    if reg is not None:
                        sev = reg[0]
                        if matched_sev is None or sev == "high":
                            matched_sev = sev
                if matched_sev is not None:
                    title = (
                        "OpenSSH regreSSHion (CVE-2024-6387) — verify patch level"
                        if matched_sev == "medium"
                        else pr["title"]
                    )
                    pkg_cves.append({"cve": pr["cve"], "severity": matched_sev, "title": title})
                    penalty += 25 if matched_sev == "high" else 15
                    findings.append({
                        "severity": matched_sev,
                        "category": "Installed Package CVE",
                        "title": title,
                        "detail": f"Matched installed package inventory rule ({pr['cve']}).",
                        "explanation": "Deep host package inspection identified a potentially vulnerable OpenSSH package version.",
                        "impact": "Known exploitability on this host unless a distro security backport is installed.",
                        "recommendation": pr["recommendation"],
                    })
                continue
            if re.search(pr["pkg_regex"], pkg_blob, re.IGNORECASE):
                pkg_cves.append({"cve": pr["cve"], "severity": pr["severity"], "title": pr["title"]})
                penalty += 40 if pr["severity"] == "critical" else 25
                findings.append({
                    "severity": pr["severity"],
                    "category": "Installed Package CVE",
                    "title": pr["title"],
                    "detail": f"Matched installed package inventory rule ({pr['cve']}).",
                    "explanation": "Deep host package inspection identified a vulnerable installed software version.",
                    "impact": "Known exploitability on this host until patched.",
                    "recommendation": pr["recommendation"],
                })

    if pending_update_count >= 25:
        penalty += 20
    elif pending_update_count >= 5:
        penalty += 10

    grade = "A" if penalty == 0 else ("B" if penalty <= 35 else ("C" if penalty <= 70 else ("D" if penalty <= 105 else "F")))
    return {
        "grade": grade,
        "penalty": penalty,
        "eol_hits": eol_hits,
        "package_cves": pkg_cves,
        "findings": findings,
    }


def evaluate_host_lifecycle(host: HostRecord, today: datetime.date | None = None) -> dict[str, Any]:
    """Run offline EOL evaluation across a HostRecord's OS guess, SNMP sysDescr, HTTP headers & banners.

    Intentionally excludes user-assigned hostnames (`best_name`) so friendly names like
    'buster-iphone' or 'focal-speaker' never trigger false-positive OS EOL alerts.
    """
    snmp = host.snmp or {}
    bits = [
        host.os_guess or "",
        str(snmp.get("sysDescr") or snmp.get("sys_descr") or ""),
        host.summary or "",
    ]
    for s in host.services or []:
        if isinstance(s, dict):
            bits.append(str(s.get("banner") or ""))
            http = s.get("http")
        else:
            bits.append(str(getattr(s, "banner", "") or ""))
            http = getattr(s, "http", None)
        if isinstance(http, dict):
            bits.append(str(http.get("server") or ""))
            bits.append(str(http.get("title") or ""))
            bits.append(str(http.get("powered_by") or ""))
    res = evaluate_eol_and_packages(" ".join(bits), today=today)
    res["ip"] = host.ip
    res["name"] = host.display_name()
    return res
