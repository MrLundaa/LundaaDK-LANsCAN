"""100% Offline CVE & Outdated / End-of-Life (EOL) Service Banner Risk Engine.

Matches observed SSH, HTTP, TLS, SMB, FTP, Mail, and embedded banners against publicly documented
NVD/CVE version ranges and EOL releases — completely offline with zero cloud telemetry.
"""

from __future__ import annotations

import re
from typing import Any

from .models import HostRecord


def _ver_tuple(ver_str: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str)[:4]]
    return tuple(nums) if nums else (0,)


def _ver_in_range(v: tuple[int, ...], lo: tuple[int, ...], hi: tuple[int, ...]) -> bool:
    """Inclusive lower bound, exclusive upper bound: lo <= v < hi."""
    n = max(len(v), len(lo), len(hi))
    vp = v + (0,) * (n - len(v))
    lop = lo + (0,) * (n - len(lo))
    hip = hi + (0,) * (n - len(hi))
    return lop <= vp < hip


def evaluate_offline_cves(host: HostRecord) -> list[dict[str, Any]]:
    """Inspect all collected service banners, HTTP headers, SMB dialects, and TLS versions offline."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None]] = set()

    def add(
        severity: str,
        title: str,
        detail: str,
        port: int | None,
        explanation: str,
        impact: str,
        recommendation: str,
    ) -> None:
        key = (title, port)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "severity": severity,
            "category": "CVE / Outdated Software",
            "title": title,
            "detail": detail,
            "port": port,
            "explanation": explanation,
            "impact": impact,
            "recommendation": recommendation,
        })

    # 1) Inspect each TCP service banner, HTTP Server header, and TLS protocol version
    for s in host.services:
        banner = (s.banner or "").strip()
        server_hdr = ((s.http or {}).get("server") or "").strip()
        powered_hdr = ((s.http or {}).get("powered_by") or "").strip()
        combined = " ".join(x for x in (banner, server_hdr, powered_hdr) if x)
        low = combined.lower()

        # --- OpenSSH ---
        m = re.search(r"openssh[_\s\-]+(\d+)\.(\d+)(?:p(\d+))?", combined, re.IGNORECASE)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
            ver_s = f"{m.group(1)}.{m.group(2)}" + (f"p{m.group(3)}" if m.group(3) else "")
            if _ver_in_range(ver, (8, 5, 0), (9, 8, 0)):
                add(
                    "high",
                    f"OpenSSH {ver_s} potentially vulnerable to regreSSHion (CVE-2024-6387)",
                    f"SSH banner reported OpenSSH {ver_s} on port {s.port}.",
                    s.port,
                    f"OpenSSH versions 8.5p1 through 9.7p1 on glibc Linux systems are affected by CVE-2024-6387 (regreSSHion), a signal-handler race condition in sshd. Note: some enterprise Linux distros backport patches while keeping the version number.",
                    "On unpatched glibc Linux hosts, remote attackers may achieve unauthenticated root code execution.",
                    "Update OpenSSH to 9.8p1+ (or verify your distro security backport is installed) and restrict SSH access to trusted admin VLANs.",
                )
            elif _ver_in_range(ver, (0, 0, 0), (7, 4, 0)):
                add(
                    "high",
                    f"End-of-Life OpenSSH {ver_s} detected (CVE-2016-10009 / multiple flaws)",
                    f"Legacy SSH banner OpenSSH {ver_s} observed on port {s.port}.",
                    s.port,
                    f"OpenSSH {ver_s} is over 8 years old and lacks modern cryptographic defaults and years of security fixes.",
                    "Weak ciphers/key exchanges and unpatched memory/auth bugs expose remote shell access.",
                    "Upgrade the operating system or OpenSSH server package to a supported release.",
                )

            # Check EOL distro hints inside SSH banner
            if re.search(r"ubuntu-.*(14\.04|16\.04|18\.04)|debian-[56789]\b|debian-10\b", low):
                add(
                    "medium",
                    "End-of-Life Linux distribution banner detected via SSH",
                    f"Banner '{banner[:80]}' indicates an EOL Ubuntu/Debian release.",
                    s.port,
                    "The SSH version comment identifies an operating system release that no longer receives standard security updates.",
                    "Unpatched kernel and userspace vulnerabilities accumulate quickly on EOL servers.",
                    "Plan an OS upgrade to a currently supported LTS/stable release.",
                )

        # --- Dropbear SSH ---
        m = re.search(r"dropbear[_\s\-]+(\d{4})\.(\d+)", combined, re.IGNORECASE)
        if m:
            yr, rev = int(m.group(1)), int(m.group(2))
            if (yr, rev) < (2020, 81):
                add(
                    "high",
                    f"Outdated Dropbear SSH {yr}.{rev} (CVE-2020-36254 / legacy crypto)",
                    f"Dropbear SSH {yr}.{rev} banner on port {s.port}.",
                    s.port,
                    f"Dropbear {yr}.{rev} predates 2020.81 and is affected by multiple historical security issues (including SCP filename spoofing and legacy ciphers).",
                    "Embedded devices running old Dropbear firmware often contain additional unpatched kernel/web vulnerabilities.",
                    "Update device firmware to the latest vendor release and restrict SSH management access.",
                )

        # --- Apache HTTP Server ---
        m = re.search(r"apache/(\d+\.\d+\.\d+)", combined, re.IGNORECASE)
        if m:
            ver_s = m.group(1)
            ver = _ver_tuple(ver_s)
            if ver in ((2, 4, 49), (2, 4, 50)):
                add(
                    "critical",
                    f"Apache HTTP Server {ver_s} Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
                    f"HTTP Server header advertised Apache/{ver_s} on port {s.port}.",
                    s.port,
                    f"Apache {ver_s} contains an infamous critical path-traversal vulnerability that allows reading arbitrary files and executing CGI scripts remotely.",
                    "Trivially exploitable unauthenticated remote file read or remote code execution.",
                    "Upgrade Apache HTTP Server immediately to 2.4.58 or newer.",
                )
            elif _ver_in_range(ver, (1, 0, 0), (2, 4, 0)):
                add(
                    "high",
                    f"End-of-Life Apache HTTP Server {ver_s}",
                    f"HTTP Server header advertised legacy Apache/{ver_s} on port {s.port}.",
                    s.port,
                    f"Apache {ver_s} reached End-of-Life years ago and receives zero security patches.",
                    "Multiple unpatched HTTP request smuggling, DoS, and memory corruption vulnerabilities.",
                    "Upgrade to a supported Apache 2.4.x release or place behind a modern reverse proxy.",
                )

        # --- Nginx ---
        m = re.search(r"nginx/(\d+\.\d+\.\d+)", combined, re.IGNORECASE)
        if m:
            ver_s = m.group(1)
            ver = _ver_tuple(ver_s)
            if _ver_in_range(ver, (0, 1, 0), (1, 18, 0)):
                add(
                    "medium",
                    f"Outdated / EOL Nginx {ver_s}",
                    f"HTTP Server header advertised nginx/{ver_s} on port {s.port}.",
                    s.port,
                    f"Nginx {ver_s} is an End-of-Life branch missing HTTP/2 Rapid Reset (CVE-2023-44487) and memory-safety fixes.",
                    "Vulnerable to denial-of-service and protocol parsing flaws.",
                    "Upgrade Nginx to a currently supported stable/mainline release (1.24+ / 1.26+).",
                )

        # --- Microsoft IIS ---
        m = re.search(r"microsoft-iis/(\d+\.\d+)", combined, re.IGNORECASE)
        if m:
            ver_s = m.group(1)
            ver = _ver_tuple(ver_s)
            if ver <= (8, 5):
                sev = "critical" if ver <= (6, 0) else "high"
                cve = " (CVE-2017-7269 RCE)" if ver <= (6, 0) else ""
                add(
                    sev,
                    f"End-of-Life Microsoft IIS {ver_s}{cve}",
                    f"HTTP Server header reported Microsoft-IIS/{ver_s} on port {s.port}.",
                    s.port,
                    f"IIS {ver_s} corresponds to an End-of-Life Windows Server release (2003/2008/2012).",
                    "Legacy Windows Server hosts lack modern exploit mitigations and security patches.",
                    "Migrate workloads off EOL Windows Server or strictly isolate the host in a legacy VLAN.",
                )

        # --- vsftpd 2.3.4 Backdoor ---
        if "vsftpd 2.3.4" in low:
            add(
                "critical",
                "vsftpd 2.3.4 Compromised Backdoor Version (CVE-2011-2523)",
                f"FTP banner reported vsftpd 2.3.4 on port {s.port}.",
                s.port,
                "vsftpd 2.3.4 is famous for a malicious supply-chain backdoor that opens a root shell on port 6200.",
                "Instant unauthenticated root compromise.",
                "Shut down vsftpd 2.3.4 immediately and replace with SFTP or a clean current release.",
            )

        # --- ProFTPD 1.3.5 mod_copy RCE ---
        m = re.search(r"proftpd\s+(\d+\.\d+\.\d+[a-z]?)", combined, re.IGNORECASE)
        if m and m.group(1).startswith("1.3.5"):
            add(
                "critical",
                f"ProFTPD {m.group(1)} Unauthenticated File Copy / RCE (CVE-2015-3306)",
                f"FTP banner reported ProFTPD {m.group(1)} on port {s.port}.",
                s.port,
                "ProFTPD 1.3.5 mod_copy allows unauthenticated SITE CPFR/CPTO commands to copy arbitrary files on the server.",
                "Can be leveraged to write webshells or steal private keys/configs.",
                "Upgrade ProFTPD to 1.3.8+ or disable FTP in favor of SFTP.",
            )

        # --- Exim MTA ---
        m = re.search(r"exim\s+(\d+\.\d+(?:\.\d+)?)", combined, re.IGNORECASE)
        if m:
            ver_s = m.group(1)
            ver = _ver_tuple(ver_s)
            if _ver_in_range(ver, (4, 0, 0), (4, 96, 2)):
                add(
                    "high",
                    f"Outdated Exim MTA {ver_s} (CVE-2023-42115 / historical RCEs)",
                    f"SMTP banner reported Exim {ver_s} on port {s.port}.",
                    s.port,
                    f"Exim versions prior to 4.96.2 are affected by multiple out-of-bounds write and authentication vulnerabilities.",
                    "Exposed mail transfer agents are prime targets for remote code execution and spam relay abuse.",
                    "Upgrade Exim to 4.97+ and restrict SMTP relay permissions.",
                )

        # --- PHP EOL ---
        m = re.search(r"php/(\d+\.\d+(?:\.\d+)?)", combined, re.IGNORECASE)
        if m:
            ver_s = m.group(1)
            ver = _ver_tuple(ver_s)
            if _ver_in_range(ver, (4, 0, 0), (8, 1, 0)):
                add(
                    "medium",
                    f"End-of-Life PHP {ver_s} exposed in HTTP headers",
                    f"Header advertised PHP/{ver_s} on port {s.port}.",
                    s.port,
                    f"PHP {ver_s} has reached End-of-Life and no longer receives official security patches.",
                    "Unpatched PHP runtime vulnerabilities increase risk of web application compromise.",
                    "Upgrade PHP to 8.2/8.3+ and set 'expose_php = Off' in php.ini.",
                )

        # --- Deprecated TLS Versions ---
        tls_ver = str((s.tls or {}).get("tls_version") or "").strip()
        if tls_ver in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
            add(
                "high" if tls_ver in ("SSLv2", "SSLv3") else "medium",
                f"Deprecated / Insecure TLS Protocol ({tls_ver} — RFC 8996)",
                f"Service on port {s.port} negotiated {tls_ver}.",
                s.port,
                f"{tls_ver} is formally deprecated by IETF RFC 8996 due to POODLE, BEAST, and weak cipher weaknesses.",
                "Traffic encrypted with legacy SSL/TLS versions can be downgraded or decrypted by an on-path attacker.",
                "Configure the service to require TLS 1.2 or TLS 1.3 only.",
            )

    # 2) SMBv1 / EternalBlue Check (from SMB dialect metadata or NSE output)
    smb = host.smb or {}
    dialects = " ".join(str(x) for x in (smb.get("dialects") or [])) + " " + str(smb.get("dialect") or "")
    if re.search(r"smb\s*1|nt\s*lm\s*0\.12|smbv1", dialects, re.IGNORECASE):
        add(
            "critical",
            "Legacy SMBv1 Enabled (CVE-2017-0144 EternalBlue Risk)",
            f"SMB server negotiated legacy dialect: {dialects.strip()[:80]}",
            445,
            "SMBv1 (NT LM 0.12) is a 30-year-old file-sharing protocol associated with wormable ransomware (WannaCry / NotPetya / EternalBlue).",
            "Unpatched Windows or legacy Samba hosts with SMBv1 enabled can be compromised remotely without credentials.",
            "Disable SMBv1 immediately and enforce SMBv2/SMBv3 with packet signing.",
        )

    # 3) MikroTik RouterOS Winbox CVE-2018-14847 (from MNDP version string)
    mndp = host.mndp or {}
    ros_ver = str(mndp.get("version") or "").strip()
    if ros_ver:
        v = _ver_tuple(ros_ver)
        if _ver_in_range(v, (6, 29, 0), (6, 42, 1)):
            add(
                "critical",
                f"MikroTik RouterOS {ros_ver} Winbox Credential Leak (CVE-2018-14847)",
                f"MNDP advertised RouterOS {ros_ver}.",
                8291,
                "RouterOS versions 6.29 through 6.42.0 are vulnerable to CVE-2018-14847, allowing unauthenticated attackers to read the user database via Winbox.",
                "Complete router takeover and credential theft.",
                "Upgrade RouterOS immediately, rotate all passwords, and restrict Winbox to management VLANs.",
            )

    return findings
