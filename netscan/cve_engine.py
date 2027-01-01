"""100% Offline CVE & Outdated / End-of-Life (EOL) Service Banner Risk Engine.

Matches observed SSH, HTTP, TLS, SMB, FTP, Mail, and embedded banners against publicly documented
NVD/CVE version ranges and EOL releases — completely offline with zero cloud telemetry.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import urllib.request
from typing import Any

from .models import HostRecord

CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_CVE_PACK_PATH = os.path.join(os.path.expanduser("~"), ".config", "netscan", "cve_pack.json")
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# High-confidence subset of CISA KEV IDs bundled offline so zero-internet air-gapped scans still tag them
BUILTIN_KEV_IDS: dict[str, dict[str, str]] = {
    "CVE-2021-41773": {"name": "Apache HTTP Server Path Traversal", "ransomware": "Unknown"},
    "CVE-2021-42013": {"name": "Apache HTTP Server Path Traversal & RCE", "ransomware": "Unknown"},
    "CVE-2017-0144": {"name": "Microsoft SMBv1 EternalBlue RCE", "ransomware": "Known"},
    "CVE-2017-7269": {"name": "Microsoft IIS 6.0 WebDAV Buffer Overflow", "ransomware": "Unknown"},
    "CVE-2018-14847": {"name": "MikroTik RouterOS Directory Traversal", "ransomware": "Unknown"},
    "CVE-2023-44487": {"name": "HTTP/2 Rapid Reset DoS", "ransomware": "Unknown"},
    "CVE-2018-0171": {"name": "Cisco IOS Smart Install RCE", "ransomware": "Unknown"},
}

_PACK_CACHE: dict[str, Any] | None = None
_PACK_CACHE_MTIME: float = -1.0


def parse_cisa_kev_catalog(raw_obj: dict[str, Any]) -> dict[str, Any]:
    """Parse official CISA Known Exploited Vulnerabilities JSON into a compact offline lookup pack."""
    vulns = raw_obj.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Invalid CISA KEV JSON: missing 'vulnerabilities' array.")
    entries: dict[str, dict[str, str]] = {}
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cveID") or "").strip().upper()
        if not cid.startswith("CVE-"):
            continue
        entries[cid] = {
            "name": str(v.get("vulnerabilityName") or "")[:120],
            "vendor": str(v.get("vendorProject") or "")[:60],
            "product": str(v.get("product") or "")[:60],
            "date_added": str(v.get("dateAdded") or ""),
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            "action": str(v.get("requiredAction") or "")[:180],
        }
    return {
        "source": "CISA KEV Catalog (Public Domain)",
        "catalog_version": str(raw_obj.get("catalogVersion") or ""),
        "date_released": str(raw_obj.get("dateReleased") or ""),
        "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "count": len(entries),
        "kev": entries,
    }


def load_offline_cve_pack(pack_path: str | None = None) -> dict[str, Any]:
    """Load the locally cached CISA KEV offline pack if present (zero network calls)."""
    global _PACK_CACHE, _PACK_CACHE_MTIME
    path = pack_path or DEFAULT_CVE_PACK_PATH
    if not os.path.exists(path):
        return {"source": "Built-in Offline Rules", "count": len(BUILTIN_KEV_IDS), "kev": dict(BUILTIN_KEV_IDS), "custom_pack": False}
    try:
        mt = os.path.getmtime(path)
        if pack_path is None and _PACK_CACHE is not None and mt == _PACK_CACHE_MTIME:
            return _PACK_CACHE
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("kev"), dict):
            return {"source": "Built-in Offline Rules", "count": len(BUILTIN_KEV_IDS), "kev": dict(BUILTIN_KEV_IDS), "custom_pack": False}
        merged_kev = {**BUILTIN_KEV_IDS, **data["kev"]}
        out = {**data, "kev": merged_kev, "count": len(merged_kev), "custom_pack": True, "path": path}
        if pack_path is None:
            _PACK_CACHE = out
            _PACK_CACHE_MTIME = mt
        return out
    except Exception:
        return {"source": "Built-in Offline Rules", "count": len(BUILTIN_KEV_IDS), "kev": dict(BUILTIN_KEV_IDS), "custom_pack": False}


def get_cve_pack_status(pack_path: str | None = None) -> dict[str, Any]:
    """Return metadata about the currently loaded offline vulnerability & CISA KEV pack."""
    pack = load_offline_cve_pack(pack_path)
    return {
        "source": pack.get("source", "Built-in Offline Rules"),
        "catalog_version": pack.get("catalog_version", "builtin"),
        "updated_at": pack.get("updated_at", ""),
        "kev_count": int(pack.get("count", len(BUILTIN_KEV_IDS))),
        "custom_pack_installed": bool(pack.get("custom_pack", False)),
        "path": pack.get("path", pack_path or DEFAULT_CVE_PACK_PATH),
    }


def update_offline_cve_pack(
    pack_path: str | None = None,
    feed_url: str = CISA_KEV_FEED_URL,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Opt-in 1-click download of the public CISA KEV JSON catalog into a local offline pack."""
    global _PACK_CACHE, _PACK_CACHE_MTIME
    dest = pack_path or DEFAULT_CVE_PACK_PATH
    try:
        req = urllib.request.Request(feed_url, headers={"User-Agent": "LANsCAN-CVE-Updater/1.7", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_bytes = resp.read(12_000_000)
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        parsed_raw = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
        pack = parse_cisa_kev_catalog(parsed_raw)
        pack["sha256"] = sha256
        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            json.dump(pack, f, indent=2, ensure_ascii=False)
        if pack_path is None:
            _PACK_CACHE = None
            _PACK_CACHE_MTIME = -1.0
        return {
            "ok": True,
            "kev_count": pack["count"],
            "catalog_version": pack.get("catalog_version", ""),
            "sha256": sha256[:16],
            "path": dest,
            "error": "",
        }
    except Exception as e:
        return {"ok": False, "kev_count": 0, "error": str(e), "path": dest}


def enrich_findings_with_kev(
    findings: list[dict[str, Any]],
    pack: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Cross-reference any CVE IDs in security findings against the local offline CISA KEV pack."""
    kev_map = (pack or load_offline_cve_pack()).get("kev") or BUILTIN_KEV_IDS
    for f in findings:
        blob = f"{f.get('title', '')} {f.get('detail', '')}"
        matched = [cid.upper() for cid in _CVE_ID_RE.findall(blob) if cid.upper() in kev_map]
        if not matched:
            continue
        cid = matched[0]
        meta = kev_map[cid]
        f["kev"] = True
        f["kev_cve"] = cid
        if "[CISA KEV]" not in str(f.get("title", "")):
            f["title"] = f"[CISA KEV] {f.get('title', '')}"
        ransom = str(meta.get("ransomware") or "Unknown")
        if ransom.lower() == "known":
            f["severity"] = "critical"
        elif str(f.get("severity", "")).lower() in ("low", "medium"):
            f["severity"] = "high"
        note = f" Actively exploited in the wild per CISA KEV ({cid}" + (", known ransomware use" if ransom.lower() == "known" else "") + ")."
        if note.strip() not in str(f.get("impact", "")):
            f["impact"] = (str(f.get("impact") or "").rstrip() + note).strip()
        if meta.get("action") and meta["action"] not in str(f.get("recommendation", "")):
            f["recommendation"] = (str(f.get("recommendation") or "").rstrip() + f" CISA guidance: {meta['action']}").strip()
    return findings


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


def assess_openssh_regresshion(text: str) -> tuple[str, str] | None:
    """Assess OpenSSH banner or package string for CVE-2024-6387 (regreSSHion).

    Affects only OpenSSH 8.5p1 through 9.7p1:
      - Returns None for out-of-range versions and known distro-patched builds
        (Debian 9.2p1 +deb12u3+, Ubuntu 8.9p1 3ubuntu0.10+, 9.3p1 1ubuntu3.6+, 9.6p1 3ubuntu13.3+).
      - Returns ("medium", ver_s) for other Debian/Ubuntu builds in range (verify patch level).
      - Returns ("high", ver_s) for in-range strings without a Debian/Ubuntu marker.
    """
    m = re.search(
        r"(?:openssh[_\s\-]+|openssh-server=(?:\d+:)?)(\d+)\.(\d+)(?:p(\d+))?",
        text,
        re.IGNORECASE,
    )
    if not m:
        return None
    major, minor = int(m.group(1)), int(m.group(2))
    patch = int(m.group(3) or 0)
    ver = (major, minor, patch)
    ver_s = f"{major}.{minor}" + (f"p{m.group(3)}" if m.group(3) else "")
    if not _ver_in_range(ver, (8, 5, 1), (9, 8, 0)):
        return None

    # Known fixed Debian & Ubuntu backports (Debian security tracker / USN-6859-1)
    if ver == (9, 2, 1):
        m_deb12 = re.search(r"\+deb12u(\d+)\b", text, re.IGNORECASE)
        if m_deb12 and int(m_deb12.group(1)) >= 3:
            return None
    elif ver == (8, 9, 1):
        m_u89 = re.search(r"(?:ubuntu-|-)3ubuntu0\.(\d+)\b", text, re.IGNORECASE)
        if m_u89 and int(m_u89.group(1)) >= 10:
            return None
    elif ver == (9, 3, 1):
        m_u93 = re.search(r"(?:ubuntu-|-)1ubuntu3\.(\d+)\b", text, re.IGNORECASE)
        if m_u93 and int(m_u93.group(1)) >= 6:
            return None
    elif ver == (9, 6, 1):
        m_u96 = re.search(r"(?:ubuntu-|-)3ubuntu13\.(\d+)\b", text, re.IGNORECASE)
        if m_u96 and int(m_u96.group(1)) >= 3:
            return None

    has_distro = bool(
        re.search(r"\b(?:debian|ubuntu)\b|\+deb\d+u\d+|\d+ubuntu\d+", text, re.IGNORECASE)
    )
    return ("medium" if has_distro else "high", ver_s)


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
            reg = assess_openssh_regresshion(combined)
            if reg is not None:
                reg_sev, reg_ver = reg
                if reg_sev == "medium":
                    add(
                        "medium",
                        f"OpenSSH {reg_ver} potentially vulnerable to regreSSHion (CVE-2024-6387) — verify patch level",
                        f"SSH banner reported distro-packaged OpenSSH {reg_ver} on port {s.port} without a known patched backport suffix.",
                        s.port,
                        f"OpenSSH 8.5p1 through 9.7p1 on glibc Linux systems are affected by CVE-2024-6387 (regreSSHion), though Debian/Ubuntu backport fixes without changing the upstream version.",
                        "If the distro security backport is missing, unauthenticated remote root code execution may be possible on glibc Linux.",
                        "Verify the installed distro openssh-server patch level (or upgrade to OpenSSH 9.8p1+) and restrict SSH access to trusted admin VLANs.",
                    )
                else:
                    add(
                        "high",
                        f"OpenSSH {reg_ver} potentially vulnerable to regreSSHion (CVE-2024-6387)",
                        f"SSH banner reported OpenSSH {reg_ver} on port {s.port}.",
                        s.port,
                        f"OpenSSH versions 8.5p1 through 9.7p1 on glibc Linux systems are affected by CVE-2024-6387 (regreSSHion), a signal-handler race condition in sshd.",
                        "On unpatched glibc Linux hosts, remote attackers may achieve unauthenticated root code execution.",
                        "Update OpenSSH to 9.8p1+ (or verify a vendor security backport is installed) and restrict SSH access to trusted admin VLANs.",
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

            # Check EOL distro hints inside SSH banner.
            # Never infer a Debian release from `Debian-N` (package revision); require `+debNu`
            # or explicit `Debian <N>` / `Debian/<N>` (space or slash, never hyphen).
            deb_eol = re.search(
                r"\+deb([1-9]|10|11)u\d*\b|\bdebian(?:\s+gnu/linux)?[\s/]+(?:([1-9]|10|11)\b|(lenny|squeeze|wheezy|jessie|stretch|buster|bullseye)\b)",
                low,
            )
            deb_is_eol = False
            if deb_eol:
                deb_num_s = deb_eol.group(1) or deb_eol.group(2)
                deb_code = deb_eol.group(3)
                is_deb11 = (deb_num_s == "11") or (deb_code == "bullseye")
                deb_is_eol = (not is_deb11) or (datetime.date.today() >= datetime.date(2026, 8, 31))
            ubuntu_eol = bool(re.search(r"ubuntu-.*(14\.04|16\.04|18\.04|20\.04)", low))
            if deb_is_eol or ubuntu_eol:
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

    return enrich_findings_with_kev(findings)
