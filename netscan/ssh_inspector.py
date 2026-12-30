"""Opt-in SSH Deep Host Inspector (existing SSH keys only, zero stored passwords),
IP List File Importer (.txt/.csv), and Safe Custom Host Action Command Expander.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import sys
from typing import Any

from .models import HostRecord


_REMOTE_INSPECT_CMD = (
    "echo '===OS==='; (grep -E '^(PRETTY_NAME)=' /etc/os-release 2>/dev/null | head -n1 || uname -sr); "
    "echo '===KERNEL==='; uname -r; "
    "echo '===UPTIME==='; uptime -p 2>/dev/null || uptime; "
    "echo '===CPU==='; (nproc 2>/dev/null || echo 1); (awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null || echo ''); "
    "echo '===MEM==='; free -m 2>/dev/null | awk '/Mem:/ {print $3\"/\"$2\" MB\"}' || echo ''; "
    "echo '===DISK==='; df -h / 2>/dev/null | awk 'NR==2 {print $3\"/\"$2\" (\"$5\")\"}' || echo ''; "
    "echo '===DOCKER==='; (docker ps --format '{{.Names}} ({{.Status}})' 2>/dev/null | head -n 12 || true); "
    "echo '===REBOOT==='; ([ -f /var/run/reboot-required ] && echo YES || echo NO)"
)


def parse_ssh_inspection_output(raw: str) -> dict[str, Any]:
    """Parse structured section output returned by the opt-in read-only SSH inspection command."""
    sections: dict[str, list[str]] = {}
    cur = ""
    for ln in (raw or "").splitlines():
        s = ln.strip()
        m = re.match(r"^===([A-Z]+)===$", s)
        if m:
            cur = m.group(1)
            sections[cur] = []
        elif cur and s:
            sections[cur].append(s)

    os_line = (sections.get("OS") or [""])[0].replace("PRETTY_NAME=", "").strip('"')
    cpu_lines = sections.get("CPU") or []
    cores = cpu_lines[0] if len(cpu_lines) >= 1 else ""
    load_avg = cpu_lines[1] if len(cpu_lines) >= 2 else ""
    return {
        "os": os_line,
        "kernel": (sections.get("KERNEL") or [""])[0],
        "uptime": (sections.get("UPTIME") or [""])[0],
        "cpu_cores": cores,
        "load_avg": load_avg,
        "memory": (sections.get("MEM") or [""])[0],
        "root_disk": (sections.get("DISK") or [""])[0],
        "docker_containers": sections.get("DOCKER") or [],
        "reboot_required": ((sections.get("REBOOT") or ["NO"])[0].upper() == "YES"),
    }


def inspect_host_via_ssh(ip: str, username: str = "", port: int = 22, timeout: float = 8.0) -> dict[str, Any]:
    """Run read-only hardware/OS/Docker inspection over system `ssh` using existing SSH keys (BatchMode=yes)."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "OpenSSH client (`ssh`) not found on PATH."}
    target = f"{username.strip()}@{ip}" if username.strip() else ip
    cmd = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5",
        "-p", str(port),
        target,
        _REMOTE_INSPECT_CMD,
    ]
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode != 0 and not proc.stdout.strip():
            err = (proc.stderr or "SSH authentication failed (ensure your SSH key is loaded in ssh-agent).").strip()
            return {"error": err}
        parsed = parse_ssh_inspection_output(proc.stdout)
        parsed["error"] = ""
        parsed["target"] = target
        return parsed
    except subprocess.TimeoutExpired:
        return {"error": f"SSH connection to {target}:{port} timed out after {timeout:.0f}s."}
    except Exception as e:
        return {"error": str(e)}


def parse_ip_list_file(content: str) -> list[str]:
    """Parse target IPs, CIDRs, or dash-ranges from a plain text / CSV file (ignores # comments and blank lines)."""
    targets: list[str] = []
    seen: set[str] = set()
    for raw_line in (content or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for token in re.split(r"[,;\s]+", line):
            tok = token.strip()
            if not tok or tok in seen:
                continue
            valid = False
            try:
                if "/" in tok:
                    ipaddress.IPv4Network(tok, strict=False)
                    valid = True
                elif "-" in tok:
                    left = tok.split("-", 1)[0].strip()
                    ipaddress.IPv4Address(left)
                    valid = True
                else:
                    ipaddress.IPv4Address(tok)
                    valid = True
            except ValueError:
                valid = False
            if valid:
                seen.add(tok)
                targets.append(tok)
    return targets


def format_custom_command(template: str, host: HostRecord) -> str:
    """Safely expand {ip}, {mac}, {hostname}, {vendor}, {port} placeholders for a custom sysadmin action."""
    mapping = {
        "{ip}": host.ip,
        "{mac}": host.mac or "",
        "{hostname}": host.display_name(),
        "{vendor}": host.vendor or "",
        "{ssh_port}": str(host.ssh_port()),
    }
    out = template
    for k, v in mapping.items():
        # Strip shell metacharacters from untrusted remote fields (hostname/vendor) before substituting
        safe_v = re.sub(r"[;&|`$<>\\n\\r]", "", v)
        out = out.replace(k, safe_v)
    return out
