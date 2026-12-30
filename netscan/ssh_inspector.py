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


# ------------------------------------------------------------------
# Opt-In Windows WinRM / PowerShell & OpenSSH-on-Windows Inspector
# ------------------------------------------------------------------
_WIN_PS_INSPECT_SCRIPT = (
    "$os=Get-CimInstance Win32_OperatingSystem; "
    "$cs=Get-CimInstance Win32_ComputerSystem; "
    "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1; "
    "$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\" | Select-Object -First 1; "
    "$bl=(try{(Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop).ProtectionStatus}catch{'Unknown'}); "
    "Write-Output '===OS==='; Write-Output \"$($os.Caption) (Build $($os.BuildNumber))\"; "
    "Write-Output '===USER==='; Write-Output \"$($cs.UserName)\"; "
    "Write-Output '===CPU==='; Write-Output \"$($cpu.Name) ($($cpu.NumberOfLogicalProcessors) logical)\"; "
    "Write-Output '===MEM==='; "
    "$tot=[math]::Round($os.TotalVisibleMemorySize/1024); $free=[math]::Round($os.FreePhysicalMemory/1024); "
    "Write-Output \"$($tot-$free)/$tot MB\"; "
    "Write-Output '===DISK==='; "
    "if($d){$dt=[math]::Round($d.Size/1GB,1);$df=[math]::Round($d.FreeSpace/1GB,1);Write-Output \"C: $([math]::Round($dt-$df,1))/$dt GB ($df GB free)\"}; "
    "Write-Output '===BITLOCKER==='; Write-Output \"$bl\"; "
    "Write-Output '===UPTIME==='; $up=(Get-Date)-$os.LastBootUpTime; Write-Output \"$([int]$up.TotalDays)d $($up.Hours)h $($up.Minutes)m\""
)


def parse_windows_inspection_output(raw: str) -> dict[str, Any]:
    """Parse structured section output returned by the opt-in read-only Windows PowerShell inspector."""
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
    return {
        "os": (sections.get("OS") or [""])[0],
        "logged_on_user": (sections.get("USER") or [""])[0] or "None / Locked",
        "cpu": (sections.get("CPU") or [""])[0],
        "memory": (sections.get("MEM") or [""])[0],
        "system_disk": (sections.get("DISK") or [""])[0],
        "bitlocker": (sections.get("BITLOCKER") or ["Unknown"])[0],
        "uptime": (sections.get("UPTIME") or [""])[0],
    }


def inspect_host_windows(
    ip: str,
    username: str = "",
    transport: str = "auto",
    port: int = 22,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Opt-in read-only Windows host inspection via local WinRM/PowerShell Remoting or OpenSSH-for-Windows.

    Never stores passwords: uses current Kerberos/NTLM session (WinRM on Windows) or ssh-agent keys (OpenSSH).
    """
    try:
        ipaddress.IPv4Address(ip.strip())
    except ValueError:
        return {"error": f"Invalid target IP: {ip}"}

    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    use_winrm = (transport == "winrm") or (transport == "auto" and sys.platform == "win32")
    if use_winrm:
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin:
            cmd = [
                ps_bin, "-NoProfile", "-NonInteractive", "-Command",
                f"Invoke-Command -ComputerName '{ip}' -ScriptBlock {{ {_WIN_PS_INSPECT_SCRIPT} }}",
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
                if proc.returncode == 0 and "===OS===" in proc.stdout:
                    parsed = parse_windows_inspection_output(proc.stdout)
                    parsed["error"] = ""
                    parsed["transport"] = "WinRM / PowerShell"
                    parsed["target"] = ip
                    return parsed
                if transport == "winrm":
                    return {"error": (proc.stderr or "WinRM Invoke-Command failed (ensure Enable-PSRemoting on target).").strip()}
            except subprocess.TimeoutExpired:
                if transport == "winrm":
                    return {"error": f"WinRM connection to {ip} timed out after {timeout:.0f}s."}
            except Exception as e:
                if transport == "winrm":
                    return {"error": str(e)}

    # Fallback / Cross-platform path: OpenSSH-for-Windows using existing SSH keys (BatchMode=yes)
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "Neither PowerShell WinRM nor OpenSSH client (`ssh`) is available on PATH."}
    target = f"{username.strip()}@{ip}" if username.strip() else ip
    remote_cmd = f'powershell -NoProfile -NonInteractive -Command "{_WIN_PS_INSPECT_SCRIPT.replace(chr(34), chr(92)+chr(34))}"'
    cmd = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5",
        "-p", str(port),
        target,
        remote_cmd,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode != 0 and "===OS===" not in proc.stdout:
            err = (proc.stderr or "Windows inspection failed (enable WinRM/PSRemoting or OpenSSH-for-Windows with key auth).").strip()
            return {"error": err}
        parsed = parse_windows_inspection_output(proc.stdout)
        parsed["error"] = ""
        parsed["transport"] = "OpenSSH -> PowerShell"
        parsed["target"] = target
        return parsed
    except subprocess.TimeoutExpired:
        return {"error": f"Windows SSH/PowerShell inspection of {target} timed out after {timeout:.0f}s."}
    except Exception as e:
        return {"error": str(e)}


# ------------------------------------------------------------------
# Double-Confirmed Safe Remote Reboot / Shutdown (Linux SSH & Windows)
# ------------------------------------------------------------------
def remote_power_action(
    ip: str,
    action: str,
    target_os: str = "linux",
    username: str = "",
    port: int = 22,
    confirm_ip: str = "",
    timeout: float = 8.0,
) -> tuple[bool, str]:
    """Safely trigger a remote reboot or shutdown ONLY when confirm_ip matches target ip exactly."""
    clean_ip = (ip or "").strip()
    if not clean_ip or (confirm_ip or "").strip() != clean_ip:
        return False, "Confirmation mismatch: confirm_ip must exactly match the target host IP."
    try:
        ipaddress.IPv4Address(clean_ip)
    except ValueError:
        return False, f"Invalid IPv4 address: {clean_ip}"

    act = (action or "").strip().lower()
    if act not in ("reboot", "shutdown"):
        return False, f"Unsupported power action: {action!r} (allowed: reboot, shutdown)"

    os_kind = (target_os or "linux").strip().lower()
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    if os_kind == "windows" and sys.platform == "win32":
        flag = "/r" if act == "reboot" else "/s"
        cmd = ["shutdown", flag, "/t", "5", "/m", f"\\\\{clean_ip}", "/c", f"LANsCAN authorized remote {act}"]
    else:
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            return False, "OpenSSH client (`ssh`) not found on PATH."
        target = f"{username.strip()}@{clean_ip}" if username.strip() else clean_ip
        if os_kind == "windows":
            remote_cmd = "shutdown /r /t 5" if act == "reboot" else "shutdown /s /t 5"
        else:
            remote_cmd = "sudo -n reboot" if act == "reboot" else "sudo -n poweroff"
        cmd = [
            ssh_bin,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=5",
            "-p", str(port),
            target,
            remote_cmd,
        ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode == 0:
            return True, f"Sent authorized remote {act} command to {clean_ip}."
        err = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()
        return False, f"Remote {act} failed: {err}"
    except subprocess.TimeoutExpired:
        return False, f"Remote {act} command to {clean_ip} timed out."
    except Exception as e:
        return False, str(e)


# ------------------------------------------------------------------
# Opt-In Deep Software, Patch, BIOS Serial & Disk/ZFS Health Inventory
# ------------------------------------------------------------------
_REMOTE_DEEP_INVENTORY_CMD = (
    "echo '===HARDWARE==='; "
    "cat /sys/class/dmi/id/product_name 2>/dev/null || echo ''; "
    "cat /sys/class/dmi/id/board_vendor 2>/dev/null || echo ''; "
    "cat /sys/class/dmi/id/product_serial 2>/dev/null || cat /sys/class/dmi/id/board_serial 2>/dev/null || echo ''; "
    "echo '===PACKAGES==='; "
    "(dpkg-query -W -f='${Package}=${Version}\\n' 2>/dev/null | head -n 40 || "
    "rpm -qa --qf '%{NAME}=%{VERSION}\\n' 2>/dev/null | head -n 40 || "
    "pacman -Q 2>/dev/null | head -n 40 || true); "
    "echo '===PKGCOUNT==='; "
    "(dpkg-query -f '.\\n' -W 2>/dev/null | wc -l || rpm -qa 2>/dev/null | wc -l || pacman -Q 2>/dev/null | wc -l || echo 0); "
    "echo '===UPDATES==='; "
    "(apt list --upgradable 2>/dev/null | tail -n +2 | head -n 25 || "
    "pacman -Qu 2>/dev/null | head -n 25 || "
    "dnf -q check-update 2>/dev/null | head -n 25 || true); "
    "echo '===DISKS==='; "
    "df -P -h -x tmpfs -x devtmpfs -x squashfs 2>/dev/null | tail -n +2; "
    "echo '===ZFS==='; "
    "(zpool list -H -o name,size,alloc,free,cap,health 2>/dev/null || true)"
)

_WIN_DEEP_INVENTORY_PS = (
    "$b=Get-CimInstance Win32_BIOS; $cs=Get-CimInstance Win32_ComputerSystem; "
    "Write-Output '===HARDWARE==='; Write-Output \"$($cs.Model)\"; Write-Output \"$($cs.Manufacturer)\"; Write-Output \"$($b.SerialNumber)\"; "
    "Write-Output '===PACKAGES==='; "
    "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | "
    "Where-Object {$_.DisplayName} | Select-Object -First 35 | ForEach-Object {\"$($_.DisplayName)=$($_.DisplayVersion)\"}; "
    "Write-Output '===UPDATES==='; "
    "Get-CimInstance Win32_QuickFixEngineering | Sort-Object InstalledOn -Descending | Select-Object -First 15 | ForEach-Object {\"$($_.HotFixID) ($($_.Description))\"}; "
    "Write-Output '===DISKS==='; "
    "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { "
    "$tot=[math]::Round($_.Size/1GB,1); $free=[math]::Round($_.FreeSpace/1GB,1); "
    "$pct=if($_.Size -gt 0){[math]::Round((($_.Size-$_.FreeSpace)/$_.Size)*100,1)}else{0}; "
    "\"$($_.DeviceID) ${tot}G $([math]::Round($tot-$free,1))G ${free}G ${pct}% $($_.DeviceID)\" }"
)


def parse_deep_inventory_output(raw: str) -> dict[str, Any]:
    """Parse structured deep hardware/software/patch/disk/ZFS output from Linux SSH or Windows WinRM."""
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

    hw = sections.get("HARDWARE") or []
    model = hw[0] if len(hw) >= 1 else ""
    vendor = hw[1] if len(hw) >= 2 else ""
    serial = hw[2] if len(hw) >= 3 else ""
    if serial.lower() in ("to be filled by o.e.m.", "default string", "none", "not specified"):
        serial = ""

    pkgs = sections.get("PACKAGES") or []
    pkg_count_raw = (sections.get("PKGCOUNT") or [""])[0]
    try:
        pkg_count = int(re.findall(r"\d+", pkg_count_raw)[0]) if pkg_count_raw else len(pkgs)
    except Exception:
        pkg_count = len(pkgs)

    updates = sections.get("UPDATES") or []

    disks: list[dict[str, Any]] = []
    disk_alerts: list[str] = []
    for dln in sections.get("DISKS") or []:
        parts = dln.split()
        if len(parts) >= 6:
            pct_s = parts[4].rstrip("%")
            try:
                pct = float(pct_s)
            except ValueError:
                pct = 0.0
            mount = parts[5]
            disks.append({
                "filesystem": parts[0],
                "size": parts[1],
                "used": parts[2],
                "avail": parts[3],
                "used_pct": pct,
                "mount": mount,
            })
            if pct >= 95.0:
                disk_alerts.append(f"CRITICAL: {mount} ({parts[0]}) is {pct:.0f}% full ({parts[3]} free)")
            elif pct >= 85.0:
                disk_alerts.append(f"WARNING: {mount} ({parts[0]}) is {pct:.0f}% full ({parts[3]} free)")

    zfs_pools: list[dict[str, Any]] = []
    for zln in sections.get("ZFS") or []:
        parts = zln.split()
        if len(parts) >= 6:
            cap = float(parts[4].rstrip("%") or 0)
            health = parts[5]
            zfs_pools.append({
                "pool": parts[0],
                "size": parts[1],
                "alloc": parts[2],
                "free": parts[3],
                "cap_pct": cap,
                "health": health,
            })
            if health.upper() != "ONLINE":
                disk_alerts.append(f"CRITICAL: ZFS pool '{parts[0]}' health is {health}")
            elif cap >= 85.0:
                disk_alerts.append(f"{'CRITICAL' if cap >= 95 else 'WARNING'}: ZFS pool '{parts[0]}' is {cap:.0f}% full ({parts[3]} free)")

    return {
        "hardware_model": model,
        "hardware_vendor": vendor,
        "serial_number": serial,
        "package_count": pkg_count,
        "sample_packages": pkgs[:30],
        "pending_updates": updates[:25],
        "pending_update_count": len(updates),
        "disks": disks,
        "zfs_pools": zfs_pools,
        "disk_alerts": disk_alerts,
    }


def inspect_host_deep_inventory_ssh(
    ip: str,
    username: str = "",
    port: int = 22,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Run read-only deep software, pending-patch, BIOS serial, and disk/ZFS inventory via existing SSH keys."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "OpenSSH client (`ssh`) not found on PATH."}
    target = f"{username.strip()}@{ip}" if username.strip() else ip
    cmd = [
        ssh_bin, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=5", "-p", str(port), target, _REMOTE_DEEP_INVENTORY_CMD,
    ]
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode != 0 and "===DISKS===" not in proc.stdout:
            return {"error": (proc.stderr or "SSH deep inventory failed.").strip()}
        parsed = parse_deep_inventory_output(proc.stdout)
        parsed["error"] = ""
        parsed["target"] = target
        return parsed
    except Exception as e:
        return {"error": str(e)}


def inspect_host_deep_inventory_windows(
    ip: str,
    username: str = "",
    port: int = 22,
    timeout: float = 14.0,
) -> dict[str, Any]:
    """Run read-only Windows BIOS serial, installed software, hotfix KB & logical disk inventory via WinRM/SSH."""
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin:
            cmd = [ps_bin, "-NoProfile", "-NonInteractive", "-Command", f"Invoke-Command -ComputerName '{ip}' -ScriptBlock {{ {_WIN_DEEP_INVENTORY_PS} }}"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
                if proc.returncode == 0 and "===DISKS===" in proc.stdout:
                    parsed = parse_deep_inventory_output(proc.stdout)
                    parsed["error"] = ""
                    parsed["target"] = ip
                    return parsed
            except Exception:
                pass
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"error": "Neither PowerShell WinRM nor OpenSSH client is available on PATH."}
    target = f"{username.strip()}@{ip}" if username.strip() else ip
    remote_cmd = f'powershell -NoProfile -NonInteractive -Command "{_WIN_DEEP_INVENTORY_PS.replace(chr(34), chr(92)+chr(34))}"'
    cmd = [ssh_bin, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=5", "-p", str(port), target, remote_cmd]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if proc.returncode != 0 and "===DISKS===" not in proc.stdout:
            return {"error": (proc.stderr or "Windows deep inventory failed.").strip()}
        parsed = parse_deep_inventory_output(proc.stdout)
        parsed["error"] = ""
        parsed["target"] = target
        return parsed
    except Exception as e:
        return {"error": str(e)}
