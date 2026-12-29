# Security & Responsible Use Policy

## Authorized Use Only

**LANsCAN** is intended strictly for network discovery, inventory management, and security auditing on **networks and devices you own or have explicit written authorization to test**.

Unauthorized scanning, port probing, or vulnerability auditing of third-party networks may violate local laws or network policies. The authors and contributors assume no liability for misuse.

## Printer Safety

LANsCAN explicitly excludes raw printer spooler ports (`515`, `9100–9107`) from active probing and service fingerprinting to prevent network printers from printing raw protocol bytes.

## Reporting a Vulnerability

If you discover a security bug in LANsCAN itself (for example, in the privileged `pkexec` helper, subprocess argument handling, or parser inputs), please report it privately via GitHub Security Advisories rather than opening a public issue.
