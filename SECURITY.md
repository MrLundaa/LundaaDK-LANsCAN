# Security & Responsible Use Policy

## Authorized Use Only

**LANsCAN** is intended strictly for network discovery, inventory management, and defensive security auditing on **networks and devices you own or have explicit written authorization to test**.

Unauthorized scanning, port probing, or vulnerability auditing of third-party networks may violate local laws or network policies. The authors and contributors assume no liability for misuse.

## Built-In Safety & Security Controls

- **Printer Safety:** Raw printer spooler ports (`515`, `9100–9107`) are strictly excluded from every active scan mode (Quick, Full Smart, OT-Safe, Aggressive, Audit, and Deep `1–65535`) on both Desktop and Android so network printers never print raw protocol bytes.
- **Transport & Secret Hygiene:** Remote Hub and webhook URLs require **HTTPS** (cleartext `HTTP` is restricted to private LAN/VPN/local addresses). Android encrypts stored Hub tokens and webhook URLs locally with `AndroidKeyStore` AES-GCM and excludes app preferences from cloud Auto Backup; Desktop restricts `settings.json` to owner-only permissions (`0600`) on POSIX systems.
- **LAN-Scoped TLS Inspection:** Custom TLS certificate inspection for factory self-signed LAN devices (`LanTlsHelper.kt` on Android) is strictly limited to numeric IP literals in private/local ranges (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; link-local `169.254/16`; loopback `127/8`; RFC 6598 CGNAT/Tailscale `100.64/10`; IPv6 link-local `fe80::/10`, ULA `fc00::/7`, deprecated site-local `fec0::/10`, loopback `::1`); all other hosts, including every hostname, delegate to the OS system trust store and hostname verifier.
- **Zero Code-Execution Plugins:** User discovery plugins (`~/.config/netscan/plugins/*.json`) are strictly declarative JSON match/apply rules.

## Verifying Official Release Packages

Every official GitHub Release ships a `SHA256SUMS.txt` file covering all 10 platform packages. Verify downloads before installing:

```bash
sha256sum -c SHA256SUMS.txt
```

Official Android release APKs and Play AABs are signed by the maintainer release certificate (verified in CI by `scripts/verify_android_signing.py`):
- **Certificate DN:** `CN=MrLundaa, O=LundaaDK, C=DK`
- **Certificate SHA-256:** `5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39`

See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for Windows, macOS, and Android signing details.

## Reporting a Vulnerability

If you discover a security bug in LANsCAN itself (for example, in the privileged `pkexec` helper, subprocess argument handling, Web Hub authentication/RBAC, or parser inputs), please report it privately via **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`) rather than opening a public issue.
