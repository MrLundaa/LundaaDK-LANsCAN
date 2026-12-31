"""Declarative Zero-Code-Execution JSON Discovery Plugin SDK (Pure Python Stdlib).

Allows users and administrators to extend LANsCAN's device classification, labeling, and
security advisories by dropping safe `.json` rule files into `<CONFIG_DIR>/plugins/`
(or `<portable_root>/lanscan_data/plugins/` in Portable USB Mode) — with ZERO arbitrary
code execution risk.

Example plugin (`~/.config/netscan/plugins/custom_lab.json`):
{
  "id": "my_lab_gear",
  "name": "Custom Lab Equipment Pack",
  "author": "NetOps",
  "version": "1.0",
  "enabled": true,
  "rules": [
    {
      "name": "Lab Oscilloscope Web UI",
      "match": {
        "ports_any": [80, 443],
        "http_title_regex": "Rigol|Keysight|Tektronix"
      },
      "apply": {
        "category": "iot_sensor",
        "summary_tag": "Lab Instrument (LXI)",
        "finding": {
          "severity": "low",
          "title": "Lab instrument HTTP interface exposed",
          "detail": "Instrument management web UI is reachable on the LAN.",
          "recommendation": "Place lab instruments on an isolated lab VLAN."
        }
      }
    }
  ]
}
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from . import storage as _storage
from .models import HostRecord, normalize_category_key

_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


def get_plugins_dir() -> str:
    """Return active plugins directory (automatically tracks Portable USB Mode)."""
    return os.path.join(_storage.CONFIG_DIR, "plugins")


def validate_plugin_schema(doc: Any) -> tuple[bool, list[str]]:
    """Validate a declarative JSON plugin document without executing any code."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return False, ["Plugin root must be a JSON object."]
    pid = str(doc.get("id") or "").strip()
    if not pid or not re.match(r"^[a-zA-Z0-9_.-]{1,64}$", pid):
        errors.append("Plugin 'id' must be 1-64 alphanumeric/._- characters.")
    if not str(doc.get("name") or "").strip():
        errors.append("Plugin 'name' is required.")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        errors.append("Plugin 'rules' must be a non-empty list.")
        return False, errors

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            errors.append(f"Rule #{idx + 1} must be an object.")
            continue
        match = rule.get("match")
        apply_obj = rule.get("apply")
        if not isinstance(match, dict) or not match:
            errors.append(f"Rule #{idx + 1} requires a non-empty 'match' object.")
        else:
            for rk in ("http_title_regex", "http_server_regex", "banner_regex", "mdns_regex", "hostname_regex", "vendor_regex"):
                pat = match.get(rk)
                if pat is not None:
                    if not isinstance(pat, str) or len(pat) > 256:
                        errors.append(f"Rule #{idx + 1} '{rk}' must be a string <= 256 chars.")
                    else:
                        try:
                            re.compile(pat, re.IGNORECASE)
                        except re.error as e:
                            errors.append(f"Rule #{idx + 1} invalid regex in '{rk}': {e}")
        if not isinstance(apply_obj, dict) or not apply_obj:
            errors.append(f"Rule #{idx + 1} requires a non-empty 'apply' object.")
        else:
            finding = apply_obj.get("finding")
            if finding is not None:
                if not isinstance(finding, dict):
                    errors.append(f"Rule #{idx + 1} 'apply.finding' must be an object.")
                else:
                    sev = str(finding.get("severity") or "low").lower()
                    if sev not in _ALLOWED_SEVERITIES:
                        errors.append(f"Rule #{idx + 1} finding severity must be one of {sorted(_ALLOWED_SEVERITIES)}.")
                    if not str(finding.get("title") or "").strip():
                        errors.append(f"Rule #{idx + 1} finding requires a 'title'.")
    return len(errors) == 0, errors


def load_plugins(plugins_dir: str | None = None) -> list[dict[str, Any]]:
    """Load all valid, enabled declarative JSON plugins from disk."""
    pdir = plugins_dir or get_plugins_dir()
    if not os.path.isdir(pdir):
        return []
    loaded: list[dict[str, Any]] = []
    for fname in sorted(os.listdir(pdir)):
        if not fname.lower().endswith(".json"):
            continue
        fpath = os.path.join(pdir, fname)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                doc = json.load(f)
            ok, _errs = validate_plugin_schema(doc)
            if not ok:
                continue
            if doc.get("enabled", True) is False:
                continue
            doc["_source_file"] = fpath
            loaded.append(doc)
        except Exception:
            continue
    return loaded


def _rule_matches_host(match: dict[str, Any], host: HostRecord) -> bool:
    open_ports = {int(s.get("port", 0)) for s in (host.services or []) if isinstance(s, dict)}
    ports_any = match.get("ports_any")
    if isinstance(ports_any, list) and ports_any:
        if not any(int(p) in open_ports for p in ports_any):
            return False
    ports_all = match.get("ports_all")
    if isinstance(ports_all, list) and ports_all:
        if not all(int(p) in open_ports for p in ports_all):
            return False

    mac_prefix = str(match.get("mac_prefix") or "").strip().lower()
    if mac_prefix and not (host.mac or "").lower().startswith(mac_prefix):
        return False

    http_titles = " | ".join(
        str((s.get("http") or {}).get("title") or "")
        for s in (host.services or [])
        if isinstance(s, dict) and isinstance(s.get("http"), dict)
    )
    http_servers = " | ".join(
        str((s.get("http") or {}).get("server") or "")
        for s in (host.services or [])
        if isinstance(s, dict) and isinstance(s.get("http"), dict)
    )
    banners = " | ".join(
        str(s.get("banner") or "")
        for s in (host.services or [])
        if isinstance(s, dict)
    )
    mdns_blob = " | ".join(
        list(getattr(host, "mdns_hostnames", None) or getattr(host, "mdns_hosts", None) or [])
        + list(getattr(host, "mdns_services", None) or [])
    )
    nb_raw = getattr(host, "netbios_names", None) or getattr(host, "netbios", None) or []
    nb_list = [nb_raw] if isinstance(nb_raw, str) else list(nb_raw)
    hostname_blob = " | ".join(
        [host.best_name or ""]
        + nb_list
        + [n for names in (host.ptr or {}).values() for n in (names or [])]
    )
    vendor_blob = host.vendor or ""

    regex_checks = (
        ("http_title_regex", http_titles),
        ("http_server_regex", http_servers),
        ("banner_regex", banners),
        ("mdns_regex", mdns_blob),
        ("hostname_regex", hostname_blob),
        ("vendor_regex", vendor_blob),
    )
    for key, haystack in regex_checks:
        pat = match.get(key)
        if pat:
            if not re.search(str(pat), haystack, re.IGNORECASE):
                return False
    return True


def apply_plugins_to_host(host: HostRecord, plugins: list[dict[str, Any]] | None = None) -> list[str]:
    """Apply declarative JSON plugin rules to a HostRecord. Returns list of matched rule names."""
    active_plugins = plugins if plugins is not None else load_plugins()
    matched_rules: list[str] = []
    if not active_plugins:
        return matched_rules

    risk_rank = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for plug in active_plugins:
        pname = str(plug.get("name") or plug.get("id") or "Plugin")
        for rule in plug.get("rules") or []:
            match = rule.get("match") or {}
            apply_obj = rule.get("apply") or {}
            if not _rule_matches_host(match, host):
                continue
            rname = str(rule.get("name") or pname)
            matched_rules.append(rname)

            # Respect user's manual category_override first
            cat = str(apply_obj.get("category") or "").strip()
            if cat and not host.category_override:
                host.category = normalize_category_key(cat)

            tag = str(apply_obj.get("summary_tag") or "").strip()
            if tag and tag not in (host.summary or ""):
                host.summary = f"{host.summary} · {tag}".strip(" ·") if host.summary else tag

            lbl_prefix = str(apply_obj.get("label_prefix") or "").strip()
            if lbl_prefix and host.best_name and not host.best_name.startswith(lbl_prefix):
                host.best_name = f"{lbl_prefix} {host.best_name}".strip()

            finding = apply_obj.get("finding")
            if isinstance(finding, dict) and finding.get("title"):
                sev = str(finding.get("severity") or "low").lower()
                if sev not in _ALLOWED_SEVERITIES:
                    sev = "low"
                ftitle = str(finding["title"]).strip()
                existing_titles = {str(f.get("title") or "") for f in (host.security_findings or [])}
                if ftitle not in existing_titles:
                    host.security_findings.append({
                        "severity": sev,
                        "category": f"Plugin: {pname}",
                        "title": ftitle,
                        "detail": str(finding.get("detail") or f"Matched custom plugin rule '{rname}'."),
                        "explanation": str(finding.get("explanation") or f"Custom user plugin '{pname}' flagged this host."),
                        "impact": str(finding.get("impact") or "Per user-defined security policy."),
                        "recommendation": str(finding.get("recommendation") or "Verify host configuration per local policy."),
                    })
                    if risk_rank.get(sev, 0) > risk_rank.get((host.risk_level or "none").lower(), 0):
                        host.risk_level = sev
    return matched_rules


def save_sample_plugin(plugins_dir: str | None = None) -> str:
    """Create a starter example JSON plugin file (disabled by default so it never surprises users)."""
    pdir = plugins_dir or get_plugins_dir()
    os.makedirs(pdir, exist_ok=True)
    path = os.path.join(pdir, "example_custom_rules.json")
    sample = {
        "id": "example_custom_rules",
        "name": "Example Custom LAN Rules",
        "author": "LANsCAN User",
        "version": "1.0",
        "enabled": False,
        "rules": [
            {
                "name": "Lab LXI Instrument",
                "match": {
                    "ports_any": [80, 443],
                    "http_title_regex": "Rigol|Keysight|Tektronix|LXI",
                },
                "apply": {
                    "category": "iot_sensor",
                    "summary_tag": "Lab Instrument (LXI)",
                    "finding": {
                        "severity": "low",
                        "title": "Lab instrument web interface reachable",
                        "detail": "Instrument HTTP/LXI UI responded on the local network.",
                        "recommendation": "Segment lab test gear onto a dedicated VLAN if untrusted guests share the LAN.",
                    },
                },
            }
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(sample, f, indent=2)
    return path
