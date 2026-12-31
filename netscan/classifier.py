"""Host classification, discovery-tag synthesis, best-name resolution, and summary builder."""

from __future__ import annotations

import re

from .models import HostRecord
from .probes_wave2 import decode_apple_model

MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995, 4190}


def enrich_host_classification(host: HostRecord, gateway_ip: str = "") -> None:
    """Synthesize discovery tags, passive OS hint, best name, 17-category classification, and summary."""
    tags: list[str] = []

    # 1) DNS / PTR + mismatch check
    ptr_all: list[str] = []
    non_sys_ptrs: dict[str, list[str]] = {}
    for k, vals in host.ptr.items():
        for v in vals:
            if v not in ptr_all:
                ptr_all.append(v)
        if k != "sys":
            non_sys_ptrs[k] = vals

    if ptr_all:
        tags.append("dns")

    host.dns_mismatch = False
    if len(non_sys_ptrs) >= 2:
        vals_list = [sorted(v) for v in non_sys_ptrs.values()]
        if any(v != vals_list[0] for v in vals_list[1:]):
            host.dns_mismatch = True
            tags.append("dns_mismatch")

    # 2) mDNS / Avahi + Cast info from mDNS TXT
    mdns_cast_name = ""
    mdns_cast_model = ""
    mdns_hosts: list[str] = list(host.mdns.get("hostnames", [])) if host.mdns else []
    if host.avahi and host.avahi not in mdns_hosts:
        mdns_hosts.insert(0, host.avahi)
    if mdns_hosts or (host.mdns and host.mdns.get("services")):
        tags.append("mdns")
    if host.mdns:
        for svc in host.mdns.get("services", []):
            kv = svc.get("kv", {})
            stype = svc.get("type", "")
            if stype in ("_googlecast._tcp", "_gmultichannel._tcp"):
                if not mdns_cast_name:
                    mdns_cast_name = kv.get("fn") or kv.get("n") or ""
                if not mdns_cast_model:
                    mdns_cast_model = kv.get("md") or kv.get("m") or ""

    # 3) Google Cast
    cast_name = ""
    cast_model = ""
    if host.cast and (host.cast.get("name") or host.cast.get("model")):
        cast_name = host.cast.get("name") or mdns_cast_name
        cast_model = host.cast.get("model") or mdns_cast_model
        tags.append("cast")
    elif mdns_cast_name or mdns_cast_model:
        cast_name = mdns_cast_name
        cast_model = mdns_cast_model
        tags.append("cast")

    # 4) Ubiquiti
    ubnt_name = ""
    ubnt_model = ""
    if host.ubnt:
        ubnt_name = host.ubnt.get("hostname", "")
        ubnt_model = host.ubnt.get("model_full") or host.ubnt.get("model_short") or ""
        tags.append("ubnt")

    # 5) SSDP / WSDD / MNDP / NetBIOS / SNMP / IPP / SMB-NFS-rsync / Cockpit / LLDP
    ssdp_friendly = host.ssdp.get("friendly", []) if host.ssdp else []
    if ssdp_friendly or (host.ssdp and host.ssdp.get("servers")):
        tags.append("ssdp")
    if host.wsdd:
        tags.append("wsdd")
    if host.mndp:
        tags.append("mndp")
    if host.netbios:
        tags.append("netbios")
    if host.snmp:
        tags.append("snmp")
    if host.ipp:
        tags.append("ipp")
    if host.smb or host.nfs_exports or host.rsync_modules:
        tags.append("smb_nfs")
    if host.db_info:
        tags.append("db")
    if host.game_server:
        tags.append("game")
    if host.lldp_info:
        tags.append("lldp")

    cockpit_name = ""
    if host.cockpit:
        cockpit_name = host.cockpit.get("hostname") or host.cockpit.get("cert_cn") or ""
        if cockpit_name:
            tags.append("cockpit")

    # 6) HTTP / TLS / Mail / UDP / IPv6 / OS FP
    http_titles: list[str] = []
    http_hints: list[str] = []
    tls_cns: list[str] = []
    tls_orgs: list[str] = []
    tls_issuers: list[str] = []
    mail_hostname = ""
    mail_software = ""
    has_http = False
    has_tls = False
    has_mail = False
    generic_http_titles = {
        "login", "loading...", "error", "unauthorized", "401 unauthorized",
        "not found", "404 not found", "301 moved permanently", "302 found",
        "400 bad request", "403 forbidden", "500 internal server error",
        "access denied", "redirect",
    }
    for s in host.services:
        if s.port in MAIL_PORTS:
            has_mail = True
            if s.banner:
                b = s.banner
                # Parse SMTP 220 <hostname> <software...>
                if s.port in (25, 465, 587) and not mail_hostname:
                    m_smtp = re.match(r"^220[\-\s]+([a-zA-Z0-9][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b", b)
                    if m_smtp:
                        cand = m_smtp.group(1).strip(".")
                        if cand.lower() not in ("localhost", "localhost.localdomain"):
                            mail_hostname = cand
                # Detect mail server software from SMTP/IMAP/POP3/Sieve banners
                if not mail_software:
                    for pat, label in (
                        (r"stalwart", "Stalwart Mail"),
                        (r"postfix", "Postfix Mail"),
                        (r"dovecot", "Dovecot Mail"),
                        (r"exim", "Exim Mail"),
                        (r"opensmtpd", "OpenSMTPD"),
                        (r"microsoft esmtp|exchange", "Exchange Mail"),
                        (r"sendmail", "Sendmail"),
                        (r"cyrus", "Cyrus Mail"),
                        (r"courier", "Courier Mail"),
                        (r"haraka", "Haraka Mail"),
                        (r"hmailserver", "hMailServer"),
                        (r"mailcow", "Mailcow"),
                    ):
                        if re.search(pat, b, re.IGNORECASE):
                            mail_software = label
                            break
        if s.http:
            has_http = True
            t = s.http.get("title", "")
            if (
                t
                and t.strip().lower() not in generic_http_titles
                and not t.lower().startswith("redirecting")
            ):
                if t not in http_titles:
                    http_titles.append(t)
            for h in s.http.get("hints", []):
                if h not in http_hints:
                    http_hints.append(h)
        if s.tls:
            has_tls = True
            cn = s.tls.get("cn", "")
            if cn and cn.lower() not in ("localhost", "127.0.0.1") and not cn.startswith("*"):
                if cn not in tls_cns:
                    tls_cns.append(cn)
            org = str(s.tls.get("organization", "")).strip()
            if org and org not in tls_orgs:
                tls_orgs.append(org)
            iss = str(s.tls.get("issuer", "")).strip()
            if iss and iss not in tls_issuers:
                tls_issuers.append(iss)
            for san in s.tls.get("sans", []):
                if san.lower() not in ("localhost",) and not san.startswith("*") and san not in tls_cns:
                    tls_cns.append(san)

    if has_tls:
        tags.append("tls")
    if has_http:
        tags.append("http")
    if has_mail:
        tags.append("mail")
    if host.udp_services:
        tags.append("udp")
    if host.ipv6_addrs:
        tags.append("ipv6")
    if host.os_guess and host.os_accuracy > 0:
        tags.append("os_fp")
    if not host.alive_probe and host.mac:
        tags.append("arp_only")

    host.discovery_tags = tags

    # Passive OS hint from SSH banner / TTL if nmap -O wasn't run
    if not host.os_guess:
        for s in host.services:
            if s.port == 22 and s.banner:
                bl = s.banner.lower()
                if "ubuntu" in bl:
                    host.os_guess = "Ubuntu Linux (SSH)"
                elif "debian" in bl:
                    host.os_guess = "Debian Linux (SSH)"
                elif "dropbear" in bl:
                    host.os_guess = "Embedded Linux (Dropbear)"
                break
        if not host.os_guess and host.ttl is not None:
            if host.ttl <= 64:
                host.os_guess = "Linux / Unix / Mobile (TTL≤64)"
            elif host.ttl <= 128:
                host.os_guess = "Windows (TTL≤128)"
            else:
                host.os_guess = "Network Device / Appliance (TTL≤255)"

    # --- Synthesize Best Human-Readable Name ---
    candidates: list[str] = []
    if host.local_hostname:
        candidates.append(host.local_hostname)
    if ubnt_name:
        candidates.append(ubnt_name)
    if host.mndp and host.mndp.get("identity"):
        candidates.append(host.mndp["identity"])
    if host.lldp_info and host.lldp_info[0].get("system_name"):
        candidates.append(host.lldp_info[0]["system_name"])
    if host.snmp and host.snmp.get("sysName"):
        candidates.append(host.snmp["sysName"])
    if host.smart_device and host.smart_device.get("name"):
        candidates.append(host.smart_device["name"])
    if host.wsdd and (host.wsdd.get("name") or host.wsdd.get("model")):
        candidates.append(host.wsdd.get("name") or host.wsdd.get("model"))
    if cast_name:
        candidates.append(cast_name)
    if cockpit_name and cockpit_name.lower() not in ("localhost",):
        candidates.append(cockpit_name)
    if host.klipper and host.klipper.get("hostname"):
        candidates.append(f"{host.klipper['hostname']} (Klipper 3D Printer)")
    if host.ipp and (host.ipp.get("make_model") or host.ipp.get("info")):
        candidates.append(host.ipp.get("make_model") or host.ipp.get("info"))
    if mail_hostname:
        candidates.append(mail_hostname)
    if ptr_all:
        candidates.append(ptr_all[0])
    if host.netbios:
        candidates.append(host.netbios[0])
    for mh in mdns_hosts:
        short = mh.removesuffix(".local")
        if not re.fullmatch(r"[0-9a-fA-F\-]{12,}", short) and not re.fullmatch(r"[0-9A-Fa-f]{12}", short):
            candidates.append(mh)
            break
    if ssdp_friendly:
        candidates.append(ssdp_friendly[0].split(" / ")[0])

    is_multi_app_dashboard = len(http_hints) >= 3
    if tls_cns:
        candidates.append(tls_cns[0])
    if is_multi_app_dashboard and http_titles:
        candidates.append(http_titles[0])
    elif http_hints and not is_multi_app_dashboard:
        candidates.append(http_hints[0])
    if http_titles:
        candidates.append(http_titles[0])
    if http_hints and not is_multi_app_dashboard:
        candidates.append(http_hints[0])
    ps_pre = host.port_states or {}
    open_ports_pre = {s.port for s in host.services}
    is_stealth_drop_all_pre = (
        not host.alive_probe
        and not open_ports_pre
        and ps_pre.get("open", 0) == 0
        and ps_pre.get("closed", 0) == 0
        and ps_pre.get("filtered", 0) >= 20
    )
    router_vendors = (
        "ubiquiti", "mikrotik", "fortinet", "palo alto", "sonicwall",
        "watchguard", "sophos", "netgate", "draytek", "peplink",
        "cradlepoint", "gl.inet", "check point", "barracuda", "juniper",
        "cisco", "avm", "zyxel", "meraki", "aruba", "tp-link",
        "netgear", "linksys", "d-link", "asus",
    )
    is_gateway_pre = bool(gateway_ip and host.ip == gateway_ip)
    is_stealth_wan_router_pre = (
        not is_gateway_pre
        and is_stealth_drop_all_pre
        and bool(host.vendor)
        and any(k in host.vendor.lower() for k in router_vendors)
        and not host.ubnt
        and not host.mndp
        and not host.lldp_info
        and not host.snmp
    )
    if host.vendor:
        vl = host.vendor.lower()
        has_ssh_mgmt = 22 in open_ports_pre
        has_web_mgmt = bool(open_ports_pre & {80, 443, 8080, 8443})
        if is_stealth_wan_router_pre:
            short_v = host.vendor.split(",")[0].replace("Networks", "").replace("Inc.", "").replace("Corp.", "").replace("Ltd.", "").strip()
            candidates.append(f"{short_v} Router / Firewall (WAN)" if short_v else "Stealth Router / Firewall (WAN)")
        elif "ubiquiti" in vl:
            candidates.append("UniFi Managed Switch / AP" if (has_ssh_mgmt or has_web_mgmt or host.snmp or host.lldp_info) else "UniFi Device")
        elif any(k in vl for k in ("cisco", "aruba", "juniper", "ruckus", "zyxel", "netgear", "tp-link", "d-link", "extreme", "brocade", "allied telesis", "hpe")) and (has_ssh_mgmt or has_web_mgmt or host.snmp or host.lldp_info):
            short_v = host.vendor.split(",")[0].replace("Systems", "").replace("Technologies", "").replace("Networks", "").replace("Inc.", "").replace("Corp.", "").replace("Ltd.", "").strip()
            candidates.append(f"{short_v} Managed Switch / AP" if short_v else "Managed Switch / AP")
        elif "proxmox" in vl:
            candidates.append("Proxmox VM / LXC")
        elif "qnap" in vl:
            candidates.append("QNAP NAS")
        elif "synology" in vl:
            candidates.append("Synology NAS")
        elif "nest labs" in vl:
            candidates.append("Nest Device")
        elif "nintendo" in vl:
            candidates.append("Nintendo Device")
        elif "philips" in vl or "signify" in vl:
            candidates.append("Philips Hue Bridge")

    best_name = candidates[0] if candidates else ""
    # Consistent FQDN naming: if the winning local name (e.g. Cockpit/mDNS/NetBIOS 'agh1')
    # is simply the short host prefix of an authoritative DNS PTR FQDN ('agh1.lundaa.org'),
    # consistently display the full PTR FQDN so all hosts in a DNS domain match!
    if best_name and "." not in best_name and ptr_all:
        first_ptr = ptr_all[0]
        if "." in first_ptr and first_ptr.split(".", 1)[0].lower() == best_name.lower():
            best_name = first_ptr
    host.best_name = best_name

    # Detect printer advertisements via mDNS / IPP
    mdns_types_l = " ".join(s.get("type", "") for s in (host.mdns.get("services", []) if host.mdns else [])).lower()
    is_mdns_printer = bool(host.ipp) or any(
        k in mdns_types_l for k in ("printer", "_ipp.", "_ipps.", "_pdl-datastream", "_print-caps")
    )

    # --- Granular 17-Category Smart Classification ---
    vendor_l = host.vendor.lower()
    effective_hints = [] if is_multi_app_dashboard else http_hints
    ssdp_l = " ".join(
        (host.ssdp.get("friendly", []) if host.ssdp else [])
        + (host.ssdp.get("servers", []) if host.ssdp else [])
    ).lower()
    mdns_svcs = host.mdns.get("services", []) if host.mdns else []
    mdns_txt_l = " ".join(
        f"{s.get('name', '')} {s.get('type', '')} {s.get('txt', '')}"
        for s in mdns_svcs
    ).lower()
    smart_type_l = (host.smart_device.get("type", "") if host.smart_device else "").lower()
    name_l = " ".join(
        candidates + ptr_all + effective_hints + http_titles + tls_cns + tls_orgs + tls_issuers + [cast_model, ssdp_l, mdns_txt_l, smart_type_l]
    ).lower()
    open_ports = {s.port for s in host.services}
    ubnt_model_l = (ubnt_model or "").lower()
    is_gateway = bool(gateway_ip and host.ip == gateway_ip)

    def has_word(text: str, *words: str) -> bool:
        return any(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text) for w in words)

    # Parse KDE Connect, Thread Border Router (_meshcop._udp), Matter (_matter._tcp),
    # HomeKit (_hap._tcp), and IKEA Home Smart (_ihsp._tcp / _ihsh._udp) mDNS TXT records
    kde_type = ""
    kde_name = ""
    thread_vn = ""
    thread_mn = ""
    thread_tv = ""
    ihsp_type = ""
    ihsp_fw = ""
    ihsp_hw = ""
    hap_model = ""
    apple_model = ""
    has_matter = False
    has_thread = False
    has_proav = False
    for svc in mdns_svcs:
        st_l = str(svc.get("type", "")).lower()
        kv = svc.get("kv") or {}
        if "_kdeconnect" in st_l:
            kde_type = str(kv.get("type", "")).strip().lower()
            kde_name = str(kv.get("name", "")).strip()
        elif "_meshcop" in st_l:
            has_thread = True
            if not thread_vn:
                thread_vn = str(kv.get("vn", "")).strip()
            if not thread_mn:
                thread_mn = str(kv.get("mn", "")).strip()
            if not thread_tv:
                thread_tv = str(kv.get("tv", "")).strip()
        elif "_trel" in st_l:
            has_thread = True
        elif "_matter" in st_l:
            has_matter = True
        elif "_ihsp" in st_l:
            if not ihsp_type:
                ihsp_type = str(kv.get("type", "")).strip()
            if not ihsp_fw:
                ihsp_fw = str(kv.get("sv", "")).strip()
        elif "_ihsh" in st_l:
            if not ihsp_fw:
                ihsp_fw = str(kv.get("version", "")).strip()
            if not ihsp_hw:
                ihsp_hw = str(kv.get("hwrev", "")).strip()
        elif "_hap." in st_l or "_homekit" in st_l:
            if not hap_model:
                hap_model = str(kv.get("md", "")).strip()
        elif "_device-info" in st_l:
            raw_am = str(kv.get("model", "")).strip()
            if raw_am and not apple_model:
                apple_model = decode_apple_model(raw_am)
        elif any(k in st_l for k in ("_ndi.", "_netaudio-arc", "_dante-arc")):
            has_proav = True

    # Fallback vendor inference from TLS Subject O= or Thread MeshCoP vn= when MAC/OUI is absent
    if not host.vendor:
        generic_ca_orgs = ("let's encrypt", "digicert", "zerossl", "sectigo", "globalsign", "cloudflare", "google trust", "internet widgits", "default company", "someorganization")
        for org in tls_orgs:
            if org and not any(g in org.lower() for g in generic_ca_orgs):
                host.vendor = org
                vendor_l = host.vendor.lower()
                break
        if not host.vendor and thread_vn:
            host.vendor = thread_vn
            vendor_l = host.vendor.lower()

    # Detect dedicated DNS servers (AdGuard Home, Pi-hole, Technitium, Unbound, Bind, CoreDNS)
    has_adguard_login = (
        53 in open_ports
        and any(
            s.http and str(s.http.get("location", "")).lower().endswith("/login.html")
            for s in host.services
        )
    )
    is_adguard = (
        "adguard" in name_l
        or has_adguard_login
        or (53 in open_ports and bool(re.search(r"(?<![a-z0-9])agh\d*(?![a-z0-9])", name_l)))
    )
    is_dedicated_dns = (
        not is_gateway
        and (
            is_adguard
            or any(k in name_l for k in ("pi-hole", "pihole", "technitium", "unbound", "coredns"))
            or (53 in open_ports and 8006 not in open_ports and not host.mndp and not host.ubnt)
        )
    )

    # Smart HVAC & Appliances (LG ThinQ, Daikin, Mitsubishi MELCloud, Panasonic, Bosch/Siemens Home Connect, Miele, Tado, Sensibo, Gree, Midea, Vaillant, NIBE)
    is_lg_appliance = (
        bool(re.search(r"lge_ac|lg_ac|lg_smart_ac|thinq|varmepumpe|heatpump|aircon|\bhvac\b|daikin|melcloud|sensibo|tado|homeconnect|vaillant|nibe|ecobee|gree|midea|roborock|dreame|ecovacs|neato|dyson", name_l))
        or ("lg innotek" in vendor_l and not any(k in name_l for k in ("webos", "smart tv", "smarttv", "oled", "qned")))
    )
    # Web Server & Reverse Proxy detection (Apache, Nginx, Caddy, IIS, LiteSpeed, Traefik, HAProxy, NPM, WordPress, Ghost, CA-signed HTTPS)
    web_server_software = ""
    has_ca_https_site = False
    for s in host.services:
        if s.port in (80, 443, 8080, 8443):
            srv_hdr = str((s.http or {}).get("server", "")).strip()
            if srv_hdr and not web_server_software:
                for pat, label in (
                    (r"apache", "Apache Web Server"),
                    (r"openresty", "OpenResty / Nginx"),
                    (r"nginx", "Nginx Web Server"),
                    (r"caddy", "Caddy Web Server"),
                    (r"microsoft-iis|\biis/", "Microsoft IIS"),
                    (r"litespeed", "LiteSpeed Web Server"),
                    (r"lighttpd", "lighttpd Web Server"),
                    (r"haproxy", "HAProxy"),
                    (r"traefik", "Traefik"),
                    (r"envoy", "Envoy Proxy"),
                    (r"tomcat|coyote", "Apache Tomcat"),
                ):
                    if re.search(pat, srv_hdr, re.IGNORECASE):
                        web_server_software = label
                        break
        if s.port == 443 and s.tls and not s.tls.get("self_signed", True) and (s.tls.get("cn") or s.tls.get("sans")):
            has_ca_https_site = True

    is_dedicated_web_server = (
        not has_mail
        and 8006 not in open_ports
        and 8007 not in open_ports
        and (
            any(h in ("Nginx Proxy Manager", "Traefik", "Caddy", "WordPress", "Ghost") for h in effective_hints)
            or (bool(open_ports & {80, 443}) and (bool(web_server_software) or has_ca_https_site))
        )
    )
    # Smart displays & smart-home voice assistants (Google Home/Nest Mini/Audio/Hub, Lenovo Smart Clock, Echo, HomePod) -> Smart Home
    is_smart_display = any(k in name_l for k in ("nest hub", "smart clock", "smart display", "echo show"))
    is_chromecast_tv = any(k in name_l for k in ("chromecast", "eureka dongle", "google tv", "android tv", "shield tv", "fire tv", "apple tv"))
    is_smart_speaker = (
        any(k in name_l for k in ("nest mini", "nest audio", "google home", "google nest", "nest wifi", "echo dot", "echo pop", "echo studio", "amazon echo", "homepod", "google cast group"))
        or (
            "google" in vendor_l
            and not is_chromecast_tv
            and not any(k in name_l for k in ("pixel", "chromebook", "phone", "tablet", "android-"))
            and (bool(cast_name) or bool(cast_model) or 8008 in open_ports or 8009 in open_ports or 9000 in open_ports)
        )
    )
    # Embedded network appliances running Dropbear SSH (e.g. UniFi switches/APs, OpenWrt APs) without server workloads
    ssh_banner_l = next((s.banner.lower() for s in host.services if s.port == 22 and s.banner), "")
    server_workload_ports = {
        25, 110, 143, 465, 587, 993, 995, 3000, 3306, 5432, 6379,
        8006, 8007, 8090, 8123, 8840, 9090, 9091, 10011, 11434,
        26000, 27015, 27016, 27017, 27019, 28016,
    }
    is_dropbear_netdev = (
        "dropbear" in ssh_banner_l
        and not (open_ports & server_workload_ports)
        and not host.cockpit
        and not host.db_info
        and not host.game_server
        and not effective_hints
        and not is_multi_app_dashboard
    )

    # Universal Dedicated Game Server & Game Panel detection
    gs_type_l = str((host.game_server or {}).get("type", "")).lower()
    has_game_panel = any(
        k in " ".join(effective_hints).lower()
        for k in ("pterodactyl", "pelican game", "cubecoders amp", "crafty controller", "mcsmanager", "pufferpanel", "fivem")
    )
    is_dedicated_game_server = (
        (host.game_server is not None and "teamspeak" not in gs_type_l)
        or has_game_panel
        or bool(open_ports & {7777, 25565, 25566, 25575, 27015, 27016, 27017, 27018, 27019, 27020, 28016, 28082, 30120, 30814})
    )
    if (
        (host.wsdd and host.wsdd.get("onvif"))
        or (host.rtsp_sip and host.rtsp_sip.get("rtsp"))
        or any(k in vendor_l for k in ("hikvision", "dahua", "reolink", "axis ", "amcrest", "ubiquiti protect", "wyze", "eufy", "ring ", "arlo", "foscam", "vivotek"))
        or any(k in name_l for k in ("onvif", "frigate", "unifi protect", "ipcam", "ip camera", "doorbell", "hikvision", "dahua", "reolink"))
        or has_word(name_l, "camera", "nvr", "uvc")
        or 554 in open_ports
        or 8554 in open_ports
        or 37777 in open_ports
    ):
        detected_cat = "camera_sec"
    elif (
        host.klipper
        or 7125 in open_ports
        or any(k in vendor_l for k in ("bambu", "prusa", "creality", "flashforge", "ultimaker", "anycubic", "elegoo", "voron"))
        or any(k in name_l for k in ("klipper", "fluidd", "mainsail", "octoprint", "moonraker", "bambu", "prusa", "creality", "flashforge", "3d printer"))
        or "_octoprint" in mdns_types_l
        or "_moonraker" in mdns_types_l
    ):
        detected_cat = "printer_3d"
    elif (
        is_mdns_printer
        or 631 in open_ports
        or any(k in vendor_l for k in ("brother", "epson", "seiko epson", "canon", "xerox", "kyocera", "lexmark", "ricoh", "konica", "pantum"))
        or any(k in name_l for k in ("laserjet", "officejet", "deskjet", "printer", "cups print", "airprint"))
    ):
        detected_cat = "printer"
    elif (
        (host.rtsp_sip and host.rtsp_sip.get("sip"))
        or 5060 in open_ports
        or any(k in vendor_l for k in ("yealink", "polycom", "grandstream", "snom", "fanvil", "gigaset", "obihai"))
        or any(k in name_l for k in ("freepbx", "asterisk", "3cx", "yealink", "polycom", "grandstream", "sip phone", "voip", "intercom"))
    ):
        detected_cat = "voip_comm"
    elif (
        (host.smart_device and any(k in smart_type_l for k in ("nut ups", "bacnet", "knx")))
        or 3493 in open_ports
        or 502 in open_ports
        or 102 in open_ports
        or 44818 in open_ports
        or any(k in vendor_l for k in ("american power conversion", "apc ", "cyberpower", "eaton", "fronius", "sma solar", "solaredge", "enphase", "victron", "wallbox", "easee"))
        or any(k in name_l for k in ("nut ups", "modbus", "bacnet", "knx", "siemens s7", "inverter", "solar", "ev charger", "wallbox", "powerwall", "enphase", "victron"))
    ):
        detected_cat = "power_iot"
    elif kde_type in ("desktop", "laptop"):
        detected_cat = "workstation"
    elif kde_type in ("phone", "tablet"):
        detected_cat = "mobile"
    elif (
        is_gateway
        or is_stealth_wan_router_pre
        or host.dhcp_server_info is not None
        or host.mndp
        or any(k in name_l for k in ("pfsense", "opnsense", "openwrt", "fritz!box", "fritzbox", "dream machine", "edgerouter", "mikrotik"))
        or has_word(name_l, "router", "gateway", "udm", "ucg", "usg", "uxg", "udr")
        or any(k in ubnt_model_l for k in ("udm", "ucg", "usg", "uxg", "udr", "er-"))
        or 8291 in open_ports
    ):
        detected_cat = "router_gw"
    elif is_dedicated_dns:
        detected_cat = "dns_server"
    elif (
        host.ubnt
        or host.lldp_info
        or is_dropbear_netdev
        or any(k in vendor_l for k in ("ubiquiti", "mikrotik", "cisco", "aruba", "juniper", "ruckus", "zyxel", "tp-link", "netgear", "d-link", "linksys", "cambium", "meraki", "fortinet", "brocade", "extreme networks"))
        or has_word(name_l, "switch", "unifi", "access point", "omada", "deco", "eero", "orbi")
        or bool(re.search(r"(?<![a-z0-9])(u6-|u7-|uap-|usw-)", name_l))
    ):
        detected_cat = "switch_ap"
    elif (
        any(k in vendor_l for k in ("qnap", "synology", "asustor", "terramaster", "buffalo", "western digital", "drobo"))
        or any(k in name_l for k in ("qnap", "synology", "diskstation", "truenas", "freenas", "unraid", "proxmox backup", "openmediavault"))
        or has_word(name_l, "nas")
        or (3260 in open_ports and 26000 not in open_ports)
    ):
        detected_cat = "storage"
    elif (
        has_proav
        or any(k in smart_type_l for k in ("denon", "marantz", "sonos", "art-net"))
        or 1400 in open_ports
        or 1255 in open_ports
        or 60128 in open_ports
        or "_sonos" in mdns_types_l
        or "_heos" in mdns_types_l
        or "_spotify-connect" in mdns_types_l
        or any(k in vendor_l for k in ("denon", "marantz", "d&m holdings", "sound united", "sonos", "bose", "yamaha", "onkyo", "pioneer", "integra", "harman", "bang & olufsen", "bluesound", "lenbrook", "wiim", "kef", "bowers", "audinate", "crestron", "extron", "qsc"))
        or any(k in name_l for k in ("denon", "marantz", "heos", "avr-", "avc-", "sonos", "bose", "yamaha", "onkyo", "pioneer", "soundbar", "receiver", "wiim", "bluesound", "dante", "art-net"))
    ):
        detected_cat = "audio_av"
    elif (
        any(k in vendor_l for k in ("nintendo", "sony interactive", "valve", "oculus", "meta platforms technologies", "pico interactive", "analogue"))
        or any(k in smart_type_l for k in ("xbox", "playstation", "steam gaming", "nintendo"))
        or any(k in mdns_types_l for k in ("_steam-link", "_oculusal_sp"))
        or any(k in name_l for k in (
            "playstation", "ps portal", "ps-portal", "xbox", "nintendo", "nintendo switch", "wii u",
            "steamdeck", "steam deck", "steam-deck", "steamos", "steamlink", "steam link", "steam-link",
            "rog ally", "rog-ally", "legion go", "legion-go", "msi claw", "msi-claw", "bazzite", "chimeraos",
            "ayaneo", "gpd win", "gpd-win", "retroid", "anbernic", "meta quest", "meta-quest", "oculus",
            "pico 4", "pico-4", "pico vr", "retropie", "batocera", "recalbox", "lakka", "mister fpga", "analogue pocket"
        ))
        or has_word(name_l, "ps3", "ps4", "ps5", "wii", "3ds")
    ):
        detected_cat = "gaming"
    elif (
        is_lg_appliance
        or is_smart_display
        or is_smart_speaker
        or (host.smart_device and "hue" in smart_type_l)
        or 6053 in open_ports
        or 8123 in open_ports
        or any(k in mdns_types_l for k in ("_hap.", "_matter.", "_matterc.", "_meshcop.", "_weave.", "_esphomelib.", "_home-assistant.", "_hue.", "_ihsp."))
        or any(k in vendor_l for k in ("philips", "signify", "ikea", "espressif", "tuya", "shelly", "allterco", "irobot", "roborock", "aqara", "lumi", "lutron", "ecobee", "nest", "netatmo", "switchbot", "sonoff", "itead", "meross", "kasa", "nanoleaf", "govee", "lifx", "wemo"))
        or any(k in name_l for k in ("home assistant", "dirigera", "zigbee2mqtt", "esphome", "shelly", "tasmota", "roomba", "roborock", "thermostat", "smartthings", "homebridge", "wled", "tuya"))
        or has_word(name_l, "hue", "matter")
    ):
        detected_cat = "smarthome"
    elif (
        cast_name
        or any(k in smart_type_l for k in ("samsung tv", "roku", "airplay"))
        or 8001 in open_ports
        or 8060 in open_ports
        or 6466 in open_ports
        or 6467 in open_ports
        or "_androidtvremote2" in mdns_types_l
        or kde_type == "tv"
        or any(k in name_l for k in ("chromecast", "apple tv", "appletv", "roku", "fire tv", "firetv", "nvidia shield", "shield tv", "samsung tv", "lg webos", "webos", "bravia", "android tv", "google tv", "kodi", "smart tv", "smarttv"))
        or ("samsung" in vendor_l and (8001 in open_ports or 8002 in open_ports or has_word(name_l, "tv")))
        or any(k in vendor_l for k in ("roku", "lg electronics", "tcl ", "hisense", "vizio", "sony visual"))
    ):
        detected_cat = "tv_streaming"
    elif (
        62078 in open_ports
        or "_apple-mobdev2" in mdns_types_l
        or any(k in name_l for k in ("iphone", "ipad", "pixel-", "pixel ", "galaxy-", "galaxy ", "oneplus", "xiaomi", "redmi", "android-"))
        or has_word(name_l, "phone", "tablet")
        or any(k in vendor_l for k in ("oneplus", "xiaomi", "oppo", "vivo ", "huawei", "motorola", "nothing technology", "fairphone"))
    ):
        detected_cat = "mobile"
    elif is_dedicated_game_server:
        detected_cat = "game_server"
    elif is_dedicated_web_server:
        detected_cat = "web_server"
    elif (
        any(k in vendor_l for k in ("proxmox", "vmware", "qemu", "xen", "supermicro", "raspberry pi", "dell emc", "hewlett packard enterprise"))
        or host.cockpit is not None
        or host.game_server is not None
        or bool(host.db_info)
        or 8006 in open_ports
        or 8007 in open_ports
        or bool(effective_hints)
        or is_multi_app_dashboard
        or (22 in open_ports and len(open_ports) >= 2)
        or any(
            p in open_ports
            for p in (25, 3306, 5432, 6379, 8000, 8080, 8090, 8840, 9000, 9090, 9091, 11434, 26000)
        )
    ):
        detected_cat = "server"
    elif (
        host.local_hostname
        or any(k in vendor_l for k in ("apple", "intel", "realtek", "giga-byte", "gigabyte", "micro-star", "asustek", "asus", "dell", "lenovo", "hp ", "hewlett-packard", "microsoft", "acer", "framework", "razer", "system76", "randomized mac"))
        or 3389 in open_ports
        or 548 in open_ports
        or 5357 in open_ports
        or any(k in name_l for k in ("macbook", "imac", "desktop-", "laptop-", "workstation"))
        or has_word(name_l, "pc", "laptop", "desktop")
    ):
        detected_cat = "workstation"
    else:
        detected_cat = "unknown"

    host.auto_category = detected_cat
    if not host.category_override:
        host.category = detected_cat

    # --- Concise Services / Notes summary ---
    parts: list[str] = []
    if is_adguard and not any("adguard" in h.lower() for h in effective_hints):
        parts.append("AdGuard Home (DNS)")
    if is_lg_appliance:
        if re.search(r"lge_ac|lg_ac|lg_smart_ac", name_l) or "lg innotek" in vendor_l:
            parts.append("LG ThinQ Air Conditioner / Heat Pump")
        elif "daikin" in name_l:
            parts.append("Daikin Air Conditioner / Heat Pump")
        elif re.search(r"varmepumpe|heatpump|aircon|\bhvac\b|melcloud|vaillant|nibe|gree|midea|sensibo|tado", name_l):
            parts.append("Smart HVAC / Heat Pump")
    if web_server_software and detected_cat == "web_server":
        parts.append(web_server_software)
    # Universal Smart Home Hub / Thread Border Router / Matter / HomeKit summary synthesis
    is_dirigera_hub = (
        ihsp_type.upper() == "DIRIGERA"
        or thread_mn.upper() == "DIRIGERA"
        or "dirigera" in name_l
    )
    if is_dirigera_hub:
        meta = " · ".join(x for x in [f"fw {ihsp_fw}" if ihsp_fw else "", f"hw {ihsp_hw}" if ihsp_hw else ""] if x)
        parts.append(f"IKEA DIRIGERA Smart Hub ({meta})" if meta else "IKEA DIRIGERA Smart Hub")
    elif thread_mn or thread_vn:
        t_label = " ".join(x for x in [thread_vn, thread_mn] if x and (not thread_mn or x.lower() not in thread_mn.lower() or x == thread_mn))
        if t_label and t_label.lower() not in (cast_model or "").lower():
            parts.append(t_label)
    if has_thread:
        parts.append(f"Thread {thread_tv} Border Router" if thread_tv else "Thread Border Router")
    if has_matter:
        parts.append("Matter Hub / Bridge" if (has_thread or is_dirigera_hub) else "Matter Device")
    if hap_model and hap_model.lower() not in " ".join(parts).lower():
        parts.append(f"HomeKit: {hap_model}")
    if kde_type:
        kde_lbl = (
            f"KDE Connect ({kde_type.title()}"
            + (f": {kde_name}" if kde_name and kde_name.lower() not in host.best_name.lower() else "")
            + ")"
        )
        parts.append(kde_lbl)
    if ubnt_model:
        parts.append(f"UniFi {ubnt_model}")
    if host.mndp:
        m_desc = " ".join(x for x in [host.mndp.get("board"), host.mndp.get("version")] if x)
        if m_desc:
            parts.append(f"MikroTik {m_desc}")
    if host.smart_device:
        sd = host.smart_device
        sd_type = str(sd.get("type", "")).strip()
        sd_model = str(sd.get("model", "")).strip()
        sd_txt = sd_model if (sd_type and sd_model and sd_type.split()[0].lower() in sd_model.lower()) else f"{sd_type} {sd_model}".strip()
        if sd_txt:
            parts.append(sd_txt)
    if host.wsdd and host.wsdd.get("onvif"):
        parts.append(f"ONVIF {host.wsdd.get('model') or 'Camera'}")
    if host.game_server:
        gs = host.game_server
        srv_list = gs.get("servers") or []
        if len(srv_list) > 1:
            gs_str = "Game Servers: " + ", ".join(
                f"{x.get('game', 'Game')} (:{x.get('port', '')})" for x in srv_list[:4]
            )
            if len(srv_list) > 4:
                gs_str += f" +{len(srv_list) - 4}"
        else:
            gs_str = gs.get("game") or gs.get("type", "Game Server")
            if gs.get("map"):
                gs_str += f" ({gs['map']}" + (f", {gs['players']})" if gs.get("players") else ")")
            elif gs.get("players"):
                gs_str += f" ({gs['players']})"
        parts.append(gs_str)
    if host.db_info:
        db_str = ", ".join(f"{d['engine']} {d.get('version', '')}".strip() for d in host.db_info[:2])
        parts.append(db_str)
    if host.rtsp_sip:
        if host.rtsp_sip.get("rtsp"):
            parts.append(f"RTSP: {host.rtsp_sip['rtsp']}")
        if host.rtsp_sip.get("sip"):
            parts.append(f"SIP: {host.rtsp_sip['sip']}")
    if 6443 in open_ports:
        parts.append("Kubernetes API")
    if 88 in open_ports and (389 in open_ports or 636 in open_ports):
        parts.append("Active Directory / LDAP")
    elif 389 in open_ports or 636 in open_ports:
        parts.append("LDAP Directory")
    if host.dns_version:
        parts.append(f"DNS: {host.dns_version}")
    if host.ipp and host.ipp.get("make_model"):
        parts.append(host.ipp["make_model"])
    if cast_model:
        parts.append(cast_model)
    if host.klipper:
        parts.append(f"{host.klipper.get('app', 'Klipper')} ({host.klipper.get('state', 'ready')})")
    if mail_software:
        mail_protos: list[str] = []
        if 25 in open_ports or 465 in open_ports or 587 in open_ports:
            mail_protos.append("SMTP")
        if 143 in open_ports or 993 in open_ports:
            mail_protos.append("IMAP")
        if 110 in open_ports or 995 in open_ports:
            mail_protos.append("POP3")
        if 4190 in open_ports:
            mail_protos.append("Sieve")
        parts.append(f"{mail_software} ({'/'.join(mail_protos)})" if mail_protos else mail_software)
    elif has_mail:
        parts.append("Mail Server (SMTP/IMAP)")
    if is_multi_app_dashboard and http_titles:
        parts.append(http_titles[0][:45])
    elif http_hints:
        parts.append(", ".join(http_hints[:3]))
    elif http_titles:
        parts.append(http_titles[0][:45])
    if host.cockpit and "Cockpit" not in " ".join(parts):
        parts.append("Cockpit")
    if host.snmp:
        bp = host.snmp.get("bridgePorts")
        ssvc = host.snmp.get("sysServices")
        if isinstance(bp, int) and bp > 0:
            parts.append(f"Managed Switch ({bp} ports · SNMP)")
        elif isinstance(ssvc, int) and (ssvc & 0x02):
            parts.append("Managed L2 Switch (SNMP)")
        if host.snmp.get("sysDescr") and len(parts) < 2:
            parts.append(host.snmp["sysDescr"][:55])
    if host.lldp_info:
        li = host.lldp_info[0]
        ldesc = str(li.get("system_desc") or li.get("system_name") or "").strip()
        lport = str(li.get("port_id") or "").strip()
        if ldesc:
            parts.append(f"LLDP: {ldesc[:48]}" + (f" (Port {lport})" if lport else ""))
    if host.category != "network" and not host.game_server:
        if 27015 in open_ports or 27016 in open_ports or 27017 in open_ports or 27019 in open_ports:
            parts.append("Valve/Source Game Server")
        if 28016 in open_ports or 28082 in open_ports:
            parts.append("Rust Server")
        if 7777 in open_ports:
            parts.append("Game Server (:7777)")
        if host.category == "server" and (10011 in open_ports or 30033 in open_ports):
            parts.append("TeamSpeak")
    if 64738 in open_ports:
        parts.append("Mumble")
    if apple_model and apple_model.lower() not in " ".join(parts).lower():
        parts.append(apple_model)
    if has_proav:
        if "_ndi." in mdns_types_l:
            parts.append("NDI Pro Video")
        if "_netaudio-arc" in mdns_types_l or "_dante-arc" in mdns_types_l:
            parts.append("Dante / AES67 Pro Audio")
    if 102 in open_ports:
        parts.append("Siemens S7 PLC (OT)")
    if 44818 in open_ports:
        parts.append("EtherNet/IP CIP (OT)")
    if 104 in open_ports or 11112 in open_ports:
        parts.append("DICOM Medical Imaging")
    if 5672 in open_ports or 15672 in open_ports:
        parts.append("RabbitMQ Broker")
    if 9092 in open_ports:
        parts.append("Apache Kafka")
    if 27017 in open_ports:
        parts.append("MongoDB")
    if host.dhcp_fingerprint and not host.os_guess:
        host.os_guess = host.dhcp_fingerprint
    if host.upnp_forwards:
        ext_ports = ", ".join(f"{f.get('protocol', 'TCP')}:{f.get('external_port')}" for f in host.upnp_forwards[:3])
        parts.append(f"WAN Forwarded ({ext_ports})")
    if 6053 in open_ports:
        parts.append("ESPHome")
    if 502 in open_ports:
        parts.append("Modbus TCP")
    for s in host.services:
        if s.port == 22 and s.banner:
            bl = s.banner.lower()
            if "dropbear" in bl:
                m_db = re.search(r"dropbear[_\s-]*([0-9]+\.[0-9]+)", bl)
                db_ver = f"Dropbear SSH {m_db.group(1)}" if m_db else "Dropbear SSH"
                if detected_cat == "switch_ap" and not parts:
                    ctrl_note = "Controller-managed" if not (open_ports & {80, 443, 8080, 8443}) else "Web + SSH"
                    parts.append(f"Managed Switch / AP ({ctrl_note})")
                parts.append(db_ver)
            elif "cisco" in bl:
                parts.append("Cisco IOS SSH (Managed)")
            elif "rosssh" in bl:
                parts.append("MikroTik RouterOS SSH (Managed)")
            elif "mocana" in bl:
                parts.append("HPE / Aruba Switch SSH (Managed)")
            elif "debian" in bl:
                parts.append("Debian")
            elif "ubuntu" in bl:
                parts.append("Ubuntu")
            break
    if detected_cat == "switch_ap" and not parts:
        mgmt_planes: list[str] = []
        if open_ports & {80, 443, 8080, 8443}:
            mgmt_planes.append("Web UI")
        if 22 in open_ports:
            mgmt_planes.append("SSH")
        if host.snmp:
            mgmt_planes.append("SNMP")
        if mgmt_planes:
            parts.append(f"Managed Switch / AP ({' + '.join(mgmt_planes)})")
    if ssdp_friendly and not parts:
        parts.append(ssdp_friendly[0][:50])
    if is_stealth_wan_router_pre:
        parts.append("Stealth WAN Firewall · Possible Downstream NAT Router")
    elif "nintendo" in vendor_l and not open_ports and not parts:
        parts.append("Nintendo Switch / Console (No inbound LAN ports)")
    elif is_stealth_drop_all_pre and not parts and "nest labs" not in vendor_l:
        parts.append("Stealth Firewall (ICMP & all ports dropped)")
    if "nest labs" in vendor_l and not open_ports and not parts:
        parts.append("Nest Labs (Cloud-only Camera / Protect / Thermostat)")
    if not host.alive_probe and host.mac and not is_stealth_wan_router_pre and "nintendo" not in vendor_l:
        parts.append("ICMP blocked (ARP only)")

    dedup: list[str] = []
    for p in parts:
        if p and p not in dedup:
            dedup.append(p)
    host.summary = " • ".join(dedup[:4])

    # Apply any user-installed declarative JSON discovery plugins (zero-code-execution SDK)
    try:
        from .plugin_sdk import apply_plugins_to_host
        apply_plugins_to_host(host)
    except Exception:
        pass
