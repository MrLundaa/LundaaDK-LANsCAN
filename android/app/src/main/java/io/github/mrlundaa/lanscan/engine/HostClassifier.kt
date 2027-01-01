package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiscoveryTag
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding

/**
 * Pure Kotlin 17-category device classifier, name synthesizer, summary builder,
 * and context-aware security risk evaluator (mirrors Desktop netscan/classifier.py & security.py).
 */
object HostClassifier {
    private val MAIL_PORTS = setOf(25, 110, 143, 465, 587, 993, 995, 4190)
    private val GENERIC_HTTP_TITLES = setOf(
        "login", "loading...", "error", "unauthorized", "not found", "404 not found",
        "301 moved permanently", "302 found", "400 bad request", "403 forbidden", "redirect"
    )

    /** Synthesize bestName, granular 19-category classification, tags, summary, OS hint, and security risk score. */
    fun enrich(
        h: HostRecord,
        extraFindings: List<SecurityFinding> = emptyList(),
        gatewayIp: String = "",
        knownDnsServers: Set<String> = emptySet(),
        suppressedKeys: Set<Pair<String, String>> = emptySet()
    ): HostRecord {
        val tags = mutableListOf<DiscoveryTag>()
        val allPtrs = h.ptr.values.flatten().distinct()
        val nonSysPtrs = h.ptr.filterKeys { it != "sys" }
        val dnsMismatch = nonSysPtrs.size >= 2 && nonSysPtrs.values.map { it.sorted() }.distinct().size > 1

        if (allPtrs.isNotEmpty()) tags.add(DiscoveryTag.DNS)
        if (dnsMismatch) tags.add(DiscoveryTag.DNS_MISMATCH)
        if (h.mdnsHosts.isNotEmpty() || h.mdnsServices.isNotEmpty()) tags.add(DiscoveryTag.MDNS)
        if (h.wsddInfo.isNotBlank()) tags.add(DiscoveryTag.WSDD)
        if (h.castName.isNotBlank() || h.castModel.isNotBlank()) tags.add(DiscoveryTag.CAST)
        if (h.ubntHostname.isNotBlank() || h.ubntModel.isNotBlank()) tags.add(DiscoveryTag.UBNT)
        if (h.mndpInfo.isNotBlank()) tags.add(DiscoveryTag.MNDP)
        if (h.ssdpFriendly.isNotEmpty()) tags.add(DiscoveryTag.SSDP)
        if (h.netbiosNames.isNotEmpty()) tags.add(DiscoveryTag.NETBIOS)
        if (h.snmpSysDescr.isNotBlank() || h.snmpSysName.isNotBlank()) tags.add(DiscoveryTag.SNMP)
        if (h.ippModel.isNotBlank()) tags.add(DiscoveryTag.IPP)
        if (h.cockpitHostname.isNotBlank()) tags.add(DiscoveryTag.COCKPIT)

        var mailHost = ""
        var mailSoft = ""
        val httpTitles = mutableListOf<String>()
        val httpHints = mutableListOf<String>()
        val tlsCns = mutableListOf<String>()
        var hasTls = false
        var hasHttp = false
        var hasMail = false

        for (s in h.services) {
            if (s.port in MAIL_PORTS) {
                hasMail = true
                if (s.banner.isNotBlank()) {
                    if (s.port in setOf(25, 465, 587) && mailHost.isBlank()) {
                        Regex("^220[-\\s]+([a-zA-Z0-9][a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})\\b").find(s.banner)?.let {
                            val c = it.groupValues[1]
                            if (!c.equals("localhost", true)) mailHost = c
                        }
                    }
                    if (mailSoft.isBlank()) {
                        val b = s.banner.lowercase()
                        mailSoft = when {
                            "stalwart" in b -> "Stalwart Mail"
                            "postfix" in b -> "Postfix Mail"
                            "dovecot" in b -> "Dovecot Mail"
                            "exim" in b -> "Exim Mail"
                            "exchange" in b -> "Exchange Mail"
                            else -> ""
                        }
                    }
                }
            }
            s.http?.let { ht ->
                hasHttp = true
                if (ht.title.isNotBlank() && ht.title.lowercase() !in GENERIC_HTTP_TITLES) {
                    if (ht.title !in httpTitles) httpTitles.add(ht.title)
                }
                for (hint in ht.hints) if (hint !in httpHints) httpHints.add(hint)
            }
            s.tls?.let { tl ->
                hasTls = true
                if (tl.cn.isNotBlank() && !tl.cn.startsWith("*") && !tl.cn.equals("localhost", true)) {
                    if (tl.cn !in tlsCns) tlsCns.add(tl.cn)
                }
                tl.sans.filter { !it.startsWith("*") && !it.equals("localhost", true) }.forEach { if (it !in tlsCns) tlsCns.add(it) }
            }
        }
        if (hasTls) tags.add(DiscoveryTag.TLS)
        if (hasHttp) tags.add(DiscoveryTag.HTTP)
        if (hasMail) tags.add(DiscoveryTag.MAIL)
        if (h.dbInfo.isNotEmpty()) tags.add(DiscoveryTag.DB)
        if (h.gameServer.isNotBlank()) tags.add(DiscoveryTag.GAME)

        val isDashboard = httpHints.size >= 3
        val cleanMdnsHost = h.mdnsHosts.firstOrNull { mh ->
            val short = mh.removeSuffix(".local")
            !Regex("^[0-9a-fA-F\\-]{12,}$").matches(short)
        }
        val sshBannerL = h.services.firstOrNull { it.port == 22 }?.banner?.lowercase().orEmpty()
        val serverWorkloadPorts = setOf(
            25, 110, 143, 465, 587, 993, 995, 3000, 3306, 5432, 6379,
            8006, 8007, 8090, 8123, 8840, 9090, 9091, 10011, 11434,
            26000, 27015, 27016, 27017, 27019, 28016
        )
        val openPortsPre = h.openPorts().toSet()
        val isGatewayPre = gatewayIp.isNotBlank() && h.ip == gatewayIp
        val isStealthDropAllPre = h.probeMethod == "stealth_firewall" ||
            (!h.aliveProbe && openPortsPre.isEmpty() && (h.mac.isNotBlank() || (h.closedCount == 0 && h.filteredCount >= 20)))
        val routerVendors = listOf(
            "ubiquiti", "mikrotik", "fortinet", "palo alto", "sonicwall",
            "watchguard", "sophos", "netgate", "draytek", "peplink",
            "cradlepoint", "gl.inet", "check point", "barracuda", "juniper",
            "cisco", "avm", "zyxel", "meraki", "aruba", "tp-link",
            "netgear", "linksys", "d-link", "asus"
        )
        val effectiveHintsPre = if (isDashboard) emptyList() else httpHints
        val isDropbearNetDevPre = "dropbear" in sshBannerL &&
            openPortsPre.none { it in serverWorkloadPorts } &&
            h.cockpitHostname.isBlank() &&
            h.dbInfo.isEmpty() &&
            h.gameServer.isBlank() &&
            effectiveHintsPre.isEmpty() &&
            !isDashboard
        val isStealthWanRouterPre = !isGatewayPre &&
            isStealthDropAllPre &&
            h.vendor.isNotBlank() &&
            routerVendors.any { it in h.vendor.lowercase() } &&
            h.ubntHostname.isBlank() &&
            h.ubntModel.isBlank() &&
            h.mndpInfo.isBlank() &&
            h.snmpSysDescr.isBlank() &&
            !isDropbearNetDevPre
        val vendorFallbackName = when {
            isStealthWanRouterPre -> {
                val shortV = h.vendor.substringBefore(",")
                    .replace("Networks", "").replace("Inc.", "").replace("Corp.", "").replace("Ltd.", "").trim()
                if (shortV.isNotBlank()) "$shortV Router / Firewall (WAN)" else "Stealth Router / Firewall (WAN)"
            }
            "ubiquiti" in h.vendor.lowercase() -> if (22 in openPortsPre || openPortsPre.any { it in setOf(80, 443, 8080, 8443) } || h.snmpSysDescr.isNotBlank()) "UniFi Managed Switch / AP" else "UniFi Device"
            listOf("cisco", "aruba", "juniper", "ruckus", "zyxel", "netgear", "tp-link", "d-link", "extreme", "brocade", "allied telesis", "hpe").any { it in h.vendor.lowercase() } &&
                (22 in openPortsPre || openPortsPre.any { it in setOf(80, 443, 8080, 8443) } || h.snmpSysDescr.isNotBlank()) -> {
                val shortV = h.vendor.substringBefore(",")
                    .replace("Systems", "").replace("Technologies", "").replace("Networks", "").replace("Inc.", "").replace("Corp.", "").replace("Ltd.", "").trim()
                if (shortV.isNotBlank()) "$shortV Managed Switch / AP" else "Managed Switch / AP"
            }
            "proxmox" in h.vendor.lowercase() -> "Proxmox VM / LXC"
            "qnap" in h.vendor.lowercase() -> "QNAP NAS"
            "synology" in h.vendor.lowercase() -> "Synology NAS"
            "nest labs" in h.vendor.lowercase() -> "Nest Device"
            "nintendo" in h.vendor.lowercase() -> "Nintendo Device"
            "philips" in h.vendor.lowercase() || "signify" in h.vendor.lowercase() -> "Philips Hue Bridge"
            "google" in h.vendor.lowercase() && h.castModel.isNotBlank() -> h.castModel
            isDropbearNetDevPre -> "Managed Switch / AP"
            isStealthDropAllPre && h.vendor.isBlank() -> "Stealth-Firewalled Host"
            else -> null
        }
        val rawBestName = listOfNotNull(
            h.ubntHostname.takeIf { it.isNotBlank() },
            h.snmpSysName.takeIf { it.isNotBlank() },
            h.castName.takeIf { it.isNotBlank() },
            h.cockpitHostname.takeIf { it.isNotBlank() },
            mailHost.takeIf { it.isNotBlank() },
            h.ippModel.takeIf { it.isNotBlank() },
            h.smartDevice.substringBefore(" (").takeIf { it.isNotBlank() },
            allPtrs.firstOrNull(),
            h.netbiosNames.firstOrNull(),
            cleanMdnsHost,
            h.ssdpFriendly.firstOrNull()?.substringBefore(" / "),
            tlsCns.firstOrNull(),
            if (isDashboard) httpTitles.firstOrNull() else httpHints.firstOrNull(),
            httpTitles.firstOrNull(),
            if (!isDashboard) httpHints.firstOrNull() else null,
            h.castModel.takeIf { it.isNotBlank() },
            vendorFallbackName,
            h.bestName.takeIf { it.isNotBlank() }
        ).firstOrNull().orEmpty()
        // Consistent FQDN naming: if local short name (e.g. Cockpit 'agh1') matches the prefix of DNS PTR ('agh1.lundaa.org'),
        // prefer the full PTR FQDN so all hosts in the same domain are named consistently!
        val firstPtr = allPtrs.firstOrNull().orEmpty()
        val bestName = if (rawBestName.isNotBlank() && "." !in rawBestName && "." in firstPtr &&
            firstPtr.substringBefore(".").equals(rawBestName, ignoreCase = true)
        ) {
            firstPtr
        } else {
            rawBestName
        }

        val openPorts = h.openPorts().toSet()
        val effectiveHints = if (isDashboard) emptyList() else httpHints
        val mdnsTxtFlat = h.mdnsTxt.entries.joinToString(" ") { "${it.key}=${it.value}" }
        val threadVn = (h.mdnsTxt["meshcop_vn"] ?: h.mdnsTxt["vn"]).orEmpty().trim()
        val threadMn = (h.mdnsTxt["meshcop_mn"] ?: h.mdnsTxt["mn"]).orEmpty().trim()
        val threadTv = (h.mdnsTxt["meshcop_tv"] ?: h.mdnsTxt["tv"]).orEmpty().trim()
        val ihspType = (h.mdnsTxt["ihsp_type"] ?: h.mdnsTxt["type"]).orEmpty().trim()
        val ihspFw = (h.mdnsTxt["ihsp_sv"] ?: h.mdnsTxt["ihsh_version"] ?: h.mdnsTxt["sv"] ?: h.mdnsTxt["version"]).orEmpty().trim()
        val ihspHw = (h.mdnsTxt["ihsh_hwrev"] ?: h.mdnsTxt["hwrev"]).orEmpty().trim()
        val hapModel = h.mdnsTxt["hap_md"].orEmpty().trim()
        val appleModel = Wave2Probes.decodeAppleModel(h.mdnsTxt["apple_model"].orEmpty())
        val hasProAv = listOf("_ndi.", "_netaudio-arc", "_dante-arc").any { it in h.mdnsServices.joinToString(" ").lowercase() }
        val genericCaOrgs = listOf("let's encrypt", "digicert", "zerossl", "sectigo", "globalsign", "cloudflare", "google trust", "internet widgits", "default company", "someorganization")
        val tlsVendorFallback = h.services.mapNotNull { it.tls?.organization?.trim()?.trim('"') }
            .firstOrNull { org -> org.isNotBlank() && genericCaOrgs.none { it in org.lowercase() } }
            .orEmpty()
        val resolvedVendor = h.vendor.ifBlank { tlsVendorFallback.ifBlank { threadVn } }
        val blob = listOf(
            bestName,
            h.customLabel,
            resolvedVendor,
            h.castModel,
            effectiveHints.joinToString(" "),
            httpTitles.joinToString(" "),
            h.services.mapNotNull { it.http?.server }.joinToString(" "),
            h.services.mapNotNull { it.tls?.cn }.joinToString(" "),
            h.services.mapNotNull { it.tls?.organization }.joinToString(" "),
            h.services.mapNotNull { it.tls?.issuer }.joinToString(" "),
            h.ssdpFriendly.joinToString(" "),
            h.mdnsHosts.joinToString(" "),
            h.mdnsServices.joinToString(" "),
            mdnsTxtFlat,
            allPtrs.joinToString(" "),
            h.netbiosNames.joinToString(" "),
            h.smartDevice,
            h.rtspInfo,
            h.wsddInfo
        ).joinToString(" ").lowercase()

        val kdeType = h.mdnsTxt["kde_type"].orEmpty().lowercase()
        val kdeName = h.mdnsTxt["kde_name"].orEmpty()
        val isDirigera = ihspType.equals("DIRIGERA", ignoreCase = true) ||
            threadMn.equals("DIRIGERA", ignoreCase = true) ||
            "dirigera" in blob

        fun hasWord(text: String, vararg words: String): Boolean =
            words.any { w -> Regex("(?<![a-z0-9])${Regex.escape(w)}(?![a-z0-9])").containsMatchIn(text) }

        val avrKeywords = listOf(
            "denon", "marantz", "d&m holdings", "d&m ", "sound united", "heos",
            "avr-", "avc-", "onkyo", "pioneer", "integra", "yamaha", "rx-v", "rx-a",
            "anthem", "arcam", "nad electronics", "harman kardon", "av receiver", "surround receiver"
        )
        val isAvr = avrKeywords.any { it in blob }
        val avrBrand = when {
            "denon" in blob || "heos" in blob || "d&m" in blob -> "Denon / Marantz"
            "marantz" in blob -> "Marantz"
            "yamaha" in blob -> "Yamaha"
            "onkyo" in blob || "integra" in blob -> "Onkyo / Integra"
            "pioneer" in blob -> "Pioneer"
            isAvr -> "AV Receiver"
            else -> ""
        }

        val vendorL = resolvedVendor.lowercase()
        val mdnsL = "${h.mdnsHosts.joinToString(" ")} ${h.mdnsServices.joinToString(" ")}".lowercase()
        val hasThread = "_meshcop" in mdnsL || "_trel" in mdnsL || threadTv.isNotBlank() || threadMn.isNotBlank()
        val hasMatter = "_matter" in mdnsL
        val ubntModelL = h.ubntModel.lowercase()
        val isGateway = gatewayIp.isNotBlank() && h.ip == gatewayIp
        val hasAdguardLogin = 53 in openPorts && h.services.any { it.http?.location?.endsWith("/login.html", ignoreCase = true) == true }
        val isAdguard = "adguard" in blob || hasAdguardLogin || (53 in openPorts && Regex("(?<![a-z0-9])agh\\d*(?![a-z0-9])").containsMatchIn(blob))
        val isDedicatedDns = !isGateway && (
            isAdguard ||
                listOf("pi-hole", "pihole", "technitium", "unbound", "coredns").any { it in blob } ||
                (53 in openPorts && 8006 !in openPorts && h.mndpInfo.isBlank() && h.ubntHostname.isBlank())
            )
        val isLgAppliance = Regex("lge_ac|lg_ac|lg_smart_ac|thinq|varmepumpe|heatpump|aircon|\\bhvac\\b|daikin|melcloud|sensibo|tado|homeconnect|vaillant|nibe|ecobee|gree|midea|roborock|dreame|ecovacs|neato|dyson").containsMatchIn(blob) ||
            ("lg innotek" in vendorL && listOf("webos", "smart tv", "smarttv", "oled", "qned").none { it in blob })
        // Universal Web Server & Reverse Proxy detection (Apache, Nginx, Caddy, IIS, LiteSpeed, Traefik, HAProxy, NPM, WordPress, CA-signed HTTPS)
        var webServerSoftware = ""
        var hasCaHttpsSite = false
        for (s in h.services) {
            if (s.port in setOf(80, 443, 8080, 8443)) {
                val srvHdr = s.http?.server.orEmpty().lowercase()
                if (srvHdr.isNotBlank() && webServerSoftware.isBlank()) {
                    webServerSoftware = when {
                        "apache" in srvHdr -> "Apache Web Server"
                        "openresty" in srvHdr -> "OpenResty / Nginx"
                        "nginx" in srvHdr -> "Nginx Web Server"
                        "caddy" in srvHdr -> "Caddy Web Server"
                        "microsoft-iis" in srvHdr || "iis/" in srvHdr -> "Microsoft IIS"
                        "litespeed" in srvHdr -> "LiteSpeed Web Server"
                        "lighttpd" in srvHdr -> "lighttpd Web Server"
                        "haproxy" in srvHdr -> "HAProxy"
                        "traefik" in srvHdr -> "Traefik"
                        "envoy" in srvHdr -> "Envoy Proxy"
                        "tomcat" in srvHdr || "coyote" in srvHdr -> "Apache Tomcat"
                        else -> ""
                    }
                }
            }
            if (s.port == 443 && s.tls != null && !s.tls.selfSigned && (s.tls.cn.isNotBlank() || s.tls.sans.isNotEmpty())) {
                hasCaHttpsSite = true
            }
        }
        val isDedicatedWebServer = !hasMail &&
            8006 !in openPorts &&
            8007 !in openPorts &&
            (
                effectiveHints.any { it in setOf("Nginx Proxy Manager", "Traefik", "Caddy", "WordPress", "Ghost") } ||
                    ((80 in openPorts || 443 in openPorts) && (webServerSoftware.isNotBlank() || hasCaHttpsSite))
                )
        val isSmartDisplay = listOf("nest hub", "smart clock", "smart display", "echo show").any { it in blob }
        val isChromecastTv = listOf("chromecast", "eureka dongle", "google tv", "android tv", "shield tv", "fire tv", "apple tv").any { it in blob }
        val isSmartSpeaker = listOf(
            "nest mini", "nest audio", "google home", "google nest", "nest wifi",
            "echo dot", "echo pop", "echo studio", "amazon echo", "homepod", "google cast group"
        ).any { it in blob } || (
            "google" in vendorL &&
                !isChromecastTv &&
                listOf("pixel", "chromebook", "phone", "tablet", "android-").none { it in blob } &&
                (h.castName.isNotBlank() || h.castModel.isNotBlank() || 8008 in openPorts || 8009 in openPorts || 9000 in openPorts)
            )
        val isDropbearNetDev = isDropbearNetDevPre
        val gameServerPorts = setOf(7777, 25565, 25566, 25575, 27015, 27016, 27017, 27018, 27019, 27020, 28016, 28082, 30120, 30814)
        val hasGamePanel = effectiveHints.any { hint ->
            val hl = hint.lowercase()
            listOf("pterodactyl", "pelican game", "cubecoders amp", "crafty controller", "mcsmanager", "pufferpanel", "fivem").any { it in hl }
        }
        val isDedicatedGameServer = (h.gameServer.isNotBlank() && "teamspeak" !in h.gameServer.lowercase()) ||
            hasGamePanel ||
            openPorts.any { it in gameServerPorts }

        val category = when {
            "onvif" in blob || h.rtspInfo.isNotBlank() || 554 in openPorts || 8554 in openPorts || 37777 in openPorts ||
                listOf("hikvision", "dahua", "reolink", "axis", "amcrest", "frigate", "unifi protect", "ip camera", "doorbell", "ring", "eufy", "wyze").any { it in blob } ||
                hasWord(blob, "camera", "nvr", "uvc") -> DeviceCategory.CAMERA_SEC
            h.klipperInfo.isNotBlank() || 7125 in openPorts ||
                listOf("klipper", "fluidd", "mainsail", "octoprint", "moonraker", "bambu", "prusa", "creality", "flashforge", "3d printer").any { it in blob } -> DeviceCategory.PRINTER_3D
            h.ippModel.isNotBlank() || 631 in openPorts || "_ipp" in mdnsL || "_printer" in mdnsL ||
                listOf("printer", "laserjet", "officejet", "brother", "epson", "canon", "xerox", "kyocera", "cups").any { it in blob } -> DeviceCategory.PRINTER
            5060 in openPorts ||
                listOf("yealink", "polycom", "grandstream", "freepbx", "asterisk", "voip", "sip phone", "intercom").any { it in blob } -> DeviceCategory.VOIP_COMM
            3493 in openPorts || 502 in openPorts || 102 in openPorts || 44818 in openPorts ||
                listOf("american power conversion", "apc ", "cyberpower", "eaton", "fronius", "sma solar", "solaredge", "enphase", "victron", "wallbox", "easee").any { it in vendorL } ||
                listOf("nut ups", "modbus", "bacnet", "knx", "siemens s7", "inverter", "solar", "ev charger", "wallbox", "powerwall", "enphase", "victron", "apc ").any { it in blob } -> DeviceCategory.POWER_IOT
            kdeType in setOf("desktop", "laptop") -> DeviceCategory.WORKSTATION
            kdeType in setOf("phone", "tablet") -> DeviceCategory.MOBILE
            isGateway || isStealthWanRouterPre || h.mndpInfo.isNotBlank() || 8291 in openPorts ||
                listOf("udm", "ucg", "usg", "uxg", "udr", "er-").any { it in ubntModelL } ||
                listOf("pfsense", "opnsense", "openwrt", "fritz!box", "fritzbox", "dream machine", "edgerouter", "mikrotik").any { it in blob } ||
                hasWord(blob, "router", "gateway", "udm", "ucg", "usg", "uxg", "udr") -> DeviceCategory.ROUTER_GW
            isDedicatedDns -> DeviceCategory.DNS_SERVER
            h.ubntHostname.isNotBlank() || h.ubntModel.isNotBlank() || isDropbearNetDev ||
                listOf("ubiquiti", "mikrotik", "cisco", "aruba", "juniper", "ruckus", "zyxel", "tp-link", "netgear", "d-link", "linksys", "cambium", "meraki", "fortinet", "brocade", "omada").any { it in blob } ||
                hasWord(blob, "switch", "unifi", "access point", "deco", "eero", "orbi") ||
                Regex("(?<![a-z0-9])(u6-|u7-|uap-|usw-)").containsMatchIn(blob) -> DeviceCategory.SWITCH_AP
            (3260 in openPorts && 26000 !in openPorts) ||
                listOf("qnap", "synology", "diskstation", "truenas", "freenas", "unraid", "proxmox backup", "asustor", "terramaster", "openmediavault").any { it in blob } ||
                hasWord(blob, "nas") -> DeviceCategory.STORAGE
            hasProAv || isAvr || 1400 in openPorts || 1255 in openPorts || 60128 in openPorts ||
                "_sonos" in mdnsL || "_heos" in mdnsL || "_spotify-connect" in mdnsL ||
                listOf("sonos", "bose", "soundbar", "bang & olufsen", "wiim", "bluesound", "kef", "bowers", "dante", "art-net", "audinate", "crestron", "extron").any { it in blob } -> DeviceCategory.AUDIO_AV
            listOf("nintendo", "sony interactive", "valve", "oculus", "meta platforms technologies", "pico interactive", "analogue").any { it in vendorL } ||
                listOf("_steam-link", "_oculusal_sp").any { it in mdnsL } ||
                listOf(
                    "playstation", "ps portal", "ps-portal", "xbox", "nintendo", "nintendo switch", "wii u",
                    "steamdeck", "steam deck", "steam-deck", "steamos", "steamlink", "steam link", "steam-link",
                    "rog ally", "rog-ally", "legion go", "legion-go", "msi claw", "msi-claw", "bazzite", "chimeraos",
                    "ayaneo", "gpd win", "gpd-win", "retroid", "anbernic", "meta quest", "meta-quest", "oculus",
                    "pico 4", "pico-4", "pico vr", "retropie", "batocera", "recalbox", "lakka", "mister fpga", "analogue pocket"
                ).any { it in blob } ||
                hasWord(blob, "ps3", "ps4", "ps5", "wii", "3ds") -> DeviceCategory.GAMING
            isLgAppliance || isSmartDisplay || isSmartSpeaker || isDirigera || 6053 in openPorts || 8123 in openPorts ||
                listOf("_hap.", "_matter.", "_matterc.", "_meshcop.", "_weave.", "_esphomelib.", "_home-assistant.", "_hue.", "_ihsp.").any { it in mdnsL } ||
                listOf("philips", "signify", "ikea", "espressif", "tuya", "shelly", "allterco", "irobot", "roborock", "aqara", "lumi", "lutron", "ecobee", "nest", "netatmo", "switchbot", "sonoff", "itead", "meross", "kasa", "nanoleaf", "govee", "lifx", "wemo").any { it in vendorL } ||
                listOf("home assistant", "dirigera", "ikea", "zigbee2mqtt", "esphome", "shelly", "tasmota", "roomba", "roborock", "tuya", "espressif", "aqara", "wled", "thermostat", "smartthings", "homebridge").any { it in blob } ||
                hasWord(blob, "hue", "matter") -> DeviceCategory.SMARTHOME
            h.castName.isNotBlank() || kdeType == "tv" || 8001 in openPorts || 8060 in openPorts || 6466 in openPorts || 6467 in openPorts ||
                "_androidtvremote2" in mdnsL || "airplay" in blob ||
                listOf("chromecast", "eureka dongle", "apple tv", "appletv", "roku", "fire tv", "nvidia shield", "samsung tv", "lg webos", "webos", "bravia", "android tv", "google tv", "smart tv", "kodi").any { it in blob } ||
                ("lg electronics" in vendorL) -> DeviceCategory.TV_STREAMING
            h.probeMethod == "local" || 62078 in openPorts || "_apple-mobdev2" in mdnsL ||
                listOf("iphone", "ipad", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "android").any { it in blob } ||
                hasWord(blob, "phone", "tablet") -> DeviceCategory.MOBILE
            isDedicatedGameServer -> DeviceCategory.GAME_SERVER
            isDedicatedWebServer -> DeviceCategory.WEB_SERVER
            h.cockpitHostname.isNotBlank() || hasMail || h.dbInfo.isNotEmpty() || h.gameServer.isNotBlank() ||
                8006 in openPorts || 8007 in openPorts || 22 in openPorts || effectiveHints.isNotEmpty() || isDashboard ||
                listOf("proxmox", "vmware", "qemu", "raspberry pi", "supermicro").any { it in vendorL } -> DeviceCategory.SERVER
            3389 in openPorts || 548 in openPorts || 5357 in openPorts ||
                listOf("macbook", "imac", "desktop-", "laptop-", "workstation", "intel", "realtek", "gigabyte", "msi", "asustek", "dell", "lenovo", "microsoft", "apple").any { it in blob } ||
                hasWord(blob, "pc", "laptop", "desktop") -> DeviceCategory.WORKSTATION
            else -> h.category
        }
        val isConsumerIot = isAvr || category in setOf(
            DeviceCategory.AUDIO_AV,
            DeviceCategory.TV_STREAMING,
            DeviceCategory.GAMING,
            DeviceCategory.SMARTHOME,
            DeviceCategory.PRINTER,
            DeviceCategory.PRINTER_3D,
            DeviceCategory.CAMERA_SEC,
            DeviceCategory.POWER_IOT,
            DeviceCategory.VOIP_COMM
        )

        val osGuess = h.osGuess.ifBlank {
            val sshB = h.services.firstOrNull { it.port == 22 }?.banner?.lowercase().orEmpty()
            when {
                "ubuntu" in sshB -> "Ubuntu Linux (SSH)"
                "debian" in sshB -> "Debian Linux (SSH)"
                "dropbear" in sshB -> "Embedded Linux (Dropbear)"
                h.ttl != null && h.ttl <= 64 -> "Linux / Unix / Mobile (TTL≤64)"
                h.ttl != null && h.ttl <= 128 -> "Windows (TTL≤128)"
                h.ttl != null -> "Network Appliance (TTL≤255)"
                else -> ""
            }
        }

        val summaryParts = buildList {
            if (isAdguard && effectiveHints.none { "adguard" in it.lowercase() }) add("AdGuard Home (DNS)")
            if (isLgAppliance) {
                when {
                    Regex("lge_ac|lg_ac|lg_smart_ac").containsMatchIn(blob) || "lg innotek" in vendorL -> add("LG ThinQ Air Conditioner / Heat Pump")
                    "daikin" in blob -> add("Daikin Air Conditioner / Heat Pump")
                    Regex("varmepumpe|heatpump|aircon|\\bhvac\\b|melcloud|vaillant|nibe|gree|midea|sensibo|tado").containsMatchIn(blob) -> add("Smart HVAC / Heat Pump")
                }
            }
            if (webServerSoftware.isNotBlank() && category == DeviceCategory.WEB_SERVER) add(webServerSoftware)
            if (isDirigera) {
                val meta = listOfNotNull(
                    ihspFw.takeIf { it.isNotBlank() }?.let { "fw $it" },
                    ihspHw.takeIf { it.isNotBlank() }?.let { "hw $it" }
                ).joinToString(" · ")
                add(if (meta.isNotBlank()) "IKEA DIRIGERA Smart Hub ($meta)" else "IKEA DIRIGERA Smart Hub")
            } else if (threadMn.isNotBlank() || threadVn.isNotBlank()) {
                val tLabel = listOf(threadVn, threadMn).filter { it.isNotBlank() }.distinct().joinToString(" ")
                if (tLabel.isNotBlank() && tLabel.lowercase() !in h.castModel.lowercase()) add(tLabel)
            }
            if (hasThread) add(if (threadTv.isNotBlank()) "Thread $threadTv Border Router" else "Thread Border Router")
            if (hasMatter) add(if (hasThread || isDirigera) "Matter Hub / Bridge" else "Matter Device")
            if (hapModel.isNotBlank() && none { hapModel.lowercase() in it.lowercase() }) add("HomeKit: $hapModel")
            if (appleModel.isNotBlank() && none { appleModel.lowercase() in it.lowercase() }) add(appleModel)
            if (hasProAv) {
                if ("_ndi." in mdnsL) add("NDI Pro Video")
                if ("_netaudio-arc" in mdnsL || "_dante-arc" in mdnsL) add("Dante / AES67 Pro Audio")
            }
            if (102 in openPorts) add("Siemens S7 PLC (OT)")
            if (44818 in openPorts) add("EtherNet/IP CIP (OT)")
            if (104 in openPorts || 11112 in openPorts) add("DICOM Medical Imaging")
            if (5672 in openPorts || 15672 in openPorts) add("RabbitMQ Broker")
            if (9092 in openPorts) add("Apache Kafka")
            if (27017 in openPorts) add("MongoDB")
            if (h.upnpForwards.isNotEmpty()) {
                val fwds = h.upnpForwards.take(3).joinToString(", ") { "${it.protocol}:${it.externalPort}" }
                add("WAN Forwarded ($fwds)")
            }
            if (kdeType.isNotBlank()) {
                val extra = if (kdeName.isNotBlank() && kdeName.lowercase() !in bestName.lowercase()) ": $kdeName" else ""
                add("KDE Connect (${kdeType.replaceFirstChar { it.uppercase() }}$extra)")
            }
            if (h.ubntModel.isNotBlank()) add("UniFi ${h.ubntModel}")
            if (h.mndpInfo.isNotBlank()) add("MikroTik ${h.mndpInfo}")
            if (h.gameServer.isNotBlank()) add(h.gameServer)
            if (mailSoft.isNotBlank()) add(mailSoft) else if (hasMail) add("Mail Server")
            if (h.ippModel.isNotBlank()) add(h.ippModel)
            if (h.castModel.isNotBlank()) add(h.castModel)
            if (h.klipperInfo.isNotBlank()) add(h.klipperInfo)
            if (h.smartDevice.isNotBlank()) add(h.smartDevice)
            if (h.rtspInfo.isNotBlank()) add("RTSP ${h.rtspInfo}")
            if (h.dbInfo.isNotEmpty()) add(h.dbInfo.take(2).joinToString(", "))
            if (isDashboard && httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            else if (effectiveHints.isNotEmpty()) add(effectiveHints.take(2).joinToString(", "))
            else if (httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            if (h.cockpitHostname.isNotBlank() && none { "Cockpit" in it }) add("Cockpit")
            if ("dropbear" in sshBannerL) {
                val dbVer = Regex("dropbear[_\\s-]*([0-9]+\\.[0-9]+)").find(sshBannerL)?.groupValues?.get(1)
                if (category == DeviceCategory.SWITCH_AP && isEmpty()) {
                    val ctrlNote = if (openPorts.none { it in setOf(80, 443, 8080, 8443) }) "Controller-managed" else "Web + SSH"
                    add("Managed Switch / AP ($ctrlNote)")
                }
                add(if (dbVer != null) "Dropbear SSH $dbVer" else "Dropbear SSH")
            } else if ("cisco" in sshBannerL) {
                add("Cisco IOS SSH (Managed)")
            } else if ("rosssh" in sshBannerL) {
                add("MikroTik RouterOS SSH (Managed)")
            } else if ("mocana" in sshBannerL) {
                add("HPE / Aruba Switch SSH (Managed)")
            } else if ("debian" in sshBannerL && size < 3) add("Debian")
            else if ("ubuntu" in sshBannerL && size < 3) add("Ubuntu")
            if (category == DeviceCategory.SWITCH_AP && isEmpty()) {
                val planes = buildList {
                    if (openPorts.any { it in setOf(80, 443, 8080, 8443) }) add("Web UI")
                    if (22 in openPorts) add("SSH")
                    if (h.snmpSysDescr.isNotBlank()) add("SNMP")
                }
                if (planes.isNotEmpty()) add("Managed Switch / AP (${planes.joinToString(" + ")})")
            }
            if (isStealthWanRouterPre) add("Stealth WAN Firewall · Possible Downstream NAT Router")
            else if ("nintendo" in vendorL && openPorts.isEmpty() && isEmpty()) add("Nintendo Switch / Console (No inbound LAN ports)")
            else if (isStealthDropAllPre && isEmpty() && "nest labs" !in vendorL && "nintendo" !in vendorL) add("Stealth Firewall (ICMP & all TCP dropped · possible WAN router)")
            if (h.snmpSysDescr.isNotBlank() && isEmpty()) add(h.snmpSysDescr.take(45))
            if (h.wsddInfo.isNotBlank() && isEmpty()) add(h.wsddInfo)
            if (h.ssdpFriendly.isNotEmpty() && isEmpty()) add(h.ssdpFriendly.first().take(45))
        }.distinct().take(3)

        // Context-Aware Security Risk Evaluation with Plain-English Explanations
        val findings = extraFindings.toMutableList()

        // Rogue / Offensive / MITM Threat Detection (defensive blue-team visibility)
        val implantHit = listOf(
            "wifipineapple" to "WiFi Pineapple",
            "wifi pineapple" to "WiFi Pineapple",
            "hak5" to "Hak5 Hardware Tool",
            "lan turtle" to "Hak5 LAN Turtle",
            "packet squirrel" to "Hak5 Packet Squirrel",
            "shark jack" to "Hak5 Shark Jack",
            "pwnagotchi" to "Pwnagotchi",
            "flipper zero" to "Flipper Zero",
            "deauther" to "Wi-Fi Deauther",
            "evilportal" to "Evil Portal Implant",
            "parrotsec" to "Parrot Security OS"
        ).firstOrNull { (k, _) -> k in blob }?.second
            ?: if (hasWord(blob, "kali")) "Kali Linux Host" else null
        if (implantHit != null) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.HIGH,
                    category = "Suspicious / Rogue Device",
                    title = "Security / pentest tool or hardware implant detected ($implantHit)",
                    detail = "Host metadata matches known security/pentest signature: $implantHit.",
                    explanation = "This host advertises a hostname, service, or vendor matching '$implantHit', commonly used for penetration testing or unauthorized network interception.",
                    impact = "If you did not authorize this device on your network, it could be sniffing traffic, capturing handshakes, or performing lateral reconnaissance.",
                    recommendation = "Confirm whether this device belongs to an authorized administrator. If unrecognized, locate and disconnect it immediately and check switch/Wi-Fi client logs."
                )
            )
        }
        if (2323 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.HIGH,
                    category = "Suspicious / Backdoor",
                    title = "Alternate Telnet / IoT botnet port open (:2323)",
                    detail = "TCP 2323 is accepting connections (frequently bound by Mirai & IoT backdoors).",
                    port = 2323,
                    explanation = "Port 2323 is an alternate unencrypted Telnet port heavily used by embedded backdoors and IoT botnets (such as Mirai variants).",
                    impact = "Unencrypted remote shell access or an active IoT compromise could allow attackers to take over this device.",
                    recommendation = "Inspect this device immediately, update firmware, disable Telnet, or isolate/replace it if unexpected."
                )
            )
        }
        if (7547 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.HIGH,
                    category = "Router / ISP Exposure",
                    title = "TR-069 / CWMP remote management port open (:7547)",
                    detail = "TCP 7547 (TR-069 CWMP) is reachable on the LAN.",
                    port = 7547,
                    explanation = "TR-069 (CWMP) is an ISP remote-management protocol on routers and modems that has a long history of critical remote code execution flaws.",
                    impact = "Vulnerable TR-069 endpoints have been targeted by large-scale router worms to hijack DNS settings or enlist routers into botnets.",
                    recommendation = "Disable TR-069 / CWMP in router settings if your ISP does not require it, and ensure router firmware is fully patched."
                )
            )
        }
        if (50050 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Suspicious / C2 Threat",
                    title = "Unverified listener on TCP :50050",
                    detail = "TCP 50050 is open; this is also a default Cobalt Strike Team Server port, but the service was not confirmed.",
                    port = 50050,
                    explanation = "TCP port 50050 is associated with Cobalt Strike Team Server, but unrelated software can use the same port.",
                    impact = "An unknown service may be misconfigured or unauthorized; the port number alone does not establish compromise.",
                    recommendation = "Identify the owning service and verify its purpose before treating this as a C2 indicator."
                )
            )
        }
        if (4444 in openPorts) {
            val http4444 = h.services.firstOrNull { it.port == 4444 }?.http
            val isSeleniumOrI2p = http4444 != null && listOf("selenium", "webdriver", "i2p").any { it in "${http4444.title} ${http4444.server}".lowercase() }
            if (!isSeleniumOrI2p) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.MEDIUM,
                        category = "Suspicious / Backdoor",
                        title = "Unverified listener on TCP :4444",
                        detail = "TCP 4444 is open without a recognized Selenium/I2P web signature; the service is not confirmed.",
                        port = 4444,
                        explanation = "TCP port 4444 is used by some security tools and reverse-shell handlers, but is also used by unrelated applications.",
                        impact = "An unknown service may be misconfigured or unauthorized; the port number alone does not establish compromise.",
                        recommendation = "Identify the owning service and verify its purpose before treating this as a backdoor indicator."
                    )
                )
            }
        }
        if (53 in openPorts && !isGateway && knownDnsServers.isNotEmpty() && h.ip !in knownDnsServers) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Rogue Service",
                    title = "Unconfigured DNS server detected on LAN (:53)",
                    detail = "${h.ip} listens on port 53 but is not listed in your active DHCP DNS servers (${knownDnsServers.joinToString(", ")}).",
                    port = 53,
                    explanation = "This host is running a DNS server on port 53 that is NOT one of the DNS servers handed out by your router/DHCP.",
                    impact = "While it could be an intentional secondary resolver (like a test Pi-hole/AdGuard), rogue DNS servers on a LAN can be used for DNS spoofing or phishing redirection.",
                    recommendation = "Verify that you intentionally run a DNS service on ${h.ip}. If unexpected, inspect the host and block unauthorized DNS services."
                )
            )
        }
        if ("randomized" in vendorL && bestName.isBlank() && category == DeviceCategory.UNKNOWN) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Unidentified Guest",
                    title = "Stealth / unidentified device with randomized MAC",
                    detail = "Uses a locally administered (private/randomized) MAC with no hostname or advertised LAN services.",
                    explanation = "This host uses a randomized MAC address (hiding its hardware manufacturer) and reveals no hostname, mDNS, or open ports.",
                    impact = "Usually a modern smartphone or laptop with Wi-Fi MAC randomization enabled, but also how unauthorized guests blend in on Wi-Fi.",
                    recommendation = "Check your router/AP client list to confirm this is a known household/company device, or label it once identified."
                )
            )
        }
        val isSecondaryRouter = gatewayIp.isNotBlank() && !isGateway && category == DeviceCategory.ROUTER_GW
        if (isSecondaryRouter) {
            if (isStealthDropAllPre) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.MEDIUM,
                        category = "Shadow Network / NAT",
                        title = "Secondary router / WAN-facing firewall detected (possible hidden NAT subnet)",
                        detail = "${h.ip} (${resolvedVendor.ifBlank { "Network appliance" }}) silently drops ICMP and all TCP probes while answering Layer-2 ARP.",
                        explanation = "This non-gateway host matches a WAN-facing router or stateful firewall (e.g., EdgeRouter, pfSense, MikroTik, OpenWrt, or travel router) connected to your LAN via its WAN port. NAT and its WAN firewall conceal any downstream subnet behind this single IP.",
                        impact = "Devices behind this router share one IP via NAT and cannot be scanned from this side — creating a visibility blind spot if unauthorized.",
                        recommendation = "Confirm whether this is an intentional sandbox/lab router or authorized segment. If unexpected, trace its switch port and disconnect it."
                    )
                )
            } else {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.MEDIUM,
                        category = "Shadow Network / NAT",
                        title = "Secondary / downstream router detected on LAN",
                        detail = "${h.ip} is classified as a router/gateway distinct from your primary gateway ($gatewayIp).",
                        explanation = "A second router or gateway appliance is active on this subnet. Secondary routers often NAT a separate downstream subnet or run a secondary Wi-Fi network.",
                        impact = "Unauthorized downstream routers can hide devices behind NAT, bypass network segmentation, or cause routing conflicts.",
                        recommendation = "Verify this secondary router is intentionally deployed and properly firewalled. If unrecognized, locate and remove it."
                    )
                )
            }
        } else if (isStealthDropAllPre && !isGateway && "nest labs" !in vendorL && "nintendo" !in vendorL) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Stealth / Filtered Host",
                    title = "Stealth drop-all host (ICMP & all TCP ports silently dropped)",
                    detail = "${h.ip} resolved at Layer 2 (ARP) but silently dropped ICMP and all TCP probes.",
                    explanation = "This host drops ICMP ping and every TCP probe without sending RSTs. That posture is typical of a WAN-facing downstream NAT router (e.g., EdgeRouter/pfSense/travel router), a strict drop-all host firewall, or a stealth drop-box.",
                    impact = "Because the device reveals no banners or services (and Android 11+ restricts MAC OUI lookups), verify whether this IP belongs to a known firewall, sandbox router, or workstation.",
                    recommendation = "Check your router DHCP/ARP table for ${h.ip} to confirm its hardware vendor and label it once verified."
                )
            )
        }
        if (isDedicatedGameServer) {
            val gamesLabel = h.gameServer.ifBlank { "Dedicated Game Server" }
            val firstGamePort = openPorts.firstOrNull { it in gameServerPorts }
                ?: Regex(":(\\d{4,5})").find(h.gameServer)?.groupValues?.get(1)?.toIntOrNull()
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Game Server / Policy",
                    title = "Dedicated game server detected ($gamesLabel)",
                    detail = "Active multiplayer game server listening on this host.",
                    port = firstGamePort,
                    explanation = "This host is actively running a dedicated multiplayer game server ($gamesLabel). While expected in a homelab, unauthorized game servers on corporate or shared networks are a common form of shadow IT.",
                    impact = "Game servers consume continuous bandwidth, expose additional UDP/TCP attack surface (RCON/query amplification/unpatched mods), and frequently violate company IT policies if hosted without permission.",
                    recommendation = "Verify this game server is authorized on your network. If hosted intentionally, keep the server and mods patched, restrict RCON to localhost/VPN, and isolate game servers on a separate VLAN/DMZ."
                )
            )
        }
        if (23 in openPorts) {
            if (isAvr) {
                val brand = avrBrand.ifBlank { "AV Receiver" }
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.LOW,
                        category = "Local Control Protocol",
                        title = "AV Receiver control port open (Telnet :23)",
                        detail = "TCP port 23 is open on this $brand receiver for LAN remote control.",
                        port = 23,
                        explanation = "$brand and many home-theater receivers intentionally keep TCP port 23 open for their built-in AVR Control Protocol (used by mobile remote apps, Home Assistant, Harmony Hub, and home automation). This is normal factory behavior — it is NOT an exposed Linux admin login shell.",
                        impact = "Commands on port 23 are unencrypted and unauthenticated. On a trusted private home LAN this is low risk (someone on your Wi-Fi could change volume or inputs), but it must NEVER be exposed to the internet.",
                        recommendation = "No urgent action needed on a private home network. Verify your router has NO port forwarding to this device. If you don't use network remote apps, you can disable 'Network Control' in the receiver's settings, or place AV/IoT gear on a separate IoT VLAN."
                    )
                )
            } else {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.HIGH,
                        category = "Plaintext Protocol",
                        title = "Telnet open (unencrypted)",
                        detail = "TCP port 23 (Telnet) is reachable on this host.",
                        port = 23,
                        explanation = "Telnet is an unencrypted legacy remote-terminal protocol. Unlike SSH, Telnet sends usernames, passwords, and commands in plain readable text across the network. Note: some consumer appliances (such as Denon/Marantz AV receivers or older printers) also reuse port 23 for local remote-control APIs.",
                        impact = "Anyone on the same network segment could sniff login credentials or hijack an active Telnet session. Many compromised IoT devices and routers are targeted via default Telnet logins.",
                        recommendation = "Disable Telnet in this device's management settings and use SSH (port 22) instead. If this is a consumer appliance whose control protocol requires port 23, ensure it is never port-forwarded to the internet and consider isolating it on an IoT VLAN."
                    )
                )
            }
        }
        if (21 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Plaintext Protocol",
                    title = "FTP service open (unencrypted)",
                    detail = "TCP port 21 (FTP) is accepting connections.",
                    port = 21,
                    explanation = "Standard FTP transfers usernames, passwords, and file contents without encryption. It is commonly enabled by default on older NAS devices, routers, or IP cameras.",
                    impact = "Credentials and transferred files can be intercepted by other devices on the local network.",
                    recommendation = "Disable plain FTP if unused, or switch to SFTP (over SSH port 22) or FTPS (FTP over TLS)."
                )
            )
        }
        if (3389 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Remote Access",
                    title = "RDP (Remote Desktop) exposed on LAN",
                    detail = "TCP port 3389 (Microsoft Remote Desktop) is open.",
                    port = 3389,
                    explanation = "Remote Desktop Protocol (RDP) allows graphical remote login to this Windows/Linux workstation over your local network.",
                    impact = "Normal on a private LAN if you use Remote Desktop, but RDP is heavily targeted if weak passwords are used or if port 3389 is forwarded from the internet.",
                    recommendation = "Keep Network Level Authentication (NLA) enabled, use strong passwords, never port-forward TCP 3389 to the internet (use a VPN instead), or disable Remote Desktop if unused."
                )
            )
        }
        if (5900 in openPorts && findings.none { it.port == 5900 }) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Remote Access",
                    title = "VNC remote desktop exposed on LAN",
                    detail = "TCP port 5900 (VNC) is open.",
                    port = 5900,
                    explanation = "VNC provides remote screen sharing over your local network. Many VNC servers use weak password limits or unencrypted screen streams by default.",
                    impact = "Other devices on the LAN could attempt to connect or sniff unencrypted VNC sessions if TLS/SSH tunneling is not enabled.",
                    recommendation = "Verify VNC requires a strong password and encryption (or tunnel over SSH), and never expose port 5900 to the internet."
                )
            )
        }
        if (10250 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Container Security",
                    title = "Kubernetes Kubelet API exposed",
                    detail = "TCP port 10250 (Kubelet API) is reachable on the LAN.",
                    port = 10250,
                    explanation = "Port 10250 is the Kubernetes node agent (Kubelet) HTTPS API used by the cluster control plane to manage pods and containers.",
                    impact = "If anonymous authentication is misconfigured, anyone able to reach port 10250 could execute commands inside containers on this node.",
                    recommendation = "Verify Kubelet has '--anonymous-auth=false' and '--authorization-mode=Webhook', and restrict port 10250 to control-plane nodes only."
                )
            )
        }
        if (h.snmpCommunity.isNotBlank()) {
            val sev = if (h.snmpCommunity == "private") RiskLevel.HIGH else RiskLevel.LOW
            findings.add(
                SecurityFinding(
                    severity = sev,
                    category = "SNMP Exposure",
                    title = "SNMP responds to default community '${h.snmpCommunity}'",
                    detail = h.snmpSysDescr.take(90).ifBlank { "UDP 161 answered SNMPv2c '${h.snmpCommunity}'." },
                    port = 161,
                    explanation = "This device answered an SNMP query using the well-known factory default community string '${h.snmpCommunity}'. SNMPv1/v2c sends community strings in plaintext.",
                    impact = if (h.snmpCommunity == "private") {
                        "The 'private' community string often grants read/write access to modify device configuration."
                    } else {
                        "Read-only 'public' SNMP reveals system details, interfaces, and uptime to anyone on the LAN."
                    },
                    recommendation = "Disable SNMP if you do not use network monitoring, or upgrade to SNMPv3 with authentication and encryption (or replace default community strings and restrict allowed manager IPs)."
                )
            )
        }
        for (s in h.services) {
            s.tls?.let { tl ->
                val certBlob = "${tl.cn} ${tl.issuer} ${tl.organization}".lowercase()
                val c2Cert = listOf("major cobalt strike", "metasploitselfsignedca", "sliver", "covenant").firstOrNull { it in certBlob }
                val mitmCert = listOf("mitmproxy", "portswigger", "burp", "fiddlerroot", "charles proxy").firstOrNull { it in certBlob }
                if (c2Cert != null) {
                    findings.add(
                        SecurityFinding(
                            severity = RiskLevel.CRITICAL,
                            category = "Suspicious / C2 Threat",
                            title = "Known offensive/C2 TLS certificate ($c2Cert)",
                            detail = "Port ${s.port} serves a TLS certificate matching '$c2Cert' (CN=${tl.cn}, Issuer=${tl.issuer}).",
                            port = s.port,
                            explanation = "The TLS certificate on port ${s.port} matches a default certificate signature from an offensive C2 framework ($c2Cert).",
                            impact = "Strong indicator of an active adversary C2 server or unauthorized red-team tool on the LAN.",
                            recommendation = "Verify immediately if this is an authorized security lab. Otherwise isolate the host and investigate."
                        )
                    )
                } else if (mitmCert != null) {
                    findings.add(
                        SecurityFinding(
                            severity = RiskLevel.HIGH,
                            category = "MITM Proxy / Interception",
                            title = "TLS interception / MITM proxy certificate ($mitmCert)",
                            detail = "Port ${s.port} serves a certificate from '$mitmCert' (CN=${tl.cn}, Issuer=${tl.issuer}).",
                            port = s.port,
                            explanation = "This host is serving HTTPS certificates signed by an HTTP/TLS interception proxy ($mitmCert).",
                            impact = "If unauthorized, a MITM proxy on the LAN can inspect decrypted HTTPS traffic from configured or intercepted clients.",
                            recommendation = "Confirm whether a developer/admin intentionally runs $mitmCert here, and ensure it is bound to localhost (127.0.0.1) rather than exposed on the LAN."
                        )
                    )
                }
                val d = tl.daysLeft
                if (d != null && d < 0) {
                    if (tl.selfSigned && isConsumerIot) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.LOW,
                                category = "TLS Certificate",
                                title = "Expired self-signed device certificate (${-d}d ago)",
                                detail = "Self-signed cert CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "This consumer/IoT device uses a factory self-signed HTTPS certificate whose validity date has passed. Manufacturers often bake fixed-date certificates into appliance firmware and rarely renew them.",
                                impact = "Traffic is still encrypted on your LAN, but browsers and strict apps cannot verify the device's identity and will display a certificate warning if you open its web interface.",
                                recommendation = "Usually benign on a private home network. Check if a newer firmware update is available from the manufacturer, and keep the device off the public internet."
                            )
                        )
                    } else if (tl.selfSigned) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.MEDIUM,
                                category = "TLS Certificate",
                                title = "Expired self-signed TLS certificate (${-d}d ago)",
                                detail = "Self-signed cert CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "The self-signed TLS certificate served on this port has passed its expiration date. Self-signed certs are common on local servers and admin UIs, but expired certs break trust validation.",
                                impact = "Clients will display security warnings and automated tools/APIs may refuse to connect.",
                                recommendation = "Regenerate the self-signed certificate on this host, or replace it with an auto-renewing certificate (e.g., Let's Encrypt / internal CA)."
                            )
                        )
                    } else {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "TLS Certificate",
                                title = "Expired TLS certificate (${-d}d ago)",
                                detail = "CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "The CA-signed TLS certificate on this service has expired, which usually means automatic certificate renewal (such as Certbot/ACME) failed.",
                                impact = "Browsers, apps, and API clients will block or warn on connections.",
                                recommendation = "Renew the certificate immediately and check your ACME / Let's Encrypt renewal job or reverse proxy logs."
                            )
                        )
                    }
                } else if (d != null && d <= 30) {
                    findings.add(
                        SecurityFinding(
                            severity = RiskLevel.MEDIUM,
                            category = "TLS Certificate",
                            title = "TLS certificate expiring soon (${d}d left)",
                            detail = "CN=${tl.cn.ifBlank { "(none)" }} expires ${tl.notAfter} on port ${s.port}.",
                            port = s.port,
                            explanation = "The HTTPS/TLS certificate on port ${s.port} will expire in $d day(s).",
                            impact = "Once expired, browsers and clients will show security errors or refuse to connect.",
                            recommendation = "Verify automatic certificate renewal is working (e.g., Let's Encrypt / reverse proxy), or schedule a manual renewal before expiry."
                        )
                    )
                }
                if (tl.tlsVersion in setOf("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3")) {
                    if (isConsumerIot) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.MEDIUM,
                                category = "Weak Crypto",
                                title = "Deprecated TLS version on appliance (${tl.tlsVersion})",
                                detail = "Port ${s.port} negotiated legacy ${tl.tlsVersion}.",
                                port = s.port,
                                explanation = "This device negotiated ${tl.tlsVersion}, an older encryption protocol retired in 2021 due to cryptographic weaknesses. Many older smart-home appliances, printers, and AV receivers still ship with legacy TLS in firmware.",
                                impact = "On a trusted private LAN the practical risk is moderate, but legacy TLS is vulnerable to downgrade attacks and is rejected by modern browsers.",
                                recommendation = "Check for a firmware update from the manufacturer. Do NOT expose this device to the internet; consider placing older IoT/AV gear on a segmented IoT VLAN."
                            )
                        )
                    } else {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "Weak Crypto",
                                title = "Deprecated TLS version (${tl.tlsVersion})",
                                detail = "Port ${s.port} negotiated insecure ${tl.tlsVersion}.",
                                port = s.port,
                                explanation = "This service still supports ${tl.tlsVersion}, an outdated cryptographic protocol with known vulnerabilities that was formally deprecated.",
                                impact = "An attacker on the network could downgrade or weaken encrypted traffic to intercept sensitive data or session cookies.",
                                recommendation = "Update the server/proxy TLS configuration to require TLS 1.2 and TLS 1.3 only, and disable SSLv3, TLS 1.0, and TLS 1.1."
                            )
                        )
                    }
                }
            }
            s.http?.let { ht ->
                if (ht.scheme == "http" && !ht.location.startsWith("https://", true)) {
                    val tl = "${ht.title} ${ht.location}".lowercase()
                    if ("basic" in ht.authHeader.lowercase() || "login" in tl || "signin" in tl) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.LOW,
                                category = "Web Security",
                                title = "Unencrypted HTTP login / auth endpoint",
                                detail = "Port ${s.port} serves a login page or Basic Auth over plain HTTP.",
                                port = s.port,
                                explanation = "The web interface on port ${s.port} asks for a login over plain HTTP instead of HTTPS. This is common on local homelab tools, routers, and embedded devices.",
                                impact = "When you sign in over plain HTTP, your username and password travel unencrypted across the LAN.",
                                recommendation = "Use the device's HTTPS port if available, enable HTTPS redirect in settings, or place a reverse proxy with TLS in front of it."
                            )
                        )
                    }
                }
            }
        }
        // UPnP IGD Active Internet Port-Forwarding Audit
        val dangerousWanPorts = setOf(21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 9200, 27017)
        for (fwd in h.upnpForwards) {
            if (!fwd.enabled) continue
            val isDanger = fwd.internalPort in dangerousWanPorts || fwd.externalPort in dangerousWanPorts
            val desc = fwd.description.ifBlank { "UPnP mapping" }
            findings.add(
                SecurityFinding(
                    severity = if (isDanger) RiskLevel.HIGH else RiskLevel.MEDIUM,
                    category = "WAN Exposure (UPnP IGD)",
                    title = "Active internet port forward via UPnP (${fwd.protocol} :${fwd.externalPort} → :${fwd.internalPort})",
                    detail = "Router UPnP IGD forwards external ${fwd.protocol} port ${fwd.externalPort} to ${h.ip}:${fwd.internalPort} ($desc).",
                    port = fwd.internalPort,
                    explanation = "Your router's UPnP IGD table has an active port forward exposing ${h.ip}:${fwd.internalPort} directly to the public internet on external ${fwd.protocol} port ${fwd.externalPort} ('$desc').",
                    impact = "Any host on the internet can reach this internal port directly. Games, P2P apps, or malware frequently create UPnP forwards without admin approval.",
                    recommendation = "Confirm whether '$desc' needs public internet exposure. Otherwise disable UPnP IGD on your router or remove the forwarding rule."
                )
            )
        }

        // 100% Offline CVE & Outdated / EOL Service Banner Checks (deduplicated against TLS & CVE overlaps)
        val tlsWeakPorts = findings
            .filter { it.category == "Weak Crypto" && "deprecated tls" in it.title.lowercase() }
            .mapNotNull { it.port }
            .toSet()
        for (cf in CveEngine.evaluateOfflineCves(h)) {
            if ("deprecated / insecure tls protocol" in cf.title.lowercase() && cf.port in tlsWeakPorts) {
                continue
            }
            findings.add(cf)
        }
        val hasRouterOsCve = findings.any { "mikrotik routeros" in it.title.lowercase() }
        var eolLinuxAdded = false
        for (ef in EolEngine.evaluateHost(h).findings) {
            val tl = ef.title.lowercase()
            if (hasRouterOsCve && "mikrotik routeros" in tl) continue
            if ("ubuntu " in tl || "debian " in tl) eolLinuxAdded = true
            findings.add(ef)
        }
        if (eolLinuxAdded) {
            findings.removeAll { it.title.equals("End-of-Life Linux distribution banner detected via SSH", ignoreCase = true) }
        }

        val sortedAll = findings.distinctBy { it.title to it.port }.sortedByDescending { it.severity.order }
        val hostIds = setOfNotNull(h.mac.lowercase().takeIf { it.isNotBlank() }, h.ip.takeIf { it.isNotBlank() })
        val activeFindings = mutableListOf<SecurityFinding>()
        val suppressedList = mutableListOf<SecurityFinding>()
        if (suppressedKeys.isNotEmpty()) {
            for (f in sortedAll) {
                val tl = f.title.trim().lowercase()
                if (hostIds.any { hid -> (hid to tl) in suppressedKeys }) suppressedList.add(f) else activeFindings.add(f)
            }
        } else {
            activeFindings.addAll(sortedAll)
        }
        val maxRisk = activeFindings.maxByOrNull { it.severity.order }?.severity ?: RiskLevel.CLEAN
        val score = activeFindings.fold(0) { acc, finding ->
            acc + when (finding.severity) {
                RiskLevel.CRITICAL -> 40
                RiskLevel.HIGH -> 22
                RiskLevel.MEDIUM -> 10
                RiskLevel.LOW -> 4
                RiskLevel.CLEAN -> 0
            }
        }.coerceAtMost(100)

        return h.copy(
            bestName = bestName,
            vendor = resolvedVendor,
            summary = summaryParts.joinToString(" • "),
            category = category,
            osGuess = osGuess,
            discoveryTags = tags.distinct(),
            dnsMismatch = dnsMismatch,
            securityFindings = activeFindings,
            suppressedFindings = suppressedList,
            riskLevel = maxRisk,
            riskScore = score
        )
    }
}
