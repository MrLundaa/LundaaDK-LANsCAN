package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.HttpProbeInfo
import io.github.mrlundaa.lanscan.model.PingResult
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.TlsCertInfo
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.net.URLDecoder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Pure-Kotlin multi-layer network probes mirroring desktop LANsCAN.
 * Raw printer spooler ports (515, 9100-9107) are NEVER probed.
 */
object ProtocolProbes {

    val RAW_PRINTER_PORTS = setOf(515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107)

    val APP_SIGNATURES: List<Pair<Regex, String>> = listOf(
        Regex("Proxmox Virtual Environment|pve-manager", RegexOption.IGNORE_CASE) to "Proxmox VE",
        Regex("Proxmox Backup Server|\\bpbs\\b", RegexOption.IGNORE_CASE) to "Proxmox Backup Server",
        Regex("AdGuard Home", RegexOption.IGNORE_CASE) to "AdGuard Home",
        Regex("Pi-hole", RegexOption.IGNORE_CASE) to "Pi-hole",
        Regex("Technitium DNS", RegexOption.IGNORE_CASE) to "Technitium DNS",
        Regex("OPNsense", RegexOption.IGNORE_CASE) to "OPNsense",
        Regex("pfSense", RegexOption.IGNORE_CASE) to "pfSense",
        Regex("OpenWrt|LuCI", RegexOption.IGNORE_CASE) to "OpenWrt",
        Regex("FRITZ!Box", RegexOption.IGNORE_CASE) to "FRITZ!Box",
        Regex("RouterOS|MikroTik", RegexOption.IGNORE_CASE) to "MikroTik RouterOS",
        Regex("Home Assistant", RegexOption.IGNORE_CASE) to "Home Assistant",
        Regex("Music Assistant", RegexOption.IGNORE_CASE) to "Music Assistant",
        Regex("\\bDenon\\b|AVR-[XS]\\d+|AVC-[XS]\\d+", RegexOption.IGNORE_CASE) to "Denon AVR",
        Regex("\\bMarantz\\b", RegexOption.IGNORE_CASE) to "Marantz AVR",
        Regex("\\bHEOS\\b", RegexOption.IGNORE_CASE) to "HEOS Audio",
        Regex("Navidrome", RegexOption.IGNORE_CASE) to "Navidrome",
        Regex("Immich", RegexOption.IGNORE_CASE) to "Immich",
        Regex("Jellyfin", RegexOption.IGNORE_CASE) to "Jellyfin",
        Regex("Plex Media Server|\\bPlex\\b", RegexOption.IGNORE_CASE) to "Plex",
        Regex("Sonarr", RegexOption.IGNORE_CASE) to "Sonarr",
        Regex("Radarr", RegexOption.IGNORE_CASE) to "Radarr",
        Regex("Prowlarr", RegexOption.IGNORE_CASE) to "Prowlarr",
        Regex("Bazarr", RegexOption.IGNORE_CASE) to "Bazarr",
        Regex("Overseerr|Jellyseerr", RegexOption.IGNORE_CASE) to "Overseerr",
        Regex("qBittorrent", RegexOption.IGNORE_CASE) to "qBittorrent",
        Regex("Transmission", RegexOption.IGNORE_CASE) to "Transmission",
        Regex("Portainer", RegexOption.IGNORE_CASE) to "Portainer",
        Regex("Nginx Proxy Manager", RegexOption.IGNORE_CASE) to "Nginx Proxy Manager",
        Regex("Traefik", RegexOption.IGNORE_CASE) to "Traefik",
        Regex("Grafana", RegexOption.IGNORE_CASE) to "Grafana",
        Regex("Prometheus", RegexOption.IGNORE_CASE) to "Prometheus",
        Regex("Uptime Kuma", RegexOption.IGNORE_CASE) to "Uptime Kuma",
        Regex("Vaultwarden|Bitwarden", RegexOption.IGNORE_CASE) to "Vaultwarden",
        Regex("Nextcloud", RegexOption.IGNORE_CASE) to "Nextcloud",
        Regex("Paperless", RegexOption.IGNORE_CASE) to "Paperless-ngx",
        Regex("Frigate", RegexOption.IGNORE_CASE) to "Frigate",
        Regex("Zigbee2MQTT", RegexOption.IGNORE_CASE) to "Zigbee2MQTT",
        Regex("Mealie", RegexOption.IGNORE_CASE) to "Mealie",
        Regex("Audiobookshelf", RegexOption.IGNORE_CASE) to "Audiobookshelf",
        Regex("Calibre", RegexOption.IGNORE_CASE) to "Calibre",
        Regex("gethomepage|Homepage", RegexOption.IGNORE_CASE) to "Homepage",
        Regex("Homarr", RegexOption.IGNORE_CASE) to "Homarr",
        Regex("Heimdall", RegexOption.IGNORE_CASE) to "Heimdall",
        Regex("Dashy", RegexOption.IGNORE_CASE) to "Dashy",
        Regex("Authentik", RegexOption.IGNORE_CASE) to "Authentik",
        Regex("Authelia", RegexOption.IGNORE_CASE) to "Authelia",
        Regex("InfluxDB", RegexOption.IGNORE_CASE) to "InfluxDB",
        Regex("Open WebUI", RegexOption.IGNORE_CASE) to "Open WebUI",
        Regex("Ollama", RegexOption.IGNORE_CASE) to "Ollama",
        Regex("ComfyUI", RegexOption.IGNORE_CASE) to "ComfyUI",
        Regex("AUTOMATIC1111|Stable Diffusion", RegexOption.IGNORE_CASE) to "Stable Diffusion",
        Regex("UniFi Protect", RegexOption.IGNORE_CASE) to "UniFi Protect",
        Regex("UniFi OS|UniFi Network|\\bUniFi\\b", RegexOption.IGNORE_CASE) to "UniFi",
        Regex("QNAP|QTS|QuTS", RegexOption.IGNORE_CASE) to "QNAP NAS",
        Regex("Synology|DiskStation", RegexOption.IGNORE_CASE) to "Synology NAS",
        Regex("TrueNAS", RegexOption.IGNORE_CASE) to "TrueNAS",
        Regex("Unraid", RegexOption.IGNORE_CASE) to "Unraid",
        Regex("OpenMediaVault", RegexOption.IGNORE_CASE) to "OpenMediaVault",
        Regex("WatchYourLAN", RegexOption.IGNORE_CASE) to "WatchYourLAN",
        Regex("iVentoy", RegexOption.IGNORE_CASE) to "iVentoy",
        Regex("The Lounge", RegexOption.IGNORE_CASE) to "The Lounge IRC",
        Regex("Stalwart", RegexOption.IGNORE_CASE) to "Stalwart Mail",
        Regex("fluidd|Klipper", RegexOption.IGNORE_CASE) to "Fluidd / Klipper",
        Regex("Mainsail", RegexOption.IGNORE_CASE) to "Mainsail / Klipper",
        Regex("OctoPrint", RegexOption.IGNORE_CASE) to "OctoPrint",
        Regex("Speedtest Tracker", RegexOption.IGNORE_CASE) to "Speedtest Tracker",
        Regex("Gitea|Forgejo", RegexOption.IGNORE_CASE) to "Gitea/Forgejo",
        Regex("GitLab", RegexOption.IGNORE_CASE) to "GitLab",
        Regex("Docker Registry", RegexOption.IGNORE_CASE) to "Docker Registry",
        Regex("Kasm", RegexOption.IGNORE_CASE) to "Kasm",
        Regex("Guacamole", RegexOption.IGNORE_CASE) to "Guacamole",
        Regex("NetBox", RegexOption.IGNORE_CASE) to "NetBox",
        Regex("phpIPAM", RegexOption.IGNORE_CASE) to "phpIPAM",
        Regex("Cockpit", RegexOption.IGNORE_CASE) to "Cockpit",
        Regex("Webmin", RegexOption.IGNORE_CASE) to "Webmin",
        Regex("Netdata", RegexOption.IGNORE_CASE) to "Netdata",
        Regex("\\bn8n\\b", RegexOption.IGNORE_CASE) to "n8n",
        Regex("Node-RED", RegexOption.IGNORE_CASE) to "Node-RED",
        Regex("code-server", RegexOption.IGNORE_CASE) to "code-server",
        Regex("Linkwarden|Karakeep|Hoarder|Wallabag", RegexOption.IGNORE_CASE) to "Bookmark/ReadLater",
        Regex("BookStack|Wiki\\.js|Outline|DokuWiki", RegexOption.IGNORE_CASE) to "Wiki/Docs",
        Regex("Syncthing", RegexOption.IGNORE_CASE) to "Syncthing",
        Regex("Stirling-PDF|Stirling PDF", RegexOption.IGNORE_CASE) to "Stirling-PDF",
        Regex("ESPHome", RegexOption.IGNORE_CASE) to "ESPHome",
        Regex("Tasmota", RegexOption.IGNORE_CASE) to "Tasmota",
        Regex("Shelly", RegexOption.IGNORE_CASE) to "Shelly",
        Regex("WireGuard|wg-easy", RegexOption.IGNORE_CASE) to "WireGuard",
        Regex("Pterodactyl", RegexOption.IGNORE_CASE) to "Pterodactyl Game Panel",
        Regex("Pelican Panel", RegexOption.IGNORE_CASE) to "Pelican Game Panel",
        Regex("CubeCoders|AMP Instance Manager", RegexOption.IGNORE_CASE) to "CubeCoders AMP",
        Regex("Crafty Controller", RegexOption.IGNORE_CASE) to "Crafty Controller",
        Regex("MCSManager", RegexOption.IGNORE_CASE) to "MCSManager",
        Regex("PufferPanel", RegexOption.IGNORE_CASE) to "PufferPanel",
        Regex("FiveM|FXServer|Cfx\\.re", RegexOption.IGNORE_CASE) to "FiveM / FXServer",
        Regex("Foundry Virtual Tabletop|Foundry VTT", RegexOption.IGNORE_CASE) to "Foundry VTT",
        Regex("Dynmap|BlueMap", RegexOption.IGNORE_CASE) to "Minecraft Map Server",
        Regex("CUPS", RegexOption.IGNORE_CASE) to "CUPS Print Server",
        Regex("Embedded Web Server|HP LaserJet|ColorLaserJet|Brother|Epson|Canon", RegexOption.IGNORE_CASE) to "Printer Web UI"
    )

    private val insecureSslContext: SSLContext by lazy {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
    }

    // ------------------------------------------------------------------
    // Multicast / Broadcast Discovery
    // ------------------------------------------------------------------
    data class MdnsHostResult(
        val hostnames: List<String>,
        val services: List<String>,
        val txtKv: Map<String, String>,
        val extractedMac: String
    )

    /**
     * Full pure-Kotlin 2-stage active mDNS / Bonjour multicast resolver (224.0.0.251:5353).
     * Stage 1: Sends `_services._dns-sd._udp.local` meta-query + 42 curated service types (QU + QM).
     * Stage 2: Actively resolves discovered PTR service instances with follow-up SRV + TXT queries
     * (matching `avahi-browse -r`), guaranteeing full Cast `fn`/`md` (e.g., Google Home Mini / Nest Mini),
     * AirPrint `ty`, KDE Connect `type`/`name`, Apple `model`, Matter/Thread, and embedded MAC addresses.
     */
    fun discoverMdns(targetSet: Set<String>, localIp: String = ""): Map<String, MdnsHostResult> {
        val hostnamesByIp = mutableMapOf<String, MutableSet<String>>()
        val servicesByIp = mutableMapOf<String, MutableSet<String>>()
        val txtByIp = mutableMapOf<String, MutableMap<String, String>>()
        val macByIp = mutableMapOf<String, String>()
        val discoveredInstances = linkedSetOf<String>()
        val discoveredTypes = linkedSetOf<String>()
        val instanceToIp = mutableMapOf<String, String>()
        val hostToIp = mutableMapOf<String, String>()
        val deferredTxtByInstance = mutableMapOf<String, MutableMap<String, String>>()
        val deferredSrvHostByInstance = mutableMapOf<String, String>()

        val baseTypes = listOf(
            "_services._dns-sd._udp.local",
            "_googlecast._tcp.local",
            "_gmultichannel._tcp.local",
            "_googlezone._tcp.local",
            "_androidtvremote2._tcp.local",
            "_weave._tcp.local",
            "_kdeconnect._udp.local",
            "_ihsp._tcp.local",
            "_ihsh._udp.local",
            "_meshcop._udp.local",
            "_trel._udp.local",
            "_matter._tcp.local",
            "_matterc._udp.local",
            "_hap._tcp.local",
            "_homekit._tcp.local",
            "_esphomelib._tcp.local",
            "_home-assistant._tcp.local",
            "_hue._tcp.local",
            "_airplay._tcp.local",
            "_raop._tcp.local",
            "_apple-mobdev2._tcp.local",
            "_companion-link._tcp.local",
            "_device-info._tcp.local",
            "_sleep-proxy._udp.local",
            "_daap._tcp.local",
            "_ipp._tcp.local",
            "_ipps._tcp.local",
            "_printer._tcp.local",
            "_pdl-datastream._tcp.local",
            "_scanner._tcp.local",
            "_sonos._tcp.local",
            "_heos._tcp.local",
            "_spotify-connect._tcp.local",
            "_octoprint._tcp.local",
            "_moonraker._tcp.local",
            "_smb._tcp.local",
            "_afpovertcp._tcp.local",
            "_nfs._tcp.local",
            "_ssh._tcp.local",
            "_sftp-ssh._tcp.local",
            "_http._tcp.local",
            "_https._tcp.local",
            "_workstation._tcp.local",
            "_qdiscover._tcp.local",
            "_synology._tcp.local",
            "_ubnt._tcp.local",
            "_nvstream._tcp.local",
            "_mqtt._tcp.local",
            "_coap._udp.local",
            "_shelly._tcp.local",
            "_wled._tcp.local",
            "_daikin._tcp.local",
            "_homeconnect._tcp.local",
            "_miio._udp.local",
            "_tuya._udp.local",
            "_steam-link._tcp.local",
            "_oculusal_sp._tcp.local",
            "_ndi._tcp.local",
            "_netaudio-arc._udp.local",
            "_dante-arc._udp.local"
        )
        var sock: MulticastSocket? = null
        val group = InetAddress.getByName("224.0.0.251")
        var joinedIface: NetworkInterface? = null
        try {
            sock = try {
                MulticastSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(5353))
                    soTimeout = 250
                    timeToLive = 2
                }
            } catch (_: Exception) {
                MulticastSocket().apply {
                    soTimeout = 250
                    timeToLive = 2
                }
            }
            // Join 224.0.0.251 on the active Wi-Fi/LAN interface so Android delivers multicast replies!
            try {
                val nif = if (localIp.isNotBlank()) NetworkInterface.getByInetAddress(InetAddress.getByName(localIp)) else null
                if (nif != null) {
                    sock.networkInterface = nif
                    sock.joinGroup(InetSocketAddress(group, 5353), nif)
                    joinedIface = nif
                } else {
                    @Suppress("DEPRECATION")
                    sock.joinGroup(group)
                }
            } catch (_: Exception) {
                try {
                    @Suppress("DEPRECATION")
                    sock.joinGroup(group)
                } catch (_: Exception) {}
            }

            fun sendQuestions(names: List<String>, qtype: Int, unicastBit: Byte) {
                for (batch in names.chunked(5)) {
                    val bo = ByteArrayOutputStream()
                    bo.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, batch.size.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
                    for (rawName in batch) {
                        val fqdn = if (rawName.endsWith(".local", true)) rawName else "$rawName.local"
                        for (lbl in fqdn.split(".")) {
                            val b = lbl.toByteArray(Charsets.UTF_8)
                            if (b.isNotEmpty() && b.size <= 63) {
                                bo.write(b.size)
                                bo.write(b)
                            }
                        }
                        bo.write(byteArrayOf(0x00, (qtype shr 8).toByte(), (qtype and 0xFF).toByte(), unicastBit, 0x01))
                    }
                    val pkt = bo.toByteArray()
                    try { sock.send(DatagramPacket(pkt, pkt.size, group, 5353)) } catch (_: Exception) {}
                }
            }

            fun receiveUntil(deadlineMs: Long) {
                val buf = ByteArray(8192)
                while (System.currentTimeMillis() < deadlineMs) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        sock.receive(pkt)
                        val rawSrcIp = pkt.address.hostAddress ?: continue
                        // Do NOT drop IPv6 packets before parsing: dual-stack Thread/Matter Border Routers
                        // often send mDNS replies from IPv6 containing IPv4 A records!
                        val srcIpv4 = if (rawSrcIp.contains('.') && !rawSrcIp.contains(':')) rawSrcIp else ""
                        if (targetSet.isNotEmpty() && srcIpv4.isNotBlank() && srcIpv4 !in targetSet) continue
                        parseMdnsPacket(
                            data = pkt.data,
                            len = pkt.length,
                            srcIp = srcIpv4,
                            hostnamesByIp = hostnamesByIp,
                            servicesByIp = servicesByIp,
                            txtByIp = txtByIp,
                            macByIp = macByIp,
                            discoveredInstances = discoveredInstances,
                            discoveredTypes = discoveredTypes,
                            instanceToIp = instanceToIp,
                            hostToIp = hostToIp,
                            deferredTxtByInstance = deferredTxtByInstance,
                            deferredSrvHostByInstance = deferredSrvHostByInstance
                        )
                    } catch (_: Exception) {
                        // timeout tick — continue until window expires
                    }
                }
            }

            // Stage 1: Send QU (unicast response) + QM (multicast response) PTR queries
            sendQuestions(baseTypes, 12, 0x80.toByte())
            sendQuestions(baseTypes, 12, 0x00)
            receiveUntil(System.currentTimeMillis() + 1700)

            // Stage 2a: Query any extra service types discovered via _services._dns-sd._udp.local
            val baseLower = baseTypes.map { it.lowercase() }.toSet()
            val extraTypes = discoveredTypes.filter {
                val full = if (it.endsWith(".local", true)) it.lowercase() else "${it.lowercase()}.local"
                full !in baseLower
            }.take(20)
            if (extraTypes.isNotEmpty()) {
                sendQuestions(extraTypes, 12, 0x80.toByte())
                receiveUntil(System.currentTimeMillis() + 500)
            }

            // Stage 2b: Active Resolution — send TXT (16) + SRV (33) queries for discovered instances
            // whose OWN instance TXT hasn't arrived yet (critical for multi-service Smart Hubs like
            // IKEA DIRIGERA / HomePod / Hue / Nest Hub advertising _meshcop/_ihsp/_hap alongside _matter,
            // AND Google Home/Nest Mini stereo pairs!).
            val toResolve = discoveredInstances.filter { inst ->
                val instKv = deferredTxtByInstance[inst]
                val ip = instanceToIp[inst]
                val kv = if (ip != null) txtByIp[ip] else null
                val instL = inst.lowercase()
                val needsCastModel = ("_googlecast" in instL || "_gmultichannel" in instL) && kv?.get("cast_md").isNullOrBlank()
                val isHighValueSvc = listOf("_meshcop", "_ihsp", "_ihsh", "_hap.", "_homekit", "_kdeconnect", "_ipp", "_airplay", "_device-info").any { it in instL }
                val needsInstanceTxt = instKv.isNullOrEmpty() && (isHighValueSvc || kv.isNullOrEmpty())
                needsCastModel || needsInstanceTxt
            }.take(55)

            if (toResolve.isNotEmpty()) {
                sendQuestions(toResolve, 16, 0x80.toByte()) // TXT
                sendQuestions(toResolve, 33, 0x80.toByte()) // SRV
                sendQuestions(toResolve, 16, 0x00)          // TXT multicast fallback
                receiveUntil(System.currentTimeMillis() + 1300)
            }

            // Reconcile any TXT records whose instance resolved via SRV -> host -> A record IP
            for ((inst, kv) in deferredTxtByInstance) {
                val srvHost = deferredSrvHostByInstance[inst]
                val mappedIp = instanceToIp[inst] ?: srvHost?.let { hostToIp[it.lowercase()] }
                if (mappedIp != null && (targetSet.isEmpty() || mappedIp in targetSet)) {
                    val dst = txtByIp.getOrPut(mappedIp) { linkedMapOf() }
                    for ((k, v) in kv) {
                        if (k == "cast_fn" || k == "cast_md") {
                            if (dst[k].isNullOrBlank() || dst[k].equals("Google Cast Group", true)) {
                                dst[k] = v
                            }
                        } else {
                            dst.putIfAbsent(k, v)
                        }
                    }
                    servicesByIp.getOrPut(mappedIp) { mutableSetOf() }.add(inst)
                }
            }
        } catch (_: Exception) {
        } finally {
            try {
                if (joinedIface != null) sock?.leaveGroup(InetSocketAddress(group, 5353), joinedIface)
            } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }

        val allIps = (hostnamesByIp.keys + servicesByIp.keys + txtByIp.keys).filter { ip ->
            ip.isNotBlank() && ip.contains('.') && !ip.contains(':') && (targetSet.isEmpty() || ip in targetSet)
        }
        return allIps.associateWith { ip ->
            MdnsHostResult(
                hostnames = hostnamesByIp[ip].orEmpty().toList(),
                services = servicesByIp[ip].orEmpty().toList(),
                txtKv = txtByIp[ip].orEmpty().toMap(),
                extractedMac = macByIp[ip].orEmpty()
            )
        }
    }

    /**
     * Post-wake batched multicast mDNS reverse-PTR query (224.0.0.251:5353) for hosts discovered
     * during Stage 1/1b after their Wi-Fi radios woke up. Sends 6 *.in-addr.arpa questions per packet
     * (QU + QM) so sleeping Apple, Linux/Avahi, Chromecast, Matter & printer hosts resolve on Scan #1.
     */
    fun batchMdnsReversePtr(ips: List<String>, localIp: String = "", windowMs: Long = 950L): Map<String, String> {
        val cleanIps = ips.filter { it.count { c -> c == '.' } == 3 }.distinct().take(96)
        if (cleanIps.isEmpty()) return emptyMap()
        val found = linkedMapOf<String, String>()
        val group = InetAddress.getByName("224.0.0.251")
        var sock: MulticastSocket? = null
        var joinedIface: NetworkInterface? = null
        try {
            sock = try {
                MulticastSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(5353))
                    soTimeout = 200
                    timeToLive = 2
                }
            } catch (_: Exception) {
                MulticastSocket().apply {
                    soTimeout = 200
                    timeToLive = 2
                }
            }
            try {
                val nif = if (localIp.isNotBlank()) NetworkInterface.getByInetAddress(InetAddress.getByName(localIp)) else null
                if (nif != null) {
                    sock.networkInterface = nif
                    sock.joinGroup(InetSocketAddress(group, 5353), nif)
                    joinedIface = nif
                } else {
                    @Suppress("DEPRECATION")
                    sock.joinGroup(group)
                }
            } catch (_: Exception) {}

            fun sendBatch(unicastBit: Byte) {
                for (chunk in cleanIps.chunked(6)) {
                    val bo = ByteArrayOutputStream()
                    bo.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, chunk.size.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
                    for (ip in chunk) {
                        val p = ip.split(".")
                        val qname = "${p[3]}.${p[2]}.${p[1]}.${p[0]}.in-addr.arpa"
                        for (lbl in qname.split(".")) {
                            val b = lbl.toByteArray(Charsets.US_ASCII)
                            bo.write(b.size)
                            bo.write(b)
                        }
                        bo.write(byteArrayOf(0x00, 0x00, 0x0C, unicastBit, 0x01))
                    }
                    val pkt = bo.toByteArray()
                    try { sock.send(DatagramPacket(pkt, pkt.size, group, 5353)) } catch (_: Exception) {}
                }
            }

            sendBatch(0x80.toByte()) // QU
            sendBatch(0x00)          // QM fallback
            val deadline = System.currentTimeMillis() + windowMs
            val buf = ByteArray(4096)
            val targetSet = cleanIps.toHashSet()
            while (System.currentTimeMillis() < deadline && found.size < cleanIps.size) {
                try {
                    val resp = DatagramPacket(buf, buf.size)
                    sock.receive(resp)
                    val src = resp.address.hostAddress.orEmpty()
                    val names = parseDnsPtrAnswers(resp.data, resp.length)
                    val cleanName = names.firstOrNull()?.removeSuffix(".local")?.trim().orEmpty()
                    if (src in targetSet && cleanName.isNotBlank() && src !in found) {
                        found[src] = cleanName
                    }
                } catch (_: Exception) {
                    // tick until deadline
                }
            }
        } catch (_: Exception) {
        } finally {
            try { if (joinedIface != null) sock?.leaveGroup(InetSocketAddress(group, 5353), joinedIface) } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }
        return found
    }

    /** Direct unicast mDNS reverse-PTR query to ip:5353 with 1 retry (works even when AP filters multicast!). */
    fun probeMdnsPtr(ip: String): String {
        val parts = ip.split(".")
        if (parts.size != 4) return ""
        val qname = "${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa"
        val bo = ByteArrayOutputStream()
        bo.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (lbl in qname.split(".")) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            bo.write(b.size)
            bo.write(b)
        }
        bo.write(byteArrayOf(0x00, 0x00, 0x0C, 0x80.toByte(), 0x01))
        val req = bo.toByteArray()
        repeat(2) { attempt ->
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket().apply { soTimeout = if (attempt == 0) 650 else 850 }
                sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), 5353))
                val buf = ByteArray(1024)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val names = parseDnsPtrAnswers(resp.data, resp.length)
                val n = names.firstOrNull()?.removeSuffix(".local")?.trim().orEmpty()
                if (n.isNotBlank()) return n
            } catch (_: Exception) {
                if (attempt == 0) try { Thread.sleep(100) } catch (_: Exception) {}
            } finally {
                sock?.close()
            }
        }
        return ""
    }

    /** Direct unicast LLMNR reverse-PTR query to ip:5355 (Windows, systemd-resolved Linux, NAS). */
    fun probeLlmnrPtr(ip: String): String {
        val parts = ip.split(".")
        if (parts.size != 4) return ""
        val qname = "${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa"
        val tx = dnsTxSeq.incrementAndGet() and 0xFFFF
        val bo = ByteArrayOutputStream()
        bo.write(byteArrayOf((tx shr 8).toByte(), (tx and 0xFF).toByte(), 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (lbl in qname.split(".")) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            bo.write(b.size)
            bo.write(b)
        }
        bo.write(byteArrayOf(0x00, 0x00, 0x0C, 0x00, 0x01))
        val req = bo.toByteArray()
        var sock: DatagramSocket? = null
        return try {
            sock = DatagramSocket().apply { soTimeout = 450 }
            sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), 5355))
            val buf = ByteArray(1024)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            parseDnsPtrAnswers(resp.data, resp.length).firstOrNull()?.removeSuffix(".local")?.trim().orEmpty()
        } catch (_: Exception) {
            ""
        } finally {
            sock?.close()
        }
    }

    private fun parseMdnsPacket(
        data: ByteArray,
        len: Int,
        srcIp: String,
        hostnamesByIp: MutableMap<String, MutableSet<String>>,
        servicesByIp: MutableMap<String, MutableSet<String>>,
        txtByIp: MutableMap<String, MutableMap<String, String>>,
        macByIp: MutableMap<String, String>,
        discoveredInstances: MutableSet<String>,
        discoveredTypes: MutableSet<String>,
        instanceToIp: MutableMap<String, String>,
        hostToIp: MutableMap<String, String>,
        deferredTxtByInstance: MutableMap<String, MutableMap<String, String>>,
        deferredSrvHostByInstance: MutableMap<String, String>
    ) {
        if (len < 12) return
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        val nsCount = ((data[8].toInt() and 0xFF) shl 8) or (data[9].toInt() and 0xFF)
        val arCount = ((data[10].toInt() and 0xFF) shl 8) or (data[11].toInt() and 0xFF)
        var pos = 12

        fun skipName(): String {
            val decoded = decodeDnsName(data, pos, len)
            while (pos < len) {
                val c = data[pos].toInt() and 0xFF
                if (c == 0) { pos++; break }
                if ((c and 0xC0) == 0xC0) { pos += 2; break }
                pos += 1 + c
            }
            return decoded
        }

        repeat(qdCount) {
            if (pos >= len) return
            skipName()
            pos += 4
        }

        val totalRr = (anCount + nsCount + arCount).coerceAtMost(128)
        repeat(totalRr) {
            if (pos + 10 > len) return
            val rrName = skipName()
            if (pos + 10 > len) return
            val rtype = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val rdlen = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > len) return
            when (rtype) {
                1 -> { // A record -> hostname -> IP
                    if (rdlen == 4) {
                        val ip = "${data[pos].toInt() and 0xFF}.${data[pos + 1].toInt() and 0xFF}.${data[pos + 2].toInt() and 0xFF}.${data[pos + 3].toInt() and 0xFF}"
                        val cleanHost = rrName.removeSuffix(".local").trim()
                        if (cleanHost.isNotBlank()) {
                            hostnamesByIp.getOrPut(ip) { mutableSetOf() }.add(cleanHost)
                            hostToIp[cleanHost.lowercase()] = ip
                        }
                    }
                }
                12 -> { // PTR record -> service type (if meta-query) or service instance
                    val target = decodeDnsName(data, pos, len).removeSuffix(".local").trim()
                    if (target.isNotBlank()) {
                        if ("_services._dns-sd._udp" in rrName.lowercase()) {
                            discoveredTypes.add(target)
                        } else {
                            discoveredInstances.add(target)
                            if (srcIp.isNotBlank()) {
                                instanceToIp.putIfAbsent(target, srcIp)
                                servicesByIp.getOrPut(srcIp) { mutableSetOf() }.add(target)
                                if (macByIp[srcIp].isNullOrBlank()) {
                                    val m = OuiLookup.extractMacFromText(target)
                                    if (m.isNotBlank()) macByIp[srcIp] = m
                                }
                            }
                        }
                    }
                }
                16 -> { // TXT record -> key=value metadata (Cast fn/md, KDE Connect, Thread MeshCoP vn/mn/tv, IKEA DIRIGERA, HomeKit md, AirPrint ty, MACs!)
                    val cleanRr = rrName.removeSuffix(".local").trim()
                    val targetIp = instanceToIp[cleanRr] ?: deferredSrvHostByInstance[cleanRr]?.let { hostToIp[it.lowercase()] } ?: srcIp
                    val kvMap = if (targetIp.isNotBlank()) txtByIp.getOrPut(targetIp) { linkedMapOf() } else null
                    val instKv = deferredTxtByInstance.getOrPut(cleanRr) { linkedMapOf() }
                    if (cleanRr.isNotBlank() && targetIp.isNotBlank()) servicesByIp.getOrPut(targetIp) { mutableSetOf() }.add(cleanRr)
                    var tp = pos
                    val endTxt = pos + rdlen
                    val cleanRrL = cleanRr.lowercase()
                    val isKde = "_kdeconnect" in cleanRrL
                    val isCast = "_googlecast" in cleanRrL || "_gmultichannel" in cleanRrL
                    val isCastGroup = "google-cast-group" in cleanRrL
                    val isMeshcop = "_meshcop" in cleanRrL
                    val isIhsp = "_ihsp" in cleanRrL
                    val isIhsh = "_ihsh" in cleanRrL
                    val isHap = "_hap." in cleanRrL || "_homekit" in cleanRrL
                    val isDevInfo = "_device-info" in cleanRrL
                    while (tp < endTxt) {
                        val slen = data[tp].toInt() and 0xFF
                        tp++
                        if (slen == 0 || tp + slen > endTxt) break
                        val item = String(data, tp, slen, Charsets.UTF_8).trim()
                        tp += slen
                        if ("=" in item) {
                            val k = item.substringBefore("=").trim().lowercase()
                            val v = item.substringAfter("=").trim()
                            if (k.isNotBlank() && v.isNotBlank()) {
                                val isGroupVal = v.equals("Google Cast Group", ignoreCase = true)
                                when {
                                    isKde && k == "type" -> { kvMap?.set("kde_type", v); instKv["kde_type"] = v }
                                    isKde && k == "name" -> { kvMap?.set("kde_name", v); instKv["kde_name"] = v }
                                    isCast && !isCastGroup && (k == "fn" || k == "n") -> { kvMap?.set("cast_fn", v); instKv["cast_fn"] = v }
                                    isCast && !isCastGroup && !isGroupVal && (k == "md" || k == "m") -> { kvMap?.set("cast_md", v); instKv["cast_md"] = v }
                                    isCast && isCastGroup && (k == "md" || k == "m") -> { kvMap?.putIfAbsent("cast_md", v); instKv.putIfAbsent("cast_md", v) }
                                    isMeshcop && k in setOf("vn", "mn", "tv", "nn") -> { kvMap?.set("meshcop_$k", v); instKv["meshcop_$k"] = v }
                                    isIhsp && k in setOf("type", "sv", "pv") -> { kvMap?.set("ihsp_$k", v); instKv["ihsp_$k"] = v }
                                    isIhsh && k in setOf("version", "hwrev") -> { kvMap?.set("ihsh_$k", v); instKv["ihsh_$k"] = v }
                                    isHap && k == "md" -> { kvMap?.set("hap_md", v); instKv["hap_md"] = v }
                                    isDevInfo && k == "model" -> { kvMap?.set("apple_model", v); instKv["apple_model"] = v }
                                    k == "irobotmcs" && v.startsWith("{") -> {
                                        try {
                                            val rj = JSONObject(v)
                                            val rname = rj.optString("robotname", "").trim()
                                            val rsku = rj.optString("sku", "").trim()
                                            val rmac = OuiLookup.normalizeMac(rj.optString("mac", ""))
                                            if (rname.isNotBlank()) { kvMap?.set("roomba_name", rname); instKv["roomba_name"] = rname }
                                            if (rsku.isNotBlank()) { kvMap?.set("roomba_sku", rsku); instKv["roomba_sku"] = rsku }
                                            if (rmac.isNotBlank() && targetIp.isNotBlank() && macByIp[targetIp].isNullOrBlank()) macByIp[targetIp] = rmac
                                        } catch (_: Exception) {}
                                    }
                                    else -> { kvMap?.putIfAbsent(k, v); instKv.putIfAbsent(k, v) }
                                }
                                if (targetIp.isNotBlank() && macByIp[targetIp].isNullOrBlank() && k in setOf("ethmac", "wifimac", "deviceid", "mac", "btmac")) {
                                    val m = OuiLookup.normalizeMac(v)
                                    if (m.isNotBlank()) macByIp[targetIp] = m
                                }
                            }
                        }
                    }
                }
                33 -> { // SRV record -> target host + service
                    if (rdlen >= 6) {
                        val target = decodeDnsName(data, pos + 6, len).removeSuffix(".local").trim()
                        val cleanSvc = rrName.removeSuffix(".local").trim()
                        val mappedIp = hostToIp[target.lowercase()] ?: srcIp
                        if (target.isNotBlank()) {
                            if (mappedIp.isNotBlank()) hostnamesByIp.getOrPut(mappedIp) { mutableSetOf() }.add(target)
                            if (cleanSvc.isNotBlank()) deferredSrvHostByInstance[cleanSvc] = target
                        }
                        if (cleanSvc.isNotBlank() && mappedIp.isNotBlank()) {
                            instanceToIp[cleanSvc] = mappedIp
                            servicesByIp.getOrPut(mappedIp) { mutableSetOf() }.add(cleanSvc)
                            if (macByIp[mappedIp].isNullOrBlank()) {
                                val m = OuiLookup.extractMacFromText(cleanSvc)
                                if (m.isNotBlank()) macByIp[mappedIp] = m
                            }
                        }
                    }
                }
            }
            pos += rdlen
        }
    }

    data class SsdpHostResult(val friendly: List<String>, val mac: String)

    fun discoverSsdp(targetSet: Set<String>): Map<String, SsdpHostResult> {
        val results = mutableMapOf<String, MutableSet<String>>()
        val macs = mutableMapOf<String, String>()
        val locations = mutableMapOf<String, String>()
        val queries = listOf(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n",
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"
        )
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 350 }
            val mcast = InetAddress.getByName("239.255.255.250")
            for (q in queries) {
                val b = q.toByteArray()
                try { sock.send(DatagramPacket(b, b.size, mcast, 1900)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 2400
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val text = String(pkt.data, 0, pkt.length, Charsets.UTF_8)
                    for (line in text.lines()) {
                        if (line.startsWith("location:", ignoreCase = true)) {
                            locations[line.substringAfter(":").trim()] = ip
                        }
                    }
                } catch (_: Exception) {
                    // timeout tick — keep waiting until deadline
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }

        for ((loc, ip) in locations) {
            try {
                val body = fetchUrlText(loc, 1400) ?: continue
                val fn = Regex("<friendlyName>([^<]+)</friendlyName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val mfg = Regex("<manufacturer>([^<]+)</manufacturer>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val model = Regex("<modelName>([^<]+)</modelName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val parts = mutableListOf<String>()
                if (!fn.isNullOrBlank()) parts.add(fn)
                if (!mfg.isNullOrBlank() && parts.none { mfg.lowercase() in it.lowercase() }) parts.add(mfg)
                if (!model.isNullOrBlank() && parts.none { model.lowercase() in it.lowercase() }) parts.add(model)
                val desc = parts.joinToString(" / ")
                if (desc.isNotBlank()) results.getOrPut(ip) { mutableSetOf() }.add(desc)
                if (macs[ip].isNullOrBlank()) {
                    val macTag = Regex("<(?:MACAddress|macAddress|mac)>([^<]+)</", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)
                    val m = OuiLookup.normalizeMac(macTag.orEmpty())
                    if (m.isNotBlank()) macs[ip] = m
                }
            } catch (_: Exception) {
            }
        }
        val allIps = results.keys + macs.keys
        return allIps.associateWith { ip -> SsdpHostResult(results[ip].orEmpty().toList(), macs[ip].orEmpty()) }
    }

    fun discoverWsdd(targetSet: Set<String>): Map<String, String> {
        val results = mutableMapOf<String, String>()
        val probes = listOf(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" " +
                "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
                "<e:Header><w:MessageID>urn:uuid:${UUID.randomUUID()}</w:MessageID>" +
                "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
                "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>" +
                "</e:Header><e:Body><d:Probe/></e:Body></e:Envelope>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" " +
                "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" " +
                "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">" +
                "<e:Header><w:MessageID>urn:uuid:${UUID.randomUUID()}</w:MessageID>" +
                "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
                "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>" +
                "</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"
        )
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 350 }
            val mcast = InetAddress.getByName("239.255.255.250")
            for (soap in probes) {
                val b = soap.toByteArray()
                try { sock.send(DatagramPacket(b, b.size, mcast, 3702)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 2100
            val buf = ByteArray(8192)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val text = String(pkt.data, 0, pkt.length, Charsets.UTF_8)
                    val scopes = Regex("<[^:>]*:?Scopes[^>]*>([^<]+)<", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1).orEmpty()
                    val types = Regex("<[^:>]*:?Types[^>]*>([^<]+)<", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1).orEmpty()
                    var model = ""
                    for (tok in scopes.split(Regex("\\s+"))) {
                        val dec = try { URLDecoder.decode(tok, "UTF-8") } catch (_: Exception) { tok }
                        if ("/hardware/" in dec.lowercase()) model = dec.substringAfter("/hardware/").trim('/')
                        else if ("/name/" in dec.lowercase() && model.isBlank()) model = dec.substringAfter("/name/").trim('/')
                    }
                    val summary = when {
                        model.isNotBlank() -> "ONVIF/WSD: $model"
                        "onvif" in (scopes + types).lowercase() -> "ONVIF IP Camera"
                        "print" in types.lowercase() -> "WSD Printer"
                        else -> types.trim().take(60).ifBlank { "WS-Discovery Device" }
                    }
                    results[ip] = summary
                } catch (_: Exception) {
                    // timeout tick — keep waiting
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class UbntResult(val hostname: String, val model: String, val firmware: String, val mac: String)

    /**
     * Enhanced Ubiquiti Discovery (UDP 10001): sends v1 + v2 probes via limited broadcast,
     * subnet directed broadcast, UniFi L2 multicast (233.89.188.1), and unicast to alive hosts.
     * Parses ALL TLVs (including 0x02 MAC+IP, 0x15 model_id, 0x16 software_ver) and MERGES replies per IP.
     */
    fun discoverUbnt(ips: List<String>, subnetBroadcast: String = "", targetSet: Set<String> = emptySet()): Map<String, UbntResult> {
        val results = mutableMapOf<String, UbntResult>()
        val packets = listOf(byteArrayOf(1, 0, 0, 0), byteArrayOf(2, 6, 0, 0), byteArrayOf(2, 8, 0, 0))
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 350
            }
            val dests = buildList {
                add(InetAddress.getByName("255.255.255.255"))
                if (subnetBroadcast.isNotBlank()) {
                    try { add(InetAddress.getByName(subnetBroadcast)) } catch (_: Exception) {}
                }
                try { add(InetAddress.getByName("233.89.188.1")) } catch (_: Exception) {}
            }
            for (p in packets) {
                for (d in dests) {
                    try { sock.send(DatagramPacket(p, p.size, d, 10001)) } catch (_: Exception) {}
                }
                // Only unicast to discovered hosts (capped to avoid flooding on /16)
                for (ip in ips.take(512)) {
                    try { sock.send(DatagramPacket(p, p.size, InetAddress.getByName(ip), 10001)) } catch (_: Exception) {}
                }
            }
            val end = System.currentTimeMillis() + 2200
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val parsed = parseUbntPacket(buf, pkt.length) ?: continue
                    val prev = results[ip]
                    results[ip] = if (prev == null) parsed else UbntResult(
                        hostname = parsed.hostname.ifBlank { prev.hostname },
                        model = parsed.model.ifBlank { prev.model },
                        firmware = parsed.firmware.ifBlank { prev.firmware },
                        mac = parsed.mac.ifBlank { prev.mac }
                    )
                } catch (_: Exception) {
                    // timeout tick — keep listening until window expires
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    internal fun parseUbntPacket(buf: ByteArray, len: Int): UbntResult? {
        if (len < 4) return null
        var pos = 4
        var host = ""
        var modelFull = ""
        var modelShort = ""
        var modelId = ""
        var fw = ""
        var swVer = ""
        var mac = ""
        while (pos + 3 <= len) {
            val t = buf[pos].toInt() and 0xFF
            val l = ((buf[pos + 1].toInt() and 0xFF) shl 8) or (buf[pos + 2].toInt() and 0xFF)
            if (pos + 3 + l > len) break
            val v = buf.copyOfRange(pos + 3, pos + 3 + l)
            pos += 3 + l
            when (t) {
                0x01 -> if (l == 6 && mac.isBlank()) mac = v.joinToString(":") { "%02x".format(it) }
                0x02 -> if (l == 10 && mac.isBlank()) mac = v.copyOfRange(0, 6).joinToString(":") { "%02x".format(it) }
                0x03 -> fw = String(v, Charsets.UTF_8).trim('\u0000', ' ')
                0x0b -> host = String(v, Charsets.UTF_8).trim('\u0000', ' ')
                0x0c -> modelShort = String(v, Charsets.UTF_8).trim('\u0000', ' ')
                0x14 -> modelFull = String(v, Charsets.UTF_8).trim('\u0000', ' ')
                0x15 -> modelId = String(v, Charsets.UTF_8).trim('\u0000', ' ')
                0x16 -> swVer = String(v, Charsets.UTF_8).trim('\u0000', ' ')
            }
        }
        val bestModel = modelFull.ifBlank { modelId }.ifBlank { modelShort }
        val bestFw = swVer.ifBlank { fw }
        return if (host.isNotBlank() || bestModel.isNotBlank() || mac.isNotBlank() || bestFw.isNotBlank()) {
            UbntResult(host, bestModel, bestFw, mac)
        } else null
    }

    data class MndpResult(val identity: String, val info: String, val mac: String)

    fun discoverMndp(targetSet: Set<String>, subnetBroadcast: String = ""): Map<String, MndpResult> {
        val results = mutableMapOf<String, MndpResult>()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 350
            }
            val p = ByteArray(4)
            try { sock.send(DatagramPacket(p, p.size, InetAddress.getByName("255.255.255.255"), 5678)) } catch (_: Exception) {}
            if (subnetBroadcast.isNotBlank()) {
                try { sock.send(DatagramPacket(p, p.size, InetAddress.getByName(subnetBroadcast), 5678)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 1800
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val len = pkt.length
                    if (len < 8) continue
                    var pos = 4
                    var ident = ""
                    var ver = ""
                    var board = ""
                    var mac = ""
                    while (pos + 4 <= len) {
                        val t = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                        val l = ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
                        pos += 4
                        if (pos + l > len) break
                        when (t) {
                            0x01 -> if (l == 6) mac = (0 until 6).joinToString(":") { "%02x".format(buf[pos + it]) }
                            0x05 -> ident = String(buf, pos, l, Charsets.UTF_8).trim('\u0000')
                            0x07 -> ver = String(buf, pos, l, Charsets.UTF_8).trim('\u0000')
                            0x0c -> board = String(buf, pos, l, Charsets.UTF_8).trim('\u0000')
                        }
                        pos += l
                    }
                    if (ident.isNotBlank() || board.isNotBlank()) {
                        results[ip] = MndpResult(ident, listOf(board, ver).filter { it.isNotBlank() }.joinToString(" "), mac)
                    }
                } catch (_: Exception) {
                    // timeout tick
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class RoombaResult(val name: String, val model: String, val mac: String)

    internal fun describeIrobotSku(sku: String): String {
        val s = sku.trim().uppercase()
        if (s.isBlank()) return "iRobot Robot Vacuum"
        val family = when {
            s.startsWith("Y01") || s.startsWith("Y05") -> "Roomba Combo Essential"
            s.startsWith("C7") || s.startsWith("C9") -> "Roomba Combo"
            s.startsWith("R6") || s.startsWith("R7") || s.startsWith("R8") || s.startsWith("R9") -> "Roomba ${s[1]}00 Series"
            s.startsWith("I") && s.length >= 2 && s[1].isDigit() -> "Roomba i-Series"
            s.startsWith("J") && s.length >= 2 && s[1].isDigit() -> "Roomba j-Series"
            s.startsWith("S") && s.length >= 2 && s[1].isDigit() -> "Roomba s-Series"
            s.startsWith("M6") -> "Braava jet m6"
            else -> "iRobot Roomba"
        }
        return "$family ($s)"
    }

    /** iRobot Roomba / Braava UDP 5678 broadcast discovery — returns robot name, decoded model/SKU & MAC on Android 11+! */
    fun discoverRoomba(targetSet: Set<String>, subnetBroadcast: String = ""): Map<String, RoombaResult> {
        val results = mutableMapOf<String, RoombaResult>()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 300
            }
            val payload = "irobotmcs".toByteArray(Charsets.US_ASCII)
            try { sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName("255.255.255.255"), 5678)) } catch (_: Exception) {}
            if (subnetBroadcast.isNotBlank()) {
                try { sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(subnetBroadcast), 5678)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 1400
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val text = String(pkt.data, 0, pkt.length, Charsets.UTF_8).trim()
                    if (!text.startsWith("{")) continue
                    val j = JSONObject(text)
                    val rawName = j.optString("robotname", "").trim()
                    val hostname = j.optString("hostname", "").trim()
                    val sku = j.optString("sku", "").trim()
                    val sw = j.optString("sw", "").trim()
                    val mac = OuiLookup.normalizeMac(j.optString("mac", ""))
                    if (rawName.isNotBlank() || hostname.isNotBlank() || sku.isNotBlank() || mac.isNotBlank()) {
                        val modelDesc = describeIrobotSku(sku)
                        val displayName = when {
                            rawName.isNotBlank() && !rawName.equals("irobot", true) -> rawName
                            sku.isNotBlank() -> modelDesc
                            rawName.isNotBlank() -> rawName
                            else -> hostname
                        }
                        val fullModel = if (sw.isNotBlank()) "$modelDesc · fw $sw" else modelDesc
                        results[ip] = RoombaResult(displayName, fullModel, mac)
                    }
                } catch (_: Exception) {
                    // timeout tick
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    /** Universal Xiaomi / Roborock / Dreame / Yeelight MiIO UDP 54321 discovery broadcast. */
    fun discoverMiio(targetSet: Set<String>, subnetBroadcast: String = ""): Map<String, String> {
        val results = mutableMapOf<String, String>()
        // Standard 32-byte MiIO hello packet: magic 0x2131, len 0x0020, 28 bytes of 0xFF
        val hello = ByteArray(32) { idx ->
            when (idx) {
                0 -> 0x21; 1 -> 0x31; 2 -> 0x00; 3 -> 0x20
                else -> 0xFF.toByte()
            }
        }
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 280
            }
            try { sock.send(DatagramPacket(hello, hello.size, InetAddress.getByName("255.255.255.255"), 54321)) } catch (_: Exception) {}
            if (subnetBroadcast.isNotBlank()) {
                try { sock.send(DatagramPacket(hello, hello.size, InetAddress.getByName(subnetBroadcast), 54321)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 1200
            val buf = ByteArray(512)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    if (pkt.length >= 32 && buf[0] == 0x21.toByte() && buf[1] == 0x31.toByte()) {
                        val devId = ((buf[8].toLong() and 0xFF) shl 24) or
                            ((buf[9].toLong() and 0xFF) shl 16) or
                            ((buf[10].toLong() and 0xFF) shl 8) or
                            (buf[11].toLong() and 0xFF)
                        results[ip] = "Xiaomi / Roborock MiIO Device (id $devId)"
                    }
                } catch (_: Exception) {
                    // timeout tick
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class GamingConsoleResult(
        val type: String,
        val name: String,
        val model: String,
        val vendor: String
    )

    /** Parse Microsoft Xbox SmartGlass UDP 5050 Discovery Response (0xDD01). */
    fun parseXboxSmartGlass(data: ByteArray, len: Int): GamingConsoleResult? {
        if (len < 16) return null
        val mtype = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        if (mtype != 0xDD01) return null
        val ctype = ((data[10].toInt() and 0xFF) shl 8) or (data[11].toInt() and 0xFF)
        val nlen = ((data[12].toInt() and 0xFF) shl 8) or (data[13].toInt() and 0xFF)
        if (14 + nlen > len) return null
        val name = String(data, 14, nlen, Charsets.UTF_8).trim('\u0000', ' ')
        val model = when (ctype) {
            1 -> "Xbox One / Series S|X"
            2 -> "Xbox 360"
            3 -> "Xbox DevKit"
            else -> "Xbox Console"
        }
        return GamingConsoleResult(
            type = "Xbox",
            name = name.ifBlank { model },
            model = model,
            vendor = "Microsoft Corporation"
        )
    }

    /** Parse Sony PlayStation DDP (UDP 987 PS4 / UDP 9302 PS5) HTTP-style response. */
    fun parsePlayStationDdp(data: ByteArray, len: Int, defaultModel: String = "PlayStation"): GamingConsoleResult? {
        val txt = String(data, 0, len, Charsets.UTF_8)
        if ("HTTP/1.1" !in txt || ("host-type" !in txt.lowercase() && "host-name" !in txt.lowercase())) return null
        val lines = txt.lines().map { it.trim() }.filter { it.isNotBlank() }
        val statusLine = lines.firstOrNull().orEmpty()
        val kv = mutableMapOf<String, String>()
        for (ln in lines.drop(1)) {
            val idx = ln.indexOf(':')
            if (idx > 0) kv[ln.substring(0, idx).trim().lowercase()] = ln.substring(idx + 1).trim()
        }
        val hostName = kv["host-name"].orEmpty()
        val hostType = kv["host-type"].orEmpty().ifBlank { defaultModel }
        val sysVer = kv["system-version"].orEmpty()
        val appName = kv["running-app-name"].orEmpty()
        val fwFmt = if (sysVer.length >= 4 && sysVer.take(4).all { it.isDigit() }) {
            "fw ${sysVer.take(2).toInt()}.${sysVer.substring(2, 4)}"
        } else ""
        val standby = "620" in statusLine || "standby" in statusLine.lowercase()
        val extras = listOfNotNull(
            fwFmt.takeIf { it.isNotBlank() },
            if (standby) "Rest Mode" else null,
            appName.takeIf { it.isNotBlank() }?.let { "Playing: $it" }
        )
        val model = if (extras.isNotEmpty()) "Sony $hostType (${extras.joinToString(" · ")})" else "Sony $hostType"
        return GamingConsoleResult(
            type = "PlayStation",
            name = hostName.ifBlank { "Sony $hostType" },
            model = model,
            vendor = "Sony Interactive Entertainment"
        )
    }

    /** Universal read-only UDP discovery for Xbox (5050), PlayStation (987/9302), and Steam Deck / Remote Play (27036). */
    fun discoverGamingConsoles(
        targetSet: Set<String>,
        subnetBroadcast: String = "",
        hostIps: List<String> = emptyList()
    ): Map<String, GamingConsoleResult> {
        val results = mutableMapOf<String, GamingConsoleResult>()
        val xboxReq = byteArrayOf(
            0xDD.toByte(), 0x00, 0x00, 0x0A, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02
        )
        val ps4Req = "SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00020020\n".toByteArray(Charsets.UTF_8)
        val ps5Req = "SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00030010\n".toByteArray(Charsets.UTF_8)
        val steamReq = byteArrayOf(
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0x21, 0x4C, 0x5F, 0xA0.toByte(),
            0x04, 0x00, 0x00, 0x00, 0x08, 0x01, 0x10, 0x01,
            0x02, 0x00, 0x00, 0x00, 0x08, 0x01
        )
        val dests = buildList {
            add("255.255.255.255")
            if (subnetBroadcast.isNotBlank() && subnetBroadcast !in this) add(subnetBroadcast)
        }
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 250
            }
            for (dst in dests) {
                val addr = try { InetAddress.getByName(dst) } catch (_: Exception) { continue }
                for ((port, payload) in listOf(5050 to xboxReq, 987 to ps4Req, 9302 to ps5Req, 27036 to steamReq)) {
                    try { sock.send(DatagramPacket(payload, payload.size, addr, port)) } catch (_: Exception) {}
                }
            }
            for (uip in hostIps.take(256)) {
                val addr = try { InetAddress.getByName(uip) } catch (_: Exception) { continue }
                for ((port, payload) in listOf(5050 to xboxReq, 987 to ps4Req, 9302 to ps5Req)) {
                    try { sock.send(DatagramPacket(payload, payload.size, addr, port)) } catch (_: Exception) {}
                }
            }
            val end = System.currentTimeMillis() + 1400
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val sport = pkt.port
                    when {
                        sport == 5050 || (pkt.length >= 6 && buf[0] == 0xDD.toByte() && buf[1] == 0x01.toByte()) -> {
                            parseXboxSmartGlass(buf, pkt.length)?.let { results[ip] = it }
                        }
                        sport == 987 || sport == 9302 || String(buf, 0, pkt.length.coerceAtMost(8), Charsets.US_ASCII).startsWith("HTTP/1.1") -> {
                            parsePlayStationDdp(buf, pkt.length, if (sport == 9302) "PS5" else "PS4")?.let { results[ip] = it }
                        }
                        sport == 27036 && pkt.length > 16 && buf[0] == 0xFF.toByte() && buf[4] == 0x21.toByte() -> {
                            val txt = String(buf, 12, pkt.length - 12, Charsets.UTF_8)
                            val m = Regex("(steamdeck|steamos|steamlink|bazzite|chimeraos)[a-zA-Z0-9._-]*", RegexOption.IGNORE_CASE).find(txt)
                            if (m != null && ip !in results) {
                                val nm = m.value
                                results[ip] = GamingConsoleResult(
                                    type = "Steam Gaming Device",
                                    name = nm,
                                    model = if ("deck" in nm.lowercase() || "steamos" in nm.lowercase()) "Valve Steam Deck / SteamOS" else "Steam Remote Play",
                                    vendor = "Valve Corporation"
                                )
                            }
                        }
                    }
                } catch (_: Exception) {
                    // timeout tick
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class ManagedSwitchResult(
        val name: String,
        val model: String,
        val vendor: String,
        val mac: String = "",
        val portCount: Int = 0
    )

    /** Parse Netgear Switch Discovery Protocol (NSDP, UDP 63322) Read Response (version 1, op 0x02). */
    fun parseNetgearNsdp(data: ByteArray, len: Int): ManagedSwitchResult? {
        if (len < 36 || data[0].toInt() != 0x01 || data[1].toInt() != 0x02) return null
        if (String(data, 24, 4, Charsets.US_ASCII) != "NSDP") return null
        var pos = 32
        var model = ""
        var name = ""
        var fw = ""
        var mac = ""
        var ports = 0
        while (pos + 4 <= len) {
            val tlvT = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val tlvL = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            pos += 4
            if (tlvT == 0xFFFF || pos + tlvL > len) break
            when (tlvT) {
                0x0001 -> model = String(data, pos, tlvL, Charsets.UTF_8).trim('\u0000', ' ')
                0x0003 -> name = String(data, pos, tlvL, Charsets.UTF_8).trim('\u0000', ' ')
                0x0004 -> if (tlvL == 6) mac = (0 until 6).joinToString(":") { "%02x".format(data[pos + it].toInt() and 0xFF) }
                0x000D -> fw = String(data, pos, tlvL, Charsets.UTF_8).trim('\u0000', ' ')
                0x000F -> if (tlvL >= 1) ports = data[pos].toInt() and 0xFF
            }
            pos += tlvL
        }
        if (model.isBlank() && name.isBlank()) return null
        val extras = listOfNotNull(
            if (ports > 0) "$ports ports" else null,
            fw.takeIf { it.isNotBlank() }?.let { "fw $it" }
        )
        val desc = when {
            model.isNotBlank() && extras.isNotEmpty() -> "Netgear $model (${extras.joinToString(" · ")})"
            model.isNotBlank() -> "Netgear $model"
            else -> "Netgear Managed Switch"
        }
        return ManagedSwitchResult(
            name = name.ifBlank { "Netgear $model".trim() },
            model = desc,
            vendor = "NETGEAR",
            mac = mac,
            portCount = ports
        )
    }

    /** Universal read-only UDP managed-switch discovery: Netgear NSDP (63322) + TP-Link Omada/JetStream (29810). */
    fun discoverManagedSwitches(targetSet: Set<String>, subnetBroadcast: String = ""): Map<String, ManagedSwitchResult> {
        val results = mutableMapOf<String, ManagedSwitchResult>()
        val nsdpOut = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x01, 0x01))
            write(ByteArray(20))
            write(byteArrayOf(0x00, 0x01))
            write("NSDP".toByteArray(Charsets.US_ASCII))
            write(ByteArray(4))
            for (t in listOf(0x0001, 0x0003, 0x0004, 0x000D, 0x000F, 0xFFFF)) {
                write(byteArrayOf((t shr 8).toByte(), (t and 0xFF).toByte(), 0x00, 0x00))
            }
        }
        val nsdpReq = nsdpOut.toByteArray()
        val omadaReq = byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val dests = buildList {
            add("255.255.255.255")
            if (subnetBroadcast.isNotBlank() && subnetBroadcast !in this) add(subnetBroadcast)
        }
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 250
            }
            for (dst in dests) {
                val addr = try { InetAddress.getByName(dst) } catch (_: Exception) { continue }
                try { sock.send(DatagramPacket(nsdpReq, nsdpReq.size, addr, 63322)) } catch (_: Exception) {}
                try { sock.send(DatagramPacket(omadaReq, omadaReq.size, addr, 29810)) } catch (_: Exception) {}
            }
            val end = System.currentTimeMillis() + 1200
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    val sport = pkt.port
                    if (sport in setOf(63322, 63323, 63324) || (pkt.length >= 28 && String(buf, 24, 4, Charsets.US_ASCII) == "NSDP")) {
                        parseNetgearNsdp(buf, pkt.length)?.let { results[ip] = it }
                    } else if (sport == 29810 && pkt.length > 12) {
                        val txt = String(buf, 0, pkt.length, Charsets.UTF_8)
                        val idx = txt.indexOf('{')
                        if (idx >= 0) {
                            try {
                                val root = JSONObject(txt.substring(idx))
                                val body = root.optJSONObject("body") ?: root
                                val mdl = body.optString("deviceModel", body.optString("model", "")).trim()
                                val nm = body.optString("deviceName", body.optString("name", "")).trim()
                                val fw = body.optString("firmwareVersion", body.optString("fwVer", "")).trim()
                                val mac = OuiLookup.normalizeMac(body.optString("mac", ""))
                                if (mdl.isNotBlank() || nm.isNotBlank()) {
                                    results[ip] = ManagedSwitchResult(
                                        name = nm.ifBlank { "TP-Link $mdl".trim() },
                                        model = if (mdl.isNotBlank() && fw.isNotBlank()) "TP-Link $mdl · fw $fw" else "TP-Link ${mdl.ifBlank { "Omada Switch" }}",
                                        vendor = "TP-Link Technologies",
                                        mac = mac
                                    )
                                }
                            } catch (_: Exception) {}
                        }
                    }
                } catch (_: Exception) {
                    // timeout tick
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    // ------------------------------------------------------------------
    // Per-Host UDP / TCP Probes (PTR, NetBIOS+MAC, SNMP, IPP, Cast, etc.)
    // ------------------------------------------------------------------
    private val dnsTxSeq = java.util.concurrent.atomic.AtomicInteger(1000)

    fun probePtrUdp(ip: String, dnsServer: String): List<String> {
        val parts = ip.split(".")
        if (parts.size != 4) return emptyList()
        val qname = "${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa"
        val tx = dnsTxSeq.incrementAndGet() and 0xFFFF
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf((tx shr 8).toByte(), (tx and 0xFF).toByte(), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (lbl in qname.split(".")) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(byteArrayOf(0x00, 0x00, 0x0C, 0x00, 0x01)) // QTYPE=PTR, QCLASS=IN
        val req = out.toByteArray()

        repeat(2) { attempt ->
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket().apply { soTimeout = if (attempt == 0) 950 else 1200 }
                sock.send(DatagramPacket(req, req.size, InetAddress.getByName(dnsServer), 53))
                val buf = ByteArray(1024)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                if (resp.length >= 2) {
                    val rxTx = ((resp.data[0].toInt() and 0xFF) shl 8) or (resp.data[1].toInt() and 0xFF)
                    if (rxTx == tx) {
                        val ans = parseDnsPtrAnswers(resp.data, resp.length)
                        if (ans.isNotEmpty()) return ans
                    }
                }
            } catch (_: Exception) {
                if (attempt == 0) try { Thread.sleep(110) } catch (_: Exception) {}
            } finally {
                sock?.close()
            }
        }
        return emptyList()
    }

    private fun parseDnsPtrAnswers(data: ByteArray, len: Int): List<String> {
        if (len < 12) return emptyList()
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (anCount == 0) return emptyList()
        var pos = 12
        repeat(qdCount) {
            while (pos < len && data[pos].toInt() != 0) {
                val c = data[pos].toInt() and 0xFF
                if ((c and 0xC0) == 0xC0) { pos += 2; break }
                pos += 1 + c
            }
            if (pos < len && data[pos].toInt() == 0) pos++
            pos += 4
        }
        val names = mutableListOf<String>()
        repeat(anCount) {
            if (pos + 12 > len) return@repeat
            while (pos < len) {
                val c = data[pos].toInt() and 0xFF
                if (c == 0) { pos++; break }
                if ((c and 0xC0) == 0xC0) { pos += 2; break }
                pos += 1 + c
            }
            if (pos + 10 > len) return@repeat
            val rtype = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val rdlen = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
            pos += 10
            if (rtype == 12 && pos + rdlen <= len) {
                val decoded = decodeDnsName(data, pos, len)
                if (decoded.isNotBlank() && decoded !in names) names.add(decoded)
            }
            pos += rdlen
        }
        return names
    }

    private fun decodeDnsName(data: ByteArray, startPos: Int, len: Int): String {
        val parts = mutableListOf<String>()
        var pos = startPos
        var jumps = 0
        while (pos < len && jumps < 10) {
            val c = data[pos].toInt() and 0xFF
            if (c == 0) break
            if ((c and 0xC0) == 0xC0 && pos + 1 < len) {
                pos = ((c and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                jumps++
                continue
            }
            pos++
            if (pos + c > len) break
            parts.add(String(data, pos, c, Charsets.UTF_8))
            pos += c
        }
        return parts.joinToString(".")
    }

    /** UDP 137 NetBIOS NBSTAT — returns Pair(names, macAddress) even on Android 11+! */
    fun probeNetbios(ip: String): Pair<List<String>, String> {
        val pkt = byteArrayOf(
            0x82.toByte(), 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01
        )
        repeat(2) { attempt ->
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket().apply { soTimeout = if (attempt == 0) 750 else 950 }
                sock.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(ip), 137))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val data = resp.data
                val len = resp.length
                if (len < 57) return emptyList<String>() to ""
                val numNames = data[56].toInt() and 0xFF
                var pos = 57
                val names = mutableListOf<String>()
                repeat(numNames) {
                    if (pos + 18 > len) return@repeat
                    val n = String(data, pos, 15, Charsets.US_ASCII).trim()
                    val suffix = data[pos + 15].toInt() and 0xFF
                    val flags = ((data[pos + 16].toInt() and 0xFF) shl 8) or (data[pos + 17].toInt() and 0xFF)
                    pos += 18
                    val isGroup = (flags and 0x8000) != 0
                    if (!isGroup && (suffix == 0x00 || suffix == 0x20) && n.isNotBlank() && n !in names) {
                        names.add(n)
                    }
                }
                var mac = ""
                if (pos + 6 <= len) {
                    val m = (0 until 6).joinToString(":") { "%02x".format(data[pos + it]) }
                    if (m != "00:00:00:00:00:00") mac = m
                }
                return names to mac
            } catch (_: Exception) {
                if (attempt == 0) try { Thread.sleep(100) } catch (_: Exception) {}
            } finally {
                sock?.close()
            }
        }
        return emptyList<String>() to ""
    }

    data class SnmpResult(
        val sysName: String,
        val sysDescr: String,
        val enterpriseVendor: String,
        val community: String
    )

    private val SNMP_ENTERPRISE_VENDORS = mapOf(
        9 to "Cisco Systems",
        11 to "HP / Aruba",
        43 to "3Com / HPE",
        171 to "D-Link",
        207 to "Allied Telesis",
        311 to "Microsoft",
        318 to "APC (Schneider Electric)",
        368 to "Axis Communications",
        674 to "Dell PowerSwitch",
        890 to "Zyxel",
        1602 to "Canon",
        1916 to "Extreme Networks",
        1991 to "Brocade / Ruckus",
        2011 to "Huawei",
        2435 to "Brother Industries",
        2636 to "Juniper Networks",
        4413 to "Broadcom / UniFi Switch",
        4526 to "Netgear",
        6574 to "Synology",
        8072 to "Net-SNMP (Linux)",
        11863 to "TP-Link",
        12356 to "Fortinet",
        14823 to "Aruba Networks",
        14988 to "MikroTik",
        24681 to "QNAP Systems",
        25053 to "Ruckus Wireless",
        29671 to "Cisco Meraki",
        39165 to "Hikvision",
        41112 to "Ubiquiti Inc.",
        47196 to "Aruba / HPE"
    )

    internal fun enterpriseVendorFromOid(oid: String): String {
        val m = Regex("^1\\.3\\.6\\.1\\.4\\.1\\.(\\d+)").find(oid.trim()) ?: return ""
        val ent = m.groupValues[1].toIntOrNull() ?: return ""
        return SNMP_ENTERPRISE_VENDORS[ent].orEmpty()
    }

    /** Proper BER-decoded SNMPv2c GET sysDescr (.1.1.0), sysObjectID (.1.2.0), sysName (.1.5.0), sysServices (.1.7.0) & Bridge MIB dot1dBaseNumPorts (.17.1.2.0). */
    fun probeSnmp(ip: String): SnmpResult? {
        val oids = listOf(
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00), // sysDescr
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x02, 0x00), // sysObjectID
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00), // sysName
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x00), // sysServices
            byteArrayOf(0x06, 0x09, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x11, 0x01, 0x02, 0x00) // dot1dBaseNumPorts
        )
        fun encodeBerLen(n: Int): ByteArray = if (n < 0x80) byteArrayOf(n.toByte()) else byteArrayOf(0x81.toByte(), n.toByte())
        for (comm in listOf("public", "private")) {
            var sock: DatagramSocket? = null
            try {
                val vbOut = ByteArrayOutputStream()
                for (oid in oids) {
                    val item = oid + byteArrayOf(0x05, 0x00)
                    vbOut.write(0x30); vbOut.write(encodeBerLen(item.size)); vbOut.write(item)
                }
                val vbBytes = vbOut.toByteArray()
                val vbSeq = byteArrayOf(0x30) + encodeBerLen(vbBytes.size) + vbBytes
                val pduBody = byteArrayOf(0x02, 0x02, 0x03, 0xE9.toByte(), 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbSeq
                val pdu = byteArrayOf(0xA0.toByte()) + encodeBerLen(pduBody.size) + pduBody
                val commBytes = comm.toByteArray(Charsets.US_ASCII)
                val msgBody = byteArrayOf(0x02, 0x01, 0x01, 0x04, commBytes.size.toByte()) + commBytes + pdu
                val pkt = byteArrayOf(0x30) + encodeBerLen(msgBody.size) + msgBody

                sock = DatagramSocket().apply { soTimeout = 700 }
                sock.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(ip), 161))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val parsed = parseSnmpResponse(resp.data, resp.length)
                if (parsed != null) {
                    val bridgeTag = when {
                        parsed.bridgePorts > 0 -> "Managed Switch (${parsed.bridgePorts} ports)"
                        (parsed.sysServices and 0x02) != 0 -> "Managed L2 Switch"
                        else -> ""
                    }
                    val fullDescr = if (bridgeTag.isNotBlank() && parsed.sysDescr.isNotBlank() && "switch" !in parsed.sysDescr.lowercase()) {
                        "$bridgeTag · ${parsed.sysDescr}"
                    } else parsed.sysDescr.ifBlank { bridgeTag }
                    return SnmpResult(
                        sysName = parsed.sysName,
                        sysDescr = fullDescr.take(180),
                        enterpriseVendor = enterpriseVendorFromOid(parsed.sysObjId),
                        community = comm
                    )
                }
            } catch (_: Exception) {
            } finally {
                sock?.close()
            }
        }
        return null
    }

    private fun decodeBerLen(data: ByteArray, start: Int, end: Int): Pair<Int, Int>? {
        if (start >= end) return null
        val first = data[start].toInt() and 0xFF
        if (first < 0x80) return first to (start + 1)
        val n = first and 0x7F
        if (n == 0 || n > 4 || start + 1 + n > end) return null
        var len = 0
        for (i in 0 until n) len = (len shl 8) or (data[start + 1 + i].toInt() and 0xFF)
        return len to (start + 1 + n)
    }

    private fun decodeOidBytes(data: ByteArray, start: Int, len: Int): String {
        if (len <= 0) return ""
        val first = data[start].toInt() and 0xFF
        val nums = mutableListOf(first / 40, first % 40)
        var acc = 0
        for (i in 1 until len) {
            val b = data[start + i].toInt() and 0xFF
            acc = (acc shl 7) or (b and 0x7F)
            if ((b and 0x80) == 0) {
                nums.add(acc)
                acc = 0
            }
        }
        return nums.joinToString(".")
    }

    private data class ParsedSnmp(
        val sysName: String,
        val sysDescr: String,
        val sysObjId: String,
        val sysServices: Int,
        val bridgePorts: Int
    )

    private fun parseSnmpResponse(data: ByteArray, len: Int): ParsedSnmp? {
        if (len < 16 || data[0].toInt() != 0x30) return null
        var pos = decodeBerLen(data, 1, len)?.second ?: return null
        // skip version + community
        repeat(2) {
            if (pos + 2 > len) return null
            val (l, next) = decodeBerLen(data, pos + 1, len) ?: return null
            pos = next + l
        }
        if (pos >= len || (data[pos].toInt() and 0xFF) != 0xA2) return null
        pos = decodeBerLen(data, pos + 1, len)?.second ?: return null
        // skip req_id, err_status, err_index
        repeat(3) {
            if (pos + 2 > len) return null
            val (l, next) = decodeBerLen(data, pos + 1, len) ?: return null
            pos = next + l
        }
        if (pos >= len || data[pos].toInt() != 0x30) return null
        val (vblLen, vblStart) = decodeBerLen(data, pos + 1, len) ?: return null
        pos = vblStart
        val vblEnd = (vblStart + vblLen).coerceAtMost(len)
        var sysDescr = ""
        var sysObjId = ""
        var sysName = ""
        var sysServices = 0
        var bridgePorts = 0
        while (pos < vblEnd && data[pos].toInt() == 0x30) {
            val (vbLen, vbStart) = decodeBerLen(data, pos + 1, vblEnd) ?: break
            val vbEnd = (vbStart + vbLen).coerceAtMost(vblEnd)
            var vp = vbStart
            if (vp >= vbEnd || data[vp].toInt() != 0x06) { pos = vbEnd; continue }
            val (oidLen, oidStart) = decodeBerLen(data, vp + 1, vbEnd) ?: break
            val oid = decodeOidBytes(data, oidStart, oidLen)
            vp = oidStart + oidLen
            if (vp >= vbEnd) { pos = vbEnd; continue }
            val vtag = data[vp].toInt() and 0xFF
            val (vlen, vstart) = decodeBerLen(data, vp + 1, vbEnd) ?: break
            if (vstart + vlen <= vbEnd) {
                when {
                    oid == "1.3.6.1.2.1.1.1.0" && vtag == 0x04 -> sysDescr = String(data, vstart, vlen, Charsets.UTF_8).trim().take(160)
                    oid == "1.3.6.1.2.1.1.2.0" && vtag == 0x06 -> sysObjId = decodeOidBytes(data, vstart, vlen)
                    oid == "1.3.6.1.2.1.1.5.0" && vtag == 0x04 -> sysName = String(data, vstart, vlen, Charsets.UTF_8).trim().take(100)
                    oid == "1.3.6.1.2.1.1.7.0" && vtag == 0x02 && vlen in 1..4 -> {
                        var v = 0
                        for (i in 0 until vlen) v = (v shl 8) or (data[vstart + i].toInt() and 0xFF)
                        sysServices = v
                    }
                    oid == "1.3.6.1.2.1.17.1.2.0" && vtag == 0x02 && vlen in 1..4 -> {
                        var v = 0
                        for (i in 0 until vlen) v = (v shl 8) or (data[vstart + i].toInt() and 0xFF)
                        bridgePorts = v
                    }
                }
            }
            pos = vbEnd
        }
        return if (sysDescr.isNotBlank() || sysName.isNotBlank() || sysObjId.isNotBlank() || bridgePorts > 0) {
            ParsedSnmp(sysName, sysDescr, sysObjId, sysServices, bridgePorts)
        } else null
    }

    /** Safe IPP Printer Get-Printer-Attributes on port 631 (NEVER touches 9100!) */
    fun probeIppPrinter(ip: String): String {
        for (path in listOf("/ipp/print", "/ipp", "/")) {
            try {
                val uri = "ipp://$ip:631$path"
                val bo = ByteArrayOutputStream()
                bo.write(byteArrayOf(0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01))
                fun attr(tag: Int, name: String, value: String) {
                    val nb = name.toByteArray(); val vb = value.toByteArray()
                    bo.write(tag); bo.write(nb.size shr 8); bo.write(nb.size and 0xFF); bo.write(nb)
                    bo.write(vb.size shr 8); bo.write(vb.size and 0xFF); bo.write(vb)
                }
                attr(0x47, "attributes-charset", "utf-8")
                attr(0x48, "attributes-natural-language", "en")
                attr(0x45, "printer-uri", uri)
                attr(0x44, "requested-attributes", "printer-make-and-model")
                bo.write(0x03)

                val conn = (URL("http://$ip:631$path").openConnection() as HttpURLConnection).apply {
                    connectTimeout = 1500
                    readTimeout = 1500
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/ipp")
                }
                val raw = try {
                    conn.outputStream.use { it.write(bo.toByteArray()) }
                    conn.inputStream.use { it.readBytes() }
                } finally {
                    conn.disconnect()
                }
                val text = String(raw, Charsets.UTF_8)
                val idx = text.indexOf("printer-make-and-model")
                if (idx >= 0 && idx + 24 < raw.size) {
                    val p = idx + "printer-make-and-model".length
                    val vlen = ((raw[p].toInt() and 0xFF) shl 8) or (raw[p + 1].toInt() and 0xFF)
                    if (vlen in 2..120 && p + 2 + vlen <= raw.size) {
                        return String(raw, p + 2, vlen, Charsets.UTF_8).trim()
                    }
                }
            } catch (_: Exception) {
            }
        }
        return ""
    }

    fun probeTlsDetailed(ip: String, port: Int): TlsCertInfo? {
        var raw: Socket? = null
        var sock: SSLSocket? = null
        try {
            raw = Socket()
            raw.connect(InetSocketAddress(ip, port), 1300)
            sock = insecureSslContext.socketFactory.createSocket(raw, ip, port, true) as SSLSocket
            raw = null
            sock.soTimeout = 1500
            sock.startHandshake()
            val ver = sock.session.protocol.orEmpty()
            val certs = sock.session.peerCertificates
            val x509 = certs.firstOrNull() as? X509Certificate ?: return TlsCertInfo(tlsVersion = ver)
            val sub = x509.subjectX500Principal.name
            val iss = x509.issuerX500Principal.name
            val cn = Regex("CN=([^,]+)").find(sub)?.groupValues?.get(1)?.trim().orEmpty()
            val org = Regex("(?:^|,)O=([^,]+)").find(sub)?.groupValues?.get(1)?.trim().orEmpty()
                .ifBlank { Regex("(?:^|,)O=([^,]+)").find(iss)?.groupValues?.get(1)?.trim().orEmpty() }
            val icn = Regex("CN=([^,]+)").find(iss)?.groupValues?.get(1)?.trim().orEmpty().ifBlank { iss.take(60) }
            val sans = try {
                x509.subjectAlternativeNames?.mapNotNull { entry ->
                    if (entry.size >= 2 && entry[0] == 2) entry[1]?.toString() else null
                }?.distinct()?.take(8) ?: emptyList()
            } catch (_: Exception) { emptyList() }
            val fmt = SimpleDateFormat("MMM dd yyyy", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
            val notAfter = fmt.format(x509.notAfter)
            val daysLeft = ((x509.notAfter.time - Date().time) / 86_400_000L).toInt()
            return TlsCertInfo(
                cn = cn,
                sans = sans,
                issuer = icn,
                organization = org,
                notAfter = notAfter,
                daysLeft = daysLeft,
                selfSigned = sub == iss,
                tlsVersion = ver
            )
        } catch (_: Exception) {
            return null
        } finally {
            try { sock?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    fun probeHttp(ip: String, port: Int, useHttps: Boolean): HttpProbeInfo? {
        val scheme = if (useHttps) "https" else "http"
        return try {
            val url = URL("$scheme://$ip:$port/")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 1500
                readTimeout = 1500
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "Mozilla/5.0 LANsCAN")
                if (this is HttpsURLConnection) {
                    sslSocketFactory = insecureSslContext.socketFactory
                    setHostnameVerifier { _, _ -> true }
                }
            }
            var code: Int
            var server: String
            var powered: String
            var loc: String
            var authH: String
            var body: String
            try {
                code = conn.responseCode
                server = conn.getHeaderField("Server").orEmpty()
                powered = conn.getHeaderField("X-Powered-By").orEmpty()
                loc = conn.getHeaderField("Location").orEmpty()
                authH = conn.getHeaderField("WWW-Authenticate").orEmpty()
                body = try {
                    val stream = if (code < 400) conn.inputStream else conn.errorStream
                    stream?.bufferedReader()?.use { it.readText() }?.take(24000).orEmpty()
                } catch (_: Exception) { "" }
            } finally {
                conn.disconnect()
            }

            var title = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                .find(body)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(100).orEmpty()

            if ((title.isBlank() || "redirect" in title.lowercase()) && code in listOf(301, 302, 303, 307, 308) && loc.isNotBlank()) {
                val nextUrl = if (loc.startsWith("http")) loc else "$scheme://$ip:$port${if (loc.startsWith("/")) loc else "/$loc"}"
                val b2 = fetchUrlText(nextUrl, 1500)
                if (!b2.isNullOrBlank()) {
                    body += "\n$b2"
                    title = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                        .find(b2)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(100).orEmpty()
                }
            }
            if (title.isBlank() && authH.isNotBlank()) {
                val realm = Regex("realm=\"([^\"]+)\"", RegexOption.IGNORE_CASE).find(authH)?.groupValues?.get(1)
                if (!realm.isNullOrBlank()) title = "Auth: $realm"
            }
            val metaDesc = Regex("<meta[^>]+name=[\"'](?:application-name|description)[\"'][^>]+content=[\"']([^\"']+)", RegexOption.IGNORE_CASE)
                .find(body)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(100).orEmpty()

            val hay = "$body\n$title\n$metaDesc\n$loc\n$authH\n$powered"
            val hints = APP_SIGNATURES.mapNotNull { (rx, label) -> if (rx.containsMatchIn(hay)) label else null }.distinct()
            HttpProbeInfo(scheme, code, title, server, loc.take(100), authH.take(80), hints)
        } catch (_: Exception) {
            null
        }
    }

    fun grabBanner(ip: String, port: Int, useTls: Boolean = false): String {
        return try {
            Socket().use { raw ->
                raw.connect(InetSocketAddress(ip, port), 1200)
                val s: Socket = if (useTls) {
                    (insecureSslContext.socketFactory.createSocket(raw, ip, port, true) as SSLSocket).apply {
                        soTimeout = 1300
                        startHandshake()
                    }
                } else {
                    raw.apply { soTimeout = 1200 }
                }
                val buf = ByteArray(512)
                val n = s.getInputStream().read(buf)
                if (n > 0) String(buf, 0, n, Charsets.UTF_8).replace(Regex("[\\x00-\\x08\\x0B-\\x1F]"), " ").trim().take(140) else ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    data class CastProbeResult(
        val name: String,
        val model: String,
        val manufacturer: String,
        val mac: String
    )

    /**
     * Deep Google Cast / Nest / Home probe:
     * Queries BOTH :8008 and :8443 eureka_info (with `?options=detail`) AND falls back to `:8008/ssdp/device-desc.xml`,
     * merging name, exact model (Google Home Mini / Google Nest Mini / Nest Hub / Chromecast), manufacturer, and MAC!
     */
    fun probeCast(ip: String): CastProbeResult? {
        // Fast check whether either Cast HTTP/HTTPS port is open so we don't stall on non-Cast hosts
        val has8008 = try {
            Socket().use { it.connect(InetSocketAddress(ip, 8008), 260) }
            true
        } catch (_: Exception) { false }
        val has8443 = if (!has8008) {
            try {
                Socket().use { it.connect(InetSocketAddress(ip, 8443), 260) }
                true
            } catch (_: Exception) { false }
        } else true
        if (!has8008 && !has8443) return null

        var name = ""
        var model = ""
        var manufacturer = ""
        var mac = ""

        val urls = buildList {
            if (has8008) {
                add("http://$ip:8008/setup/eureka_info?options=detail")
                add("http://$ip:8008/setup/eureka_info")
            }
            if (has8443) {
                add("https://$ip:8443/setup/eureka_info?options=detail")
                add("https://$ip:8443/setup/eureka_info")
            }
        }
        for (url in urls) {
            if (name.isNotBlank() && model.isNotBlank() && mac.isNotBlank()) break
            try {
                val body = fetchUrlText(url, 1200) ?: continue
                if (!body.trimStart().startsWith("{")) continue
                val j = JSONObject(body)
                if (name.isBlank()) name = j.optString("name", "").trim()
                val detail = j.optJSONObject("detail")
                val devInfo = j.optJSONObject("device_info")
                if (model.isBlank()) {
                    model = detail?.optString("model_name", "").orEmpty()
                        .ifBlank { devInfo?.optString("model_name", "").orEmpty() }
                        .ifBlank { j.optString("model_name", "") }
                        .trim()
                }
                if (manufacturer.isBlank()) {
                    manufacturer = detail?.optString("manufacturer", "").orEmpty()
                        .ifBlank { devInfo?.optString("manufacturer", "").orEmpty() }
                        .ifBlank { j.optString("manufacturer", "") }
                        .trim()
                }
                if (mac.isBlank()) {
                    val rawMac = j.optString("mac_address", "")
                        .ifBlank { devInfo?.optString("mac_address", "").orEmpty() }
                        .ifBlank { j.optJSONObject("net")?.optString("mac_address", "").orEmpty() }
                    mac = OuiLookup.normalizeMac(rawMac)
                }
            } catch (_: Exception) {}
        }

        // Fallback to Cast UPnP device descriptor XML if model_name is still missing
        if (has8008 && (model.isBlank() || name.isBlank() || manufacturer.isBlank())) {
            try {
                val xml = fetchUrlText("http://$ip:8008/ssdp/device-desc.xml", 1100)
                if (!xml.isNullOrBlank()) {
                    if (name.isBlank()) name = Regex("<friendlyName>([^<]+)</friendlyName>", RegexOption.IGNORE_CASE).find(xml)?.groupValues?.get(1)?.trim().orEmpty()
                    if (model.isBlank()) model = Regex("<modelName>([^<]+)</modelName>", RegexOption.IGNORE_CASE).find(xml)?.groupValues?.get(1)?.trim().orEmpty()
                    if (manufacturer.isBlank()) manufacturer = Regex("<manufacturer>([^<]+)</manufacturer>", RegexOption.IGNORE_CASE).find(xml)?.groupValues?.get(1)?.trim().orEmpty()
                }
            } catch (_: Exception) {}
        }

        return if (name.isNotBlank() || model.isNotBlank() || mac.isNotBlank()) {
            CastProbeResult(name, model, manufacturer, mac)
        } else null
    }

    fun probeTeamSpeak(ip: String, port: Int = 10011): String = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1100)
            s.soTimeout = 1100
            val buf = ByteArray(256)
            val n = s.getInputStream().read(buf)
            if (n > 0) {
                val txt = String(buf, 0, n, Charsets.UTF_8)
                if ("TS3" in txt || "TeamSpeak" in txt) "TeamSpeak 3 Server" else ""
            } else ""
        }
    } catch (_: Exception) { "" }

    fun probeRtsp(ip: String, port: Int = 554): String = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1200)
            s.soTimeout = 1200
            s.getOutputStream().write("OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: LANsCAN\r\n\r\n".toByteArray())
            val buf = ByteArray(1024)
            val n = s.getInputStream().read(buf)
            if (n > 0) {
                val txt = String(buf, 0, n, Charsets.UTF_8)
                if ("RTSP/1." in txt) {
                    Regex("^Server:\\s*(.+)$", setOf(RegexOption.IGNORE_CASE, RegexOption.MULTILINE))
                        .find(txt)?.groupValues?.get(1)?.trim()?.take(60) ?: "RTSP Stream"
                } else ""
            } else ""
        }
    } catch (_: Exception) { "" }

    fun probeMySqlVersion(ip: String, port: Int = 3306): String = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1200)
            s.soTimeout = 1200
            val buf = ByteArray(256)
            val n = s.getInputStream().read(buf)
            if (n > 6 && buf[4].toInt() == 10) {
                var end = 5
                while (end < n && buf[end].toInt() != 0) end++
                val ver = String(buf, 5, end - 5, Charsets.UTF_8).trim()
                val eng = if ("mariadb" in ver.lowercase()) "MariaDB" else "MySQL"
                "$eng $ver".trim()
            } else ""
        }
    } catch (_: Exception) { "" }

    data class SmartProbeResult(val name: String, val model: String, val mac: String = "")

    fun probeHue(ip: String): SmartProbeResult? = try {
        val body = fetchUrlText("http://$ip/api/config", 1200) ?: return null
        val j = JSONObject(body)
        if (j.has("bridgeid")) {
            val mac = OuiLookup.normalizeMac(j.optString("mac", ""))
            SmartProbeResult(j.optString("name", "Philips Hue"), "Philips Hue Bridge ${j.optString("modelid", "")}".trim(), mac)
        } else null
    } catch (_: Exception) { null }

    fun probeSonos(ip: String): SmartProbeResult? = try {
        val body = fetchUrlText("http://$ip:1400/xml/device_description.xml", 1200) ?: return null
        val room = Regex("<roomName>([^<]+)</roomName>").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val model = Regex("<modelName>([^<]+)</modelName>").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val mac = OuiLookup.normalizeMac(Regex("<MACAddress>([^<]+)</MACAddress>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1).orEmpty())
        if (room.isNotBlank() || model.isNotBlank()) SmartProbeResult(room, "Sonos $model".trim(), mac) else null
    } catch (_: Exception) { null }

    fun probeSamsungTv(ip: String): SmartProbeResult? = try {
        val body = fetchUrlText("http://$ip:8001/api/v2/", 1200) ?: return null
        val dev = JSONObject(body).optJSONObject("device") ?: return null
        val name = dev.optString("name", "")
        val model = dev.optString("modelName", "")
        val mac = OuiLookup.normalizeMac(dev.optString("wifiMac", ""))
        if (name.isNotBlank() || model.isNotBlank()) SmartProbeResult(name, "Samsung TV $model".trim(), mac) else null
    } catch (_: Exception) { null }

    fun probeRoku(ip: String): SmartProbeResult? = try {
        val body = fetchUrlText("http://$ip:8060/query/device-info", 1200) ?: return null
        val name = Regex("<(?:user-device-name|friendly-device-name)>([^<]+)<").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val model = Regex("<model-name>([^<]+)<").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val mac = OuiLookup.normalizeMac(
            Regex("<(?:ethernet-mac|wifi-mac)>([^<]+)<", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1).orEmpty()
        )
        if (name.isNotBlank() || model.isNotBlank()) SmartProbeResult(name, "Roku $model".trim(), mac) else null
    } catch (_: Exception) { null }

    fun probeDenonAvr(ip: String, ports: List<Int> = listOf(80, 8080)): SmartProbeResult? {
        for (port in ports) {
            try {
                val url = if (port == 80) "http://$ip/goform/Deviceinfo.xml" else "http://$ip:$port/goform/Deviceinfo.xml"
                val body = fetchUrlText(url, 1200) ?: continue
                val brandCode = Regex("<BrandCode>([^<]+)</BrandCode>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val model = Regex("<ModelName>([^<]+)</ModelName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim().orEmpty()
                val friendly = Regex("<(?:FriendlyName|DeviceName)>([^<]+)</(?:FriendlyName|DeviceName)>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim().orEmpty()
                val mac = OuiLookup.normalizeMac(Regex("<MacAddress>([^<]+)</MacAddress>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1).orEmpty())
                val brand = when (brandCode) {
                    "0" -> "Denon"
                    "1" -> "Marantz"
                    else -> if ("marantz" in body.lowercase()) "Marantz" else "Denon"
                }
                if (model.isNotBlank() || friendly.isNotBlank()) {
                    return SmartProbeResult(friendly.ifBlank { "$brand $model".trim() }, "$brand AVR $model".trim(), mac)
                }
            } catch (_: Exception) {}
        }
        return null
    }

    fun probeElasticsearch(ip: String, port: Int = 9200): String = try {
        val body = fetchUrlText("http://$ip:$port/", 1200) ?: ""
        val j = JSONObject(body)
        val ver = j.optJSONObject("version")?.optString("number", "").orEmpty()
        if (j.has("cluster_name") || ver.isNotBlank()) "Elasticsearch $ver".trim() else ""
    } catch (_: Exception) { "" }

    fun probeInfluxDb(ip: String, port: Int = 8086): String = try {
        val conn = (URL("http://$ip:$port/ping").openConnection() as HttpURLConnection).apply {
            connectTimeout = 1100; readTimeout = 1100
        }
        try {
            val code = conn.responseCode
            val ver = conn.getHeaderField("X-Influxdb-Version").orEmpty()
            if (ver.isNotBlank() || code == 204) "InfluxDB $ver".trim() else ""
        } finally {
            conn.disconnect()
        }
    } catch (_: Exception) { "" }

    fun probeMemcached(ip: String, port: Int = 11211): String = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1000); s.soTimeout = 1000
            s.getOutputStream().write("version\r\n".toByteArray())
            val line = s.getInputStream().bufferedReader().readLine().orEmpty().trim()
            if (line.startsWith("VERSION ")) "Memcached ${line.substringAfter("VERSION ").trim()}" else ""
        }
    } catch (_: Exception) { "" }

    fun probeEtcd(ip: String, port: Int = 2379): String = try {
        val body = fetchUrlText("http://$ip:$port/version", 1100) ?: ""
        val j = JSONObject(body)
        val ver = j.optString("etcdserver", "")
        if (ver.isNotBlank()) "etcd $ver" else ""
    } catch (_: Exception) { "" }

    fun probeRsync(ip: String, port: Int = 873): List<String> = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1200); s.soTimeout = 1200
            val br = s.getInputStream().bufferedReader()
            val banner = br.readLine().orEmpty()
            if (!banner.startsWith("@RSYNCD:")) return emptyList()
            s.getOutputStream().write("@RSYNCD: 31.0\n\n".toByteArray())
            val mods = mutableListOf<String>()
            while (mods.size < 12) {
                val line = br.readLine() ?: break
                if (line.startsWith("@RSYNCD: EXIT")) break
                if (line.isNotBlank() && !line.startsWith("@RSYNCD:")) mods.add(line.trim().take(70))
            }
            mods
        }
    } catch (_: Exception) { emptyList() }

    fun probeSip(ip: String, port: Int = 5060): String {
        val cid = UUID.randomUUID().toString().replace("-", "").take(12)
        val req = (
            "OPTIONS sip:$ip:$port SIP/2.0\r\n" +
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK$cid\r\n" +
                "From: <sip:lanscan@local>;tag=$cid\r\n" +
                "To: <sip:$ip:$port>\r\n" +
                "Call-ID: $cid@local\r\n" +
                "CSeq: 1 OPTIONS\r\n" +
                "Max-Forwards: 70\r\n" +
                "Content-Length: 0\r\n\r\n"
            ).toByteArray()
        var sock: DatagramSocket? = null
        return try {
            sock = DatagramSocket().apply { soTimeout = 1000 }
            sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), port))
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            sock.receive(pkt)
            val resp = String(pkt.data, 0, pkt.length, Charsets.UTF_8)
            if ("SIP/2.0" in resp) {
                Regex("^(?:User-Agent|Server):\\s*(.+)$", setOf(RegexOption.IGNORE_CASE, RegexOption.MULTILINE))
                    .find(resp)?.groupValues?.get(1)?.trim()?.take(60) ?: "SIP Endpoint"
            } else ""
        } catch (_: Exception) { "" } finally { sock?.close() }
    }

    fun probeMinecraft(ip: String, port: Int = 25565): String = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1200); s.soTimeout = 1200
            fun writeVarInt(out: ByteArrayOutputStream, value: Int) {
                var v = value
                while (true) {
                    if ((v and 0x7F.inv()) == 0) { out.write(v); return }
                    out.write((v and 0x7F) or 0x80)
                    v = v ushr 7
                }
            }
            fun readVarInt(inp: java.io.InputStream): Int {
                var num = 0
                for (i in 0 until 5) {
                    val b = inp.read()
                    if (b < 0) return -1
                    num = num or ((b and 0x7F) shl (7 * i))
                    if ((b and 0x80) == 0) return num
                }
                return -1
            }
            val hs = ByteArrayOutputStream()
            hs.write(0x00)
            writeVarInt(hs, 760)
            val hb = ip.toByteArray(Charsets.UTF_8)
            writeVarInt(hs, hb.size); hs.write(hb)
            hs.write(port shr 8); hs.write(port and 0xFF)
            hs.write(0x01)
            val hsBytes = hs.toByteArray()
            val frame = ByteArrayOutputStream()
            writeVarInt(frame, hsBytes.size); frame.write(hsBytes)
            frame.write(byteArrayOf(0x01, 0x00))
            s.getOutputStream().write(frame.toByteArray())
            val inp = s.getInputStream()
            val pktLen = readVarInt(inp)
            if (pktLen !in 1..65535) return ""
            val pktId = readVarInt(inp)
            if (pktId != 0) return ""
            val jsonLen = readVarInt(inp)
            if (jsonLen !in 1..65535) return ""
            val buf = ByteArray(jsonLen)
            var got = 0
            while (got < jsonLen) {
                val r = inp.read(buf, got, jsonLen - got)
                if (r <= 0) break
                got += r
            }
            val j = JSONObject(String(buf, 0, got, Charsets.UTF_8))
            val ver = j.optJSONObject("version")?.optString("name", "").orEmpty()
            val pl = j.optJSONObject("players")
            val players = if (pl != null) "${pl.optInt("online", 0)}/${pl.optInt("max", 0)}" else ""
            "Minecraft $ver${if (players.isNotBlank()) " ($players)" else ""}".trim()
        }
    } catch (_: Exception) { "" }

    fun probeAirPlay(ip: String, port: Int = 7000): Pair<String, String>? = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1100)
            s.soTimeout = 1100
            s.getOutputStream().write("GET /info HTTP/1.1\r\nHost: $ip:$port\r\nUser-Agent: LANsCAN\r\n\r\n".toByteArray())
            val buf = ByteArray(1536)
            val n = s.getInputStream().read(buf)
            if (n > 0) {
                val txt = String(buf, 0, n, Charsets.UTF_8)
                if ("AirTunes" in txt || "AirPlay" in txt) {
                    val srv = Regex("^Server:\\s*(.+)$", setOf(RegexOption.IGNORE_CASE, RegexOption.MULTILINE))
                        .find(txt)?.groupValues?.get(1)?.trim()?.take(48) ?: "AirPlay Device"
                    "" to srv
                } else null
            } else null
        }
    } catch (_: Exception) { null }

    fun probeNutUps(ip: String, port: Int = 3493): Pair<String, String>? = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 1200)
            s.soTimeout = 1200
            s.getOutputStream().write("LIST UPS\n".toByteArray())
            val buf = ByteArray(1024)
            val n = s.getInputStream().read(buf)
            if (n > 0) {
                val txt = String(buf, 0, n, Charsets.UTF_8)
                val m = Regex("""UPS\s+(\S+)\s+"([^"]*)"""").find(txt)
                if (m != null) {
                    val id = m.groupValues[1]
                    val desc = m.groupValues[2].ifBlank { id }
                    desc to "NUT UPS ($id)"
                } else null
            } else null
        }
    } catch (_: Exception) { null }

    fun runPingTest(ip: String, count: Int = 5): PingResult {
        return try {
            val p = ProcessBuilder("/system/bin/ping", "-c", count.toString(), "-W", "1", ip)
                .redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor()
            val times = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE)
                .findAll(out).mapNotNull { it.groupValues[1].toDoubleOrNull() }.toList()
            val rec = times.size
            val lossPct = ((count - rec) * 100) / count.coerceAtLeast(1)
            val min = times.minOrNull()
            val avg = if (times.isNotEmpty()) times.average() else null
            val max = times.maxOrNull()
            val sum = if (rec > 0) {
                "$rec/$count replies ($lossPct% loss) · min %.1f / avg %.1f / max %.1f ms".format(min, avg, max)
            } else {
                "0/$count replies (100% loss — ICMP may be blocked by firewall)"
            }
            PingResult(ip, count, rec, min, avg, max, sum)
        } catch (e: Exception) {
            PingResult(ip, count, 0, summary = "Ping failed: ${e.message ?: "error"}")
        }
    }

    fun probeCockpit(ip: String): String {
        for (path in listOf("/cockpit/login", "/")) {
            try {
                val body = fetchUrlText("https://$ip:9090$path", 1400).orEmpty()
                val host = Regex("\"hostname\"\\s*:\\s*\"([^\"]+)\"").find(body)?.groupValues?.get(1)?.trim().orEmpty()
                if (host.isNotBlank() && !host.equals("localhost", true)) return host
            } catch (_: Exception) {}
        }
        // Fallback to Cockpit self-signed TLS cert CN (matching Desktop)
        return try {
            val cn = probeTlsDetailed(ip, 9090)?.cn.orEmpty()
            if (cn.isNotBlank() && !cn.equals("localhost", true) && !cn.startsWith("*")) cn else ""
        } catch (_: Exception) { "" }
    }

    fun probeKlipper(ip: String, port: Int): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip:$port/printer/info", 1300) ?: return null
        val res = JSONObject(body).optJSONObject("result") ?: return null
        val host = res.optString("hostname", "")
        val app = res.optString("app", "Klipper")
        val st = res.optString("state_message", "").ifBlank { res.optString("state", "") }
        if (host.isNotBlank() || app.isNotBlank()) host to "$app ($st)" else null
    } catch (_: Exception) { null }

    private val GAME_UDP_A2S_PORTS = listOf(
        2303, 2305,              // Bohemia Interactive (Arma 3, Reforger, DayZ)
        2457, 2458,              // Valheim / Steam query
        7777, 7778,              // Unreal Engine (ARK, Conan, Satisfactory, Terraria, etc.)
        8211,                    // Palworld
        15637, 15777,            // Enshrouded, Satisfactory Legacy
        16261, 16262,            // Project Zomboid
        17777, 17778,            // Icarus / Unreal query
        26900, 26901, 26902,     // 7 Days to Die
        27015, 27016, 27017, 27018, 27019, 27020, 27030,  // Valve Source / Steamworks standard range
        27165, 27166,            // Squad / V Rising / Steamworks
        28015, 28016             // Rust
    )
    private val QUAKE_UDP_PORTS = listOf(26000, 27960, 28960)
    private val BEDROCK_UDP_PORTS = listOf(19132, 19133)
    private val GAMESPY1_UDP_PORTS = listOf(7778, 27900)

    private fun friendlyA2sGameName(srvName: String, gameName: String, folder: String, port: Int): String {
        val g = gameName.trim()
        val f = folder.trim()
        val s = srvName.trim()
        val generic = setOf("waiting", "dedicated", "unknown", "none", "server", "default", "playing", "lobby")
        return when {
            g.isNotBlank() && g.lowercase() !in generic -> g
            f.isNotBlank() && f.lowercase() !in generic -> if (f == f.lowercase()) f.replaceFirstChar { it.uppercase() } else f
            s.isNotBlank() -> s.take(48)
            else -> "Game Server (:$port)"
        }
    }

    internal fun parseQuakeStatus(data: ByteArray, len: Int, port: Int): String {
        val text = String(data, 4, (len - 4).coerceAtLeast(0), Charsets.UTF_8)
        val lines = text.lines()
        if (lines.size < 2 || "statusresponse" !in lines[0].lowercase()) return ""
        val tokens = lines[1].trimStart('\\').split("\\")
        val kv = mutableMapOf<String, String>()
        var i = 0
        while (i + 1 < tokens.size) {
            kv[tokens[i].lowercase()] = tokens[i + 1].replace(Regex("\\^[0-9a-zA-Z]"), "").trim()
            i += 2
        }
        val game = kv["gamename"].orEmpty().ifBlank { kv["fs_game"].orEmpty() }.ifBlank { "Quake / id Tech Server" }
        val map = kv["mapname"].orEmpty()
        val maxP = kv["sv_maxclients"].orEmpty()
        val curP = lines.drop(2).count { it.isNotBlank() }
        val players = if (maxP.isNotBlank()) "$curP/$maxP" else ""
        val meta = listOf(map, players).filter { it.isNotBlank() }.joinToString(", ")
        return if (meta.isNotBlank()) "$game ($meta, :$port)" else "$game (:$port)"
    }

    internal fun parseGameSpy1Status(data: ByteArray, len: Int, port: Int): String {
        val txt = String(data, 0, len, Charsets.UTF_8)
        if ("\\" !in txt || ("gamename" !in txt.lowercase() && "hostname" !in txt.lowercase())) return ""
        val tokens = txt.trimStart('\\').split("\\")
        val kv = mutableMapOf<String, String>()
        var i = 0
        while (i + 1 < tokens.size) {
            kv[tokens[i].lowercase()] = tokens[i + 1].trim()
            i += 2
        }
        val game = kv["gamename"].orEmpty().ifBlank { kv["gametype"].orEmpty() }.ifBlank { "GameSpy Server" }
        val map = kv["mapname"].orEmpty()
        val meta = listOf(map, if (!kv["numplayers"].isNullOrBlank() && !kv["maxplayers"].isNullOrBlank()) "${kv["numplayers"]}/${kv["maxplayers"]}" else "")
            .filter { it.isNotBlank() }.joinToString(", ")
        return if (meta.isNotBlank()) "$game ($meta, :$port)" else "$game (:$port)"
    }

    /**
     * Universal single-socket multi-protocol UDP game server discovery (zero root):
     * Speaks Valve/Steam A2S_INFO (hundreds of Steam games + dynamic open_port ± 1),
     * Minecraft Bedrock/RakNet (:19132/:19133), Quake 3/id Tech/CoD/Xonotic getstatus (:26000/:27960/:28960),
     * and GameSpy1 (:7778/:27900) — discovering multiple game servers hosted on one machine.
     */
    fun probeGameServersUdp(ip: String, extraPorts: List<Int> = emptyList(), durationMs: Long = 380L): List<String> {
        val ports = (GAME_UDP_A2S_PORTS + extraPorts).distinct()
        val query = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) + "TSource Engine Query\u0000".toByteArray()
        val quakeQ = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) + "getstatus\n".toByteArray()
        val gs1Q = "\\status\\".toByteArray()
        val nowMs = System.currentTimeMillis()
        val bedrockPing = ByteArrayOutputStream().apply {
            write(0x01)
            for (shift in 56 downTo 0 step 8) write(((nowMs ushr shift) and 0xFF).toInt())
            write(byteArrayOf(0x00, 0xFF.toByte(), 0xFF.toByte(), 0x00, 0xFE.toByte(), 0xFE.toByte(), 0xFE.toByte(), 0xFE.toByte(), 0xFD.toByte(), 0xFD.toByte(), 0xFD.toByte(), 0xFD.toByte(), 0x12, 0x34, 0x56, 0x78))
            write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78))
        }.toByteArray()

        val found = mutableListOf<String>()
        val seenKeys = mutableSetOf<String>()
        val challenged = mutableSetOf<Int>()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 80 }
            val addr = InetAddress.getByName(ip)
            for (p in ports) {
                try { sock.send(DatagramPacket(query, query.size, addr, p)) } catch (_: Exception) {}
            }
            for (p in BEDROCK_UDP_PORTS) {
                try { sock.send(DatagramPacket(bedrockPing, bedrockPing.size, addr, p)) } catch (_: Exception) {}
            }
            for (p in QUAKE_UDP_PORTS) {
                try { sock.send(DatagramPacket(quakeQ, quakeQ.size, addr, p)) } catch (_: Exception) {}
            }
            for (p in GAMESPY1_UDP_PORTS) {
                try { sock.send(DatagramPacket(gs1Q, gs1Q.size, addr, p)) } catch (_: Exception) {}
            }

            var end = System.currentTimeMillis() + durationMs
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    if (pkt.address.hostAddress != ip || pkt.length < 5) continue
                    val sport = pkt.port
                    val isFfHdr = buf[0] == 0xFF.toByte() && buf[1] == 0xFF.toByte() && buf[2] == 0xFF.toByte() && buf[3] == 0xFF.toByte()
                    when {
                        isFfHdr && buf[4] == 0x41.toByte() && pkt.length >= 9 && sport !in challenged -> {
                            challenged.add(sport)
                            val q2 = query + buf.copyOfRange(5, 9)
                            try {
                                sock.send(DatagramPacket(q2, q2.size, addr, sport))
                                end = maxOf(end, System.currentTimeMillis() + 180L)
                            } catch (_: Exception) {}
                        }
                        isFfHdr && buf[4] == 0x49.toByte() && pkt.length > 10 -> {
                            var p = 6
                            fun cstr(): String {
                                val s = p
                                while (p < pkt.length && buf[p].toInt() != 0) p++
                                val out = String(buf, s, p - s, Charsets.UTF_8)
                                if (p < pkt.length) p++
                                return out
                            }
                            val srvName = cstr()
                            val map = cstr()
                            val folder = cstr()
                            val gameRaw = cstr()
                            val players = if (p + 4 <= pkt.length) "${buf[p + 2].toInt() and 0xFF}/${buf[p + 3].toInt() and 0xFF}" else ""
                            val game = friendlyA2sGameName(srvName, gameRaw, folder, sport)
                            val key = "${game.lowercase()}|${srvName.lowercase()}"
                            if (seenKeys.add(key)) {
                                val meta = listOf(map, players).filter { it.isNotBlank() }.joinToString(", ")
                                found.add(if (meta.isNotBlank()) "$game ($meta, :$sport)" else "$game (:$sport)")
                            }
                        }
                        isFfHdr && buf[4] == 0x6C.toByte() -> {
                            if (seenKeys.add("source|$sport")) found.add("Valve/Source Game Server (:$sport)")
                        }
                        isFfHdr && pkt.length > 18 && String(buf, 4, minOf(20, pkt.length - 4), Charsets.US_ASCII).contains("statusResponse", true) -> {
                            val qStr = parseQuakeStatus(buf, pkt.length, sport)
                            if (qStr.isNotBlank() && seenKeys.add("quake|$sport")) found.add(qStr)
                        }
                        sport in BEDROCK_UDP_PORTS && buf[0] == 0x1C.toByte() && pkt.length > 35 -> {
                            val slen = ((buf[33].toInt() and 0xFF) shl 8) or (buf[34].toInt() and 0xFF)
                            if (35 + slen <= pkt.length) {
                                val parts = String(buf, 35, slen, Charsets.UTF_8).split(";")
                                if (parts.size >= 6 && (parts[0] == "MCPE" || parts[0] == "MCEE")) {
                                    val lbl = "Minecraft Bedrock ${parts[3]} (${parts[4]}/${parts[5]}, :$sport)".trim()
                                    if (seenKeys.add("mcpe|${parts[1]}")) found.add(lbl)
                                }
                            }
                        }
                        buf[0] == '\\'.code.toByte() -> {
                            val gsStr = parseGameSpy1Status(buf, pkt.length, sport)
                            if (gsStr.isNotBlank() && seenKeys.add("gs1|$sport")) found.add(gsStr)
                        }
                    }
                } catch (_: Exception) {
                    // timeout tick — keep listening until window expires
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return found
    }

    fun probeFiveM(ip: String, port: Int = 30120): String = try {
        val body = fetchUrlText("http://$ip:$port/info.json", 1200) ?: ""
        if (body.trimStart().startsWith("{")) {
            val j = JSONObject(body)
            if (j.has("vars") || j.has("server") || j.has("resources")) {
                val vars = j.optJSONObject("vars")
                val gRaw = vars?.optString("gamename", "").orEmpty().lowercase()
                val game = if ("rdr" in gRaw) "RedM" else "FiveM (GTA V)"
                val maxP = vars?.optString("sv_maxClients", "").orEmpty()
                if (maxP.isNotBlank()) "$game (max $maxP, :$port)" else "$game (:$port)"
            } else ""
        } else ""
    } catch (_: Exception) { "" }

    fun probeSatisfactory(ip: String, port: Int = 7777): String = try {
        val conn = (URL("https://$ip:$port/api/v1").openConnection() as HttpsURLConnection).apply {
            connectTimeout = 1200
            readTimeout = 1200
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("User-Agent", "LANsCAN")
            sslSocketFactory = insecureSslContext.socketFactory
            setHostnameVerifier { _, _ -> true }
        }
        val body = try {
            conn.outputStream.use { it.write("""{"function":"HealthCheck","data":{"clientCustomData":""}}""".toByteArray()) }
            try {
                val stream = if (conn.responseCode < 400) conn.inputStream else conn.errorStream
                stream?.bufferedReader()?.use { it.readText() }?.take(4096).orEmpty()
            } catch (_: Exception) { "" }
        } finally {
            conn.disconnect()
        }
        if ("\"health\"" in body) "Satisfactory (:$port)" else ""
    } catch (_: Exception) { "" }

    fun probeAssettoCorsa(ip: String, port: Int = 8081): String = try {
        val body = fetchUrlText("http://$ip:$port/INFO", 1100) ?: ""
        if (body.trimStart().startsWith("{")) {
            val j = JSONObject(body)
            if (j.has("track") && j.has("clients") && j.has("maxclients")) {
                "Assetto Corsa (${j.optString("track", "")}, ${j.optInt("clients", 0)}/${j.optInt("maxclients", 0)}, :$port)"
            } else ""
        } else ""
    } catch (_: Exception) { "" }

    fun probeValveA2s(ip: String, ports: List<Int>): String = probeGameServersUdp(ip, extraPorts = ports).joinToString(" · ")

    fun checkUnauthServices(ip: String, openPorts: Set<Int>): List<SecurityFinding> {
        val findings = mutableListOf<SecurityFinding>()
        if (6379 in openPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 6379), 1000); s.soTimeout = 1000
                    s.getOutputStream().write("PING\r\n".toByteArray())
                    val r = s.getInputStream().bufferedReader().readLine().orEmpty()
                    if ("+PONG" in r) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.CRITICAL,
                                category = "Unauthenticated Service",
                                title = "Unauthenticated Redis instance",
                                detail = "Redis on TCP 6379 answered +PONG without AUTH.",
                                port = 6379,
                                explanation = "A Redis in-memory database is listening on the network and accepts commands without requiring a password.",
                                impact = "Anyone on the LAN can read or wipe cached data, and misconfigured Redis instances can sometimes be abused to write files or execute commands on the host.",
                                recommendation = "Bind Redis to 127.0.0.1 in redis.conf, configure a strong 'requirepass' / ACL password, and block port 6379 at the host firewall."
                            )
                        )
                    }
                }
            } catch (_: Exception) {}
        }
        if (2375 in openPorts) {
            val v = fetchUrlText("http://$ip:2375/version", 1200)
            if (v != null && ("ApiVersion" in v || "Docker" in v)) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.CRITICAL,
                        category = "Unauthenticated Service",
                        title = "Unauthenticated Docker API exposed",
                        detail = "Docker daemon on TCP 2375 answered /version without TLS/auth.",
                        port = 2375,
                        explanation = "The Docker Engine API is exposed over unencrypted TCP port 2375 with no authentication.",
                        impact = "Anyone able to reach port 2375 can start a privileged container and immediately gain full root control over the host machine.",
                        recommendation = "Disable TCP 2375 immediately (use the local Unix socket, SSH context, or TLS client-certificate authentication on port 2376)."
                    )
                )
            }
        }
        if (5900 in openPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 5900), 1100); s.soTimeout = 1100
                    val b = ByteArray(16)
                    val n = s.getInputStream().read(b)
                    if (n >= 12 && String(b, 0, 4) == "RFB ") {
                        s.getOutputStream().write(b, 0, 12)
                        val sec = ByteArray(32)
                        val sn = s.getInputStream().read(sec)
                        if (sn >= 2 && sec[0] > 0 && (1 until minOf(sn, 1 + (sec[0].toInt() and 0xFF))).any { sec[it].toInt() == 1 }) {
                            findings.add(
                                SecurityFinding(
                                    severity = RiskLevel.CRITICAL,
                                    category = "Unauthenticated Service",
                                    title = "VNC allows passwordless login",
                                    detail = "VNC on TCP 5900 advertises RFB security type None.",
                                    port = 5900,
                                    explanation = "This VNC remote-desktop server accepts connections with no password at all.",
                                    impact = "Anyone on the network can immediately view the screen and control the mouse and keyboard.",
                                    recommendation = "Enable a strong VNC password (and TLS/SSH tunneling), or disable VNC if you do not need remote screen sharing."
                                )
                            )
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        if (1883 in openPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 1883), 1000); s.soTimeout = 1000
                    val pkt = byteArrayOf(0x10, 0x13, 0x00, 0x04, 'M'.code.toByte(), 'Q'.code.toByte(), 'T'.code.toByte(), 'T'.code.toByte(), 0x04, 0x02, 0x00, 0x05, 0x00, 0x07) + "lanscan".toByteArray()
                    s.getOutputStream().write(pkt)
                    val r = ByteArray(8)
                    val n = s.getInputStream().read(r)
                    if (n >= 4 && r[0].toInt() == 0x20 && r[3].toInt() == 0x00) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "Unauthenticated Service",
                                title = "MQTT broker allows anonymous login",
                                detail = "MQTT on TCP 1883 accepted CONNECT without credentials.",
                                port = 1883,
                                explanation = "This smart-home/IoT MQTT message broker allows clients to connect without a username or password.",
                                impact = "Any device on the LAN can subscribe to smart-home sensor topics or publish commands to control connected IoT devices.",
                                recommendation = "Set 'allow_anonymous false' in your MQTT broker (e.g., Mosquitto) and configure username/password authentication."
                            )
                        )
                    }
                }
            } catch (_: Exception) {}
        }
        if (9200 in openPorts) {
            val es = fetchUrlText("http://$ip:9200/", 1200)
            if (es != null && "cluster_name" in es) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.HIGH,
                        category = "Unauthenticated Service",
                        title = "Unauthenticated Elasticsearch exposed",
                        detail = "Elasticsearch on TCP 9200 answered / without authentication.",
                        port = 9200,
                        explanation = "This Elasticsearch search/analytics node is reachable over the LAN without authentication enabled.",
                        impact = "Anyone on the network can read, modify, or delete indexed logs and application data.",
                        recommendation = "Enable Elasticsearch security/authentication and TLS, or bind it to 127.0.0.1 behind a firewall."
                    )
                )
            }
        }
        if (2379 in openPorts) {
            val et = fetchUrlText("http://$ip:2379/version", 1100)
            if (et != null && "etcdserver" in et) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.CRITICAL,
                        category = "Unauthenticated Service",
                        title = "Unauthenticated etcd cluster API exposed",
                        detail = "etcd on TCP 2379 answered /version without client-cert authentication.",
                        port = 2379,
                        explanation = "An etcd key-value store (commonly backing Kubernetes secrets and cluster state) is reachable without authentication.",
                        impact = "Anyone on the LAN could read secrets, tokens, or modify cluster configuration.",
                        recommendation = "Require mutual TLS client certificates on etcd and restrict port 2379 to control-plane nodes."
                    )
                )
            }
        }
        if (11211 in openPorts) {
            val mc = probeMemcached(ip, 11211)
            if (mc.isNotBlank()) {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.HIGH,
                        category = "Unauthenticated Service",
                        title = "Unauthenticated Memcached exposed",
                        detail = "$mc on TCP 11211 answered without authentication.",
                        port = 11211,
                        explanation = "Memcached is listening on the network without SASL authentication.",
                        impact = "Session tokens and cached data can be read or overwritten by any host on the LAN.",
                        recommendation = "Bind Memcached to 127.0.0.1 ('-l 127.0.0.1') or block port 11211 at the firewall."
                    )
                )
            }
        }
        // Unauthenticated Android Debug Bridge (ADB over TCP :5555)
        if (5555 in openPorts) {
            try {
                val ident = "host::lanscan\u0000".toByteArray(Charsets.US_ASCII)
                val csum = ident.sumOf { it.toInt() and 0xFF }
                val bb = java.nio.ByteBuffer.allocate(24 + ident.size).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                bb.putInt(0x4E584E43) // CNXN
                bb.putInt(0x01000000)
                bb.putInt(4096)
                bb.putInt(ident.size)
                bb.putInt(csum)
                bb.putInt(0x4E584E43.inv())
                bb.put(ident)
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 5555), 1200); s.soTimeout = 1200
                    s.getOutputStream().write(bb.array())
                    val r = ByteArray(32)
                    val n = s.getInputStream().read(r)
                    if (n >= 4) {
                        val hdr = String(r, 0, 4, Charsets.US_ASCII)
                        if (hdr == "CNXN") {
                            findings.add(
                                SecurityFinding(
                                    severity = RiskLevel.CRITICAL,
                                    category = "Exposed Debug / Threat",
                                    title = "Unauthenticated Android ADB shell exposed (:5555)",
                                    detail = "TCP 5555 accepted ADB CNXN handshake without RSA key authentication.",
                                    port = 5555,
                                    explanation = "Android Debug Bridge (ADB) is listening over Wi-Fi/LAN on port 5555 with no authorization prompt. Exposed ADB is actively exploited by worms and cryptominers.",
                                    impact = "Any host on the network can silently install apps, extract files, or execute shell commands on this Android TV, box, or phone.",
                                    recommendation = "Disable 'ADB over Network' / 'USB Debugging' in Developer Options immediately."
                                )
                            )
                        } else if (hdr == "AUTH") {
                            findings.add(
                                SecurityFinding(
                                    severity = RiskLevel.MEDIUM,
                                    category = "Exposed Debug / Threat",
                                    title = "Android ADB over TCP enabled (:5555)",
                                    detail = "TCP 5555 answered with ADB AUTH challenge (network debugging active).",
                                    port = 5555,
                                    explanation = "Android Debug Bridge (ADB) over TCP/IP is active on this device.",
                                    impact = "Increases attack surface if authorized developer keys are compromised.",
                                    recommendation = "Disable Wireless / Network Debugging when not actively developing."
                                )
                            )
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        // Unauthenticated Open SOCKS5 Proxy (1080 / 9050 Tor SOCKS)
        for (sp in listOf(1080, 9050)) {
            if (sp in openPorts) {
                try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(ip, sp), 1100); s.soTimeout = 1100
                        s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                        val r = ByteArray(4)
                        val n = s.getInputStream().read(r)
                        if (n >= 2 && r[0].toInt() == 0x05 && r[1].toInt() == 0x00) {
                            val isTor = sp == 9050
                            findings.add(
                                SecurityFinding(
                                    severity = RiskLevel.HIGH,
                                    category = "Rogue Proxy / Tunnel",
                                    title = "Unauthenticated ${if (isTor) "Tor " else ""}SOCKS5 proxy exposed (:$sp)",
                                    detail = "TCP $sp accepted SOCKS5 NO-AUTH greeting.",
                                    port = sp,
                                    explanation = "An unauthenticated ${if (isTor) "Tor " else ""}SOCKS5 proxy is listening on port $sp. Compromised hosts and rogue IoT devices often run open SOCKS5 proxies to tunnel or anonymize traffic.",
                                    impact = "Any device on the LAN (or attackers pivoting inside) can relay traffic through this host to bypass firewall rules or hide malicious traffic.",
                                    recommendation = "Verify if this proxy is authorized. If intentional, bind to 127.0.0.1 and require authentication; if unexpected, investigate the host for compromise."
                                )
                            )
                        }
                    }
                } catch (_: Exception) {}
            }
        }
        // Tor ControlPort exposed (9051)
        if (9051 in openPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 9051), 1100); s.soTimeout = 1100
                    s.getOutputStream().write("PROTOCOLINFO 1\r\n".toByteArray())
                    val resp = s.getInputStream().bufferedReader().readLine().orEmpty()
                    if ("PROTOCOLINFO" in resp) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "Rogue Proxy / Tunnel",
                                title = "Tor ControlPort exposed on LAN (:9051)",
                                detail = "TCP 9051 answered Tor ControlPort PROTOCOLINFO.",
                                port = 9051,
                                explanation = "A Tor daemon's administrative ControlPort is reachable over the LAN instead of localhost.",
                                impact = "Unauthorized Tor nodes or exposed control ports can tunnel traffic or create hidden services out of a managed network.",
                                recommendation = "Verify if Tor is authorized on this host and bind ControlPort strictly to 127.0.0.1."
                            )
                        )
                    }
                }
            } catch (_: Exception) {}
        }
        // Cryptominer / Stratum Mining Listener (3333 / 14444)
        for (mp in listOf(3333, 14444)) {
            if (mp in openPorts) {
                try {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(ip, mp), 1100); s.soTimeout = 1100
                        s.getOutputStream().write("{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[]}\n".toByteArray())
                        val buf = ByteArray(512)
                        val n = s.getInputStream().read(buf)
                        if (n > 0) {
                            val resp = String(buf, 0, n, Charsets.UTF_8).lowercase()
                            if (listOf("mining.", "stratum", "job", "\"result\"").any { it in resp }) {
                                findings.add(
                                    SecurityFinding(
                                        severity = RiskLevel.HIGH,
                                        category = "Suspicious / Cryptominer",
                                        title = "Cryptomining Stratum service detected (:$mp)",
                                        detail = "TCP $mp responded to Stratum mining.subscribe JSON-RPC.",
                                        port = mp,
                                        explanation = "Port $mp answered a cryptocurrency Stratum mining handshake. Unauthorized cryptominers are a very common payload on compromised hosts.",
                                        impact = "Drains CPU/GPU and power, degrades host performance, and strongly indicates shadow-IT mining or host compromise.",
                                        recommendation = "Verify if cryptocurrency mining is authorized on this host. If unexpected, inspect running processes and containers immediately."
                                    )
                                )
                            }
                        }
                    }
                } catch (_: Exception) {}
            }
        }
        return findings
    }

    fun sendWakeOnLan(mac: String): Boolean {
        val hex = mac.replace(":", "").replace("-", "").trim()
        if (hex.length != 12) return false
        return try {
            val macBytes = ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            val payload = ByteArray(6 + 16 * 6) { idx -> if (idx < 6) 0xFF.toByte() else macBytes[(idx - 6) % 6] }
            DatagramSocket().use { s ->
                s.broadcast = true
                s.send(DatagramPacket(payload, payload.size, InetAddress.getByName("255.255.255.255"), 9))
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun fetchUrlText(urlStr: String, timeoutMs: Int): String? {
        return try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("User-Agent", "Mozilla/5.0 LANsCAN")
                if (this is HttpsURLConnection) {
                    sslSocketFactory = insecureSslContext.socketFactory
                    setHostnameVerifier { _, _ -> true }
                }
            }
            try {
                val code = conn.responseCode
                val stream = if (code < 400) conn.inputStream else conn.errorStream
                stream?.bufferedReader()?.use { it.readText() }?.take(24000)
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            null
        }
    }
}
