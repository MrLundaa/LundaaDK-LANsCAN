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
     * Full pure-Kotlin mDNS / Bonjour multicast discovery (224.0.0.251:5353).
     * Joins the Wi-Fi multicast group, queries 29 service types (QU + QM), parses A, PTR, SRV & TXT KV records,
     * and harvests MAC addresses embedded in Avahi/IKEA/AirPlay TXT records.
     */
    fun discoverMdns(targetSet: Set<String>, localIp: String = ""): Map<String, MdnsHostResult> {
        val hostnamesByIp = mutableMapOf<String, MutableSet<String>>()
        val servicesByIp = mutableMapOf<String, MutableSet<String>>()
        val txtByIp = mutableMapOf<String, MutableMap<String, String>>()
        val macByIp = mutableMapOf<String, String>()
        val types = listOf(
            "_googlecast._tcp.local",
            "_googlezone._tcp.local",
            "_androidtvremote2._tcp.local",
            "_kdeconnect._udp.local",
            "_ihsp._tcp.local",
            "_meshcop._udp.local",
            "_airplay._tcp.local",
            "_raop._tcp.local",
            "_apple-mobdev2._tcp.local",
            "_companion-link._tcp.local",
            "_daap._tcp.local",
            "_hap._tcp.local",
            "_matter._tcp.local",
            "_esphomelib._tcp.local",
            "_home-assistant._tcp.local",
            "_hue._tcp.local",
            "_ipp._tcp.local",
            "_ipps._tcp.local",
            "_printer._tcp.local",
            "_pdl-datastream._tcp.local",
            "_sonos._tcp.local",
            "_heos._tcp.local",
            "_spotify-connect._tcp.local",
            "_octoprint._tcp.local",
            "_moonraker._tcp.local",
            "_smb._tcp.local",
            "_ssh._tcp.local",
            "_sftp-ssh._tcp.local",
            "_http._tcp.local",
            "_https._tcp.local",
            "_workstation._tcp.local"
        )
        var sock: MulticastSocket? = null
        val group = InetAddress.getByName("224.0.0.251")
        var joinedIface: NetworkInterface? = null
        try {
            sock = try {
                MulticastSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(5353))
                    soTimeout = 350
                    timeToLive = 2
                }
            } catch (_: Exception) {
                MulticastSocket().apply {
                    soTimeout = 350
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

            fun sendBatches(unicastBit: Byte) {
                for (batch in types.chunked(5)) {
                    val bo = ByteArrayOutputStream()
                    bo.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, batch.size.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
                    for (t in batch) {
                        for (lbl in t.split(".")) {
                            val b = lbl.toByteArray(Charsets.UTF_8)
                            bo.write(b.size)
                            bo.write(b)
                        }
                        bo.write(byteArrayOf(0x00, 0x00, 0x0C, unicastBit, 0x01)) // PTR, QU or QM, IN
                    }
                    val pkt = bo.toByteArray()
                    try { sock.send(DatagramPacket(pkt, pkt.size, group, 5353)) } catch (_: Exception) {}
                }
            }

            // Send QU (unicast response) first, then QM (multicast response) for devices that ignore QU
            sendBatches(0x80.toByte())
            sendBatches(0x00)

            val end = System.currentTimeMillis() + 2600
            val buf = ByteArray(8192)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val srcIp = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && srcIp !in targetSet) continue
                    parseMdnsPacket(pkt.data, pkt.length, srcIp, hostnamesByIp, servicesByIp, txtByIp, macByIp)
                } catch (_: Exception) {
                    // timeout tick — keep listening until window expires
                }
            }
        } catch (_: Exception) {
        } finally {
            try {
                if (joinedIface != null) sock?.leaveGroup(InetSocketAddress(group, 5353), joinedIface)
            } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }

        val allIps = hostnamesByIp.keys + servicesByIp.keys + txtByIp.keys
        return allIps.associateWith { ip ->
            MdnsHostResult(
                hostnames = hostnamesByIp[ip].orEmpty().toList(),
                services = servicesByIp[ip].orEmpty().toList(),
                txtKv = txtByIp[ip].orEmpty().toMap(),
                extractedMac = macByIp[ip].orEmpty()
            )
        }
    }

    /** Direct unicast mDNS reverse-PTR query to ip:5353 (works even when AP filters multicast!). */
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
        var sock: DatagramSocket? = null
        return try {
            sock = DatagramSocket().apply { soTimeout = 550 }
            sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), 5353))
            val buf = ByteArray(1024)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            val names = parseDnsPtrAnswers(resp.data, resp.length)
            names.firstOrNull()?.removeSuffix(".local")?.trim().orEmpty()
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
        macByIp: MutableMap<String, String>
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

        val totalRr = (anCount + nsCount + arCount).coerceAtMost(96)
        repeat(totalRr) {
            if (pos + 10 > len) return
            val rrName = skipName()
            if (pos + 10 > len) return
            val rtype = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val rdlen = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > len) return
            when (rtype) {
                1 -> { // A record -> hostname
                    if (rdlen == 4) {
                        val ip = "${data[pos].toInt() and 0xFF}.${data[pos + 1].toInt() and 0xFF}.${data[pos + 2].toInt() and 0xFF}.${data[pos + 3].toInt() and 0xFF}"
                        val cleanHost = rrName.removeSuffix(".local").trim()
                        if (cleanHost.isNotBlank()) hostnamesByIp.getOrPut(ip) { mutableSetOf() }.add(cleanHost)
                    }
                }
                12 -> { // PTR record -> service instance
                    val target = decodeDnsName(data, pos, len).removeSuffix(".local").trim()
                    if (target.isNotBlank()) {
                        servicesByIp.getOrPut(srcIp) { mutableSetOf() }.add(target)
                        if (macByIp[srcIp].isNullOrBlank()) {
                            val m = OuiLookup.extractMacFromText(target)
                            if (m.isNotBlank()) macByIp[srcIp] = m
                        }
                    }
                }
                16 -> { // TXT record -> key=value metadata (Cast fn/md, KDE Connect type/name, IKEA DIRIGERA, AirPrint ty, MACs!)
                    val kvMap = txtByIp.getOrPut(srcIp) { linkedMapOf() }
                    val cleanRr = rrName.removeSuffix(".local").trim()
                    if (cleanRr.isNotBlank()) servicesByIp.getOrPut(srcIp) { mutableSetOf() }.add(cleanRr)
                    var tp = pos
                    val endTxt = pos + rdlen
                    val isKde = "_kdeconnect" in cleanRr.lowercase()
                    val isCast = "_googlecast" in cleanRr.lowercase()
                    val isCastGroup = "google-cast-group" in cleanRr.lowercase()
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
                                when {
                                    isKde && k == "type" -> kvMap["kde_type"] = v
                                    isKde && k == "name" -> kvMap["kde_name"] = v
                                    isCast && !isCastGroup && k == "fn" -> kvMap["cast_fn"] = v
                                    isCast && !isCastGroup && k == "md" -> kvMap["cast_md"] = v
                                    isCast && isCastGroup && k == "md" -> kvMap.putIfAbsent("cast_md", v)
                                    else -> kvMap.putIfAbsent(k, v)
                                }
                                if (macByIp[srcIp].isNullOrBlank() && k in setOf("ethmac", "wifimac", "deviceid", "mac")) {
                                    val m = OuiLookup.normalizeMac(v)
                                    if (m.isNotBlank()) macByIp[srcIp] = m
                                }
                            }
                        }
                    }
                }
                33 -> { // SRV record -> target host + service
                    if (rdlen >= 6) {
                        val target = decodeDnsName(data, pos + 6, len).removeSuffix(".local").trim()
                        if (target.isNotBlank()) hostnamesByIp.getOrPut(srcIp) { mutableSetOf() }.add(target)
                        val cleanSvc = rrName.removeSuffix(".local").trim()
                        if (cleanSvc.isNotBlank()) {
                            servicesByIp.getOrPut(srcIp) { mutableSetOf() }.add(cleanSvc)
                            if (macByIp[srcIp].isNullOrBlank()) {
                                val m = OuiLookup.extractMacFromText(cleanSvc)
                                if (m.isNotBlank()) macByIp[srcIp] = m
                            }
                        }
                    }
                }
            }
            pos += rdlen
        }
    }

    fun discoverSsdp(targetSet: Set<String>): Map<String, List<String>> {
        val results = mutableMapOf<String, MutableSet<String>>()
        val locations = mutableMapOf<String, String>()
        val msg = (
            "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 2\r\n" +
                "ST: ssdp:all\r\n\r\n"
            ).toByteArray()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 2200 }
            sock.send(DatagramPacket(msg, msg.size, InetAddress.getByName("239.255.255.250"), 1900))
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
                    break
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }

        for ((loc, ip) in locations) {
            try {
                val body = fetchUrlText(loc, 1500) ?: continue
                val fn = Regex("<friendlyName>([^<]+)</friendlyName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val mfg = Regex("<manufacturer>([^<]+)</manufacturer>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val model = Regex("<modelName>([^<]+)</modelName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val parts = mutableListOf<String>()
                if (!fn.isNullOrBlank()) parts.add(fn)
                if (!mfg.isNullOrBlank() && parts.none { mfg.lowercase() in it.lowercase() }) parts.add(mfg)
                if (!model.isNullOrBlank() && parts.none { model.lowercase() in it.lowercase() }) parts.add(model)
                val desc = parts.joinToString(" / ")
                if (desc.isNotBlank()) results.getOrPut(ip) { mutableSetOf() }.add(desc)
            } catch (_: Exception) {
            }
        }
        return results.mapValues { it.value.toList() }
    }

    fun discoverWsdd(targetSet: Set<String>): Map<String, String> {
        val results = mutableMapOf<String, String>()
        val soap = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" " +
                "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
                "<e:Header><w:MessageID>urn:uuid:${UUID.randomUUID()}</w:MessageID>" +
                "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
                "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>" +
                "</e:Header><e:Body><d:Probe/></e:Body></e:Envelope>"
            ).toByteArray()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 2000 }
            sock.send(DatagramPacket(soap, soap.size, InetAddress.getByName("239.255.255.250"), 3702))
            val end = System.currentTimeMillis() + 2200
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
                    break
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class UbntResult(val hostname: String, val model: String, val firmware: String, val mac: String)

    fun discoverUbnt(ips: List<String>): Map<String, UbntResult> {
        val results = mutableMapOf<String, UbntResult>()
        val packets = listOf(byteArrayOf(1, 0, 0, 0), byteArrayOf(2, 6, 0, 0))
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 1600
            }
            val bcast = InetAddress.getByName("255.255.255.255")
            for (p in packets) {
                try { sock.send(DatagramPacket(p, p.size, bcast, 10001)) } catch (_: Exception) {}
                for (ip in ips) {
                    try { sock.send(DatagramPacket(p, p.size, InetAddress.getByName(ip), 10001)) } catch (_: Exception) {}
                }
            }
            val end = System.currentTimeMillis() + 2000
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    val len = pkt.length
                    if (len < 4) continue
                    var pos = 4
                    var host = ""
                    var model = ""
                    var fw = ""
                    var mac = ""
                    while (pos + 3 <= len) {
                        val t = buf[pos].toInt() and 0xFF
                        val l = ((buf[pos + 1].toInt() and 0xFF) shl 8) or (buf[pos + 2].toInt() and 0xFF)
                        if (pos + 3 + l > len) break
                        val v = buf.copyOfRange(pos + 3, pos + 3 + l)
                        pos += 3 + l
                        when (t) {
                            0x01 -> if (l == 6) mac = v.joinToString(":") { "%02x".format(it) }
                            0x03 -> fw = String(v, Charsets.UTF_8).trim('\u0000')
                            0x0b -> host = String(v, Charsets.UTF_8).trim('\u0000')
                            0x0c -> if (model.isBlank()) model = String(v, Charsets.UTF_8).trim('\u0000')
                            0x14 -> model = String(v, Charsets.UTF_8).trim('\u0000')
                        }
                    }
                    if (host.isNotBlank() || model.isNotBlank()) {
                        results[ip] = UbntResult(host, model, fw, mac)
                    }
                } catch (_: Exception) {
                    break
                }
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    data class MndpResult(val identity: String, val info: String, val mac: String)

    fun discoverMndp(targetSet: Set<String>): Map<String, MndpResult> {
        val results = mutableMapOf<String, MndpResult>()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 1600
            }
            val p = ByteArray(4)
            sock.send(DatagramPacket(p, p.size, InetAddress.getByName("255.255.255.255"), 5678))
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
                    break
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

        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 1000 }
            sock.send(DatagramPacket(req, req.size, InetAddress.getByName(dnsServer), 53))
            val buf = ByteArray(1024)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            return parseDnsPtrAnswers(resp.data, resp.length)
        } catch (_: Exception) {
            return emptyList()
        } finally {
            sock?.close()
        }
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
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 700 }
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
            return emptyList<String>() to ""
        } finally {
            sock?.close()
        }
    }

    /** SNMPv2c GET sysDescr (1.3.6.1.2.1.1.1.0) & sysName (1.3.6.1.2.1.1.5.0) */
    fun probeSnmp(ip: String): Triple<String, String, String>? {
        val oids = listOf(
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00), // sysDescr
            byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00)  // sysName
        )
        for (comm in listOf("public", "private")) {
            var sock: DatagramSocket? = null
            try {
                val vbOut = ByteArrayOutputStream()
                for (oid in oids) {
                    val item = oid + byteArrayOf(0x05, 0x00)
                    vbOut.write(0x30); vbOut.write(item.size); vbOut.write(item)
                }
                val vbBytes = vbOut.toByteArray()
                val vbSeq = byteArrayOf(0x30, vbBytes.size.toByte()) + vbBytes
                val pduBody = byteArrayOf(0x02, 0x02, 0x03, 0xE9.toByte(), 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbSeq
                val pdu = byteArrayOf(0xA0.toByte(), pduBody.size.toByte()) + pduBody
                val commBytes = comm.toByteArray(Charsets.US_ASCII)
                val msgBody = byteArrayOf(0x02, 0x01, 0x01, 0x04, commBytes.size.toByte()) + commBytes + pdu
                val pkt = byteArrayOf(0x30, msgBody.size.toByte()) + msgBody

                sock = DatagramSocket().apply { soTimeout = 700 }
                sock.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(ip), 161))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val text = String(resp.data, 0, resp.length, Charsets.ISO_8859_1)
                // Extract printable OCTET STRING values after the two OIDs
                val strs = Regex("[\\x20-\\x7E]{4,140}").findAll(text)
                    .map { it.value.trim() }
                    .filter { it != comm && !it.startsWith("+") }
                    .toList()
                if (strs.isNotEmpty()) {
                    val sysDescr = strs.firstOrNull().orEmpty()
                    val sysName = strs.getOrNull(1).orEmpty()
                    return Triple(sysName, sysDescr, comm)
                }
            } catch (_: Exception) {
            } finally {
                sock?.close()
            }
        }
        return null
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
                conn.outputStream.use { it.write(bo.toByteArray()) }
                val raw = conn.inputStream.use { it.readBytes() }
                conn.disconnect()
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
        var sock: SSLSocket? = null
        try {
            val raw = Socket()
            raw.connect(InetSocketAddress(ip, port), 1300)
            sock = insecureSslContext.socketFactory.createSocket(raw, ip, port, true) as SSLSocket
            sock.soTimeout = 1500
            sock.startHandshake()
            val ver = sock.session.protocol.orEmpty()
            val certs = sock.session.peerCertificates
            val x509 = certs.firstOrNull() as? X509Certificate ?: return TlsCertInfo(tlsVersion = ver)
            val sub = x509.subjectX500Principal.name
            val iss = x509.issuerX500Principal.name
            val cn = Regex("CN=([^,]+)").find(sub)?.groupValues?.get(1)?.trim().orEmpty()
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
                notAfter = notAfter,
                daysLeft = daysLeft,
                selfSigned = sub == iss,
                tlsVersion = ver
            )
        } catch (_: Exception) {
            return null
        } finally {
            try { sock?.close() } catch (_: Exception) {}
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
            val code = conn.responseCode
            val server = conn.getHeaderField("Server").orEmpty()
            val loc = conn.getHeaderField("Location").orEmpty()
            val authH = conn.getHeaderField("WWW-Authenticate").orEmpty()
            var body = try {
                val stream = if (code < 400) conn.inputStream else conn.errorStream
                stream?.bufferedReader()?.readText()?.take(24000).orEmpty()
            } catch (_: Exception) { "" }
            conn.disconnect()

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

            val hay = "$body\n$title\n$loc\n$authH"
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

    fun probeCast(ip: String): Pair<String, String>? {
        for (url in listOf("https://$ip:8443/setup/eureka_info", "http://$ip:8008/setup/eureka_info")) {
            try {
                val body = fetchUrlText(url, 1200) ?: continue
                val j = JSONObject(body)
                val name = j.optString("name", "")
                val model = j.optJSONObject("detail")?.optString("model_name", "").orEmpty().ifBlank { j.optString("model_name", "") }
                if (name.isNotBlank() || model.isNotBlank()) return name to model
            } catch (_: Exception) {}
        }
        return null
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

    fun probeHue(ip: String): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip/api/config", 1200) ?: return null
        val j = JSONObject(body)
        if (j.has("bridgeid")) j.optString("name", "Philips Hue") to "Philips Hue Bridge ${j.optString("modelid", "")}".trim() else null
    } catch (_: Exception) { null }

    fun probeSonos(ip: String): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip:1400/xml/device_description.xml", 1200) ?: return null
        val room = Regex("<roomName>([^<]+)</roomName>").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val model = Regex("<modelName>([^<]+)</modelName>").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        if (room.isNotBlank() || model.isNotBlank()) room to "Sonos $model".trim() else null
    } catch (_: Exception) { null }

    fun probeSamsungTv(ip: String): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip:8001/api/v2/", 1200) ?: return null
        val dev = JSONObject(body).optJSONObject("device") ?: return null
        val name = dev.optString("name", "")
        val model = dev.optString("modelName", "")
        if (name.isNotBlank() || model.isNotBlank()) name to "Samsung TV $model".trim() else null
    } catch (_: Exception) { null }

    fun probeRoku(ip: String): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip:8060/query/device-info", 1200) ?: return null
        val name = Regex("<(?:user-device-name|friendly-device-name)>([^<]+)<").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        val model = Regex("<model-name>([^<]+)<").find(body)?.groupValues?.get(1)?.trim().orEmpty()
        if (name.isNotBlank() || model.isNotBlank()) name to "Roku $model".trim() else null
    } catch (_: Exception) { null }

    fun probeDenonAvr(ip: String, ports: List<Int> = listOf(80, 8080)): Pair<String, String>? {
        for (port in ports) {
            try {
                val url = if (port == 80) "http://$ip/goform/Deviceinfo.xml" else "http://$ip:$port/goform/Deviceinfo.xml"
                val body = fetchUrlText(url, 1200) ?: continue
                val brandCode = Regex("<BrandCode>([^<]+)</BrandCode>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim()
                val model = Regex("<ModelName>([^<]+)</ModelName>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim().orEmpty()
                val friendly = Regex("<(?:FriendlyName|DeviceName)>([^<]+)</(?:FriendlyName|DeviceName)>", RegexOption.IGNORE_CASE).find(body)?.groupValues?.get(1)?.trim().orEmpty()
                val brand = when (brandCode) {
                    "0" -> "Denon"
                    "1" -> "Marantz"
                    else -> if ("marantz" in body.lowercase()) "Marantz" else "Denon"
                }
                if (model.isNotBlank() || friendly.isNotBlank()) {
                    return friendly.ifBlank { "$brand $model".trim() } to "$brand AVR $model".trim()
                }
            } catch (_: Exception) {}
        }
        return null
    }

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

    fun probeCockpit(ip: String): String = try {
        val body = fetchUrlText("https://$ip:9090/cockpit/login", 1500) ?: fetchUrlText("https://$ip:9090/", 1500).orEmpty()
        Regex("\"hostname\"\\s*:\\s*\"([^\"]+)\"").find(body)?.groupValues?.get(1).orEmpty()
    } catch (_: Exception) { "" }

    fun probeKlipper(ip: String, port: Int): Pair<String, String>? = try {
        val body = fetchUrlText("http://$ip:$port/printer/info", 1300) ?: return null
        val res = JSONObject(body).optJSONObject("result") ?: return null
        val host = res.optString("hostname", "")
        val app = res.optString("app", "Klipper")
        val st = res.optString("state_message", "").ifBlank { res.optString("state", "") }
        if (host.isNotBlank() || app.isNotBlank()) host to "$app ($st)" else null
    } catch (_: Exception) { null }

    fun probeValveA2s(ip: String, ports: List<Int>): String {
        val query = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) + "TSource Engine Query\u0000".toByteArray()
        for (port in ports) {
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket().apply { soTimeout = 850 }
                val addr = InetAddress.getByName(ip)
                sock.send(DatagramPacket(query, query.size, addr, port))
                val buf = ByteArray(2048)
                var pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                if (pkt.length >= 9 && buf[4] == 0x41.toByte()) {
                    val ch = buf.copyOfRange(5, 9)
                    val q2 = query + ch
                    sock.send(DatagramPacket(q2, q2.size, addr, port))
                    pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                }
                if (pkt.length > 10 && buf[4] == 0x49.toByte()) {
                    var p = 6
                    fun cstr(): String {
                        val s = p
                        while (p < pkt.length && buf[p].toInt() != 0) p++
                        val out = String(buf, s, p - s, Charsets.UTF_8)
                        if (p < pkt.length) p++
                        return out
                    }
                    cstr() // server name
                    val map = cstr()
                    val folder = cstr()
                    val game = cstr().ifBlank { folder }
                    val players = if (p + 4 <= pkt.length) "${buf[p + 2].toInt() and 0xFF}/${buf[p + 3].toInt() and 0xFF}" else ""
                    return "$game ($map${if (players.isNotBlank()) ", $players" else ""})"
                }
            } catch (_: Exception) {
            } finally {
                sock?.close()
            }
        }
        return ""
    }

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
            val code = conn.responseCode
            val stream = if (code < 400) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.readText()?.take(24000)
            conn.disconnect()
            text
        } catch (_: Exception) {
            null
        }
    }
}
