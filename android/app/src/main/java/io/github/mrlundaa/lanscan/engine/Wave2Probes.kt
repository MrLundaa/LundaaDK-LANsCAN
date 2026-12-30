package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.UpnpPortForward
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Wave 2 Universal LAN Discovery Probes (Android Parity with Desktop netscan/probes_wave2.py):
 * - Enterprise BMC / IPMI (UDP 623) & DMTF Redfish (/redfish/v1)
 * - Enterprise NAS: Synology Finder (UDP 9999), QNAP Qfinder (UDP 8097)
 * - Smart Home / IoT: TP-Link Kasa/Tapo (XOR UDP 9999), LIFX (UDP 56700), Yeelight (UDP 1982),
 *   Shelly (/shelly), WLED (/json/info), Philips Hue (/api/0/config), Ollama AI (:11434/api/tags)
 * - Apple Hardware Model ID Decoder (_device-info._tcp model=)
 * - Industrial OT & Pro AV: BACnet (UDP 47808), KNXnet/IP (UDP 3671), Art-Net (UDP 6454)
 * - Enterprise Security Checks: MongoDB unauth (:27017), Cisco Smart Install (:4786)
 * - UPnP IGD Internet Port-Forwarding Auditor (GetGenericPortMappingEntry)
 */
object Wave2Probes {

    private val insecureSslContext: SSLContext by lazy {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
    }

    data class Wave2DeviceResult(
        val type: String,
        val name: String,
        val model: String,
        val vendor: String = "",
        val mac: String = "",
        val aiUnauth: Boolean = false,
        val aiPort: Int = 0
    )

    // ------------------------------------------------------------------
    // 1. Apple Hardware Model ID Decoder
    // ------------------------------------------------------------------
    private val APPLE_MODELS = listOf(
        "Mac16," to "Mac (M4 Series)",
        "Mac15,12" to "MacBook Air 13\" M3",
        "Mac15,13" to "MacBook Air 15\" M3",
        "Mac15,3" to "MacBook Pro 14\" M3",
        "Mac15,6" to "MacBook Pro 14\" M3 Pro/Max",
        "Mac15,7" to "MacBook Pro 16\" M3 Pro/Max",
        "Mac15," to "Mac (M3 Series)",
        "Mac14,2" to "MacBook Air 13\" M2",
        "Mac14,15" to "MacBook Air 15\" M2",
        "Mac14,3" to "Mac mini M2",
        "Mac14,12" to "Mac mini M2 Pro",
        "Mac14,13" to "Mac Studio M2 Max",
        "Mac14,14" to "Mac Studio M2 Ultra",
        "Mac14," to "Mac (M2 Series)",
        "Mac13," to "Mac Studio (M1 Series)",
        "MacBookPro18," to "MacBook Pro (M1 Pro/Max)",
        "MacBookPro17," to "MacBook Pro 13\" M1",
        "MacBookPro" to "MacBook Pro",
        "MacBookAir10," to "MacBook Air M1",
        "MacBookAir" to "MacBook Air",
        "Macmini9," to "Mac mini M1",
        "Macmini" to "Mac mini",
        "iMac21," to "iMac 24\" M1",
        "iMac" to "iMac",
        "MacPro" to "Mac Pro",
        "AppleTV14," to "Apple TV 4K (3rd Gen)",
        "AppleTV11," to "Apple TV 4K (2nd Gen)",
        "AppleTV6," to "Apple TV 4K (1st Gen)",
        "AppleTV5," to "Apple TV HD",
        "AppleTV" to "Apple TV",
        "AudioAccessory6," to "HomePod (2nd Gen)",
        "AudioAccessory5," to "HomePod mini",
        "AudioAccessory1," to "HomePod (1st Gen)",
        "AudioAccessory" to "HomePod",
        "iPhone17," to "iPhone 16 Series",
        "iPhone16," to "iPhone 15 Pro / Pro Max",
        "iPhone15,4" to "iPhone 15",
        "iPhone15,5" to "iPhone 15 Plus",
        "iPhone15," to "iPhone 14 Pro / 15 Series",
        "iPhone14," to "iPhone 13 / 14 Series",
        "iPhone" to "iPhone",
        "iPad16," to "iPad Pro (M4)",
        "iPad14," to "iPad Pro / Air / Mini",
        "iPad" to "iPad",
        "RealityDevice" to "Apple Vision Pro"
    )

    fun decodeAppleModel(rawModel: String): String {
        val m = rawModel.trim()
        if (m.isBlank()) return ""
        for ((prefix, label) in APPLE_MODELS) {
            if (m.startsWith(prefix)) return "$label ($m)"
        }
        return m
    }

    // ------------------------------------------------------------------
    // 2. TP-Link Kasa/Tapo XOR + LIFX + Yeelight + Synology + QNAP
    // ------------------------------------------------------------------
    fun kasaXorEncrypt(plain: ByteArray): ByteArray {
        var key = 171
        val out = ByteArray(plain.size)
        for (i in plain.indices) {
            val a = key xor (plain[i].toInt() and 0xFF)
            key = a
            out[i] = a.toByte()
        }
        return out
    }

    fun kasaXorDecrypt(cipher: ByteArray, len: Int = cipher.size): ByteArray {
        var key = 171
        val out = ByteArray(len)
        for (i in 0 until len) {
            val b = cipher[i].toInt() and 0xFF
            out[i] = (key xor b).toByte()
            key = b
        }
        return out
    }

    fun parseKasaSysinfo(data: ByteArray, len: Int): Wave2DeviceResult? {
        if (len < 12) return null
        return try {
            val dec = String(kasaXorDecrypt(data, len), Charsets.UTF_8).trim()
            if (!dec.startsWith("{") || "get_sysinfo" !in dec) return null
            var alias = ""
            var model = ""
            var devName = ""
            var fw = ""
            var mac = ""
            try {
                val sysinfo = JSONObject(dec).optJSONObject("system")?.optJSONObject("get_sysinfo")
                if (sysinfo != null) {
                    alias = sysinfo.optString("alias", "").trim()
                    model = sysinfo.optString("model", "").trim()
                    devName = sysinfo.optString("dev_name", "").trim()
                    fw = sysinfo.optString("sw_ver", "").substringBefore(" ").trim()
                    mac = OuiLookup.normalizeMac(sysinfo.optString("mac", sysinfo.optString("mic_mac", "")))
                }
            } catch (_: Throwable) {
                // Fallback for local JVM unit tests where android.jar stubs org.json.JSONObject
                fun rxField(k: String) = Regex("\"$k\"\\s*:\\s*\"([^\"]+)\"").find(dec)?.groupValues?.get(1)?.trim().orEmpty()
                alias = rxField("alias")
                model = rxField("model")
                devName = rxField("dev_name")
                fw = rxField("sw_ver").substringBefore(" ").trim()
                mac = OuiLookup.normalizeMac(rxField("mac").ifBlank { rxField("mic_mac") })
            }
            if (alias.isBlank() && model.isBlank()) return null
            val desc = buildString {
                append(if (model.isNotBlank()) "TP-Link Kasa $model" else "TP-Link Kasa Smart Device")
                if (devName.isNotBlank() && devName.lowercase() !in toString().lowercase()) append(" ($devName)")
                if (fw.isNotBlank()) append(" · fw $fw")
            }
            Wave2DeviceResult(
                type = "TP-Link Kasa",
                name = alias.ifBlank { "TP-Link $model".trim() },
                model = desc,
                vendor = "TP-Link Technologies",
                mac = mac
            )
        } catch (_: Throwable) { null }
    }

    fun parseArtNetPollReply(data: ByteArray, len: Int): Wave2DeviceResult? {
        if (len < 110 || String(data, 0, 8, Charsets.US_ASCII) != "Art-Net\u0000") return null
        val opcode = (data[8].toInt() and 0xFF) or ((data[9].toInt() and 0xFF) shl 8)
        if (opcode != 0x2100) return null
        val shortName = String(data, 26, 18, Charsets.UTF_8).trim('\u0000', ' ')
        val longName = String(data, 44, 64, Charsets.UTF_8).trim('\u0000', ' ')
        val mac = if (len >= 207) {
            val m = (201 until 207).joinToString(":") { "%02x".format(data[it].toInt() and 0xFF) }
            if (m != "00:00:00:00:00:00") m else ""
        } else ""
        return Wave2DeviceResult(
            type = "Art-Net Lighting",
            name = shortName.ifBlank { longName.ifBlank { "Art-Net Node" } },
            model = "Art-Net DMX: ${longName.ifBlank { shortName }}".trim(),
            mac = mac
        )
    }

    fun discoverIotAndOtWave2(targetSet: Set<String>, subnetBroadcast: String = ""): Map<String, Wave2DeviceResult> {
        val results = mutableMapOf<String, Wave2DeviceResult>()
        val dests = buildList {
            add("255.255.255.255")
            if (subnetBroadcast.isNotBlank() && subnetBroadcast !in this) add(subnetBroadcast)
        }
        val kasaReq = kasaXorEncrypt("""{"system":{"get_sysinfo":{}}}""".toByteArray(Charsets.UTF_8))
        val synoReq = byteArrayOf(0x12, 0x34, 0x56, 0x78, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val qnapReq = "QNAPLOC\u0000\u0001\u0000\u0000\u0000\u0000\u0000\u0000\u0000".toByteArray(Charsets.ISO_8859_1)
        val lifxReq = ByteArray(36).apply {
            this[0] = 36; this[2] = 0x00; this[3] = 0x34; this[4] = 1; this[32] = 2
        }
        val yeelightReq = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1982\r\nMAN: \"ssdp:discover\"\r\nST: wifi_bulb\r\n\r\n".toByteArray(Charsets.UTF_8)
        val bacnetWhois = byteArrayOf(0x81.toByte(), 0x0B, 0x00, 0x0C, 0x01, 0x20, 0xFF.toByte(), 0xFF.toByte(), 0x00, 0xFF.toByte(), 0x10, 0x08)
        val artnetPoll = "Art-Net\u0000".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00, 0x20, 0x00, 0x0E, 0x00, 0x00)
        val knxSearch = byteArrayOf(0x06, 0x10, 0x02, 0x01, 0x00, 0x0E, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply {
                broadcast = true
                soTimeout = 250
            }
            for (dst in dests) {
                val addr = try { InetAddress.getByName(dst) } catch (_: Exception) { continue }
                for ((port, payload) in listOf(
                    9999 to kasaReq,
                    9999 to synoReq,
                    8097 to qnapReq,
                    56700 to lifxReq,
                    47808 to bacnetWhois,
                    6454 to artnetPoll
                )) {
                    try { sock.send(DatagramPacket(payload, payload.size, addr, port)) } catch (_: Exception) {}
                }
            }
            try { sock.send(DatagramPacket(yeelightReq, yeelightReq.size, InetAddress.getByName("239.255.255.250"), 1982)) } catch (_: Exception) {}
            try { sock.send(DatagramPacket(knxSearch, knxSearch.size, InetAddress.getByName("224.0.23.12"), 3671)) } catch (_: Exception) {}

            val end = System.currentTimeMillis() + 1300
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    if (targetSet.isNotEmpty() && ip !in targetSet) continue
                    when (pkt.port) {
                        9999 -> {
                            val kasa = parseKasaSysinfo(buf, pkt.length)
                            if (kasa != null) {
                                results[ip] = kasa
                            } else {
                                val txt = String(buf, 0, pkt.length, Charsets.UTF_8)
                                if ("DiskStation" in txt || "Synology" in txt) {
                                    val m = Regex("\\b(DS|RS|FS|SA|DVA)\\d{3,4}[a-zA-Z+]*\\b").find(txt)?.value.orEmpty()
                                    results[ip] = Wave2DeviceResult(
                                        type = "Synology NAS",
                                        name = m.ifBlank { "Synology NAS" },
                                        model = if (m.isNotBlank()) "Synology $m" else "Synology DiskStation",
                                        vendor = "Synology Incorporated"
                                    )
                                }
                            }
                        }
                        8097 -> {
                            val txt = String(buf, 0, pkt.length, Charsets.UTF_8)
                            if ("QNAP" in txt || "TS-" in txt || "TVS-" in txt) {
                                val m = Regex("\\b(TS|TVS|TBS|QSW|TR)-[A-Za-z0-9-]+\\b").find(txt)?.value.orEmpty()
                                results[ip] = Wave2DeviceResult(
                                    type = "QNAP NAS",
                                    name = m.ifBlank { "QNAP NAS" },
                                    model = if (m.isNotBlank()) "QNAP $m" else "QNAP NAS (Qfinder)",
                                    vendor = "QNAP Systems, Inc."
                                )
                            }
                        }
                        56700 -> {
                            if (pkt.length >= 36 && ((buf[2].toInt() and 0xFF) or ((buf[3].toInt() and 0x0F) shl 8)) == 1024) {
                                val mac = (8 until 14).joinToString(":") { "%02x".format(buf[it].toInt() and 0xFF) }
                                results[ip] = Wave2DeviceResult(
                                    type = "LIFX Smart Light",
                                    name = "LIFX Light",
                                    model = "LIFX Smart Bulb / Strip",
                                    vendor = "LIFX",
                                    mac = if (mac != "00:00:00:00:00:00") mac else ""
                                )
                            }
                        }
                        1982 -> {
                            val txt = String(buf, 0, pkt.length, Charsets.UTF_8)
                            if ("yeelight://" in txt.lowercase()) {
                                val kv = txt.lines().mapNotNull { ln ->
                                    val i = ln.indexOf(':')
                                    if (i > 0) ln.substring(0, i).trim().lowercase() to ln.substring(i + 1).trim() else null
                                }.toMap()
                                val m = kv["model"].orEmpty()
                                val fw = kv["fw_ver"].orEmpty()
                                val desc = buildString {
                                    append(if (m.isNotBlank()) "Yeelight $m" else "Yeelight Smart Light")
                                    if (fw.isNotBlank()) append(" · fw $fw")
                                }
                                results[ip] = Wave2DeviceResult(
                                    type = "Yeelight Smart Light",
                                    name = kv["name"].orEmpty().ifBlank { desc },
                                    model = desc,
                                    vendor = "Yeelight / Xiaomi"
                                )
                            }
                        }
                        47808 -> if (pkt.length >= 6 && buf[0] == 0x81.toByte()) {
                            results[ip] = Wave2DeviceResult(
                                type = "BACnet/IP OT Controller",
                                name = "BACnet Building Controller",
                                model = "BACnet/IP Building Automation (BMS / HVAC)"
                            )
                        }
                        3671 -> if (pkt.length >= 6 && buf[0] == 0x06.toByte() && buf[1] == 0x10.toByte()) {
                            val nm = if (pkt.length >= 54) String(buf, 38, (pkt.length - 38).coerceAtMost(30), Charsets.UTF_8).trim('\u0000', ' ') else ""
                            results[ip] = Wave2DeviceResult(
                                type = "KNXnet/IP Gateway",
                                name = nm.ifBlank { "KNXnet/IP Router" },
                                model = if (nm.isNotBlank()) "KNXnet/IP Building Automation ($nm)" else "KNXnet/IP Building Automation"
                            )
                        }
                        6454 -> parseArtNetPollReply(buf, pkt.length)?.let { results[ip] = it }
                    }
                } catch (_: Exception) {}
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }
        return results
    }

    // ------------------------------------------------------------------
    // 3. Per-Host BMC/IPMI/Redfish, Shelly/WLED/Hue, & Ollama AI
    // ------------------------------------------------------------------
    fun probeIpmi(ip: String): Wave2DeviceResult? {
        val ping = byteArrayOf(0x06, 0x00, 0xFF.toByte(), 0x06, 0x00, 0x00, 0x11, 0xBE.toByte(), 0x80.toByte(), 0x01, 0x00, 0x00)
        var sock: DatagramSocket? = null
        return try {
            sock = DatagramSocket().apply { soTimeout = 750 }
            sock.send(DatagramPacket(ping, ping.size, InetAddress.getByName(ip), 623))
            val buf = ByteArray(256)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            if (resp.length >= 16 && buf[0] == 0x06.toByte() && buf[3] == 0x06.toByte() && buf[8] == 0x40.toByte()) {
                val v2 = resp.length > 20 && (buf[20].toInt() and 0x80) != 0
                Wave2DeviceResult(
                    type = "Server BMC / IPMI",
                    name = "",
                    model = if (v2) "IPMI v2.0 / RMCP+ BMC" else "IPMI / ASF BMC"
                )
            } else null
        } catch (_: Exception) {
            null
        } finally {
            sock?.close()
        }
    }

    fun probeRedfish(ip: String, port: Int = 443): Wave2DeviceResult? {
        return try {
            val conn = (URL("https://$ip:$port/redfish/v1").openConnection() as HttpsURLConnection).apply {
                connectTimeout = 1200
                readTimeout = 1200
                sslSocketFactory = insecureSslContext.socketFactory
                setHostnameVerifier { _, _ -> true }
            }
            if (conn.responseCode !in 200..299) { conn.disconnect(); return null }
            val body = conn.inputStream.bufferedReader().readText().take(16384)
            conn.disconnect()
            val j = JSONObject(body)
            if (!j.has("RedfishVersion") && !j.has("Systems")) return null
            val vendor = j.optString("Vendor", "").trim()
            val prod = j.optString("Product", j.optString("Name", "BMC")).trim()
            val rver = j.optString("RedfishVersion", "").trim()
            val oem = j.optJSONObject("Oem")?.keys()?.asSequence()?.firstOrNull().orEmpty().ifBlank { vendor }
            val label = if (oem.isNotBlank() && oem.lowercase() !in prod.lowercase()) "$oem $prod" else prod
            Wave2DeviceResult(
                type = "Server BMC / Redfish",
                name = label,
                model = if (rver.isNotBlank()) "$label (Redfish $rver)" else label,
                vendor = oem.ifBlank { vendor }
            )
        } catch (_: Exception) { null }
    }

    fun probeIotAndAiHttp(ip: String, openPorts: Set<Int>): Wave2DeviceResult? {
        fun getJson(urlStr: String): JSONObject? = try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 1000
                readTimeout = 1000
            }
            if (conn.responseCode !in 200..299) { conn.disconnect(); null } else {
                val txt = conn.inputStream.bufferedReader().readText().take(24000)
                conn.disconnect()
                JSONObject(txt)
            }
        } catch (_: Exception) { null }

        if (11434 in openPorts) {
            val j = getJson("http://$ip:11434/api/tags")
            if (j != null) {
                val arr = j.optJSONArray("models")
                val names = mutableListOf<String>()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.optString("name", "")?.takeIf { it.isNotBlank() }?.let { names.add(it) }
                    }
                }
                val mStr = names.take(3).joinToString(", ") + if (names.size > 3) " +${names.size - 3}" else ""
                return Wave2DeviceResult(
                    type = "Ollama AI Server",
                    name = "",
                    model = if (mStr.isNotBlank()) "Ollama LLM ($mStr)" else "Ollama LLM API",
                    aiUnauth = true,
                    aiPort = 11434
                )
            }
        }
        if (1234 in openPorts) {
            getJson("http://$ip:1234/v1/models")?.let { j ->
                val arr = j.optJSONArray("data")
                if (arr != null) {
                    val names = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.optString("id")?.takeIf { s -> s.isNotBlank() } }
                    val mStr = names.take(2).joinToString(", ")
                    return Wave2DeviceResult("LM Studio AI Server", "", if (mStr.isNotBlank()) "LM Studio ($mStr)" else "LM Studio LLM API", aiUnauth = true, aiPort = 1234)
                }
            }
        }
        if (8188 in openPorts) {
            getJson("http://$ip:8188/system_stats")?.let { j ->
                if (j.has("system") || j.has("devices")) {
                    return Wave2DeviceResult("ComfyUI AI Server", "", "ComfyUI Diffusion Server", aiUnauth = true, aiPort = 8188)
                }
            }
        }
        if (7860 in openPorts) {
            try {
                val conn = (URL("http://$ip:7860/sdapi/v1/sd-models").openConnection() as HttpURLConnection).apply { connectTimeout = 1000; readTimeout = 1000 }
                if (conn.responseCode in 200..299) {
                    val txt = conn.inputStream.bufferedReader().readText().trim()
                    conn.disconnect()
                    if (txt.startsWith("[")) {
                        return Wave2DeviceResult("Stable Diffusion WebUI", "", "Automatic1111/Forge Diffusion API", aiUnauth = true, aiPort = 7860)
                    }
                } else conn.disconnect()
            } catch (_: Exception) {}
        }
        for (p in listOf(8000, 8080)) {
            if (p in openPorts) {
                getJson("http://$ip:$p/v1/models")?.let { j ->
                    if (j.optString("object") == "list" && j.has("data")) {
                        return Wave2DeviceResult("OpenAI-Compatible LLM", "", "vLLM / LocalAI Inference API", aiUnauth = true, aiPort = p)
                    }
                }
            }
        }
        if (3000 in openPorts) {
            getJson("http://$ip:3000/api/config")?.let { j ->
                if ("ollama" in j.toString().lowercase() || "open webui" in j.optString("name").lowercase()) {
                    return Wave2DeviceResult("Open WebUI AI Hub", j.optString("name", "Open WebUI"), "Open WebUI ${j.optString("version")}".trim(), aiUnauth = false, aiPort = 3000)
                }
            }
        }

        if (80 in openPorts) {
            getJson("http://$ip/shelly")?.let { j ->
                if ((j.has("app") || j.has("model") || j.has("type")) && (j.has("mac") || j.has("gen") || j.has("ver") || j.has("fw"))) {
                    val sName = j.optString("name", "").trim()
                    val sModel = j.optString("model", j.optString("app", j.optString("type", "Shelly"))).trim()
                    val sFw = j.optString("ver", j.optString("fw", "")).substringBefore("/").trim()
                    val gen = j.optInt("gen", 0)
                    val mac = OuiLookup.normalizeMac(j.optString("mac", ""))
                    val gStr = if (gen > 0) "Gen$gen " else ""
                    return Wave2DeviceResult(
                        type = "Shelly Smart Device",
                        name = sName.ifBlank { "Shelly $sModel" },
                        model = "Shelly $gStr$sModel" + if (sFw.isNotBlank()) " · fw $sFw" else "",
                        vendor = "Shelly / Allterco",
                        mac = mac
                    )
                }
            }
            getJson("http://$ip/json/info")?.let { j ->
                if (j.has("leds") && j.has("ver")) {
                    val wName = j.optString("name", "WLED").trim()
                    val wVer = j.optString("ver", "").trim()
                    val cnt = j.optJSONObject("leds")?.optInt("count", 0) ?: 0
                    return Wave2DeviceResult(
                        type = "WLED Controller",
                        name = wName,
                        model = if (cnt > 0) "WLED v$wVer ($cnt LEDs)" else "WLED v$wVer"
                    )
                }
            }
            getJson("http://$ip/api/0/config")?.let { j ->
                if (j.has("bridgeid") && j.has("swversion")) {
                    val hName = j.optString("name", "Philips Hue Bridge").trim()
                    val hMod = j.optString("modelid", "BSB002").trim()
                    val hSw = j.optString("swversion", "").trim()
                    val mac = OuiLookup.normalizeMac(j.optString("mac", ""))
                    return Wave2DeviceResult(
                        type = "Philips Hue Bridge",
                        name = hName,
                        model = "Philips Hue $hMod · fw $hSw",
                        vendor = "Signify (Philips Hue)",
                        mac = mac
                    )
                }
            }
        }
        return null
    }

    // ------------------------------------------------------------------
    // 4. Enterprise Security Probes (MongoDB :27017, Cisco Smart Install :4786)
    // ------------------------------------------------------------------
    fun checkWave2SecurityProbes(ip: String, openPorts: Set<Int>): List<SecurityFinding> {
        val findings = mutableListOf<SecurityFinding>()
        if (27017 in openPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, 27017), 1200)
                    s.soTimeout = 1200
                    fun buildOpQuery(reqId: Int, cmd: String): ByteArray {
                        val cmdBytes = cmd.toByteArray(Charsets.US_ASCII)
                        val docLen = 4 + 1 + cmdBytes.size + 1 + 4 + 1
                        val doc = ByteArrayOutputStream().apply {
                            write(byteArrayOf((docLen and 0xFF).toByte(), (docLen shr 8).toByte(), 0, 0))
                            write(0x10); write(cmdBytes); write(0x00)
                            write(byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x00))
                        }.toByteArray()
                        val coll = "admin.\$cmd\u0000".toByteArray(Charsets.US_ASCII)
                        val bodyLen = 4 + coll.size + 8 + doc.size
                        val totalLen = 16 + bodyLen
                        return ByteArrayOutputStream().apply {
                            fun writeLe32(v: Int) = write(byteArrayOf((v and 0xFF).toByte(), ((v shr 8) and 0xFF).toByte(), ((v shr 16) and 0xFF).toByte(), ((v shr 24) and 0xFF).toByte()))
                            writeLe32(totalLen); writeLe32(reqId); writeLe32(0); writeLe32(2004)
                            writeLe32(0); write(coll); writeLe32(0); writeLe32(-1); write(doc)
                        }.toByteArray()
                    }
                    s.getOutputStream().write(buildOpQuery(1, "listDatabases"))
                    val buf = ByteArray(2048)
                    val n = s.getInputStream().read(buf)
                    if (n > 20) {
                        val txt = String(buf, 0, n, Charsets.ISO_8859_1).lowercase()
                        if ("databases" in txt && "unauthorized" !in txt && "requires authentication" !in txt) {
                            findings.add(
                                SecurityFinding(
                                    severity = RiskLevel.CRITICAL,
                                    category = "Unauthenticated Database",
                                    title = "Unauthenticated MongoDB database exposed (:27017)",
                                    detail = "MongoDB on TCP 27017 answered listDatabases without authentication.",
                                    port = 27017,
                                    explanation = "This MongoDB instance allows any host on the LAN to list, read, modify, or wipe databases without credentials.",
                                    impact = "Complete data exposure or ransomware/data-wiping risk if reached by a compromised host.",
                                    recommendation = "Enable 'security.authorization: enabled' in mongod.conf, create admin users, and bind to 127.0.0.1."
                                )
                            )
                        }
                    }
                }
            } catch (_: Exception) {}
        }

        if (4786 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.CRITICAL,
                    category = "Switch Vulnerability",
                    title = "Cisco Smart Install port exposed (:4786 — CVE-2018-0171)",
                    detail = "TCP 4786 (Cisco Smart Install protocol) is open on this host.",
                    port = 4786,
                    explanation = "Cisco Smart Install (TCP 4786) has critical unauthenticated remote code execution and config-download vulnerabilities (CVE-2018-0171).",
                    impact = "Attackers can steal switch configs, change passwords, or execute arbitrary code without authentication.",
                    recommendation = "Disable Smart Install immediately ('no vstack' in Cisco IOS) and restrict management VLAN access."
                )
            )
        }
        return findings
    }

    // ------------------------------------------------------------------
    // 5. UPnP IGD Internet Port-Forwarding Auditor
    // ------------------------------------------------------------------
    fun parseUpnpPortMappingXml(xml: String): UpnpPortForward? {
        fun tagVal(name: String): String =
            Regex("<(?:[a-zA-Z0-9_-]+:)?$name[^>]*>([^<]*)</(?:[a-zA-Z0-9_-]+:)?$name>", RegexOption.IGNORE_CASE)
                .find(xml)?.groupValues?.get(1)?.trim().orEmpty()
        val extPort = tagVal("NewExternalPort").toIntOrNull() ?: return null
        val client = tagVal("NewInternalClient")
        if (extPort <= 0 || client.isBlank()) return null
        val intPort = tagVal("NewInternalPort").toIntOrNull() ?: extPort
        val proto = tagVal("NewProtocol").ifBlank { "TCP" }.uppercase()
        val desc = tagVal("NewPortMappingDescription").take(80)
        val enabled = tagVal("NewEnabled").let { it.isBlank() || it == "1" || it.equals("true", true) }
        val lease = tagVal("NewLeaseDuration").toIntOrNull() ?: 0
        return UpnpPortForward(
            protocol = proto,
            externalPort = extPort,
            internalClient = client,
            internalPort = intPort,
            description = desc,
            enabled = enabled,
            leaseSec = lease
        )
    }

    fun auditUpnpPortForwards(gatewayIp: String = ""): List<UpnpPortForward> {
        val forwards = mutableListOf<UpnpPortForward>()
        val locations = linkedSetOf<String>()
        val m1 = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n".toByteArray()
        val m2 = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n".toByteArray()
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 300 }
            val mcast = InetAddress.getByName("239.255.255.250")
            for (req in listOf(m1, m2)) {
                try { sock.send(DatagramPacket(req, req.size, mcast, 1900)) } catch (_: Exception) {}
                if (gatewayIp.isNotBlank()) {
                    try { sock.send(DatagramPacket(req, req.size, InetAddress.getByName(gatewayIp), 1900)) } catch (_: Exception) {}
                }
            }
            val end = System.currentTimeMillis() + 1400
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < end) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val txt = String(pkt.data, 0, pkt.length, Charsets.UTF_8)
                    for (ln in txt.lines()) {
                        if (ln.startsWith("location:", ignoreCase = true)) {
                            val loc = ln.substringAfter(":").trim()
                            if (loc.startsWith("http", ignoreCase = true)) locations.add(loc)
                        }
                    }
                } catch (_: Exception) {}
            }
        } catch (_: Exception) {
        } finally {
            sock?.close()
        }

        val controls = linkedSetOf<Pair<String, String>>()
        for (loc in locations.take(3)) {
            try {
                val conn = (URL(loc).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 1500
                    readTimeout = 1500
                }
                val xml = conn.inputStream.bufferedReader().readText().take(65536)
                conn.disconnect()
                val svcRx = Regex("<service>(.*?)</service>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                for (m in svcRx.findAll(xml)) {
                    val block = m.groupValues[1]
                    val stype = Regex("<serviceType>(.*?)</serviceType>", RegexOption.IGNORE_CASE).find(block)?.groupValues?.get(1)?.trim().orEmpty()
                    val curl = Regex("<controlURL>(.*?)</controlURL>", RegexOption.IGNORE_CASE).find(block)?.groupValues?.get(1)?.trim().orEmpty()
                    if (("WANIPConnection" in stype || "WANPPPConnection" in stype) && curl.isNotBlank()) {
                        val resolved = URI(loc).resolve(curl).toString()
                        controls.add(resolved to stype)
                    }
                }
            } catch (_: Exception) {}
        }

        val seen = hashSetOf<String>()
        for ((ctrlUrl, stype) in controls.take(2)) {
            for (idx in 0 until 64) {
                try {
                    val soap = """<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetGenericPortMappingEntry xmlns:u="$stype"><NewPortMappingIndex>$idx</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>"""
                    val conn = (URL(ctrlUrl).openConnection() as HttpURLConnection).apply {
                        requestMethod = "POST"
                        doOutput = true
                        connectTimeout = 1200
                        readTimeout = 1200
                        setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
                        setRequestProperty("SOAPAction", "\"$stype#GetGenericPortMappingEntry\"")
                    }
                    conn.outputStream.use { it.write(soap.toByteArray(Charsets.UTF_8)) }
                    if (conn.responseCode !in 200..299) { conn.disconnect(); break }
                    val rxml = conn.inputStream.bufferedReader().readText().take(16384)
                    conn.disconnect()
                    val parsed = parseUpnpPortMappingXml(rxml) ?: break
                    val key = "${parsed.protocol}:${parsed.externalPort}->${parsed.internalClient}:${parsed.internalPort}"
                    if (seen.add(key)) forwards.add(parsed)
                } catch (_: Exception) {
                    break
                }
            }
        }
        return forwards
    }
}
