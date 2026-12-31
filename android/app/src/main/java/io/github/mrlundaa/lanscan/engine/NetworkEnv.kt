package io.github.mrlundaa.lanscan.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import java.net.Inet4Address

object NetworkEnv {

    const val MAX_TARGET_HOSTS = 65536
    const val LARGE_SUBNET_THRESHOLD = 1024

    fun detectActiveNetwork(context: Context): NetworkEnvInfo? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        val network = cm.activeNetwork ?: return null
        val caps = cm.getNetworkCapabilities(network)
        val lp = cm.getLinkProperties(network) ?: return null

        val v4Link = lp.linkAddresses.firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress }
            ?: return null
        val ipStr = v4Link.address.hostAddress ?: return null
        val prefix = v4Link.prefixLength.coerceIn(16, 30)

        val ipInt = ipv4ToInt(ipStr)
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        val netInt = ipInt and mask
        val bcastInt = netInt or mask.inv()
        val firstHost = intToIpv4(netInt + 1)
        val lastHost = intToIpv4(bcastInt - 1)
        val rangeStr = "$firstHost-$lastHost"

        val gateway = lp.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress.orEmpty()

        val dnsServers = lp.dnsServers
            .filterIsInstance<Inet4Address>()
            .mapNotNull { it.hostAddress }
            .filter { !it.startsWith("127.") }
            .distinct()

        val domain = lp.domains?.split(",", " ")?.firstOrNull { it.isNotBlank() }?.trim() ?: "lan"
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isEth = caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true
        val transportType = when {
            isWifi -> "Wi-Fi"
            isEth -> "Ethernet"
            else -> "LAN"
        }
        val ifaceName = lp.interfaceName ?: transportType

        var rssi: Int? = null
        var linkSpeed: Int? = null
        var freq: Int? = null
        var channel: Int? = null
        var wifiStd = ""

        if (isWifi) {
            try {
                val wifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    (caps?.transportInfo as? WifiInfo)
                        ?: @Suppress("DEPRECATION") (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
                } else {
                    @Suppress("DEPRECATION")
                    (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
                }
                if (wifiInfo != null) {
                    if (wifiInfo.rssi in -120..-1) rssi = wifiInfo.rssi
                    if (wifiInfo.linkSpeed > 0) linkSpeed = wifiInfo.linkSpeed
                    if (wifiInfo.frequency > 2000) {
                        freq = wifiInfo.frequency
                        channel = frequencyToChannel(wifiInfo.frequency)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        wifiStd = when (wifiInfo.wifiStandard) {
                            ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4 (802.11n)"
                            ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5 (802.11ac)"
                            ScanResult.WIFI_STANDARD_11AX -> "Wi-Fi 6 (802.11ax)"
                            ScanResult.WIFI_STANDARD_11BE -> "Wi-Fi 7 (802.11be)"
                            else -> ""
                        }
                    }
                }
            } catch (_: Exception) {}
        }

        return NetworkEnvInfo(
            interfaceName = ifaceName,
            localIp = ipStr,
            prefixLen = prefix,
            rangeStr = rangeStr,
            gatewayIp = gateway,
            dnsServers = dnsServers,
            dnsDomain = domain,
            transportType = transportType,
            wifiRssiDbm = rssi,
            wifiLinkSpeedMbps = linkSpeed,
            wifiFrequencyMhz = freq,
            wifiChannel = channel,
            wifiStandard = wifiStd
        )
    }

    private fun frequencyToChannel(freqMhz: Int): Int? = when {
        freqMhz == 2484 -> 14
        freqMhz in 2412..2472 -> (freqMhz - 2407) / 5
        freqMhz in 5170..5825 -> (freqMhz - 5000) / 5
        freqMhz in 5955..7115 -> (freqMhz - 5950) / 5
        else -> null
    }

    fun subnetBroadcast(env: NetworkEnvInfo?): String {
        if (env == null || env.localIp.isBlank()) return ""
        return try {
            val ipInt = ipv4ToInt(env.localIp)
            val prefix = env.prefixLen.coerceIn(16, 30)
            val mask = -1 shl (32 - prefix)
            intToIpv4((ipInt and mask) or mask.inv())
        } catch (_: Exception) { "" }
    }

    fun localSlash24Range(ip: String): String = try {
        val ipInt = ipv4ToInt(ip)
        val net24 = ipInt and 0xFFFFFF00.toInt()
        "${intToIpv4(net24 + 1)}-${intToIpv4(net24 + 254)}"
    } catch (_: Exception) { "" }

    /** O(1) host count estimate for UI badges & large-subnet warnings (no giant list allocation). */
    fun countTargetIps(target: String): Int {
        val cleaned = target.trim()
        if (cleaned.isEmpty()) return 0
        var total = 0L
        for (part in cleaned.split(Regex("[,;\\s]+"))) {
            val tok = part.trim()
            if (tok.isEmpty()) continue
            try {
                total += when {
                    "/" in tok -> {
                        val (base, prefStr) = tok.split("/", limit = 2)
                        ipv4ToInt(base)
                        val prefix = prefStr.toIntOrNull() ?: continue
                        if (prefix !in 16..32) continue
                        if (prefix == 32) 1L else ((1L shl (32 - prefix)) - 2L).coerceAtLeast(1L)
                    }
                    "-" in tok -> {
                        val (left, right) = tok.split("-", limit = 2)
                        val s = ipv4ToInt(left.trim()).toLong() and 0xFFFFFFFFL
                        val endStr = if ("." in right) right.trim() else left.trim().substringBeforeLast(".") + "." + right.trim()
                        val e = ipv4ToInt(endStr).toLong() and 0xFFFFFFFFL
                        if (e >= s) (e - s + 1L) else 0L
                    }
                    else -> {
                        ipv4ToInt(tok)
                        1L
                    }
                }
            } catch (_: Exception) {
                return 0
            }
        }
        return total.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    /** Parse target into compact LongRange blocks (supports up to /16 = 65,536 addresses cleanly). */
    fun parseTargetRanges(target: String): List<LongRange> {
        val cleaned = target.trim()
        if (cleaned.isEmpty()) return emptyList()
        val ranges = mutableListOf<LongRange>()
        var total = 0L

        for (part in cleaned.split(Regex("[,;\\s]+"))) {
            val tok = part.trim()
            if (tok.isEmpty()) continue
            val r: LongRange = when {
                "/" in tok -> {
                    val (base, prefStr) = tok.split("/", limit = 2)
                    val prefix = prefStr.toIntOrNull()
                        ?: throw IllegalArgumentException("Invalid CIDR: $tok")
                    if (prefix !in 16..32) {
                        throw IllegalArgumentException("CIDR /$prefix is outside supported LAN range (/16–/32, max $MAX_TARGET_HOSTS hosts)")
                    }
                    val ipInt = ipv4ToInt(base)
                    val mask = if (prefix == 32) -1 else (-1 shl (32 - prefix))
                    val netL = (ipInt and mask).toLong() and 0xFFFFFFFFL
                    val bcastL = ((ipInt and mask) or mask.inv()).toLong() and 0xFFFFFFFFL
                    if (prefix == 32) netL..netL else (netL + 1L)..(bcastL - 1L)
                }
                "-" in tok -> {
                    val (left, right) = tok.split("-", limit = 2)
                    val startInt = ipv4ToInt(left.trim())
                    val endStr = if ("." in right) right.trim() else {
                        left.trim().substringBeforeLast(".") + "." + right.trim()
                    }
                    val endInt = ipv4ToInt(endStr)
                    val s = startInt.toLong() and 0xFFFFFFFFL
                    val e = endInt.toLong() and 0xFFFFFFFFL
                    if (e < s) throw IllegalArgumentException("Invalid IP range: $tok")
                    s..e
                }
                else -> {
                    val v = ipv4ToInt(tok).toLong() and 0xFFFFFFFFL
                    v..v
                }
            }
            val size = r.last - r.first + 1L
            total += size
            if (total > MAX_TARGET_HOSTS) {
                throw IllegalArgumentException("Range $tok exceeds $MAX_TARGET_HOSTS hosts (max /16 subnet)")
            }
            ranges.add(r)
        }
        return ranges
    }

    fun ipInRanges(ip: String, ranges: List<LongRange>): Boolean {
        if (ranges.isEmpty()) return true
        val v = try { ipv4ToInt(ip).toLong() and 0xFFFFFFFFL } catch (_: Exception) { return false }
        return ranges.any { v in it }
    }

    fun parseTargetIps(target: String): List<String> {
        val ranges = parseTargetRanges(target)
        if (ranges.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()
        for (r in ranges) {
            var cur = r.first
            while (cur <= r.last) {
                out.add(intToIpv4(cur.toInt()))
                cur++
            }
        }
        return out.toList()
    }

    fun ipv4ToInt(ip: String): Int {
        val parts = ip.trim().split(".")
        if (parts.size != 4) throw IllegalArgumentException("Invalid IPv4: $ip")
        var res = 0
        for (p in parts) {
            val v = p.toIntOrNull() ?: throw IllegalArgumentException("Invalid IPv4: $ip")
            if (v !in 0..255) throw IllegalArgumentException("Invalid IPv4: $ip")
            res = (res shl 8) or v
        }
        return res
    }

    fun intToIpv4(v: Int): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
}
