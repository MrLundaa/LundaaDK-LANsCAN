package io.github.mrlundaa.lanscan.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import java.net.Inet4Address

object NetworkEnv {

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
                            4 -> "Wi-Fi 4 (802.11n)"
                            5 -> "Wi-Fi 5 (802.11ac)"
                            6 -> "Wi-Fi 6 (802.11ax)"
                            7 -> "Wi-Fi 6E / 7"
                            8 -> "Wi-Fi 7 (802.11be)"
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

    fun parseTargetIps(target: String): List<String> {
        val cleaned = target.trim()
        if (cleaned.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()

        for (part in cleaned.split(Regex("[,;\\s]+"))) {
            val tok = part.trim()
            if (tok.isEmpty()) continue
            when {
                "/" in tok -> {
                    val (base, prefStr) = tok.split("/", limit = 2)
                    val prefix = prefStr.toIntOrNull()?.coerceIn(20, 32)
                        ?: throw IllegalArgumentException("Invalid CIDR: $tok")
                    val ipInt = ipv4ToInt(base)
                    val mask = if (prefix == 32) -1 else (-1 shl (32 - prefix))
                    val netInt = ipInt and mask
                    val bcastInt = netInt or mask.inv()
                    val count = (bcastInt.toLong() and 0xFFFFFFFFL) - (netInt.toLong() and 0xFFFFFFFFL)
                    if (count > 4096) throw IllegalArgumentException("Range $tok exceeds 4096 hosts")
                    if (prefix == 32) {
                        out.add(intToIpv4(netInt))
                    } else {
                        for (v in (netInt + 1) until bcastInt) out.add(intToIpv4(v))
                    }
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
                    if (e - s + 1 > 4096) throw IllegalArgumentException("Range $tok exceeds 4096 hosts")
                    var cur = s
                    while (cur <= e) {
                        out.add(intToIpv4(cur.toInt()))
                        cur++
                    }
                }
                else -> {
                    ipv4ToInt(tok) // validates IPv4
                    out.add(tok)
                }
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
