package io.github.mrlundaa.lanscan.engine

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Full offline 38,900+ IEEE OUI/MAC vendor lookup (loaded lazily from assets/oui.txt.gz),
 * randomized MAC detection, MAC harvesting from mDNS/TXT strings, and best-effort ARP reader.
 * 100% local — zero internet access or cloud lookups.
 */
object OuiLookup {

    @Volatile
    private var fullMap: Map<String, String>? = null
    private val loadLock = Any()

    private val FALLBACK_MAP: Map<String, String> = mapOf(
        "BC2411" to "Proxmox Server Solutions GmbH",
        "525400" to "QEMU / KVM",
        "000C29" to "VMware",
        "005056" to "VMware",
        "B827EB" to "Raspberry Pi Foundation",
        "DC A632".replace(" ", "") to "Raspberry Pi Trading",
        "E45F01" to "Raspberry Pi Trading",
        "001132" to "Synology",
        "00089B" to "QNAP Systems",
        "245EBE" to "QNAP Systems",
        "0005CD" to "D&M Holdings (Denon/Marantz)",
        "000678" to "D&M Holdings (Marantz/Denon)",
        "68EC8A" to "IKEA of Sweden AB",
        "64CBE9" to "LG Innotek",
        "001788" to "Philips Lighting BV",
        "ECB5FA" to "Signify (Philips Hue)",
        "18C04D" to "GIGA-BYTE TECHNOLOGY",
        "2C2617" to "Bambu Lab"
    )

    private val MAC_COLON_RE = Regex("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
    private val MAC_KV_RE = Regex("(?:ethmac|wifimac|deviceid|mac)=([0-9a-fA-F:]{12,17})", RegexOption.IGNORE_CASE)

    fun ensureLoaded(context: Context) {
        if (fullMap != null) return
        synchronized(loadLock) {
            if (fullMap != null) return
            val loaded = HashMap<String, String>(42000)
            try {
                context.assets.open("oui.txt").use { raw ->
                    BufferedReader(InputStreamReader(raw, Charsets.UTF_8)).use { reader ->
                        var line = reader.readLine()
                        while (line != null) {
                            val sp = line.indexOf(' ')
                            if (sp == 6 && line.length > 7) {
                                loaded[line.substring(0, 6)] = line.substring(7).trim()
                            }
                            line = reader.readLine()
                        }
                    }
                }
            } catch (_: Exception) {
                loaded.putAll(FALLBACK_MAP)
            }
            fullMap = if (loaded.isNotEmpty()) loaded else FALLBACK_MAP
        }
    }

    fun lookupVendor(mac: String): String {
        val hex = mac.trim().uppercase().replace(":", "").replace("-", "")
        if (hex.length < 6) return ""
        val prefix = hex.substring(0, 6)
        val table = fullMap ?: FALLBACK_MAP
        table[prefix]?.let { return it }
        // Check locally administered bit (bit 1 of first octet) -> Randomized / Private MAC
        val firstOctet = prefix.substring(0, 2).toIntOrNull(16) ?: return ""
        if ((firstOctet and 0x02) != 0 && (firstOctet and 0x01) == 0) {
            return "Randomized MAC (Private)"
        }
        return ""
    }

    /** Extract a valid MAC address from mDNS instance names ("[b8:27:eb:a8:75:32]") or TXT records ("ethmac=..."). */
    fun extractMacFromText(text: String): String {
        if (text.isBlank()) return ""
        MAC_KV_RE.find(text)?.groupValues?.get(1)?.let { raw ->
            val norm = normalizeMac(raw)
            if (norm.isNotBlank()) return norm
        }
        MAC_COLON_RE.find(text)?.value?.let { raw ->
            val norm = normalizeMac(raw)
            if (norm.isNotBlank()) return norm
        }
        return ""
    }

    fun normalizeMac(raw: String): String {
        val hex = raw.trim().lowercase().replace(":", "").replace("-", "")
        if (hex.length != 12 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) return ""
        if (hex == "000000000000" || hex == "ffffffffffff") return ""
        return (0 until 12 step 2).joinToString(":") { hex.substring(it, it + 2) }
    }

    /** Best-effort local ARP / neighbor table reader (works on Android 8-10 and some ROMs; safe no-op on locked-down Android 11+). */
    fun readArpTable(): Map<String, String> {
        val out = mutableMapOf<String, String>()
        try {
            val f = File("/proc/net/arp")
            if (f.canRead()) {
                f.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 4) {
                        val mac = normalizeMac(cols[3])
                        if (mac.isNotBlank()) out[cols[0]] = mac
                    }
                }
            }
        } catch (_: Exception) {}
        if (out.isEmpty()) {
            try {
                val p = ProcessBuilder("/system/bin/ip", "neigh", "show").redirectErrorStream(true).start()
                val text = p.inputStream.bufferedReader().readText()
                p.waitFor()
                for (line in text.lines()) {
                    val parts = line.trim().split(Regex("\\s+"))
                    val llIdx = parts.indexOf("lladdr")
                    if (parts.isNotEmpty() && llIdx > 0 && llIdx + 1 < parts.size) {
                        val mac = normalizeMac(parts[llIdx + 1])
                        if (mac.isNotBlank() && "." in parts[0]) out[parts[0]] = mac
                    }
                }
            } catch (_: Exception) {}
        }
        return out
    }
}
