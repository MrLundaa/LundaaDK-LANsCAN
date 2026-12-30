package io.github.mrlundaa.lanscan.engine

import java.io.File

/**
 * Offline compact OUI/MAC vendor database + randomized MAC detection + best-effort ARP table reader.
 * Works 100% locally with zero internet access or cloud lookups.
 */
object OuiLookup {

    private val OUI_MAP: Map<String, String> = mapOf(
        // Networking: Ubiquiti, MikroTik, Cisco, Netgear, TP-Link, ASUS, AVM/FRITZ!Box, Linksys
        "00:15:6D" to "Ubiquiti", "00:27:22" to "Ubiquiti", "04:18:D6" to "Ubiquiti",
        "18:E8:29" to "Ubiquiti", "24:5A:4C" to "Ubiquiti", "24:A4:3C" to "Ubiquiti",
        "44:D9:E7" to "Ubiquiti", "68:72:51" to "Ubiquiti", "68:D7:9A" to "Ubiquiti",
        "70:A7:41" to "Ubiquiti", "74:83:C2" to "Ubiquiti", "74:AC:B9" to "Ubiquiti",
        "78:45:58" to "Ubiquiti", "78:8A:20" to "Ubiquiti", "80:2A:A8" to "Ubiquiti",
        "9C:05:D6" to "Ubiquiti", "AC:8B:A9" to "Ubiquiti", "B4:FB:E4" to "Ubiquiti",
        "D0:21:F9" to "Ubiquiti", "DC:9F:DB" to "Ubiquiti", "E0:63:DA" to "Ubiquiti",
        "E4:38:83" to "Ubiquiti", "F0:9F:C2" to "Ubiquiti", "F4:92:BF" to "Ubiquiti",
        "FC:EC:DA" to "Ubiquiti",
        "00:0C:42" to "MikroTik", "08:55:31" to "MikroTik", "18:FD:74" to "MikroTik",
        "2C:C8:1B" to "MikroTik", "48:8F:5A" to "MikroTik", "48:A9:8A" to "MikroTik",
        "4C:5E:0C" to "MikroTik", "64:D1:54" to "MikroTik", "6C:3B:6B" to "MikroTik",
        "74:4D:28" to "MikroTik", "78:9A:18" to "MikroTik", "B8:69:F4" to "MikroTik",
        "C4:AD:34" to "MikroTik", "CC:2D:E0" to "MikroTik", "D4:01:C3" to "MikroTik",
        "D4:CA:6D" to "MikroTik", "DC:2C:6E" to "MikroTik", "E4:8D:8C" to "MikroTik",
        "00:04:0E" to "AVM FRITZ!Box", "24:65:11" to "AVM FRITZ!Box", "34:31:C4" to "AVM FRITZ!Box",
        "38:10:D5" to "AVM FRITZ!Box", "3C:A6:2F" to "AVM FRITZ!Box", "9C:C7:A6" to "AVM FRITZ!Box",
        "C8:0E:14" to "AVM FRITZ!Box", "DC:39:6F" to "AVM FRITZ!Box", "E0:28:6D" to "AVM FRITZ!Box",
        "00:1B:2F" to "Netgear", "20:E5:2A" to "Netgear", "28:C6:8E" to "Netgear",
        "44:94:FC" to "Netgear", "6C:B0:CE" to "Netgear", "84:1B:5E" to "Netgear",
        "A0:04:60" to "Netgear", "C0:3F:0E" to "Netgear", "E0:46:9A" to "Netgear",
        "14:CC:20" to "TP-Link", "1C:3B:F3" to "TP-Link", "30:B5:C2" to "TP-Link",
        "50:C7:BF" to "TP-Link", "54:AF:97" to "TP-Link", "60:E3:27" to "TP-Link",
        "74:DA:88" to "TP-Link", "98:DA:C4" to "TP-Link", "AC:84:C6" to "TP-Link",
        "B0:BE:76" to "TP-Link", "C0:06:C3" to "TP-Link", "D8:07:B6" to "TP-Link",
        "E8:48:B8" to "TP-Link", "F4:F2:6D" to "TP-Link",
        "00:0C:6E" to "ASUSTeK", "04:D4:C4" to "ASUSTeK", "10:7B:44" to "ASUSTeK",
        "1C:87:2C" to "ASUSTeK", "2C:FD:A1" to "ASUSTeK", "30:85:A9" to "ASUSTeK",
        "38:D5:47" to "ASUSTeK", "50:46:5D" to "ASUSTeK", "70:8B:CD" to "ASUSTeK",
        "AC:9E:17" to "ASUSTeK", "B0:6E:BF" to "ASUSTeK", "F4:6D:04" to "ASUSTeK",
        "00:1A:A1" to "Cisco", "00:1B:D5" to "Cisco", "00:26:0B" to "Cisco", "F4:CF:E2" to "Cisco",

        // Audio & AV Receivers: Denon/Marantz (D&M Holdings), Sonos, Yamaha, Onkyo, Bose, Harman
        "00:05:CD" to "D&M Holdings (Denon/Marantz)", "00:06:78" to "D&M Holdings (Marantz/Denon)",
        "00:19:99" to "Denon", "00:A0:DE" to "Yamaha", "AC:44:F2" to "Yamaha",
        "00:09:B0" to "Onkyo", "00:0E:58" to "Sonos", "34:7E:5C" to "Sonos",
        "48:A6:B8" to "Sonos", "54:2A:1B" to "Sonos", "5C:AA:FD" to "Sonos",
        "78:28:CA" to "Sonos", "94:9F:3E" to "Sonos", "B8:E9:37" to "Sonos",
        "C4:38:75" to "Sonos", "F0:F6:C1" to "Sonos",
        "04:52:C7" to "Bose", "08:DF:1F" to "Bose", "2C:41:A1" to "Bose",
        "60:AB:D2" to "Bose", "78:DB:2F" to "Bose", "C8:7B:23" to "Bose",
        "00:09:A7" to "Bang & Olufsen", "70:5E:55" to "Bang & Olufsen",

        // Storage & NAS: Synology, QNAP, ASUSTOR, Western Digital
        "00:11:32" to "Synology", "90:09:D0" to "Synology",
        "00:08:9B" to "QNAP", "24:5E:BE" to "QNAP",
        "10:BF:48" to "ASUSTOR", "00:90:A9" to "Western Digital",

        // Servers, Hypervisors & SBCs: VMware, QEMU/Proxmox, Raspberry Pi, Supermicro, Dell, HPE
        "00:0C:29" to "VMware", "00:50:56" to "VMware", "00:05:69" to "VMware",
        "52:54:00" to "QEMU / KVM", "BC:24:11" to "Proxmox VE", "00:16:3E" to "Xen",
        "28:CD:C1" to "Raspberry Pi", "2C:CF:67" to "Raspberry Pi", "B8:27:EB" to "Raspberry Pi",
        "D8:3A:DD" to "Raspberry Pi", "DC:A6:32" to "Raspberry Pi", "E4:5F:01" to "Raspberry Pi",
        "00:25:90" to "Supermicro", "0C:C4:7A" to "Supermicro", "AC:1F:6B" to "Supermicro",
        "00:14:22" to "Dell", "18:03:73" to "Dell", "B8:CA:3A" to "Dell", "F8:B1:56" to "Dell",

        // Smart Home & IoT: Philips Hue/Signify, Espressif, Shelly, Tuya, iRobot, Roborock, Aqara, Nest/Google
        "00:17:88" to "Philips Hue (Signify)", "EC:B5:FA" to "Philips Hue (Signify)",
        "08:3A:F2" to "Espressif (ESP)", "18:FE:34" to "Espressif (ESP)", "24:0A:C4" to "Espressif (ESP)",
        "24:62:AB" to "Espressif (ESP)", "24:6F:28" to "Espressif (ESP)", "30:AE:A4" to "Espressif (ESP)",
        "3C:61:05" to "Espressif (ESP)", "40:F5:20" to "Espressif (ESP)", "48:3F:DA" to "Espressif (ESP)",
        "5C:CF:7F" to "Espressif (ESP)", "7C:9E:BD" to "Espressif (ESP)", "84:CC:A8" to "Espressif (ESP)",
        "84:F3:EB" to "Espressif (ESP)", "A4:CF:12" to "Espressif (ESP)", "AC:67:B2" to "Espressif (ESP)",
        "B4:E6:2D" to "Espressif (ESP)", "BC:DD:C2" to "Espressif (ESP)", "C4:4F:33" to "Espressif (ESP)",
        "C8:2B:96" to "Espressif (ESP)", "CC:50:E3" to "Espressif (ESP)", "D8:A0:1D" to "Espressif (ESP)",
        "DC:4F:22" to "Espressif (ESP)", "EC:FA:BC" to "Espressif (ESP)", "F4:CF:A2" to "Espressif (ESP)",
        "80:64:6F" to "Shelly", "A8:03:2A" to "Shelly", "E8:DB:84" to "Shelly",
        "10:D5:61" to "Tuya Smart", "18:69:D8" to "Tuya Smart", "D8:1F:12" to "Tuya Smart",
        "50:14:79" to "iRobot (Roomba)", "74:C6:3B" to "iRobot (Roomba)", "80:A5:89" to "iRobot (Roomba)",
        "54:EF:44" to "Aqara / Lumi", "B0:4A:39" to "Roborock",
        "18:B4:30" to "Google Nest", "64:16:66" to "Google Nest", "D8:EB:46" to "Google",
        "3C:5A:B4" to "Google", "54:60:09" to "Google", "94:EB:2C" to "Google",
        "A4:77:33" to "Google", "F4:F5:D8" to "Google", "F4:F5:E8" to "Google",

        // TVs, Streaming & Gaming: Samsung, LG, Sony, Roku, Nintendo, Microsoft/Xbox
        "00:12:FB" to "Samsung", "08:D4:2B" to "Samsung", "14:49:E0" to "Samsung",
        "28:39:5E" to "Samsung", "50:56:BF" to "Samsung", "64:B3:10" to "Samsung",
        "78:BD:BC" to "Samsung", "8C:71:F8" to "Samsung", "A0:82:1F" to "Samsung",
        "BC:14:85" to "Samsung", "CC:07:AB" to "Samsung", "D0:03:DF" to "Samsung",
        "00:1C:62" to "LG Electronics", "00:E0:91" to "LG Electronics", "10:68:3F" to "LG Electronics",
        "20:3D:BD" to "LG Electronics", "3C:BD:D8" to "LG Electronics", "58:A2:B5" to "LG Electronics",
        "64:99:5D" to "LG Electronics", "78:5D:C8" to "LG Electronics", "A8:23:FE" to "LG Electronics",
        "B8:AD:3E" to "LG Electronics", "CC:2D:8C" to "LG Electronics",
        "08:05:81" to "Roku", "AC:3A:7A" to "Roku", "B0:A7:37" to "Roku", "D8:31:34" to "Roku",
        "00:1F:32" to "Nintendo", "04:03:D6" to "Nintendo", "34:AF:2C" to "Nintendo",
        "40:F4:07" to "Nintendo", "58:2F:40" to "Nintendo", "7C:BB:8A" to "Nintendo",
        "98:41:5C" to "Nintendo", "B8:AE:6E" to "Nintendo", "CC:FB:65" to "Nintendo",
        "00:1D:BA" to "Sony", "00:D9:D1" to "Sony Interactive (PlayStation)", "28:0D:FC" to "Sony Interactive (PlayStation)",
        "70:9E:29" to "Sony Interactive (PlayStation)", "AC:89:95" to "Sony Interactive (PlayStation)",
        "F8:46:1C" to "Sony Interactive (PlayStation)",
        "28:18:78" to "Microsoft", "50:1A:C5" to "Microsoft", "60:45:BD" to "Microsoft",
        "7C:1E:52" to "Microsoft", "98:5F:D3" to "Microsoft", "C8:3F:26" to "Microsoft",

        // Cameras & Security: Hikvision, Dahua, Reolink, Axis, Ring
        "18:68:CB" to "Hikvision", "28:57:BE" to "Hikvision", "44:19:B6" to "Hikvision",
        "54:C4:15" to "Hikvision", "C0:56:E3" to "Hikvision", "BC:AD:28" to "Hikvision",
        "3C:EF:8C" to "Dahua", "4C:11:BF" to "Dahua", "90:02:A9" to "Dahua", "E0:50:8B" to "Dahua",
        "EC:71:DB" to "Reolink", "00:40:8C" to "Axis Communications", "AC:CC:8E" to "Axis Communications",
        "34:3E:A4" to "Ring", "54:E0:19" to "Ring",

        // Printers & 3D Printers: HP, Brother, Epson, Canon, Bambu Lab
        "00:1E:0B" to "HP", "3C:D9:2B" to "HP", "64:51:06" to "HP", "A0:D3:C1" to "HP",
        "00:1B:A9" to "Brother", "30:05:5C" to "Brother", "3C:2A:F4" to "Brother", "B4:22:00" to "Brother",
        "00:00:48" to "Seiko Epson", "00:26:AB" to "Seiko Epson", "44:D2:44" to "Seiko Epson",
        "00:1E:8F" to "Canon", "18:0C:AC" to "Canon", "88:87:17" to "Canon",
        "2C:26:17" to "Bambu Lab",

        // VoIP: Yealink, Polycom, Grandstream
        "00:15:65" to "Yealink", "80:5E:0C" to "Yealink",
        "00:04:F2" to "Polycom", "00:0B:82" to "Grandstream", "C0:74:AD" to "Grandstream",

        // PCs, Motherboards, Apple & Mobile
        "00:1C:B3" to "Apple", "04:0C:CE" to "Apple", "14:10:9F" to "Apple", "28:CF:E9" to "Apple",
        "3C:15:C2" to "Apple", "60:03:08" to "Apple", "70:56:81" to "Apple", "8C:85:90" to "Apple",
        "A4:5E:60" to "Apple", "AC:BC:32" to "Apple", "D0:25:98" to "Apple", "F0:18:98" to "Apple",
        "00:1B:21" to "Intel", "3C:A9:F4" to "Intel", "48:51:B7" to "Intel", "68:05:CA" to "Intel",
        "8C:8D:28" to "Intel", "A4:4C:C8" to "Intel", "D8:BB:C1" to "Intel", "F8:63:3F" to "Intel",
        "00:E0:4C" to "Realtek", "1C:1B:0D" to "Gigabyte", "40:8D:5C" to "Gigabyte",
        "B4:2E:99" to "Gigabyte", "D8:5E:D3" to "Gigabyte", "00:D8:61" to "MSI",
        "4C:CC:6A" to "MSI", "D8:CB:8A" to "MSI", "00:1F:C6" to "ASUSTeK",
        "28:D2:44" to "Lenovo", "54:EE:75" to "Lenovo", "98:FA:9B" to "Lenovo"
    )

    fun lookupVendor(mac: String): String {
        val clean = mac.trim().uppercase().replace("-", ":")
        val parts = clean.split(":")
        if (parts.size < 3) return ""
        val prefix = "${parts[0]}:${parts[1]}:${parts[2]}"
        OUI_MAP[prefix]?.let { return it }
        // Check locally administered bit (bit 1 of first octet) -> Randomized / Private MAC
        val firstOctet = parts[0].toIntOrNull(16) ?: return ""
        if ((firstOctet and 0x02) != 0 && (firstOctet and 0x01) == 0) {
            return "Randomized MAC (Private)"
        }
        return ""
    }

    /** Best-effort local ARP table read (works on Android 8-10 and some devices; safe no-op on Android 11+). */
    fun readArpTable(): Map<String, String> {
        val out = mutableMapOf<String, String>()
        try {
            val f = File("/proc/net/arp")
            if (!f.canRead()) return out
            f.readLines().drop(1).forEach { line ->
                val cols = line.trim().split(Regex("\\s+"))
                if (cols.size >= 4) {
                    val ip = cols[0]
                    val mac = cols[3].lowercase()
                    if (mac.matches(Regex("([0-9a-f]{2}:){5}[0-9a-f]{2}")) && mac != "00:00:00:00:00:00") {
                        out[ip] = mac
                    }
                }
            }
        } catch (_: Exception) {
        }
        return out
    }
}
