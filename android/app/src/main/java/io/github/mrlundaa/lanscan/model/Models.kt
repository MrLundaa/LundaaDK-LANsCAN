package io.github.mrlundaa.lanscan.model

import java.net.InetAddress

enum class DeviceCategory(val key: String, val label: String, val shortLabel: String) {
    ROUTER_GW("router_gw", "Routers & Gateways", "Routers"),
    SWITCH_AP("switch_ap", "Switches & Wi-Fi APs", "Switches/APs"),
    DNS_SERVER("dns_server", "DNS Servers", "DNS Servers"),
    WEB_SERVER("web_server", "Web Servers & Proxies", "Web Servers"),
    SERVER("server", "Servers, VMs & Containers", "Servers/VMs"),
    GAME_SERVER("game_server", "Game Servers", "Game Servers"),
    STORAGE("storage", "NAS & Storage", "NAS/Storage"),
    WORKSTATION("workstation", "PCs & Laptops", "PCs/Laptops"),
    MOBILE("mobile", "Phones & Tablets", "Phones/Tablets"),
    TV_STREAMING("tv_streaming", "TVs & Streaming", "TV & Stream"),
    AUDIO_AV("audio_av", "Audio & AV Receivers", "Audio & AV"),
    GAMING("gaming", "Gaming Consoles", "Gaming"),
    CAMERA_SEC("camera_sec", "Cameras & Security", "Cameras/NVR"),
    SMARTHOME("smarthome", "Smart Home & Hubs", "Smart Home"),
    PRINTER("printer", "Printers & Scanners", "Printers"),
    PRINTER_3D("printer_3d", "3D Printers & CNC", "3D Printers"),
    VOIP_COMM("voip_comm", "VoIP & Intercoms", "VoIP/Phones"),
    POWER_IOT("power_iot", "UPS, Solar & Sensors", "Power/IoT"),
    UNKNOWN("unknown", "Uncategorized", "Unknown");

    companion object {
        fun fromKey(k: String?): DeviceCategory = when (k) {
            "network" -> ROUTER_GW
            "iot_printer" -> PRINTER
            else -> entries.firstOrNull { it.key == k } ?: UNKNOWN
        }
    }
}

data class CustomCategory(
    val id: String,
    val label: String,
    val shortLabel: String = label.take(14),
    val colorHex: String = "#6366F1"
)

data class PingResult(
    val ip: String,
    val sent: Int,
    val received: Int,
    val minMs: Double? = null,
    val avgMs: Double? = null,
    val maxMs: Double? = null,
    val summary: String = ""
)

data class BaselineHost(
    val ip: String,
    val mac: String = "",
    val bestName: String = "",
    val vendor: String = "",
    val categoryKey: String = "unknown",
    val openPorts: List<Int> = emptyList(),
    val riskLevelKey: String = "clean"
)

data class RememberedNetwork(
    val id: String,
    val name: String,
    val targetRange: String,
    val gatewayIp: String = "",
    val lastUpdated: String = "",
    val scanCount: Int = 1,
    val hosts: List<BaselineHost> = emptyList(),
    val scanMode: String = ""
)

enum class DiscoveryTag(val key: String, val shortLabel: String, val fullLabel: String) {
    DNS("dns", "DNS", "DNS / PTR"),
    MDNS("mdns", "mDNS", "mDNS / Bonjour"),
    WSDD("wsdd", "WSD", "WS-Discovery / ONVIF"),
    CAST("cast", "Cast", "Google Cast"),
    UBNT("ubnt", "UBNT", "Ubiquiti"),
    MNDP("mndp", "MNDP", "MikroTik MNDP"),
    SSDP("ssdp", "SSDP", "SSDP / UPnP"),
    NETBIOS("netbios", "SMB", "NetBIOS / SMB"),
    SNMP("snmp", "SNMP", "SNMP"),
    IPP("ipp", "IPP", "IPP Printer"),
    COCKPIT("cockpit", "Cockpit", "Cockpit"),
    TLS("tls", "TLS", "TLS Cert"),
    HTTP("http", "HTTP", "HTTP / Web"),
    MAIL("mail", "Mail", "Mail (SMTP/IMAP)"),
    DB("db", "DB", "Database / Cache"),
    GAME("game", "Game", "Game / Voice Server"),
    DNS_MISMATCH("dns_mismatch", "DNS!", "DNS Mismatch");
}

enum class RiskLevel(val key: String, val label: String, val order: Int, val guide: String) {
    CLEAN(
        "clean",
        "Clean",
        0,
        "No known security issues were detected on the scanned ports."
    ),
    LOW(
        "low",
        "Low",
        1,
        "Informational / low LAN risk — often expected on home or local devices (such as AV receiver control ports, local RDP, or factory certs), as long as it is not exposed to the internet."
    ),
    MEDIUM(
        "medium",
        "Medium",
        2,
        "Worth reviewing — legacy protocols, expiring certificates, or open services that may be unsafe on shared networks."
    ),
    HIGH(
        "high",
        "High",
        3,
        "Serious security weakness — plaintext admin protocols, broken CA encryption, or exposed sensitive services that should be secured."
    ),
    CRITICAL(
        "critical",
        "Critical",
        4,
        "Immediate attention recommended — unauthenticated admin/control access or passwordless remote desktop."
    );
}

enum class DiffStatus(val key: String, val label: String) {
    ONLINE("online", "Online"),
    NEW("new", "NEW"),
    CHANGED("changed", "CHANGED"),
    OFFLINE("offline", "OFFLINE");
}

enum class ThemeMode(val key: String, val label: String) {
    SYSTEM("system", "System"),
    LIGHT("light", "Light"),
    DARK("dark", "Dark");

    companion object {
        fun fromKey(k: String?): ThemeMode = entries.firstOrNull { it.key == k } ?: SYSTEM
    }
}

enum class ColorPalettePreset(val key: String, val label: String) {
    VIBRANT("vibrant", "Vibrant (Default)"),
    PASTEL("pastel", "Soft / Pastel"),
    NORD("nord", "Nord / Cool"),
    HIGH_CONTRAST("high_contrast", "High Contrast");

    companion object {
        fun fromKey(k: String?): ColorPalettePreset = entries.firstOrNull { it.key == k } ?: VIBRANT
    }
}

enum class ScanMode(val label: String) {
    FULL("Full Smart Scan"),
    QUICK("Quick Discovery (Fast)"),
    OT_SAFE("OT-Safe (Low-Impact)"),
    DEEP("Deep Scan (1–65535)");
}

data class NetworkEnvInfo(
    val interfaceName: String,
    val localIp: String,
    val prefixLen: Int,
    val rangeStr: String,
    val gatewayIp: String,
    val dnsServers: List<String>,
    val dnsDomain: String = "lan",
    val transportType: String = "LAN",
    val wifiRssiDbm: Int? = null,
    val wifiLinkSpeedMbps: Int? = null,
    val wifiFrequencyMhz: Int? = null,
    val wifiChannel: Int? = null,
    val wifiStandard: String = ""
)

data class TlsCertInfo(
    val cn: String = "",
    val sans: List<String> = emptyList(),
    val issuer: String = "",
    val organization: String = "",
    val notAfter: String = "",
    val daysLeft: Int? = null,
    val selfSigned: Boolean = false,
    val tlsVersion: String = ""
)

data class HttpProbeInfo(
    val scheme: String = "http",
    val status: Int = 0,
    val title: String = "",
    val server: String = "",
    val location: String = "",
    val authHeader: String = "",
    val hints: List<String> = emptyList()
)

data class ServiceInfo(
    val port: Int,
    val proto: String = "tcp",
    val serviceName: String = "",
    val banner: String = "",
    val tls: TlsCertInfo? = null,
    val http: HttpProbeInfo? = null
)

data class UpnpPortForward(
    val protocol: String = "TCP",
    val externalPort: Int = 0,
    val internalClient: String = "",
    val internalPort: Int = 0,
    val description: String = "",
    val enabled: Boolean = true,
    val leaseSec: Int = 0
)

data class SecurityFinding(
    val severity: RiskLevel,
    val category: String,
    val title: String,
    val detail: String,
    val port: Int? = null,
    val explanation: String = "",
    val impact: String = "",
    val recommendation: String = ""
)

data class HostRecord(
    val ip: String,
    val aliveProbe: Boolean = true,
    val probeMethod: String = "",
    val mac: String = "",
    val vendor: String = "",
    val rttMs: Double? = null,
    val ttl: Int? = null,
    val osGuess: String = "",
    val firewallStatus: String = "",
    val openCount: Int = 0,
    val closedCount: Int = 0,
    val filteredCount: Int = 0,

    val ptr: Map<String, List<String>> = emptyMap(),
    val mdnsHosts: List<String> = emptyList(),
    val mdnsServices: List<String> = emptyList(),
    val mdnsTxt: Map<String, String> = emptyMap(),
    val netbiosNames: List<String> = emptyList(),
    val ssdpFriendly: List<String> = emptyList(),
    val wsddInfo: String = "",
    val castName: String = "",
    val castModel: String = "",
    val ubntHostname: String = "",
    val ubntModel: String = "",
    val ubntFirmware: String = "",
    val mndpInfo: String = "",
    val snmpSysName: String = "",
    val snmpSysDescr: String = "",
    val snmpCommunity: String = "",
    val ippModel: String = "",
    val cockpitHostname: String = "",
    val klipperInfo: String = "",
    val smartDevice: String = "",
    val gameServer: String = "",
    val dbInfo: List<String> = emptyList(),
    val rsyncModules: List<String> = emptyList(),
    val rtspInfo: String = "",
    val upnpForwards: List<UpnpPortForward> = emptyList(),
    val switchPort: String = "",
    val upstreamSwitchIp: String = "",
    val upstreamPortName: String = "",
    val services: List<ServiceInfo> = emptyList(),
    val deepScanned: Boolean = false,

    val bestName: String = "",
    val summary: String = "",
    val category: DeviceCategory = DeviceCategory.UNKNOWN,
    val categoryOverride: String = "", // "" = Auto-detect, built-in key, or custom_<slug>
    val discoveryTags: List<DiscoveryTag> = emptyList(),
    val dnsMismatch: Boolean = false,
    val securityFindings: List<SecurityFinding> = emptyList(),
    val suppressedFindings: List<SecurityFinding> = emptyList(),
    val riskLevel: RiskLevel = RiskLevel.CLEAN,
    val riskScore: Int = 0,

    val customLabel: String = "",
    val notes: String = "",
    val diffStatus: DiffStatus = DiffStatus.ONLINE,
    val diffDetails: String = ""
) {
    fun displayName(): String = customLabel.ifBlank { bestName.ifBlank { "(Unnamed)" } }

    fun effectiveCategoryKey(validCustomIds: Set<String> = emptySet()): String {
        if (categoryOverride.isBlank()) return category.key
        if (categoryOverride.startsWith("custom_")) {
            return if (categoryOverride in validCustomIds) categoryOverride else category.key
        }
        return DeviceCategory.fromKey(categoryOverride).key
    }

    fun openPorts(): List<Int> = services.map { it.port }.distinct().sorted()

    fun webUrls(): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        val seen = mutableSetOf<String>()
        for (s in services) {
            val h = s.http ?: continue
            val isDefault = (h.scheme == "http" && s.port == 80) || (h.scheme == "https" && s.port == 443)
            val url = if (isDefault) "${h.scheme}://$ip" else "${h.scheme}://$ip:${s.port}"
            if (seen.add(url)) {
                val label = h.title.ifBlank { h.hints.firstOrNull() ?: h.scheme.uppercase() }
                out.add(":${s.port} — ${label.take(36)}" to url)
            }
        }
        if (cockpitHostname.isNotBlank()) {
            val url = "https://$ip:9090"
            if (seen.add(url)) out.add(":9090 — Cockpit" to url)
        }
        return out
    }

    fun hasSsh(): Boolean = services.any { it.port == 22 || it.port == 2222 || it.port == 2022 }
    fun sshPort(): Int = listOf(22, 2222, 2022).firstOrNull { p -> services.any { it.port == p } } ?: 22
    fun hasRdp(): Boolean = services.any { it.port == 3389 }
    fun hasVnc(): Boolean = services.any { it.port == 5900 || it.port == 5901 }
    fun vncPort(): Int = listOf(5900, 5901).firstOrNull { p -> services.any { it.port == p } } ?: 5900
    fun hasSmb(): Boolean = services.any { it.port == 445 }

    fun ipNumeric(): Long = try {
        val bytes = InetAddress.getByName(ip).address
        ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
    } catch (_: Exception) {
        0L
    }
}
