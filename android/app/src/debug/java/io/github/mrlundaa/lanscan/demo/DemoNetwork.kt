package io.github.mrlundaa.lanscan.demo

import android.content.SharedPreferences
import io.github.mrlundaa.lanscan.engine.HostClassifier
import io.github.mrlundaa.lanscan.engine.ScanDataSource
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.HttpProbeInfo
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.ServiceInfo
import io.github.mrlundaa.lanscan.model.TlsCertInfo
import io.github.mrlundaa.lanscan.model.UpnpPortForward
import kotlinx.coroutines.delay

/**
 * Fictional, deterministic home-lab network used for Google Play screenshots (debug builds only).
 * The first scan becomes the baseline; later scans add a NEW device, change one and take one OFFLINE.
 * All names, MACs and addresses are invented, so no real network data can leak into store assets.
 */
internal class DemoNetwork(private val prefs: SharedPreferences) : ScanDataSource {
    companion object {
        const val KEY_SCAN_COUNT = "scan_count"
        private const val GATEWAY = "192.168.1.1"
        private const val PHONE_IP = "192.168.1.30"
        private val DNS_SERVERS = listOf("192.168.1.5", GATEWAY)
    }

    override fun detectEnv(): NetworkEnvInfo = NetworkEnvInfo(
        interfaceName = "wlan0",
        localIp = PHONE_IP,
        prefixLen = 24,
        rangeStr = "192.168.1.1-192.168.1.254",
        gatewayIp = GATEWAY,
        dnsServers = DNS_SERVERS,
        dnsDomain = "home.lan",
        transportType = "Wi-Fi",
        wifiRssiDbm = -54,
        wifiLinkSpeedMbps = 1201,
        wifiFrequencyMhz = 5500,
        wifiChannel = 100,
        wifiStandard = "Wi-Fi 6"
    )

    override suspend fun runScan(
        targetRange: String,
        env: NetworkEnvInfo?,
        mode: ScanMode,
        onProgress: (Int, String) -> Unit,
        onHostsUpdate: (List<HostRecord>) -> Unit
    ): List<HostRecord> {
        val scanNumber = prefs.getInt(KEY_SCAN_COUNT, 0) + 1
        prefs.edit().putInt(KEY_SCAN_COUNT, scanNumber).commit()
        val hosts = hostsForScan(changed = scanNumber > 1).map {
            HostClassifier.enrich(it, gatewayIp = GATEWAY, knownDnsServers = DNS_SERVERS.toSet())
        }
        val phases = listOf(
            "ARP & ICMP sweep", "mDNS / SSDP / WS-Discovery", "NetBIOS & DNS names",
            "TCP service scan", "TLS & HTTP fingerprinting", "Security evaluation"
        )
        phases.forEachIndexed { i, phase ->
            delay(150L)
            onProgress(10 + i * 15, "$phase...")
            onHostsUpdate(hosts.take(hosts.size * (i + 1) / phases.size))
        }
        return hosts
    }

    private fun svc(port: Int, name: String, http: HttpProbeInfo? = null, tls: TlsCertInfo? = null, banner: String = "") =
        ServiceInfo(port = port, serviceName = name, banner = banner, tls = tls, http = http)

    private fun web(title: String, scheme: String = "http", server: String = "", auth: String = "") =
        HttpProbeInfo(scheme = scheme, status = 200, title = title, server = server, authHeader = auth)

    private fun cert(cn: String, days: Int, selfSigned: Boolean = true, issuer: String = cn) =
        TlsCertInfo(cn = cn, issuer = issuer, notAfter = "in $days days", daysLeft = days, selfSigned = selfSigned, tlsVersion = "TLSv1.3")

    private fun hostsForScan(changed: Boolean): List<HostRecord> = buildList {
        add(
            HostRecord(
                ip = GATEWAY, mac = "74:AC:B9:10:20:01", vendor = "Ubiquiti Inc.", rttMs = 1.2, ttl = 64,
                ubntHostname = "gateway", ubntModel = "Cloud Gateway Ultra", ubntFirmware = "4.1.13",
                ptr = mapOf("sys" to listOf("gateway.home.lan")),
                services = listOf(
                    svc(53, "dns"),
                    svc(80, "http", web("Redirecting to UniFi OS")),
                    svc(443, "https", web("UniFi OS", "https"), cert("unifi.local", 612))
                ),
                upnpForwards = listOf(
                    UpnpPortForward("UDP", 3074, "192.168.1.60", 3074, "Game console party chat", true, 0)
                ),
                openCount = 3
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.2", mac = "74:AC:B9:10:20:02", vendor = "Ubiquiti Inc.", rttMs = 1.6, ttl = 64,
                snmpSysName = "core-switch", snmpSysDescr = "USW Pro 24 PoE, 7.1.26",
                ubntHostname = "core-switch", ubntModel = "USW-Pro-24-PoE",
                services = listOf(svc(22, "ssh", banner = "SSH-2.0-dropbear_2022.83")),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.3", mac = "74:AC:B9:10:20:03", vendor = "Ubiquiti Inc.", rttMs = 2.4, ttl = 64,
                ubntHostname = "ap-living-room", ubntModel = "U7 Pro", upstreamSwitchIp = "192.168.1.2",
                upstreamPortName = "Port 3", switchPort = "Port 3",
                services = listOf(svc(22, "ssh", banner = "SSH-2.0-dropbear_2022.83")),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.5", mac = "DC:A6:32:44:55:05", vendor = "Raspberry Pi Trading Ltd", rttMs = 3.1, ttl = 64,
                osGuess = "Linux", mdnsHosts = listOf("pihole.local"), ptr = mapOf("sys" to listOf("pihole.home.lan")),
                upstreamSwitchIp = "192.168.1.2", upstreamPortName = "Port 5", switchPort = "Port 5",
                services = listOf(
                    svc(22, "ssh", banner = "SSH-2.0-OpenSSH_9.9"),
                    svc(53, "dns"),
                    svc(80, "http", web("Pi-hole Admin Console", server = "lighttpd/1.4.69"))
                ),
                openCount = 3
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.10", mac = "90:09:D0:12:34:10", vendor = "Synology Incorporated", rttMs = 2.0, ttl = 64,
                osGuess = "Linux", mdnsHosts = listOf("nas.local"), mdnsServices = listOf("_smb._tcp", "_afpovertcp._tcp", "_http._tcp"),
                netbiosNames = listOf("NAS"), ptr = mapOf("sys" to listOf("nas.home.lan")),
                upstreamSwitchIp = "192.168.1.2", upstreamPortName = "Port 8", switchPort = "Port 8",
                services = buildList {
                    add(svc(22, "ssh", banner = "SSH-2.0-OpenSSH_9.8"))
                    add(svc(445, "smb"))
                    add(svc(5000, "http", web("Synology DiskStation - NAS")))
                    if (changed) add(svc(5001, "https", web("Synology DiskStation - NAS", "https"), cert("nas.home.lan", 18)))
                },
                openCount = if (changed) 4 else 3
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.11", mac = "A8:A1:59:22:33:11", vendor = "ASRock Incorporation", rttMs = 1.9, ttl = 64,
                osGuess = "Linux (Proxmox VE)", cockpitHostname = "", ptr = mapOf("sys" to listOf("pve.home.lan")),
                upstreamSwitchIp = "192.168.1.2", upstreamPortName = "Port 9", switchPort = "Port 9",
                services = listOf(
                    svc(22, "ssh", banner = "SSH-2.0-OpenSSH_9.9"),
                    svc(8006, "https", web("pve - Proxmox Virtual Environment", "https", "pve-api-daemon/3.0"), cert("pve.home.lan", 341))
                ),
                openCount = 2
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.12", mac = "2C:CF:67:55:66:12", vendor = "Raspberry Pi (Trading) Ltd", rttMs = 3.8, ttl = 64,
                mdnsHosts = listOf("homeassistant.local"), mdnsServices = listOf("_home-assistant._tcp"),
                smartDevice = "Home Assistant OS 14.2",
                services = listOf(
                    svc(8123, "http", web("Home Assistant"))
                ),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.20", mac = "04:7C:16:77:88:20", vendor = "Micro-Star INTL CO., LTD.", rttMs = 1.4, ttl = 128,
                osGuess = "Windows 11", netbiosNames = listOf("STUDIO-PC", "WORKGROUP"),
                upstreamSwitchIp = "192.168.1.2", upstreamPortName = "Port 12", switchPort = "Port 12",
                services = listOf(svc(135, "msrpc"), svc(445, "smb"), svc(3389, "rdp", tls = cert("STUDIO-PC", 160))),
                openCount = 3
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.21", mac = "F0:2F:4B:99:AA:21", vendor = "Apple, Inc.", rttMs = 6.2, ttl = 64,
                osGuess = "macOS", mdnsHosts = listOf("MacBook-Air.local"), mdnsServices = listOf("_companion-link._tcp", "_ssh._tcp"),
                services = listOf(svc(22, "ssh", banner = "SSH-2.0-OpenSSH_9.8")),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = PHONE_IP, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64,
                bestName = "This Device", osGuess = "Android 16"
            )
        )
        if (!changed) {
            add(
                HostRecord(
                    ip = "192.168.1.31", mac = "8A:3F:12:6C:D4:31", vendor = "", rttMs = 18.5, ttl = 64,
                    mdnsHosts = listOf("Kitchen-iPad.local"), osGuess = "iPadOS"
                )
            )
        }
        add(
            HostRecord(
                ip = "192.168.1.40", mac = "48:D6:D5:AB:CD:40", vendor = "Google, Inc.", rttMs = 7.7, ttl = 64,
                castName = "Living Room TV", castModel = "Chromecast with Google TV",
                mdnsServices = listOf("_googlecast._tcp"),
                services = listOf(svc(8008, "http", web("Google Cast")), svc(8009, "cast")),
                openCount = 2
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.41", mac = "38:42:0B:EF:01:41", vendor = "Sonos, Inc.", rttMs = 9.3, ttl = 64,
                ssdpFriendly = listOf("Living Room - Sonos Arc"), mdnsServices = listOf("_sonos._tcp", "_airplay._tcp"),
                services = listOf(svc(1400, "http", web("Sonos"))),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.50", mac = "64:00:6A:23:45:50", vendor = "Brother Industries, Ltd.", rttMs = 4.9, ttl = 64,
                ippModel = "Brother HL-L3270CDW", mdnsServices = listOf("_ipp._tcp", "_printer._tcp"),
                mdnsHosts = listOf("office-printer.local"),
                services = listOf(svc(80, "http", web("Brother HL-L3270CDW", auth = "Basic realm=\"Brother\"")), svc(631, "ipp")),
                openCount = 2
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.60", mac = "00:D9:D1:34:56:60", vendor = "Sony Interactive Entertainment Inc.", rttMs = 5.5, ttl = 64,
                smartDevice = "PlayStation 5", ssdpFriendly = listOf("PS5-Living-Room"),
                services = listOf(svc(9295, "ps-remote-play")),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.70", mac = "9C:8E:CD:45:67:70", vendor = "Amcrest Technologies", rttMs = 8.1, ttl = 64,
                wsddInfo = "ONVIF NetworkVideoTransmitter", rtspInfo = "RTSP/1.0 stream (authentication required)",
                ssdpFriendly = listOf("Front Door Camera"),
                services = listOf(
                    svc(23, "telnet", banner = "BusyBox v1.31.1 login:"),
                    svc(80, "http", web("IP Camera Login", auth = "Digest realm=\"Login\"")),
                    svc(554, "rtsp")
                ),
                openCount = 3
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.80", mac = "C8:2B:96:56:78:80", vendor = "Espressif Inc.", rttMs = 12.4, ttl = 255,
                mdnsHosts = listOf("shelly-plug-dehumidifier.local"), smartDevice = "Shelly Plus Plug S",
                services = listOf(svc(80, "http", web("Shelly Plus Plug S"))),
                openCount = 1
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.85", mac = "E4:5F:01:67:89:85", vendor = "Raspberry Pi Trading Ltd", rttMs = 4.2, ttl = 64,
                mdnsHosts = listOf("voron.local"), klipperInfo = "Klipper v0.12 · Moonraker API",
                services = listOf(svc(80, "http", web("Mainsail")), svc(7125, "moonraker")),
                openCount = 2
            )
        )
        add(
            HostRecord(
                ip = "192.168.1.90", mac = "00:20:85:78:90:90", vendor = "Eaton Corporation", rttMs = 6.6, ttl = 64,
                snmpSysName = "rack-ups", snmpSysDescr = "Eaton 5P 1550 Network-M2", snmpCommunity = "public",
                upstreamSwitchIp = "192.168.1.2", upstreamPortName = "Port 24", switchPort = "Port 24",
                services = listOf(svc(161, "snmp"), svc(443, "https", web("Eaton Network-M2", "https"), cert("rack-ups", 95))),
                openCount = 2
            )
        )
        if (changed) {
            add(
                HostRecord(
                    ip = "192.168.1.150", mac = "7C:DF:A1:9A:BC:50", vendor = "Espressif Inc.", rttMs = 21.0, ttl = 255,
                    services = listOf(svc(80, "http", web("ESP Web Server")), svc(6668, "tuya")),
                    openCount = 2
                )
            )
        }
    }
}
