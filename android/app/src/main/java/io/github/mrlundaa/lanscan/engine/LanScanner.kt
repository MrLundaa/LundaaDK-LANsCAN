package io.github.mrlundaa.lanscan.engine

import android.content.Context
import android.net.wifi.WifiManager
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiscoveryTag
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.ServiceInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/**
 * Multi-layer Kotlin Coroutines LAN scanner for Android phones & tablets.
 * Strictly excludes raw printer spooler ports (515, 9100-9107).
 */
class LanScanner(private val context: Context) {

    companion object {
        // Curated homelab + enterprise + mail + smart-home + game ports (excludes 515 & 9100-9107!)
        // Full Desktop-parity curated homelab + enterprise + mail + smart-home + game ports (~185 ports; excludes 515 & 9100-9107!)
        val CURATED_PORTS = listOf(
            21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445, 465,
            502, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1255, 1400, 1433, 1521, 1880, 1883,
            2022, 2049, 2222, 2283, 2342, 2375, 2376, 2379, 3000, 3001, 3002, 3128, 3260, 3306, 3389,
            3478, 3493, 3689, 4000, 4190, 4222, 4443, 4533, 5000, 5001, 5055, 5060, 51821, 5357,
            5432, 5540, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6053, 6080, 6379, 6443, 6466, 6467,
            6680, 6767, 6789, 7000, 7080, 7100, 7125, 7443, 7447, 7474, 7575, 7687, 7777, 7878,
            8000, 8001, 8002, 8006, 8007, 8008, 8009, 8010, 8060, 8080, 8081, 8082, 8083, 8086, 8088,
            8090, 8095, 8096, 8112, 8123, 8181, 8188, 8200, 8291, 8384, 8443, 8529, 8554, 8686, 8728,
            8840, 8880, 8883, 8888, 8920, 8989, 9000, 9001, 9002, 9042, 9080, 9090, 9091, 9092, 9117,
            9200, 9443, 9696, 9999, 10000, 10001, 10011, 10022, 10080, 10250, 11211, 11434, 15672,
            16000, 16509, 19999, 21115, 21116, 25565, 26000, 27015, 27016, 27017, 27018, 27019, 27020,
            28016, 28082, 30033, 32400, 32469, 37777, 49152, 50000, 60128, 62078, 64738
        )
        private val TLS_LIKELY = setOf(443, 636, 4443, 5001, 5986, 6443, 7443, 8006, 8007, 8443, 8883, 8920, 9090, 9443, 10250)
        private val TLS_BANNER = setOf(465, 993, 995)
        private val PLAIN_BANNER = setOf(21, 22, 25, 110, 143, 587, 2022, 2222, 3306, 4190, 5900, 6379)
    }

    suspend fun runScan(
        targetRange: String,
        env: NetworkEnvInfo?,
        mode: ScanMode,
        onProgress: (Int, String) -> Unit,
        onHostsUpdate: (List<HostRecord>) -> Unit
    ): List<HostRecord> = withContext(Dispatchers.IO) {
        OuiLookup.ensureLoaded(context)
        val ips = NetworkEnv.parseTargetIps(targetRange)
        if (ips.isEmpty()) throw IllegalArgumentException("No valid IP addresses in target range.")
        val targetSet = ips.toSet()

        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val mlock = try { wifi?.createMulticastLock("lanscan_mdns")?.apply { setReferenceCounted(true); acquire() } } catch (_: Exception) { null }

        try {
            // ---- Phase 1: Parallel Host Discovery (Ping + TCP connect + RTT) ----
            onProgress(5, "Phase 1/3: Sweeping ${ips.size} IPs (ICMP + TCP RTT)...")
            val done = AtomicInteger(0)
            val sem = Semaphore(64)
            val discovered = coroutineScope {
                ips.map { ip ->
                    async {
                        sem.withPermit {
                            if (!isActive) return@withPermit null
                            val res = probeReachable(ip, env?.localIp.orEmpty())
                            val c = done.incrementAndGet()
                            if (c % 25 == 0 || c == ips.size) {
                                onProgress(5 + (c * 28 / ips.size), "Phase 1/3: Probed $c/${ips.size} IPs...")
                            }
                            res
                        }
                    }
                }.awaitAll().filterNotNull()
            }

            val hostMap = linkedMapOf<String, HostRecord>()
            for (h in discovered) hostMap[h.ip] = h
            onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })

            if (hostMap.isEmpty() || !isActive) {
                onProgress(100, "Scan complete — ${hostMap.size} hosts found.")
                return@withContext hostMap.values.sortedBy { it.ipNumeric() }
            }

            // ---- Phase 2: Multi-Protocol Naming & LAN Broadcast Discovery (ALSO discovers ping-blocked hosts!) ----
            onProgress(38, "Phase 2/3: Found ${hostMap.size} hosts. Running mDNS/Bonjour, DNS, SSDP, WSDD/ONVIF, UBNT, MNDP, NetBIOS, Cast, SNMP...")
            val initialHostIps = hostMap.keys.toList()
            val arpMap = OuiLookup.readArpTable()
            val resolvers = buildList {
                if (!env?.gatewayIp.isNullOrBlank()) add("gw_${env!!.gatewayIp}" to env.gatewayIp)
                env?.dnsServers?.forEach { srv ->
                    if (none { it.second == srv }) add("dns_$srv" to srv)
                }
            }

            coroutineScope {
                val fMdns = async { ProtocolProbes.discoverMdns(targetSet, env?.localIp.orEmpty()) }
                val fSsdp = async { ProtocolProbes.discoverSsdp(targetSet) }
                val fWsdd = async { ProtocolProbes.discoverWsdd(targetSet) }
                val fUbnt = async { ProtocolProbes.discoverUbnt(initialHostIps) }
                val fMndp = async { ProtocolProbes.discoverMndp(targetSet) }

                val mdns = fMdns.await()
                val ssdp = fSsdp.await()
                val wsdd = fWsdd.await()
                val ubnt = fUbnt.await()
                val mndp = fMndp.await()

                // Merge ANY newly discovered hosts from mDNS / SSDP / WSDD / UBNT / MNDP / ARP that blocked ICMP!
                val passiveIps = (mdns.keys + ssdp.keys + wsdd.keys + ubnt.keys + mndp.keys + arpMap.keys)
                    .filter { it in targetSet && it !in hostMap }
                for (pip in passiveIps) {
                    val src = when {
                        pip in mdns -> "mdns"
                        pip in ssdp -> "ssdp"
                        pip in ubnt -> "ubnt"
                        pip in wsdd -> "wsdd"
                        pip in mndp -> "mndp"
                        else -> "arp"
                    }
                    hostMap[pip] = HostRecord(ip = pip, aliveProbe = true, probeMethod = src)
                }

                val allHostIps = hostMap.keys.toList()
                val p2Sem = Semaphore(24)
                val perHost = allHostIps.map { ip ->
                    async {
                        p2Sem.withPermit {
                            if (!isActive) return@withPermit null
                            val ptrs = linkedMapOf<String, List<String>>()
                            for ((lbl, srv) in resolvers) {
                                val res = ProtocolProbes.probePtrUdp(ip, srv)
                                if (res.isNotEmpty()) ptrs[lbl] = res
                            }
                            if (ptrs.isEmpty()) {
                                try {
                                    val hname = InetAddress.getByName(ip).canonicalHostName
                                    if (hname != ip && hname.isNotBlank()) ptrs["sys"] = listOf(hname)
                                } catch (_: Exception) {}
                            }
                            val (nbNames, nbMac) = ProtocolProbes.probeNetbios(ip)
                            val mdnsPtr = if (mdns[ip]?.hostnames.isNullOrEmpty()) ProtocolProbes.probeMdnsPtr(ip) else ""
                            val cast = ProtocolProbes.probeCast(ip)
                            val snmp = ProtocolProbes.probeSnmp(ip)
                            Triple(ip, ptrs, listOf(nbNames, nbMac, cast, snmp, mdnsPtr))
                        }
                    }
                }.awaitAll().filterNotNull()

                for ((ip, ptrs, extra) in perHost) {
                    val h = hostMap[ip] ?: continue
                    @Suppress("UNCHECKED_CAST")
                    val nbNames = extra[0] as List<String>
                    val nbMac = extra[1] as String
                    @Suppress("UNCHECKED_CAST")
                    val cast = extra[2] as? Pair<String, String>
                    @Suppress("UNCHECKED_CAST")
                    val snmp = extra[3] as? Triple<String, String, String>
                    val mdnsPtr = extra[4] as String
                    val u = ubnt[ip]
                    val m = mndp[ip]
                    val md = mdns[ip]

                    val mdHosts = buildList {
                        md?.hostnames?.forEach { if (it.isNotBlank()) add(it) }
                        if (mdnsPtr.isNotBlank() && mdnsPtr !in this) add(mdnsPtr)
                    }
                    val mdTxt = md?.txtKv.orEmpty()
                    val bestMac = listOf(
                        h.mac,
                        u?.mac.orEmpty(),
                        nbMac,
                        m?.mac.orEmpty(),
                        md?.extractedMac.orEmpty(),
                        arpMap[ip].orEmpty()
                    ).firstOrNull { it.isNotBlank() }.orEmpty()
                    val vendor = h.vendor.ifBlank { OuiLookup.lookupVendor(bestMac) }

                    val castNameFinal = cast?.first.orEmpty().ifBlank { mdTxt["cast_fn"].orEmpty() }
                    val castModelFinal = cast?.second.orEmpty().ifBlank { mdTxt["cast_md"].orEmpty() }
                    val ippFromMdns = mdTxt["ty"].orEmpty()

                    hostMap[ip] = enrich(
                        h.copy(
                            mac = bestMac,
                            vendor = vendor,
                            ptr = ptrs,
                            mdnsHosts = mdHosts,
                            mdnsServices = md?.services.orEmpty(),
                            mdnsTxt = mdTxt,
                            netbiosNames = nbNames,
                            ssdpFriendly = ssdp[ip].orEmpty(),
                            wsddInfo = wsdd[ip].orEmpty(),
                            castName = castNameFinal,
                            castModel = castModelFinal,
                            ippModel = h.ippModel.ifBlank { ippFromMdns },
                            ubntHostname = u?.hostname.orEmpty(),
                            ubntModel = u?.model.orEmpty(),
                            ubntFirmware = u?.firmware.orEmpty(),
                            mndpInfo = m?.let { "${it.identity} ${it.info}".trim() }.orEmpty(),
                            snmpSysName = snmp?.first.orEmpty(),
                            snmpSysDescr = snmp?.second.orEmpty(),
                            snmpCommunity = snmp?.third.orEmpty()
                        ),
                        gatewayIp = env?.gatewayIp.orEmpty()
                    )
                }
            }

            onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })

            if (mode == ScanMode.QUICK || !isActive) {
                onProgress(100, "Quick scan complete — ${hostMap.size} hosts.")
                return@withContext hostMap.values.sortedBy { it.ipNumeric() }
            }

            // ---- Phase 3: Port Scan, Firewall Posture & Deep Service Fingerprinting ----
            val hostIps = hostMap.keys.toList()
            val portsToScan = if (mode == ScanMode.DEEP) {
                (1..65535).filter { it !in ProtocolProbes.RAW_PRINTER_PORTS }
            } else {
                CURATED_PORTS
            }
            onProgress(60, "Phase 3/3: Scanning ${portsToScan.size} ports & fingerprinting ${hostMap.size} hosts...")
            val fpDone = AtomicInteger(0)
            val hostSem = Semaphore(10)

            coroutineScope {
                hostIps.map { ip ->
                    async {
                        hostSem.withPermit {
                            if (!isActive) return@withPermit
                            val base = hostMap[ip] ?: return@withPermit
                            val updated = scanAndFingerprintHost(base, portsToScan, mode == ScanMode.DEEP, env?.gatewayIp.orEmpty())
                            hostMap[ip] = updated
                            val c = fpDone.incrementAndGet()
                            onProgress(60 + (c * 38 / hostIps.size), "Phase 3/3: Fingerprinted $c/${hostIps.size} hosts...")
                            if (c % 4 == 0 || c == hostIps.size) {
                                onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                            }
                        }
                    }
                }.awaitAll()
            }

            val finalHosts = hostMap.values.sortedBy { it.ipNumeric() }
            onProgress(100, "Scan complete — ${finalHosts.size} active hosts identified.")
            finalHosts
        } finally {
            try { if (mlock?.isHeld == true) mlock.release() } catch (_: Exception) {}
        }
    }

    suspend fun deepScanHost(host: HostRecord, gatewayIp: String = "", onProgress: (Int, String) -> Unit): HostRecord = withContext(Dispatchers.IO) {
        OuiLookup.ensureLoaded(context)
        onProgress(10, "Deep scanning ${host.ip} (ports 1–65535, excluding printer spoolers)...")
        val ports = (1..65535).filter { it !in ProtocolProbes.RAW_PRINTER_PORTS }
        val updated = scanAndFingerprintHost(host, ports, deep = true, gatewayIp = gatewayIp)
        onProgress(100, "Deep scan of ${host.ip} complete (${updated.services.size} open ports).")
        updated
    }

    private fun probeReachable(ip: String, localIp: String): HostRecord? {
        if (ip == localIp) {
            return HostRecord(ip = ip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.MOBILE)
        }
        // 1) System ping (2 quick pings to wake sleeping Wi-Fi devices; returns RTT & TTL!)
        try {
            val p = ProcessBuilder("/system/bin/ping", "-c", "2", "-i", "0.2", "-W", "1", ip).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            if (p.waitFor() == 0) {
                val rtt = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                val ttl = Regex("ttl[=](\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toIntOrNull()
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "ping", rttMs = rtt, ttl = ttl)
            }
        } catch (_: Exception) {}

        // 2) Fast TCP connect probes covering servers, PCs, phones, IoT, printers, AV & cameras (open OR ECONNREFUSED => alive!)
        for (port in listOf(80, 443, 22, 8008, 8009, 8443, 8006, 445, 53, 8080, 62078, 135, 3389, 631, 554, 23, 9000, 8883, 1400)) {
            val t0 = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 240)
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:open", rttMs = ms)
                }
            } catch (ce: ConnectException) {
                if ("refused" in (ce.message ?: "").lowercase()) {
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:refused", rttMs = ms)
                }
            } catch (_: Exception) {}
        }
        return null
    }

    private suspend fun scanAndFingerprintHost(host: HostRecord, ports: List<Int>, deep: Boolean, gatewayIp: String = ""): HostRecord = coroutineScope {
        val openList = mutableListOf<Int>()
        val closed = AtomicInteger(0)
        val filtered = AtomicInteger(0)
        val pSem = Semaphore(if (deep) 160 else 48)
        val timeout = if (deep) 140 else 220

        val hits = ports.map { port ->
            async(Dispatchers.IO) {
                pSem.withPermit {
                    if (!isActive || port in ProtocolProbes.RAW_PRINTER_PORTS) return@withPermit null
                    try {
                        Socket().use { s -> s.connect(InetSocketAddress(host.ip, port), timeout) }
                        port
                    } catch (ce: ConnectException) {
                        if ("refused" in (ce.message ?: "").lowercase()) closed.incrementAndGet() else filtered.incrementAndGet()
                        null
                    } catch (_: Exception) {
                        filtered.incrementAndGet()
                        null
                    }
                }
            }
        }.awaitAll().filterNotNull().sorted()

        openList.addAll(hits)
        val openSet = openList.toSet()

        // Fingerprint open ports
        val services = openList.map { port ->
            async(Dispatchers.IO) { fingerprintPort(host.ip, port) }
        }.awaitAll()

        var cockpit = host.cockpitHostname
        if (9090 in openSet && cockpit.isBlank()) cockpit = ProtocolProbes.probeCockpit(host.ip)

        var ipp = host.ippModel
        if (631 in openSet && ipp.isBlank()) ipp = ProtocolProbes.probeIppPrinter(host.ip)

        var klipper = host.klipperInfo
        val hasFluidd = services.any { s -> s.http?.hints?.any { "Klipper" in it } == true }
        if (hasFluidd || 7125 in openSet) {
            val kp = ProtocolProbes.probeKlipper(host.ip, if (7125 in openSet) 7125 else 80)
            if (kp != null) klipper = "${kp.first}: ${kp.second}".trim(':', ' ')
        }

        var smartDev = host.smartDevice
        if (1400 in openSet) ProtocolProbes.probeSonos(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        else if (8001 in openSet) ProtocolProbes.probeSamsungTv(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        else if (8060 in openSet) ProtocolProbes.probeRoku(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        else if (3493 in openSet) ProtocolProbes.probeNutUps(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        else if (1255 in openSet || (23 in openSet && (80 in openSet || 8080 in openSet))) {
            ProtocolProbes.probeDenonAvr(host.ip, listOf(80, 8080).filter { it in openSet }.ifEmpty { listOf(80, 8080) })
                ?.let { smartDev = "${it.first} (${it.second})" }
        }
        if (smartDev.isBlank() && 80 in openSet) ProtocolProbes.probeHue(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        if (smartDev.isBlank() && 7000 in openSet) ProtocolProbes.probeAirPlay(host.ip)?.let { smartDev = it.second }

        val a2sPorts = listOf(27015, 27016, 27017, 27018, 27019, 27020, 28016).filter { it in openSet }
        var game = if (a2sPorts.isNotEmpty() && host.ubntHostname.isBlank()) ProtocolProbes.probeValveA2s(host.ip, a2sPorts) else ""
        if (game.isBlank() && 10011 in openSet && host.castName.isBlank()) {
            game = ProtocolProbes.probeTeamSpeak(host.ip, 10011)
        }
        if (game.isBlank() && a2sPorts.isNotEmpty() && host.ubntHostname.isBlank()) {
            game = "Valve/Source Game Server"
        }

        var rtsp = host.rtspInfo
        if (rtsp.isBlank()) {
            for (rp in listOf(554, 8554)) {
                if (rp in openSet) {
                    val r = ProtocolProbes.probeRtsp(host.ip, rp)
                    if (r.isNotBlank()) { rtsp = "$r (:$rp)"; break }
                }
            }
        }

        val dbs = buildList {
            if (3306 in openSet) add(ProtocolProbes.probeMySqlVersion(host.ip, 3306).ifBlank { "MySQL/MariaDB" })
            if (5432 in openSet) add("PostgreSQL")
            if (6379 in openSet) add("Redis")
            if (9200 in openSet) add("Elasticsearch")
            if (8086 in openSet) add("InfluxDB")
            if (11211 in openSet) add("Memcached")
            if (2379 in openSet) add("etcd")
        }

        val op = services.size
        val cl = closed.get()
        val fl = filtered.get()
        val fw = when {
            fl > 0 && cl == 0 && op == 0 -> "Strict Drop ($fl filtered)"
            fl > 0 && cl == 0 -> "Active Firewall ($op open, $fl filtered)"
            fl > cl -> "Filtering ($fl filtered, $cl closed)"
            fl > 0 -> "Partial Filter ($fl filtered)"
            cl > 0 && op > 0 -> "Unfiltered / RST ($op open, $cl closed)"
            cl > 0 -> "No Open Ports ($cl closed)"
            else -> ""
        }

        val unauth = ProtocolProbes.checkUnauthServices(host.ip, openSet)
        val merged = host.copy(
            services = services,
            openCount = op,
            closedCount = cl,
            filteredCount = fl,
            firewallStatus = fw,
            cockpitHostname = cockpit,
            ippModel = ipp,
            klipperInfo = klipper,
            smartDevice = smartDev,
            gameServer = game,
            rtspInfo = rtsp,
            dbInfo = dbs,
            deepScanned = host.deepScanned || deep
        )
        enrich(merged, unauth, gatewayIp)
    }

    private fun fingerprintPort(ip: String, port: Int): ServiceInfo {
        if (port in ProtocolProbes.RAW_PRINTER_PORTS) {
            return ServiceInfo(port = port, serviceName = "printer", banner = "Raw printer spooler (unprobed)")
        }
        if (port in TLS_BANNER) {
            return ServiceInfo(port = port, serviceName = portName(port), banner = ProtocolProbes.grabBanner(ip, port, useTls = true), tls = ProtocolProbes.probeTlsDetailed(ip, port))
        }
        if (port in PLAIN_BANNER) {
            return ServiceInfo(port = port, serviceName = portName(port), banner = ProtocolProbes.grabBanner(ip, port, useTls = false))
        }
        if (port in TLS_LIKELY) {
            val tls = ProtocolProbes.probeTlsDetailed(ip, port)
            val h = ProtocolProbes.probeHttp(ip, port, true) ?: ProtocolProbes.probeHttp(ip, port, false)
            return ServiceInfo(port = port, serviceName = portName(port), tls = tls, http = h)
        }
        val h = ProtocolProbes.probeHttp(ip, port, false)
        if (h != null) {
            if (h.status == 400 && "https" in h.title.lowercase()) {
                return ServiceInfo(port = port, serviceName = "https", tls = ProtocolProbes.probeTlsDetailed(ip, port), http = ProtocolProbes.probeHttp(ip, port, true))
            }
            return ServiceInfo(port = port, serviceName = portName(port), http = h)
        }
        val tls = ProtocolProbes.probeTlsDetailed(ip, port)
        if (tls != null) {
            return ServiceInfo(port = port, serviceName = portName(port), tls = tls, http = ProtocolProbes.probeHttp(ip, port, true))
        }
        return ServiceInfo(port = port, serviceName = portName(port), banner = ProtocolProbes.grabBanner(ip, port))
    }

    private fun portName(p: Int): String = when (p) {
        21 -> "ftp"; 22, 2222 -> "ssh"; 23 -> "telnet"; 25, 587 -> "smtp"; 53 -> "dns"
        80, 8080, 8090 -> "http"; 110 -> "pop3"; 143 -> "imap"; 443, 8443 -> "https"
        445 -> "smb"; 465 -> "smtps"; 554, 8554 -> "rtsp"; 631 -> "ipp"; 993 -> "imaps"
        995 -> "pop3s"; 1883 -> "mqtt"; 2049 -> "nfs"; 3306 -> "mysql"; 3389 -> "rdp"
        4190 -> "sieve"; 5432 -> "postgres"; 5900 -> "vnc"; 6379 -> "redis"; 6443 -> "k8s"
        8006 -> "proxmox"; 8008 -> "cast"; 9090 -> "cockpit"; 9200 -> "elastic"
        else -> ""
    }

    /** Delegates classification & context-aware security evaluation to [HostClassifier]. */
    internal fun enrich(h: HostRecord, extraFindings: List<SecurityFinding> = emptyList(), gatewayIp: String = ""): HostRecord =
        HostClassifier.enrich(h, extraFindings, gatewayIp)
}
