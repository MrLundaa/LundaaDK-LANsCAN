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
        private val MAIL_PORTS = setOf(25, 110, 143, 465, 587, 993, 995, 4190)
        private val GENERIC_HTTP_TITLES = setOf(
            "login", "loading...", "error", "unauthorized", "not found", "404 not found",
            "301 moved permanently", "302 found", "400 bad request", "403 forbidden", "redirect"
        )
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

    /** Synthesize bestName, granular 16-category classification, tags, summary, OS hint, and security risk score. */
    private fun enrich(h: HostRecord, extraFindings: List<SecurityFinding> = emptyList(), gatewayIp: String = ""): HostRecord {
        val tags = mutableListOf<DiscoveryTag>()
        val allPtrs = h.ptr.values.flatten().distinct()
        val nonSysPtrs = h.ptr.filterKeys { it != "sys" }
        val dnsMismatch = nonSysPtrs.size >= 2 && nonSysPtrs.values.map { it.sorted() }.distinct().size > 1

        if (allPtrs.isNotEmpty()) tags.add(DiscoveryTag.DNS)
        if (dnsMismatch) tags.add(DiscoveryTag.DNS_MISMATCH)
        if (h.mdnsHosts.isNotEmpty() || h.mdnsServices.isNotEmpty()) tags.add(DiscoveryTag.MDNS)
        if (h.wsddInfo.isNotBlank()) tags.add(DiscoveryTag.WSDD)
        if (h.castName.isNotBlank() || h.castModel.isNotBlank()) tags.add(DiscoveryTag.CAST)
        if (h.ubntHostname.isNotBlank() || h.ubntModel.isNotBlank()) tags.add(DiscoveryTag.UBNT)
        if (h.mndpInfo.isNotBlank()) tags.add(DiscoveryTag.MNDP)
        if (h.ssdpFriendly.isNotEmpty()) tags.add(DiscoveryTag.SSDP)
        if (h.netbiosNames.isNotEmpty()) tags.add(DiscoveryTag.NETBIOS)
        if (h.snmpSysDescr.isNotBlank() || h.snmpSysName.isNotBlank()) tags.add(DiscoveryTag.SNMP)
        if (h.ippModel.isNotBlank()) tags.add(DiscoveryTag.IPP)
        if (h.cockpitHostname.isNotBlank()) tags.add(DiscoveryTag.COCKPIT)

        var mailHost = ""
        var mailSoft = ""
        val httpTitles = mutableListOf<String>()
        val httpHints = mutableListOf<String>()
        val tlsCns = mutableListOf<String>()
        var hasTls = false
        var hasHttp = false
        var hasMail = false

        for (s in h.services) {
            if (s.port in MAIL_PORTS) {
                hasMail = true
                if (s.banner.isNotBlank()) {
                    if (s.port in setOf(25, 465, 587) && mailHost.isBlank()) {
                        Regex("^220[-\\s]+([a-zA-Z0-9][a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})\\b").find(s.banner)?.let {
                            val c = it.groupValues[1]
                            if (!c.equals("localhost", true)) mailHost = c
                        }
                    }
                    if (mailSoft.isBlank()) {
                        val b = s.banner.lowercase()
                        mailSoft = when {
                            "stalwart" in b -> "Stalwart Mail"
                            "postfix" in b -> "Postfix Mail"
                            "dovecot" in b -> "Dovecot Mail"
                            "exim" in b -> "Exim Mail"
                            "exchange" in b -> "Exchange Mail"
                            else -> ""
                        }
                    }
                }
            }
            s.http?.let { ht ->
                hasHttp = true
                if (ht.title.isNotBlank() && ht.title.lowercase() !in GENERIC_HTTP_TITLES) {
                    if (ht.title !in httpTitles) httpTitles.add(ht.title)
                }
                for (hint in ht.hints) if (hint !in httpHints) httpHints.add(hint)
            }
            s.tls?.let { tl ->
                hasTls = true
                if (tl.cn.isNotBlank() && !tl.cn.startsWith("*") && !tl.cn.equals("localhost", true)) {
                    if (tl.cn !in tlsCns) tlsCns.add(tl.cn)
                }
                tl.sans.filter { !it.startsWith("*") && !it.equals("localhost", true) }.forEach { if (it !in tlsCns) tlsCns.add(it) }
            }
        }
        if (hasTls) tags.add(DiscoveryTag.TLS)
        if (hasHttp) tags.add(DiscoveryTag.HTTP)
        if (hasMail) tags.add(DiscoveryTag.MAIL)
        if (h.dbInfo.isNotEmpty()) tags.add(DiscoveryTag.DB)
        if (h.gameServer.isNotBlank()) tags.add(DiscoveryTag.GAME)

        val isDashboard = httpHints.size >= 3
        val cleanMdnsHost = h.mdnsHosts.firstOrNull { mh ->
            val short = mh.removeSuffix(".local")
            !Regex("^[0-9a-fA-F\\-]{12,}$").matches(short)
        }
        val vendorFallbackName = when {
            "ubiquiti" in h.vendor.lowercase() -> "UniFi Device"
            "proxmox" in h.vendor.lowercase() -> "Proxmox VM / LXC"
            "qnap" in h.vendor.lowercase() -> "QNAP NAS"
            "synology" in h.vendor.lowercase() -> "Synology NAS"
            "nest labs" in h.vendor.lowercase() -> "Nest Device"
            "nintendo" in h.vendor.lowercase() -> "Nintendo Device"
            "philips" in h.vendor.lowercase() || "signify" in h.vendor.lowercase() -> "Philips Hue Bridge"
            else -> null
        }
        val bestName = listOfNotNull(
            h.ubntHostname.takeIf { it.isNotBlank() },
            h.snmpSysName.takeIf { it.isNotBlank() },
            h.castName.takeIf { it.isNotBlank() },
            h.cockpitHostname.takeIf { it.isNotBlank() },
            mailHost.takeIf { it.isNotBlank() },
            h.ippModel.takeIf { it.isNotBlank() },
            h.smartDevice.substringBefore(" (").takeIf { it.isNotBlank() },
            allPtrs.firstOrNull(),
            h.netbiosNames.firstOrNull(),
            cleanMdnsHost,
            h.ssdpFriendly.firstOrNull()?.substringBefore(" / "),
            tlsCns.firstOrNull(),
            if (isDashboard) httpTitles.firstOrNull() else httpHints.firstOrNull(),
            httpTitles.firstOrNull(),
            if (!isDashboard) httpHints.firstOrNull() else null,
            vendorFallbackName,
            h.bestName.takeIf { it.isNotBlank() }
        ).firstOrNull().orEmpty()

        val openPorts = h.openPorts().toSet()
        val effectiveHints = if (isDashboard) emptyList() else httpHints
        val mdnsTxtFlat = h.mdnsTxt.entries.joinToString(" ") { "${it.key}=${it.value}" }
        val blob = listOf(
            bestName,
            h.customLabel,
            h.vendor,
            effectiveHints.joinToString(" "),
            httpTitles.joinToString(" "),
            h.services.mapNotNull { it.http?.server }.joinToString(" "),
            h.services.mapNotNull { it.tls?.cn }.joinToString(" "),
            h.ssdpFriendly.joinToString(" "),
            h.mdnsHosts.joinToString(" "),
            h.mdnsServices.joinToString(" "),
            mdnsTxtFlat,
            allPtrs.joinToString(" "),
            h.netbiosNames.joinToString(" "),
            h.smartDevice,
            h.rtspInfo,
            h.wsddInfo
        ).joinToString(" ").lowercase()

        val kdeType = h.mdnsTxt["kde_type"].orEmpty().lowercase()
        val kdeName = h.mdnsTxt["kde_name"].orEmpty()
        val isDirigera = h.mdnsTxt["type"].equals("DIRIGERA", ignoreCase = true) ||
            h.mdnsTxt["mn"].equals("DIRIGERA", ignoreCase = true) ||
            "dirigera" in blob

        fun hasWord(text: String, vararg words: String): Boolean =
            words.any { w -> Regex("(?<![a-z0-9])${Regex.escape(w)}(?![a-z0-9])").containsMatchIn(text) }

        val avrKeywords = listOf(
            "denon", "marantz", "d&m holdings", "d&m ", "sound united", "heos",
            "avr-", "avc-", "onkyo", "pioneer", "integra", "yamaha", "rx-v", "rx-a",
            "anthem", "arcam", "nad electronics", "harman kardon", "av receiver", "surround receiver"
        )
        val isAvr = avrKeywords.any { it in blob }
        val avrBrand = when {
            "denon" in blob || "heos" in blob || "d&m" in blob -> "Denon / Marantz"
            "marantz" in blob -> "Marantz"
            "yamaha" in blob -> "Yamaha"
            "onkyo" in blob || "integra" in blob -> "Onkyo / Integra"
            "pioneer" in blob -> "Pioneer"
            isAvr -> "AV Receiver"
            else -> ""
        }

        val vendorL = h.vendor.lowercase()
        val mdnsL = "${h.mdnsHosts.joinToString(" ")} ${h.mdnsServices.joinToString(" ")}".lowercase()
        val ubntModelL = h.ubntModel.lowercase()
        val isGateway = gatewayIp.isNotBlank() && h.ip == gatewayIp
        val hasAdguardLogin = 53 in openPorts && h.services.any { it.http?.location?.endsWith("/login.html", ignoreCase = true) == true }
        val isAdguard = "adguard" in blob || hasAdguardLogin || (53 in openPorts && Regex("(?<![a-z0-9])agh\\d*(?![a-z0-9])").containsMatchIn(blob))
        val isDedicatedDns = !isGateway && (
            isAdguard ||
                listOf("pi-hole", "pihole", "technitium", "unbound", "coredns").any { it in blob } ||
                (53 in openPorts && 8006 !in openPorts && h.mndpInfo.isBlank() && h.ubntHostname.isBlank())
            )
        val isLgAppliance = Regex("lge_ac|lg_ac|lg_smart_ac|thinq|varmepumpe|heatpump|aircon|\\bhvac\\b|daikin|sensibo|tado").containsMatchIn(blob) ||
            ("lg innotek" in vendorL && listOf("webos", "smart tv", "smarttv", "oled", "qned").none { it in blob })
        val isSmartDisplay = listOf("nest hub", "smart clock", "smart display").any { it in blob }

        val category = when {
            "onvif" in blob || h.rtspInfo.isNotBlank() || 554 in openPorts || 8554 in openPorts || 37777 in openPorts ||
                listOf("hikvision", "dahua", "reolink", "axis", "amcrest", "frigate", "unifi protect", "ip camera", "doorbell", "ring", "eufy", "wyze").any { it in blob } ||
                hasWord(blob, "camera", "nvr", "uvc") -> DeviceCategory.CAMERA_SEC
            h.klipperInfo.isNotBlank() || 7125 in openPorts ||
                listOf("klipper", "fluidd", "mainsail", "octoprint", "moonraker", "bambu", "prusa", "creality", "flashforge", "3d printer").any { it in blob } -> DeviceCategory.PRINTER_3D
            h.ippModel.isNotBlank() || 631 in openPorts || "_ipp" in mdnsL || "_printer" in mdnsL ||
                listOf("printer", "laserjet", "officejet", "brother", "epson", "canon", "xerox", "kyocera", "cups").any { it in blob } -> DeviceCategory.PRINTER
            5060 in openPorts ||
                listOf("yealink", "polycom", "grandstream", "freepbx", "asterisk", "voip", "sip phone", "intercom").any { it in blob } -> DeviceCategory.VOIP_COMM
            3493 in openPorts || 502 in openPorts ||
                listOf("nut ups", "modbus", "inverter", "solar", "ev charger", "wallbox", "enphase", "victron", "apc ").any { it in blob } -> DeviceCategory.POWER_IOT
            kdeType in setOf("desktop", "laptop") -> DeviceCategory.WORKSTATION
            kdeType in setOf("phone", "tablet") -> DeviceCategory.MOBILE
            isGateway || h.mndpInfo.isNotBlank() || 8291 in openPorts ||
                listOf("udm", "ucg", "usg", "uxg", "udr", "er-").any { it in ubntModelL } ||
                listOf("pfsense", "opnsense", "openwrt", "fritz!box", "fritzbox", "dream machine", "edgerouter", "mikrotik").any { it in blob } ||
                hasWord(blob, "router", "gateway", "udm", "ucg", "usg", "uxg", "udr") -> DeviceCategory.ROUTER_GW
            isDedicatedDns -> DeviceCategory.DNS_SERVER
            h.ubntHostname.isNotBlank() || h.ubntModel.isNotBlank() ||
                listOf("ubiquiti", "cisco", "aruba", "tp-link", "netgear", "omada").any { it in blob } ||
                hasWord(blob, "switch", "unifi", "access point", "deco", "eero", "orbi") ||
                Regex("(?<![a-z0-9])(u6-|u7-|uap-|usw-)").containsMatchIn(blob) -> DeviceCategory.SWITCH_AP
            3260 in openPorts ||
                listOf("qnap", "synology", "diskstation", "truenas", "freenas", "unraid", "proxmox backup", "asustor").any { it in blob } ||
                hasWord(blob, "nas") -> DeviceCategory.STORAGE
            isAvr || 1400 in openPorts || 1255 in openPorts || 60128 in openPorts ||
                "_sonos" in mdnsL || "_heos" in mdnsL || "_spotify-connect" in mdnsL ||
                listOf("sonos", "bose", "homepod", "soundbar", "nest mini", "nest audio", "google home", "echo dot", "bang & olufsen", "wiim", "bluesound").any { it in blob } -> DeviceCategory.AUDIO_AV
            listOf("playstation", "xbox", "nintendo", "steamdeck", "steam deck", "meta quest").any { it in blob } ||
                hasWord(blob, "ps4", "ps5") -> DeviceCategory.GAMING
            isLgAppliance || isSmartDisplay || isDirigera || 6053 in openPorts || 8123 in openPorts ||
                listOf("_hap.", "_matter.", "_esphomelib.", "_home-assistant.", "_hue.", "_ihsp.").any { it in mdnsL } ||
                listOf("home assistant", "dirigera", "ikea", "zigbee2mqtt", "esphome", "shelly", "tasmota", "roomba", "roborock", "tuya", "espressif", "aqara", "wled", "thermostat").any { it in blob } ||
                hasWord(blob, "hue", "matter") -> DeviceCategory.SMARTHOME
            h.castName.isNotBlank() || kdeType == "tv" || 8001 in openPorts || 8060 in openPorts || 6466 in openPorts || 6467 in openPorts ||
                "_androidtvremote2" in mdnsL || "airplay" in blob ||
                listOf("chromecast", "apple tv", "appletv", "roku", "fire tv", "nvidia shield", "samsung tv", "lg webos", "webos", "bravia", "android tv", "google tv", "smart tv", "kodi").any { it in blob } ||
                ("lg electronics" in vendorL) -> DeviceCategory.TV_STREAMING
            h.probeMethod == "local" || 62078 in openPorts || "_apple-mobdev2" in mdnsL ||
                listOf("iphone", "ipad", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "android").any { it in blob } ||
                hasWord(blob, "phone", "tablet") -> DeviceCategory.MOBILE
            h.cockpitHostname.isNotBlank() || hasMail || h.dbInfo.isNotEmpty() || h.gameServer.isNotBlank() ||
                8006 in openPorts || 8007 in openPorts || 22 in openPorts || effectiveHints.isNotEmpty() || isDashboard ||
                listOf("proxmox", "vmware", "qemu", "raspberry pi", "supermicro").any { it in vendorL } -> DeviceCategory.SERVER
            3389 in openPorts || 548 in openPorts || 5357 in openPorts ||
                listOf("macbook", "imac", "desktop-", "laptop-", "workstation", "intel", "realtek", "gigabyte", "msi", "asustek", "dell", "lenovo", "microsoft", "apple").any { it in blob } ||
                hasWord(blob, "pc", "laptop", "desktop") -> DeviceCategory.WORKSTATION
            else -> h.category
        }
        val isConsumerIot = isAvr || category in setOf(
            DeviceCategory.AUDIO_AV,
            DeviceCategory.TV_STREAMING,
            DeviceCategory.GAMING,
            DeviceCategory.SMARTHOME,
            DeviceCategory.PRINTER,
            DeviceCategory.PRINTER_3D,
            DeviceCategory.CAMERA_SEC,
            DeviceCategory.POWER_IOT,
            DeviceCategory.VOIP_COMM
        )

        val osGuess = h.osGuess.ifBlank {
            val sshB = h.services.firstOrNull { it.port == 22 }?.banner?.lowercase().orEmpty()
            when {
                "ubuntu" in sshB -> "Ubuntu Linux (SSH)"
                "debian" in sshB -> "Debian Linux (SSH)"
                "dropbear" in sshB -> "Embedded Linux (Dropbear)"
                h.ttl != null && h.ttl <= 64 -> "Linux / Unix / Mobile (TTL≤64)"
                h.ttl != null && h.ttl <= 128 -> "Windows (TTL≤128)"
                h.ttl != null -> "Network Appliance (TTL≤255)"
                else -> ""
            }
        }

        val sshBannerL = h.services.firstOrNull { it.port == 22 }?.banner?.lowercase().orEmpty()
        val summaryParts = buildList {
            if (isAdguard && effectiveHints.none { "adguard" in it.lowercase() }) add("AdGuard Home (DNS)")
            if (isLgAppliance && Regex("lge_ac|lg_ac").containsMatchIn(blob)) add("LG ThinQ Air Conditioner / Heat Pump")
            if (isDirigera) add("IKEA Dirigera Smart Hub")
            if (kdeType.isNotBlank()) {
                val extra = if (kdeName.isNotBlank() && kdeName.lowercase() !in bestName.lowercase()) ": $kdeName" else ""
                add("KDE Connect (${kdeType.replaceFirstChar { it.uppercase() }}$extra)")
            }
            if (h.ubntModel.isNotBlank()) add("UniFi ${h.ubntModel}")
            if (h.mndpInfo.isNotBlank()) add("MikroTik ${h.mndpInfo}")
            if (h.gameServer.isNotBlank()) add(h.gameServer)
            if (mailSoft.isNotBlank()) add(mailSoft) else if (hasMail) add("Mail Server")
            if (h.ippModel.isNotBlank()) add(h.ippModel)
            if (h.castModel.isNotBlank()) add(h.castModel)
            if (h.klipperInfo.isNotBlank()) add(h.klipperInfo)
            if (h.smartDevice.isNotBlank()) add(h.smartDevice)
            if (h.rtspInfo.isNotBlank()) add("RTSP ${h.rtspInfo}")
            if (h.dbInfo.isNotEmpty()) add(h.dbInfo.take(2).joinToString(", "))
            if (isDashboard && httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            else if (effectiveHints.isNotEmpty()) add(effectiveHints.take(2).joinToString(", "))
            else if (httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            if (h.cockpitHostname.isNotBlank() && none { "Cockpit" in it }) add("Cockpit")
            if ("dropbear" in sshBannerL) add("Dropbear SSH")
            else if ("debian" in sshBannerL && size < 3) add("Debian")
            else if ("ubuntu" in sshBannerL && size < 3) add("Ubuntu")
            if (h.wsddInfo.isNotBlank() && isEmpty()) add(h.wsddInfo)
            if (h.ssdpFriendly.isNotEmpty() && isEmpty()) add(h.ssdpFriendly.first().take(45))
        }.distinct().take(3)

        // Context-Aware Security Risk Evaluation with Plain-English Explanations
        val findings = extraFindings.toMutableList()
        if (23 in openPorts) {
            if (isAvr) {
                val brand = avrBrand.ifBlank { "AV Receiver" }
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.LOW,
                        category = "Local Control Protocol",
                        title = "AV Receiver control port open (Telnet :23)",
                        detail = "TCP port 23 is open on this $brand receiver for LAN remote control.",
                        port = 23,
                        explanation = "$brand and many home-theater receivers intentionally keep TCP port 23 open for their built-in AVR Control Protocol (used by mobile remote apps, Home Assistant, Harmony Hub, and home automation). This is normal factory behavior — it is NOT an exposed Linux admin login shell.",
                        impact = "Commands on port 23 are unencrypted and unauthenticated. On a trusted private home LAN this is low risk (someone on your Wi-Fi could change volume or inputs), but it must NEVER be exposed to the internet.",
                        recommendation = "No urgent action needed on a private home network. Verify your router has NO port forwarding to this device. If you don't use network remote apps, you can disable 'Network Control' in the receiver's settings, or place AV/IoT gear on a separate IoT VLAN."
                    )
                )
            } else {
                findings.add(
                    SecurityFinding(
                        severity = RiskLevel.HIGH,
                        category = "Plaintext Protocol",
                        title = "Telnet open (unencrypted)",
                        detail = "TCP port 23 (Telnet) is reachable on this host.",
                        port = 23,
                        explanation = "Telnet is an unencrypted legacy remote-terminal protocol. Unlike SSH, Telnet sends usernames, passwords, and commands in plain readable text across the network. Note: some consumer appliances (such as Denon/Marantz AV receivers or older printers) also reuse port 23 for local remote-control APIs.",
                        impact = "Anyone on the same network segment could sniff login credentials or hijack an active Telnet session. Many compromised IoT devices and routers are targeted via default Telnet logins.",
                        recommendation = "Disable Telnet in this device's management settings and use SSH (port 22) instead. If this is a consumer appliance whose control protocol requires port 23, ensure it is never port-forwarded to the internet and consider isolating it on an IoT VLAN."
                    )
                )
            }
        }
        if (21 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Plaintext Protocol",
                    title = "FTP service open (unencrypted)",
                    detail = "TCP port 21 (FTP) is accepting connections.",
                    port = 21,
                    explanation = "Standard FTP transfers usernames, passwords, and file contents without encryption. It is commonly enabled by default on older NAS devices, routers, or IP cameras.",
                    impact = "Credentials and transferred files can be intercepted by other devices on the local network.",
                    recommendation = "Disable plain FTP if unused, or switch to SFTP (over SSH port 22) or FTPS (FTP over TLS)."
                )
            )
        }
        if (3389 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Remote Access",
                    title = "RDP (Remote Desktop) exposed on LAN",
                    detail = "TCP port 3389 (Microsoft Remote Desktop) is open.",
                    port = 3389,
                    explanation = "Remote Desktop Protocol (RDP) allows graphical remote login to this Windows/Linux workstation over your local network.",
                    impact = "Normal on a private LAN if you use Remote Desktop, but RDP is heavily targeted if weak passwords are used or if port 3389 is forwarded from the internet.",
                    recommendation = "Keep Network Level Authentication (NLA) enabled, use strong passwords, never port-forward TCP 3389 to the internet (use a VPN instead), or disable Remote Desktop if unused."
                )
            )
        }
        if (5900 in openPorts && findings.none { it.port == 5900 }) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.LOW,
                    category = "Remote Access",
                    title = "VNC remote desktop exposed on LAN",
                    detail = "TCP port 5900 (VNC) is open.",
                    port = 5900,
                    explanation = "VNC provides remote screen sharing over your local network. Many VNC servers use weak password limits or unencrypted screen streams by default.",
                    impact = "Other devices on the LAN could attempt to connect or sniff unencrypted VNC sessions if TLS/SSH tunneling is not enabled.",
                    recommendation = "Verify VNC requires a strong password and encryption (or tunnel over SSH), and never expose port 5900 to the internet."
                )
            )
        }
        if (10250 in openPorts) {
            findings.add(
                SecurityFinding(
                    severity = RiskLevel.MEDIUM,
                    category = "Container Security",
                    title = "Kubernetes Kubelet API exposed",
                    detail = "TCP port 10250 (Kubelet API) is reachable on the LAN.",
                    port = 10250,
                    explanation = "Port 10250 is the Kubernetes node agent (Kubelet) HTTPS API used by the cluster control plane to manage pods and containers.",
                    impact = "If anonymous authentication is misconfigured, anyone able to reach port 10250 could execute commands inside containers on this node.",
                    recommendation = "Verify Kubelet has '--anonymous-auth=false' and '--authorization-mode=Webhook', and restrict port 10250 to control-plane nodes only."
                )
            )
        }
        if (h.snmpCommunity.isNotBlank()) {
            val sev = if (h.snmpCommunity == "private") RiskLevel.HIGH else RiskLevel.LOW
            findings.add(
                SecurityFinding(
                    severity = sev,
                    category = "SNMP Exposure",
                    title = "SNMP responds to default community '${h.snmpCommunity}'",
                    detail = h.snmpSysDescr.take(90).ifBlank { "UDP 161 answered SNMPv2c '${h.snmpCommunity}'." },
                    port = 161,
                    explanation = "This device answered an SNMP query using the well-known factory default community string '${h.snmpCommunity}'. SNMPv1/v2c sends community strings in plaintext.",
                    impact = if (h.snmpCommunity == "private") {
                        "The 'private' community string often grants read/write access to modify device configuration."
                    } else {
                        "Read-only 'public' SNMP reveals system details, interfaces, and uptime to anyone on the LAN."
                    },
                    recommendation = "Disable SNMP if you do not use network monitoring, or upgrade to SNMPv3 with authentication and encryption (or replace default community strings and restrict allowed manager IPs)."
                )
            )
        }
        for (s in h.services) {
            s.tls?.let { tl ->
                val d = tl.daysLeft
                if (d != null && d < 0) {
                    if (tl.selfSigned && isConsumerIot) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.LOW,
                                category = "TLS Certificate",
                                title = "Expired self-signed device certificate (${-d}d ago)",
                                detail = "Self-signed cert CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "This consumer/IoT device uses a factory self-signed HTTPS certificate whose validity date has passed. Manufacturers often bake fixed-date certificates into appliance firmware and rarely renew them.",
                                impact = "Traffic is still encrypted on your LAN, but browsers and strict apps cannot verify the device's identity and will display a certificate warning if you open its web interface.",
                                recommendation = "Usually benign on a private home network. Check if a newer firmware update is available from the manufacturer, and keep the device off the public internet."
                            )
                        )
                    } else if (tl.selfSigned) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.MEDIUM,
                                category = "TLS Certificate",
                                title = "Expired self-signed TLS certificate (${-d}d ago)",
                                detail = "Self-signed cert CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "The self-signed TLS certificate served on this port has passed its expiration date. Self-signed certs are common on local servers and admin UIs, but expired certs break trust validation.",
                                impact = "Clients will display security warnings and automated tools/APIs may refuse to connect.",
                                recommendation = "Regenerate the self-signed certificate on this host, or replace it with an auto-renewing certificate (e.g., Let's Encrypt / internal CA)."
                            )
                        )
                    } else {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "TLS Certificate",
                                title = "Expired TLS certificate (${-d}d ago)",
                                detail = "CN=${tl.cn.ifBlank { "(none)" }} expired ${tl.notAfter} on port ${s.port}.",
                                port = s.port,
                                explanation = "The CA-signed TLS certificate on this service has expired, which usually means automatic certificate renewal (such as Certbot/ACME) failed.",
                                impact = "Browsers, apps, and API clients will block or warn on connections.",
                                recommendation = "Renew the certificate immediately and check your ACME / Let's Encrypt renewal job or reverse proxy logs."
                            )
                        )
                    }
                } else if (d != null && d <= 30) {
                    findings.add(
                        SecurityFinding(
                            severity = RiskLevel.MEDIUM,
                            category = "TLS Certificate",
                            title = "TLS certificate expiring soon (${d}d left)",
                            detail = "CN=${tl.cn.ifBlank { "(none)" }} expires ${tl.notAfter} on port ${s.port}.",
                            port = s.port,
                            explanation = "The HTTPS/TLS certificate on port ${s.port} will expire in $d day(s).",
                            impact = "Once expired, browsers and clients will show security errors or refuse to connect.",
                            recommendation = "Verify automatic certificate renewal is working (e.g., Let's Encrypt / reverse proxy), or schedule a manual renewal before expiry."
                        )
                    )
                }
                if (tl.tlsVersion in setOf("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3")) {
                    if (isConsumerIot) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.MEDIUM,
                                category = "Weak Crypto",
                                title = "Deprecated TLS version on appliance (${tl.tlsVersion})",
                                detail = "Port ${s.port} negotiated legacy ${tl.tlsVersion}.",
                                port = s.port,
                                explanation = "This device negotiated ${tl.tlsVersion}, an older encryption protocol retired in 2021 due to cryptographic weaknesses. Many older smart-home appliances, printers, and AV receivers still ship with legacy TLS in firmware.",
                                impact = "On a trusted private LAN the practical risk is moderate, but legacy TLS is vulnerable to downgrade attacks and is rejected by modern browsers.",
                                recommendation = "Check for a firmware update from the manufacturer. Do NOT expose this device to the internet; consider placing older IoT/AV gear on a segmented IoT VLAN."
                            )
                        )
                    } else {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.HIGH,
                                category = "Weak Crypto",
                                title = "Deprecated TLS version (${tl.tlsVersion})",
                                detail = "Port ${s.port} negotiated insecure ${tl.tlsVersion}.",
                                port = s.port,
                                explanation = "This service still supports ${tl.tlsVersion}, an outdated cryptographic protocol with known vulnerabilities that was formally deprecated.",
                                impact = "An attacker on the network could downgrade or weaken encrypted traffic to intercept sensitive data or session cookies.",
                                recommendation = "Update the server/proxy TLS configuration to require TLS 1.2 and TLS 1.3 only, and disable SSLv3, TLS 1.0, and TLS 1.1."
                            )
                        )
                    }
                }
            }
            s.http?.let { ht ->
                if (ht.scheme == "http" && !ht.location.startsWith("https://", true)) {
                    val tl = "${ht.title} ${ht.location}".lowercase()
                    if ("basic" in ht.authHeader.lowercase() || "login" in tl || "signin" in tl) {
                        findings.add(
                            SecurityFinding(
                                severity = RiskLevel.LOW,
                                category = "Web Security",
                                title = "Unencrypted HTTP login / auth endpoint",
                                detail = "Port ${s.port} serves a login page or Basic Auth over plain HTTP.",
                                port = s.port,
                                explanation = "The web interface on port ${s.port} asks for a login over plain HTTP instead of HTTPS. This is common on local homelab tools, routers, and embedded devices.",
                                impact = "When you sign in over plain HTTP, your username and password travel unencrypted across the LAN.",
                                recommendation = "Use the device's HTTPS port if available, enable HTTPS redirect in settings, or place a reverse proxy with TLS in front of it."
                            )
                        )
                    }
                }
            }
        }
        val sortedFindings = findings.distinctBy { it.title to it.port }.sortedByDescending { it.severity.order }
        val maxRisk = sortedFindings.maxByOrNull { it.severity.order }?.severity ?: RiskLevel.CLEAN
        val score = sortedFindings.fold(0) { acc, finding ->
            acc + when (finding.severity) {
                RiskLevel.CRITICAL -> 40
                RiskLevel.HIGH -> 22
                RiskLevel.MEDIUM -> 10
                RiskLevel.LOW -> 4
                RiskLevel.CLEAN -> 0
            }
        }.coerceAtMost(100)

        return h.copy(
            bestName = bestName,
            summary = summaryParts.joinToString(" • "),
            category = category,
            osGuess = osGuess,
            discoveryTags = tags.distinct(),
            dnsMismatch = dnsMismatch,
            securityFindings = sortedFindings,
            riskLevel = maxRisk,
            riskScore = score
        )
    }
}
