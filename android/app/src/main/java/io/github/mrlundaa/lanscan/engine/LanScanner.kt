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
        val CURATED_PORTS = listOf(
            21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 139, 143, 389, 443, 445, 465,
            502, 548, 554, 587, 631, 636, 873, 993, 995, 1400, 1880, 1883, 2049, 2222,
            2375, 2379, 3000, 3001, 3260, 3306, 3389, 3493, 4190, 4443, 4533, 5000,
            5001, 5432, 5540, 5900, 6053, 6379, 6443, 7000, 7125, 7443, 7777, 7878,
            8000, 8001, 8006, 8007, 8008, 8009, 8060, 8080, 8081, 8086, 8090, 8096,
            8123, 8291, 8384, 8443, 8554, 8840, 8880, 8920, 8989, 9000, 9090, 9091,
            9200, 9443, 10001, 10011, 10250, 11211, 11434, 25565, 26000, 27015, 27016,
            27017, 27019, 28016, 28082, 30033, 32400, 62078, 64738
        )
        private val TLS_LIKELY = setOf(443, 636, 4443, 5001, 6443, 7443, 8006, 8007, 8443, 8920, 9090, 9443)
        private val TLS_BANNER = setOf(465, 993, 995)
        private val PLAIN_BANNER = setOf(21, 22, 25, 110, 143, 587, 2222, 3306, 4190, 5900, 6379)
        private val MAIL_PORTS = setOf(25, 110, 143, 465, 587, 993, 995, 4190)
    }

    suspend fun runScan(
        targetRange: String,
        env: NetworkEnvInfo?,
        mode: ScanMode,
        onProgress: (Int, String) -> Unit,
        onHostsUpdate: (List<HostRecord>) -> Unit
    ): List<HostRecord> = withContext(Dispatchers.IO) {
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

            // ---- Phase 2: Multi-Protocol Naming & LAN Broadcast Discovery ----
            onProgress(38, "Phase 2/3: Found ${hostMap.size} hosts. Running DNS, SSDP, WSDD/ONVIF, UBNT, MNDP, NetBIOS, Cast, SNMP...")
            val hostIps = hostMap.keys.toList()
            val resolvers = buildList {
                if (!env?.gatewayIp.isNullOrBlank()) add("gw_${env!!.gatewayIp}" to env.gatewayIp)
                env?.dnsServers?.forEach { srv ->
                    if (none { it.second == srv }) add("dns_$srv" to srv)
                }
            }

            coroutineScope {
                val fSsdp = async { ProtocolProbes.discoverSsdp(targetSet) }
                val fWsdd = async { ProtocolProbes.discoverWsdd(targetSet) }
                val fUbnt = async { ProtocolProbes.discoverUbnt(hostIps) }
                val fMndp = async { ProtocolProbes.discoverMndp(targetSet) }

                val p2Sem = Semaphore(24)
                val perHost = hostIps.map { ip ->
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
                            val cast = ProtocolProbes.probeCast(ip)
                            val snmp = ProtocolProbes.probeSnmp(ip)
                            Triple(ip, ptrs, listOf(nbNames, nbMac, cast, snmp))
                        }
                    }
                }.awaitAll().filterNotNull()

                val ssdp = fSsdp.await()
                val wsdd = fWsdd.await()
                val ubnt = fUbnt.await()
                val mndp = fMndp.await()

                for ((ip, ptrs, extra) in perHost) {
                    val h = hostMap[ip] ?: continue
                    @Suppress("UNCHECKED_CAST")
                    val nbNames = extra[0] as List<String>
                    val nbMac = extra[1] as String
                    @Suppress("UNCHECKED_CAST")
                    val cast = extra[2] as? Pair<String, String>
                    @Suppress("UNCHECKED_CAST")
                    val snmp = extra[3] as? Triple<String, String, String>
                    val u = ubnt[ip]
                    val m = mndp[ip]
                    val bestMac = h.mac.ifBlank { u?.mac.orEmpty().ifBlank { nbMac } }

                    hostMap[ip] = enrich(
                        h.copy(
                            mac = bestMac,
                            ptr = ptrs,
                            netbiosNames = nbNames,
                            ssdpFriendly = ssdp[ip].orEmpty(),
                            wsddInfo = wsdd[ip].orEmpty(),
                            castName = cast?.first.orEmpty(),
                            castModel = cast?.second.orEmpty(),
                            ubntHostname = u?.hostname.orEmpty(),
                            ubntModel = u?.model.orEmpty(),
                            ubntFirmware = u?.firmware.orEmpty(),
                            mndpInfo = m?.let { "${it.first} ${it.second}".trim() }.orEmpty(),
                            snmpSysName = snmp?.first.orEmpty(),
                            snmpSysDescr = snmp?.second.orEmpty(),
                            snmpCommunity = snmp?.third.orEmpty()
                        )
                    )
                }
            }

            onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })

            if (mode == ScanMode.QUICK || !isActive) {
                onProgress(100, "Quick scan complete — ${hostMap.size} hosts.")
                return@withContext hostMap.values.sortedBy { it.ipNumeric() }
            }

            // ---- Phase 3: Port Scan, Firewall Posture & Deep Service Fingerprinting ----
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
                            val updated = scanAndFingerprintHost(base, portsToScan, mode == ScanMode.DEEP)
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

    suspend fun deepScanHost(host: HostRecord, onProgress: (Int, String) -> Unit): HostRecord = withContext(Dispatchers.IO) {
        onProgress(10, "Deep scanning ${host.ip} (ports 1–65535, excluding printer spoolers)...")
        val ports = (1..65535).filter { it !in ProtocolProbes.RAW_PRINTER_PORTS }
        val updated = scanAndFingerprintHost(host, ports, deep = true)
        onProgress(100, "Deep scan of ${host.ip} complete (${updated.services.size} open ports).")
        updated
    }

    private fun probeReachable(ip: String, localIp: String): HostRecord? {
        if (ip == localIp) {
            return HostRecord(ip = ip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.WORKSTATION)
        }
        // 1) System ping (returns RTT & TTL on Android!)
        try {
            val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            if (p.waitFor() == 0) {
                val rtt = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                val ttl = Regex("ttl[=](\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toIntOrNull()
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "ping", rttMs = rtt, ttl = ttl)
            }
        } catch (_: Exception) {}

        // 2) Fast TCP connect probes (open OR ECONNREFUSED => alive!)
        for (port in listOf(80, 443, 22, 8008, 8006, 445, 53, 8080, 62078)) {
            val t0 = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 180)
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

    private suspend fun scanAndFingerprintHost(host: HostRecord, ports: List<Int>, deep: Boolean): HostRecord = coroutineScope {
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
        else if (80 in openSet) ProtocolProbes.probeHue(host.ip)?.let { smartDev = "${it.first} (${it.second})" }

        val a2sPorts = listOf(27015, 27016, 27017, 27019, 28016).filter { it in openSet }
        val game = if (a2sPorts.isNotEmpty() && host.ubntHostname.isBlank()) ProtocolProbes.probeValveA2s(host.ip, a2sPorts) else ""

        val dbs = buildList {
            if (3306 in openSet) add("MySQL/MariaDB")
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
            dbInfo = dbs,
            deepScanned = host.deepScanned || deep
        )
        enrich(merged, unauth)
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

    /** Synthesize bestName, category, tags, summary, OS hint, and security risk score. */
    private fun enrich(h: HostRecord, extraFindings: List<SecurityFinding> = emptyList()): HostRecord {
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
                if (ht.title.isNotBlank() && ht.title.lowercase() !in setOf("login", "loading...", "301 moved permanently", "302 found", "400 bad request")) {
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
            h.ssdpFriendly.firstOrNull()?.substringBefore(" / "),
            tlsCns.firstOrNull(),
            if (isDashboard) httpTitles.firstOrNull() else httpHints.firstOrNull(),
            httpTitles.firstOrNull(),
            httpHints.firstOrNull(),
            h.bestName.takeIf { it.isNotBlank() }
        ).firstOrNull().orEmpty()

        val openPorts = h.openPorts().toSet()
        val blob = "$bestName ${httpHints.joinToString(" ")} ${httpTitles.joinToString(" ")} ${h.wsddInfo}".lowercase()

        val category = when {
            h.ubntHostname.isNotBlank() || h.ubntModel.isNotBlank() || h.mndpInfo.isNotBlank() ||
                "unifi" in blob || "adguard" in blob || "pi-hole" in blob || "onvif" in blob ||
                8291 in openPorts || (53 in openPorts && (80 in openPorts || 443 in openPorts)) -> DeviceCategory.NETWORK
            "qnap" in blob || "synology" in blob || "truenas" in blob || "proxmox backup" in blob -> DeviceCategory.STORAGE
            h.castName.isNotBlank() || "hue" in blob || "sonos" in blob || "samsung tv" in blob ||
                "nest" in blob || "chromecast" in blob || "home assistant" in blob -> DeviceCategory.SMARTHOME
            h.ippModel.isNotBlank() || h.klipperInfo.isNotBlank() || "printer" in blob ||
                631 in openPorts || 6053 in openPorts || 502 in openPorts -> DeviceCategory.IOT_PRINTER
            h.cockpitHostname.isNotBlank() || hasMail || h.dbInfo.isNotEmpty() || h.gameServer.isNotBlank() ||
                8006 in openPorts || 22 in openPorts || httpHints.isNotEmpty() -> DeviceCategory.SERVER
            3389 in openPorts || 62078 in openPorts || h.probeMethod == "local" -> DeviceCategory.WORKSTATION
            else -> h.category
        }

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

        val summaryParts = buildList {
            if (h.ubntModel.isNotBlank()) add("UniFi ${h.ubntModel}")
            if (h.mndpInfo.isNotBlank()) add("MikroTik ${h.mndpInfo}")
            if (h.gameServer.isNotBlank()) add(h.gameServer)
            if (mailSoft.isNotBlank()) add(mailSoft) else if (hasMail) add("Mail Server")
            if (h.ippModel.isNotBlank()) add(h.ippModel)
            if (h.castModel.isNotBlank()) add(h.castModel)
            if (h.klipperInfo.isNotBlank()) add(h.klipperInfo)
            if (h.smartDevice.isNotBlank()) add(h.smartDevice)
            if (h.dbInfo.isNotEmpty()) add(h.dbInfo.take(2).joinToString(", "))
            if (isDashboard && httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            else if (httpHints.isNotEmpty()) add(httpHints.take(2).joinToString(", "))
            else if (httpTitles.isNotEmpty()) add(httpTitles.first().take(42))
            if (h.cockpitHostname.isNotBlank() && none { "Cockpit" in it }) add("Cockpit")
            if (h.wsddInfo.isNotBlank() && isEmpty()) add(h.wsddInfo)
            if (h.ssdpFriendly.isNotEmpty() && isEmpty()) add(h.ssdpFriendly.first().take(45))
        }.distinct().take(3)

        // Security Risk Evaluation
        val findings = extraFindings.toMutableList()
        if (23 in openPorts) findings.add(SecurityFinding(RiskLevel.HIGH, "Plaintext Protocol", "Telnet open (unencrypted)", "Port 23 transmits credentials in plaintext.", 23))
        if (21 in openPorts) findings.add(SecurityFinding(RiskLevel.MEDIUM, "Plaintext Protocol", "FTP open (unencrypted)", "Prefer SFTP/SSH over FTP.", 21))
        if (3389 in openPorts) findings.add(SecurityFinding(RiskLevel.LOW, "Remote Access", "RDP exposed on LAN", "Port 3389 is open.", 3389))
        if (10250 in openPorts) findings.add(SecurityFinding(RiskLevel.MEDIUM, "Container Security", "Kubernetes Kubelet API exposed", "Verify anonymous-auth is disabled on 10250.", 10250))
        if (h.snmpCommunity.isNotBlank()) {
            val sev = if (h.snmpCommunity == "private") RiskLevel.HIGH else RiskLevel.LOW
            findings.add(SecurityFinding(sev, "SNMP Exposure", "SNMP default community '${h.snmpCommunity}'", h.snmpSysDescr.take(90), 161))
        }
        for (s in h.services) {
            s.tls?.let { tl ->
                val d = tl.daysLeft
                if (d != null && d < 0) findings.add(SecurityFinding(RiskLevel.HIGH, "TLS Certificate", "Expired TLS cert (${-d}d ago)", "CN=${tl.cn} expired ${tl.notAfter}", s.port))
                else if (d != null && d <= 30) findings.add(SecurityFinding(RiskLevel.MEDIUM, "TLS Certificate", "TLS cert expiring soon (${d}d left)", "CN=${tl.cn} expires ${tl.notAfter}", s.port))
                if (tl.tlsVersion in setOf("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3")) {
                    findings.add(SecurityFinding(RiskLevel.HIGH, "Weak Crypto", "Deprecated ${tl.tlsVersion}", "Port ${s.port} negotiated weak TLS.", s.port))
                }
            }
            s.http?.let { ht ->
                if (ht.scheme == "http" && !ht.location.startsWith("https://", true)) {
                    val tl = "${ht.title} ${ht.location}".lowercase()
                    if ("basic" in ht.authHeader.lowercase() || "login" in tl || "signin" in tl) {
                        findings.add(SecurityFinding(RiskLevel.LOW, "Web Security", "Unencrypted HTTP login", "Port ${s.port} serves login/auth over plain HTTP.", s.port))
                    }
                }
            }
        }
        val sortedFindings = findings.distinctBy { it.title to it.port }.sortedByDescending { it.severity.order }
        val maxRisk = sortedFindings.maxByOrNull { it.severity.order }?.severity ?: RiskLevel.CLEAN
        val rawScore: Int = sortedFindings.sumOf {
            when (it.severity) {
                RiskLevel.CRITICAL -> 40
                RiskLevel.HIGH -> 22
                RiskLevel.MEDIUM -> 10
                RiskLevel.LOW -> 4
                RiskLevel.CLEAN -> 0
            }
        }
        val score = rawScore.coerceAtMost(100)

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
