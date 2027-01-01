package io.github.mrlundaa.lanscan.engine

import android.content.Context
import android.net.wifi.WifiManager
import io.github.mrlundaa.lanscan.model.DeviceCategory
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
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException

/**
 * Multi-layer Kotlin Coroutines LAN scanner for Android phones & tablets.
 * Supports single hosts up to massive /16 (255.255.0.0) networks via passive-first
 * + prioritized /24 chunked streaming discovery.
 * Strictly excludes raw printer spooler ports (515, 9100-9107).
 */
class LanScanner(private val context: Context) {

    companion object {
        // Full Desktop-parity curated homelab + enterprise + mail + smart-home + game ports (~185 ports; excludes 515 & 9100-9107!)
        val CURATED_PORTS = listOf(
            21, 22, 23, 25, 53, 80, 81, 88, 102, 104, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445, 465,
            502, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080, 1234, 1255, 1400, 1433, 1521, 1880, 1883,
            2022, 2049, 2222, 2283, 2323, 2342, 2375, 2376, 2379, 3000, 3001, 3002, 3128, 3260, 3306, 3333, 3389,
            3478, 3493, 3689, 4000, 4190, 4222, 4443, 4444, 4533, 4786, 5000, 5001, 5055, 5060, 51821, 5357,
            5432, 5540, 5555, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6053, 6080, 6379, 6443, 6466, 6467,
            6667, 6680, 6697, 6767, 6789, 7000, 7080, 7100, 7125, 7443, 7447, 7474, 7547, 7575, 7687, 7777, 7860, 7878,
            8000, 8001, 8002, 8006, 8007, 8008, 8009, 8010, 8060, 8080, 8081, 8082, 8083, 8086, 8088,
            8090, 8095, 8096, 8112, 8118, 8123, 8181, 8188, 8200, 8212, 8291, 8384, 8443, 8529, 8554, 8686, 8728,
            8840, 8880, 8883, 8888, 8920, 8989, 9000, 9001, 9002, 9042, 9050, 9051, 9080, 9090, 9091, 9092, 9117,
            9200, 9443, 9696, 9999, 10000, 10001, 10011, 10022, 10080, 10250, 11112, 11211, 11434, 14444, 15672,
            16000, 16509, 19999, 21115, 21116, 25565, 25566, 25575, 26000, 27015, 27016, 27017, 27018, 27019, 27020,
            28016, 28082, 30033, 30120, 30814, 32400, 32469, 34197, 37777, 44818, 49152, 50000, 50050, 60128, 62078, 64738
        )
        private val TLS_LIKELY = setOf(443, 636, 4443, 5001, 5986, 6443, 7443, 8006, 8007, 8443, 8883, 8920, 9090, 9443, 10250)
        private val TLS_BANNER = setOf(465, 993, 995)
        private val PLAIN_BANNER = setOf(21, 22, 25, 110, 143, 587, 2022, 2222, 3306, 4190, 5900, 6379)
        private val STANDARD_DISCOVERY_PORTS = listOf(
            80, 443, 22, 8008, 8009, 8443, 8006, 445, 53, 8080, 62078, 135, 3389, 631, 554, 23, 9000, 8883, 1400
        )
        private val TURBO_DISCOVERY_PORTS = listOf(80, 443, 22, 445, 8008)
        private val OT_SAFE_DISCOVERY_PORTS = listOf(102, 502, 1883, 4840, 44818)

        // Low-impact OT-Safe port subset for fragile PLCs, RTUs, medical & legacy IoT
        // Strictly excludes raw printer spooler ports (515, 9100-9107) and aggressive brute probes.
        val OT_SAFE_PORTS = listOf(
            22, 80, 102, 161, 443, 502, 1883, 2404, 4840, 8080, 8443, 20000, 44818
        )

        /**
         * Android's IoBridge wraps EHOSTUNREACH / ENETUNREACH inside java.net.ConnectException
         * (not NoRouteToHostException!). Strictly distinguish ECONNREFUSED (live host) from
         * EHOSTUNREACH/ENETUNREACH (dead IP that failed ARP) so empty IPs NEVER become ghosts.
         */
        internal fun classifyConnectException(message: String?): String {
            val msg = (message ?: "").lowercase()
            return when {
                "econnrefused" in msg || "connection refused" in msg -> "refused"
                "ehostunreach" in msg || "no route" in msg || "enetunreach" in msg || "unreachable" in msg -> "unreachable"
                else -> "other"
            }
        }
    }

    suspend fun runScan(
        targetRange: String,
        env: NetworkEnvInfo?,
        mode: ScanMode,
        onProgress: (Int, String) -> Unit,
        onHostsUpdate: (List<HostRecord>) -> Unit
    ): List<HostRecord> = withContext(Dispatchers.IO) {
        OuiLookup.ensureLoaded(context)
        val ranges = NetworkEnv.parseTargetRanges(targetRange)
        if (ranges.isEmpty()) throw IllegalArgumentException("No valid IP addresses in target range.")
        val totalTargetCount = ranges.sumOf { (it.last - it.first + 1L) }.toInt()
        val isLargeSubnet = totalTargetCount > NetworkEnv.LARGE_SUBNET_THRESHOLD
        val subnetBcast = NetworkEnv.subnetBroadcast(env)
        val localIp = env?.localIp.orEmpty()
        val gatewayIp = env?.gatewayIp.orEmpty()
        val knownDnsSet = buildSet {
            if (gatewayIp.isNotBlank()) add(gatewayIp)
            env?.dnsServers?.forEach { if (it.isNotBlank()) add(it) }
        }

        // For <= 1,024 hosts keep exact set for fast O(1) membership; for /16 use range membership to avoid extra RAM
        val smallTargetSet: Set<String> = if (!isLargeSubnet) {
            NetworkEnv.parseTargetIps(targetRange).toHashSet()
        } else {
            emptySet()
        }
        val targetFilter: (String) -> Boolean = if (!isLargeSubnet) {
            { ip -> ip in smallTargetSet }
        } else {
            { ip -> NetworkEnv.ipInRanges(ip, ranges) }
        }
        val emptyTargetSetForLarge = smallTargetSet
        val localSubnetRange = env?.let {
            try {
                NetworkEnv.parseTargetRanges("${it.localIp}/${it.prefixLen}").singleOrNull()
            } catch (_: IllegalArgumentException) {
                null
            }
        }
        val allowLanDiscovery = mode != ScanMode.OT_SAFE &&
            localSubnetRange != null &&
            ranges.any { it.first <= localSubnetRange.first && it.last >= localSubnetRange.last }
        if (mode == ScanMode.OT_SAFE && totalTargetCount > 1024) {
            throw IllegalArgumentException("OT-Safe mode is limited to 1,024 target addresses; narrow the target range.")
        }

        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val mlock = try { wifi?.createMulticastLock("lanscan_mdns")?.apply { setReferenceCounted(true); acquire() } } catch (_: Exception) { null }

        try {
            val hostMap = ConcurrentHashMap<String, HostRecord>()

            val arpMap = OuiLookup.readArpTable()
            val passiveResults = if (allowLanDiscovery) {
                // Run in two waves to avoid overwhelming Android's Wi-Fi multicast receive queue.
                onProgress(4, "Phase 1/4: LAN-wide discovery (mDNS/Bonjour, SSDP, ONVIF, UniFi, MNDP)...")
                coroutineScope {
                // Wave 0a: High-value naming & infrastructure protocols (mDNS, SSDP, WSDD, UBNT, MNDP)
                val fMdns = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverMdns(emptyTargetSetForLarge, localIp) } }
                val fSsdp = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverSsdp(emptyTargetSetForLarge) } }
                val fWsdd = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverWsdd(emptyTargetSetForLarge) } }
                val fUbnt = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverUbnt(emptyList(), subnetBcast, emptyTargetSetForLarge) } }
                val fMndp = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverMndp(emptyTargetSetForLarge, subnetBcast) } }
                val rMdns = fMdns.await().filterKeys(targetFilter)
                val rSsdp = fSsdp.await().filterKeys(targetFilter)
                val rWsdd = fWsdd.await().filterKeys(targetFilter)
                val rUbnt = fUbnt.await().filterKeys(targetFilter)
                val rMndp = fMndp.await().filterKeys(targetFilter)

                // Wave 0b: Smart Home, Consoles, Managed Switches, Wave-2 IoT/OT & UPnP IGD Auditor
                onProgress(9, "Phase 1/4: Smart Home, Gaming, Switches & UPnP IGD discovery...")
                val fRoomba = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverRoomba(emptyTargetSetForLarge, subnetBcast) } }
                val fMiio = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverMiio(emptyTargetSetForLarge, subnetBcast) } }
                val fConsoles = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverGamingConsoles(emptyTargetSetForLarge, subnetBcast) } }
                val fSwitches = async { runPassiveProbe(emptyMap()) { ProtocolProbes.discoverManagedSwitches(emptyTargetSetForLarge, subnetBcast) } }
                val fWave2 = async { runPassiveProbe(emptyMap()) { Wave2Probes.discoverIotAndOtWave2(emptyTargetSetForLarge, subnetBcast) } }
                val fUpnpFwd = async { runPassiveProbe(emptyList()) { Wave2Probes.auditUpnpPortForwards(gatewayIp) } }
                PassiveDiscoveryBundle(
                    mdns = rMdns,
                    ssdp = rSsdp,
                    wsdd = rWsdd,
                    ubnt = rUbnt,
                    mndp = rMndp,
                    roomba = fRoomba.await().filterKeys(targetFilter),
                    miio = fMiio.await().filterKeys(targetFilter),
                    consoles = fConsoles.await().filterKeys(targetFilter),
                    switches = fSwitches.await().filterKeys(targetFilter),
                    wave2 = fWave2.await().filterKeys(targetFilter),
                    upnpForwards = fUpnpFwd.await()
                )
                }
            } else {
                onProgress(4, "Skipping LAN-wide multicast/broadcast discovery for this target and scan mode.")
                PassiveDiscoveryBundle.empty()
            }

            if (!isActive) return@withContext emptyList()

            // Seed hostMap immediately with all passively discovered hosts so UI populates right away!
            val passiveIps = linkedSetOf<String>().apply {
                if (localIp.isNotBlank() && targetFilter(localIp)) add(localIp)
                addAll(passiveResults.mdns.keys)
                addAll(passiveResults.ssdp.keys)
                addAll(passiveResults.wsdd.keys)
                addAll(passiveResults.ubnt.keys)
                addAll(passiveResults.mndp.keys)
                addAll(passiveResults.roomba.keys)
                addAll(passiveResults.miio.keys)
                addAll(passiveResults.consoles.keys)
                addAll(passiveResults.switches.keys)
                addAll(passiveResults.wave2.keys)
                addAll(arpMap.keys.filter(targetFilter))
            }
            for (pip in passiveIps) {
                if (pip == localIp) {
                    hostMap[pip] = HostRecord(ip = pip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.MOBILE)
                } else {
                    val src = when {
                        pip in passiveResults.mdns -> "mdns"
                        pip in passiveResults.ubnt -> "ubnt"
                        pip in passiveResults.ssdp -> "ssdp"
                        pip in passiveResults.wsdd -> "wsdd"
                        pip in passiveResults.mndp -> "mndp"
                        pip in passiveResults.roomba -> "roomba"
                        pip in passiveResults.miio -> "miio"
                        pip in passiveResults.consoles -> "console"
                        pip in passiveResults.switches -> "nsdp"
                        pip in passiveResults.wave2 -> "wave2"
                        else -> "arp"
                    }
                    hostMap[pip] = HostRecord(ip = pip, aliveProbe = true, probeMethod = src)
                }
            }
            if (hostMap.isNotEmpty()) {
                onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
            }

            // ---- Stage 1: Chunked Prioritized Active Sweep (handles /24 up to full /16 cleanly!) ----
            val chunks = buildPrioritizedChunks(ranges, localIp, gatewayIp, chunkSize = 256)
            val totalChunks = chunks.size
            val doneIps = AtomicInteger(0)
            // Keep /24 concurrency at 32 so Android's Wi-Fi driver & ARP queue never drop sleeping devices
            val concurrency = if (isLargeSubnet) 192 else 32
            val sem = Semaphore(concurrency)
            val modeTag = if (isLargeSubnet) "Turbo /16 Sweep" else "ICMP + TCP Sweep"
            onProgress(14, "Phase 2/4: $modeTag ($totalTargetCount IPs in $totalChunks chunk(s); ${hostMap.size} already live)...")

            for ((chunkIdx, chunk) in chunks.withIndex()) {
                if (!isActive) break
                val chunkHits = coroutineScope {
                    chunk.map { ip ->
                        async {
                            sem.withPermit {
                                if (!isActive) return@withPermit null
                                val existing = hostMap[ip]
                                // Skip active re-sweep for hosts already discovered passively in Stage 0
                                // (reduces Wi-Fi ARP/ping congestion by ~40%; Stage 2 captures RTT/TTL cleanly!)
                                if (existing != null) {
                                    doneIps.incrementAndGet()
                                    return@withPermit null
                                }
                                val res = when {
                                    mode == ScanMode.OT_SAFE -> probeReachableOtSafe(ip, localIp)
                                    isLargeSubnet -> probeReachableFast(ip, localIp)
                                    else -> probeReachableStandard(ip, localIp)
                                }
                                val c = doneIps.incrementAndGet()
                                if (!isLargeSubnet && (c % 25 == 0 || c == totalTargetCount)) {
                                    onProgress(
                                        14 + (c * 24 / totalTargetCount.coerceAtLeast(1)),
                                        "Phase 2/4: Probed $c/$totalTargetCount IPs (${hostMap.size} alive)..."
                                    )
                                }
                                res
                            }
                        }
                    }.awaitAll().filterNotNull()
                }

                var changed = false
                for (h in chunkHits) {
                    val prev = hostMap[h.ip]
                    if (prev == null || (prev.rttMs == null && h.rttMs != null)) {
                        hostMap[h.ip] = h
                        changed = true
                    }
                }
                if (isLargeSubnet) {
                    val pct = 14 + (((chunkIdx + 1) * 26) / totalChunks.coerceAtLeast(1))
                    onProgress(
                        pct,
                        "Phase 2/4: Sweeping large subnet — chunk ${chunkIdx + 1}/$totalChunks (${hostMap.size} active hosts)..."
                    )
                }
                if (changed) {
                    onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                }
            }

            // Harvest any sleeping Wi-Fi devices whose late ARP reply resolved right after Stage 1
            if (isActive && !isLargeSubnet) {
                kotlinx.coroutines.delay(220L)
                val midArp = OuiLookup.readArpTable()
                var arpAdded = false
                for ((aip, amac) in midArp) {
                    if (targetFilter(aip) && !hostMap.containsKey(aip) && amac.isNotBlank()) {
                        hostMap[aip] = HostRecord(ip = aip, mac = amac, aliveProbe = true, probeMethod = "arp")
                        arpAdded = true
                    }
                }
                if (arpAdded) {
                    onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                }
            }

            // ---- Stage 1b: Calibrated Zero-Root Stealth-Firewall Sweep (local /24-/23 subnets only) ----
            // Detects 100% DROP-all hosts (e.g. WAN-side routers like EdgeRouter/pfSense, sleeping Switch, strict firewalls)
            // using OS ARP vs TCP-timeout differentiation: dead LAN IPs fail ARP at ~3.1s with EHOSTUNREACH
            // (thrown on Android as ConnectException("... EHOSTUNREACH ...") OR NoRouteToHostException), whereas
            // live stealth-firewalled hosts resolve ARP and stay open until SocketTimeoutException (4.3s).
            // Self-calibrated + 2nd-pass confirmed so empty IPs NEVER turn into ghost hosts!
            val isDirectLocalSubnet = localIp.isNotBlank() && targetFilter(localIp) && !isLargeSubnet && totalTargetCount <= 512
            if (mode != ScanMode.OT_SAFE && isActive && isDirectLocalSubnet) {
                val undetectedIps = chunks.flatten().filter { !hostMap.containsKey(it) }
                if (undetectedIps.isNotEmpty()) {
                    onProgress(39, "Phase 2/4: Calibrated stealth-firewall sweep (${undetectedIps.size} quiet IPs)...")
                    val ehostUnreachCount = AtomicInteger(0)
                    val stealthSem = Semaphore(24)
                    val stealthResults = coroutineScope {
                        undetectedIps.map { ip ->
                            async {
                                stealthSem.withPermit {
                                    if (!isActive) return@withPermit null
                                    val t0 = System.nanoTime()
                                    try {
                                        Socket().use { s ->
                                            s.connect(InetSocketAddress(ip, 443), 4300)
                                        }
                                        val rtt = (System.nanoTime() - t0) / 1_000_000.0
                                        Pair("tcp", HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:443:open", rttMs = rtt))
                                    } catch (ce: ConnectException) {
                                        when (classifyConnectException(ce.message)) {
                                            "refused" -> {
                                                val rtt = (System.nanoTime() - t0) / 1_000_000.0
                                                Pair("tcp", HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:443:refused", rttMs = rtt))
                                            }
                                            "unreachable" -> {
                                                ehostUnreachCount.incrementAndGet()
                                                null
                                            }
                                            else -> null
                                        }
                                    } catch (_: NoRouteToHostException) {
                                        ehostUnreachCount.incrementAndGet()
                                        null
                                    } catch (_: SocketTimeoutException) {
                                        Pair("stealth", HostRecord(ip = ip, aliveProbe = false, probeMethod = "stealth_firewall"))
                                    } catch (_: Exception) {
                                        null
                                    }
                                }
                            }
                        }.awaitAll().filterNotNull()
                    }
                    val tcpLate = stealthResults.filter { it.first == "tcp" }.map { it.second }
                    val stealthCandidates = stealthResults.filter { it.first == "stealth" }.map { it.second }
                    var stealthChanged = false
                    for (h in tcpLate) {
                        if (!hostMap.containsKey(h.ip)) {
                            hostMap[h.ip] = h
                            stealthChanged = true
                        }
                    }
                    // Self-calibration guard: only accept stealth timeouts when the kernel clearly produced
                    // EHOSTUNREACH for dead IPs on this subnet AND candidate count is sane (<= 20),
                    // then run a low-contention 2nd-pass confirmation on ONLY those candidates!
                    val minUnreachRequired = maxOf(3, undetectedIps.size / 3)
                    if (ehostUnreachCount.get() >= minUnreachRequired && stealthCandidates.size in 1..20) {
                        val confirmSem = Semaphore(8)
                        val confirmedStealth = coroutineScope {
                            stealthCandidates.map { cand ->
                                async {
                                    confirmSem.withPermit {
                                        if (!isActive) return@withPermit null
                                        try {
                                            Socket().use { s ->
                                                s.connect(InetSocketAddress(cand.ip, 80), 4300)
                                            }
                                            cand.copy(aliveProbe = true, probeMethod = "tcp:80:open")
                                        } catch (ce: ConnectException) {
                                            if (classifyConnectException(ce.message) == "refused") {
                                                cand.copy(aliveProbe = true, probeMethod = "tcp:80:refused")
                                            } else {
                                                null // EHOSTUNREACH on retry -> dead IP (Wi-Fi ARP congestion)
                                            }
                                        } catch (_: NoRouteToHostException) {
                                            null
                                        } catch (_: SocketTimeoutException) {
                                            cand // Confirmed live DROP-all host!
                                        } catch (_: Exception) {
                                            null
                                        }
                                    }
                                }
                            }.awaitAll().filterNotNull()
                        }
                        for (h in confirmedStealth) {
                            if (!hostMap.containsKey(h.ip)) {
                                hostMap[h.ip] = h
                                stealthChanged = true
                            }
                        }
                    }
                    if (stealthChanged) {
                        onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                    }
                }
            }

            if (hostMap.isEmpty() || !isActive) {
                onProgress(100, "Scan complete — ${hostMap.size} hosts found.")
                return@withContext hostMap.values.sortedBy { it.ipNumeric() }
            }

            // ---- Stage 2: Per-Host Multi-Protocol Naming, Unicast UBNT, Cast, SNMP, NetBIOS & LLMNR ----
            if (mode == ScanMode.OT_SAFE) {
                onProgress(42, "OT-Safe skips application-layer and multicast discovery.")
            } else {
            onProgress(42, "Phase 3/4: Naming & probing ${hostMap.size} hosts (DNS PTR, mDNS, LLMNR, Cast, NetBIOS, UBNT, SNMP)...")
            val allHostIps = hostMap.keys.toList()
            val postArp = OuiLookup.readArpTable()
            val combinedArp = arpMap + postArp

            // Also run targeted unicast UBNT discovery to discovered alive hosts (catches switches that ignore broadcast!)
            val ubntMerged = HashMap(passiveResults.ubnt)
            if (isActive && allHostIps.isNotEmpty()) {
                val unicastUbnt = ProtocolProbes.discoverUbnt(allHostIps.take(512), subnetBcast, emptyTargetSetForLarge)
                for ((ip, u) in unicastUbnt) {
                    if (!targetFilter(ip)) continue
                    val prev = ubntMerged[ip]
                    ubntMerged[ip] = if (prev == null) u else ProtocolProbes.UbntResult(
                        hostname = u.hostname.ifBlank { prev.hostname },
                        model = u.model.ifBlank { prev.model },
                        firmware = u.firmware.ifBlank { prev.firmware },
                        mac = u.mac.ifBlank { prev.mac }
                    )
                }
            }

            val resolvers = buildList {
                if (gatewayIp.isNotBlank()) add("gw_$gatewayIp" to gatewayIp)
                env?.dnsServers?.forEach { srv ->
                    if (none { it.second == srv }) add("dns_$srv" to srv)
                }
            }

            // Let Android's Wi-Fi TX queue drain after Stage 1/1b, then run a fast post-wake multicast
            // mDNS reverse-PTR batch for hosts woken during Stage 1 that slept through Stage 0!
            val postWakeMdnsPtr: Map<String, String> = if (isActive && !isLargeSubnet) {
                kotlinx.coroutines.delay(180L)
                val needWakeMdns = allHostIps.filter { ip ->
                    ip != localIp && passiveResults.mdns[ip]?.hostnames.isNullOrEmpty()
                }
                if (needWakeMdns.isNotEmpty()) {
                    try { ProtocolProbes.batchMdnsReversePtr(needWakeMdns, localIp, windowMs = 950L) } catch (ce: CancellationException) { throw ce } catch (_: Throwable) { emptyMap() }
                } else emptyMap()
            } else emptyMap()

            // Lower concurrency from 12 -> 8 so local DNS (AdGuard/Pi-hole/router) & Wi-Fi UDP buffers
            // never drop reverse-DNS / NetBIOS / mDNS replies on Scan #1
            val p2Sem = Semaphore(8)
            val perHost = coroutineScope {
                allHostIps.map { ip ->
                    async {
                        p2Sem.withPermit {
                            if (!isActive) return@withPermit null
                            try {
                                val baseHost = hostMap[ip]
                                // If passive/turbo discovery didn't capture RTT/TTL yet, grab a quick 1-ping RTT/TTL
                                var rtt = baseHost?.rttMs
                                var ttl = baseHost?.ttl
                                if (rtt == null && ip != localIp) {
                                    val pingStat = quickSinglePing(ip)
                                    if (pingStat != null) {
                                        rtt = pingStat.first
                                        ttl = pingStat.second
                                    }
                                }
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
                                var (nbNames, nbMac) = ProtocolProbes.probeNetbios(ip)
                                val md = passiveResults.mdns[ip]
                                var mdnsPtr = postWakeMdnsPtr[ip].orEmpty().ifBlank {
                                    if (md?.hostnames.isNullOrEmpty()) ProtocolProbes.probeMdnsPtr(ip) else ""
                                }
                                var llmnrName = if (ptrs.isEmpty() && nbNames.isEmpty() && mdnsPtr.isBlank() && md?.hostnames.isNullOrEmpty()) {
                                    ProtocolProbes.probeLlmnrPtr(ip)
                                } else ""

                                // 2nd-chance naming retry after a 200ms DTIM wake pause for sleeping Wi-Fi devices
                                if (ptrs.isEmpty() && nbNames.isEmpty() && mdnsPtr.isBlank() && llmnrName.isBlank() && md?.hostnames.isNullOrEmpty() && ip != localIp) {
                                    kotlinx.coroutines.delay(200L)
                                    for ((lbl, srv) in resolvers) {
                                        val res2 = ProtocolProbes.probePtrUdp(ip, srv)
                                        if (res2.isNotEmpty()) { ptrs[lbl] = res2; break }
                                    }
                                    if (ptrs.isEmpty()) {
                                        try {
                                            val hname2 = InetAddress.getByName(ip).canonicalHostName
                                            if (hname2 != ip && hname2.isNotBlank()) ptrs["sys"] = listOf(hname2)
                                        } catch (_: Exception) {}
                                    }
                                    if (ptrs.isEmpty()) {
                                        val nb2 = ProtocolProbes.probeNetbios(ip)
                                        if (nb2.first.isNotEmpty()) { nbNames = nb2.first; if (nbMac.isBlank()) nbMac = nb2.second }
                                    }
                                    if (ptrs.isEmpty() && nbNames.isEmpty()) {
                                        mdnsPtr = ProtocolProbes.probeMdnsPtr(ip)
                                        if (mdnsPtr.isBlank()) llmnrName = ProtocolProbes.probeLlmnrPtr(ip)
                                    }
                                }
                                val cast = ProtocolProbes.probeCast(ip)
                                val snmp = ProtocolProbes.probeSnmp(ip)
                                PerHostPhase2(ip, rtt, ttl, ptrs, nbNames, nbMac, mdnsPtr, llmnrName, cast, snmp)
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (_: Throwable) {
                                val baseHost = hostMap[ip]
                                PerHostPhase2(ip, baseHost?.rttMs, baseHost?.ttl, emptyMap(), emptyList(), "", "", "", null, null)
                            }
                        }
                    }
                }.awaitAll().filterNotNull()
            }

            for (r in perHost) {
                val h = hostMap[r.ip] ?: continue
                val u = ubntMerged[r.ip]
                val m = passiveResults.mndp[r.ip]
                val md = passiveResults.mdns[r.ip]
                val ss = passiveResults.ssdp[r.ip]
                val rm = passiveResults.roomba[r.ip]
                val miioDesc = passiveResults.miio[r.ip].orEmpty()
                val consoleRes = passiveResults.consoles[r.ip]
                val switchRes = passiveResults.switches[r.ip]
                val wave2Res = passiveResults.wave2[r.ip]
                val hostUpnpFwds = passiveResults.upnpForwards.filter { it.internalClient == r.ip }
                val mdHosts = buildList {
                    md?.hostnames?.forEach { if (it.isNotBlank()) add(it) }
                    if (r.mdnsPtr.isNotBlank() && r.mdnsPtr !in this) add(r.mdnsPtr)
                    if (r.llmnrName.isNotBlank() && r.llmnrName !in this) add(r.llmnrName)
                }
                val mdTxt = md?.txtKv.orEmpty()
                val bestMac = listOf(
                    h.mac,
                    u?.mac.orEmpty(),
                    switchRes?.mac.orEmpty(),
                    wave2Res?.mac.orEmpty(),
                    r.cast?.mac.orEmpty(),
                    rm?.mac.orEmpty(),
                    r.nbMac,
                    m?.mac.orEmpty(),
                    md?.extractedMac.orEmpty(),
                    ss?.mac.orEmpty(),
                    combinedArp[r.ip].orEmpty()
                ).firstOrNull { it.isNotBlank() }.orEmpty()

                val castNameFinal = r.cast?.name.orEmpty().ifBlank { mdTxt["cast_fn"].orEmpty() }
                val castModelRaw = r.cast?.model.orEmpty().ifBlank { mdTxt["cast_md"].orEmpty() }
                val isStereoSecondary = mdTxt["l"] == "0" && md?.services.orEmpty().any { "_gmultichannel" in it.lowercase() }
                val castModelFinal = if (isStereoSecondary && castModelRaw.isNotBlank() && "secondary" !in castModelRaw.lowercase()) {
                    "$castModelRaw (Stereo Secondary)"
                } else {
                    castModelRaw
                }
                val ptrBlobL = r.ptrs.values.flatten().joinToString(" ").lowercase()
                val inferredVendor = when {
                    switchRes != null && switchRes.vendor.isNotBlank() -> switchRes.vendor
                    consoleRes != null && consoleRes.vendor.isNotBlank() -> consoleRes.vendor
                    wave2Res != null && wave2Res.vendor.isNotBlank() -> wave2Res.vendor
                    castModelRaw.startsWith("Google ", true) || castModelRaw.startsWith("Nest ", true) || "chromecast" in castModelRaw.lowercase() -> "Google, Inc."
                    rm != null || mdTxt["roomba_name"] != null -> "iRobot Corporation"
                    miioDesc.isNotBlank() -> "Xiaomi / Roborock"
                    Regex("lge_ac|lg_ac|lg_smart_ac|lg_thinq").containsMatchIn(ptrBlobL) -> "LG Electronics / LG Innotek"
                    "daikin" in ptrBlobL -> "Daikin Industries"
                    else -> ""
                }
                val vendor = h.vendor
                    .ifBlank { OuiLookup.lookupVendor(bestMac) }
                    .ifBlank { r.cast?.manufacturer.orEmpty() }
                    .ifBlank { inferredVendor }
                    .ifBlank { r.snmp?.enterpriseVendor.orEmpty() }
                    .ifBlank { if (u != null) "Ubiquiti Inc." else "" }
                val ippFromMdns = mdTxt["ty"].orEmpty()
                val mdnsRoombaSmart = mdTxt["roomba_name"]?.let { rn ->
                    val mdSku = ProtocolProbes.describeIrobotSku(mdTxt["roomba_sku"].orEmpty())
                    if (!rn.equals("irobot", true)) "$rn ($mdSku)" else mdSku
                }.orEmpty()
                val switchSmart = switchRes?.let {
                    if (it.name.isNotBlank() && !it.name.equals(it.model, true)) "${it.name} (${it.model})" else it.model
                }.orEmpty()
                val consoleSmart = switchSmart.ifBlank {
                    consoleRes?.let {
                        if (it.name.isNotBlank() && !it.name.equals(it.model, true)) "${it.name} (${it.model})" else it.model
                    }.orEmpty()
                }
                val wave2Smart = wave2Res?.let {
                    if (it.name.isNotBlank() && !it.name.equals(it.model, true)) "${it.name} (${it.model})" else it.model
                }.orEmpty()
                val roombaSmart = consoleSmart.ifBlank {
                    wave2Smart.ifBlank {
                        rm?.let {
                            if (it.name.isNotBlank() && it.name != it.model) "${it.name} (${it.model})" else it.model
                        }.orEmpty().ifBlank { mdnsRoombaSmart }.ifBlank { miioDesc }
                    }
                }

                hostMap[r.ip] = enrich(
                    h.copy(
                        rttMs = r.rttMs ?: h.rttMs,
                        ttl = r.ttl ?: h.ttl,
                        mac = bestMac,
                        vendor = vendor,
                        ptr = r.ptrs,
                        mdnsHosts = mdHosts,
                        mdnsServices = md?.services.orEmpty(),
                        mdnsTxt = mdTxt,
                        netbiosNames = r.nbNames,
                        ssdpFriendly = ss?.friendly.orEmpty(),
                        wsddInfo = passiveResults.wsdd[r.ip].orEmpty(),
                        castName = castNameFinal,
                        castModel = castModelFinal,
                        ippModel = h.ippModel.ifBlank { ippFromMdns },
                        smartDevice = h.smartDevice.ifBlank { roombaSmart },
                        upnpForwards = hostUpnpFwds,
                        ubntHostname = u?.hostname.orEmpty(),
                        ubntModel = u?.model.orEmpty(),
                        ubntFirmware = u?.firmware.orEmpty(),
                        mndpInfo = m?.let { "${it.identity} ${it.info}".trim() }.orEmpty(),
                        snmpSysName = r.snmp?.sysName.orEmpty(),
                        snmpSysDescr = r.snmp?.sysDescr.orEmpty(),
                        snmpCommunity = r.snmp?.community.orEmpty()
                    ),
                    gatewayIp = gatewayIp,
                    knownDnsServers = knownDnsSet
                )
            }
            }

            onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })

            if (mode == ScanMode.QUICK || !isActive) {
                onProgress(100, "Quick scan complete — ${hostMap.size} hosts.")
                return@withContext hostMap.values.sortedBy { it.ipNumeric() }
            }

            // ---- Stage 3: Port Scan, Firewall Posture & Deep Service Fingerprinting ----
            val hostIps = hostMap.keys.toList()
            val portsToScan = when (mode) {
                ScanMode.DEEP -> (1..65535).filter { it !in ProtocolProbes.RAW_PRINTER_PORTS }
                ScanMode.OT_SAFE -> OT_SAFE_PORTS.filter { it !in ProtocolProbes.RAW_PRINTER_PORTS }
                else -> CURATED_PORTS
            }
            val modeLabel = if (mode == ScanMode.OT_SAFE) "OT-Safe TCP connect checks" else "Scanning"
            onProgress(60, "Phase 4/4: $modeLabel (${portsToScan.size} ports) & fingerprinting ${hostMap.size} hosts...")
            val fpDone = AtomicInteger(0)
            // Share ONE global socket budget across all hosts so Android's 64-thread Dispatchers.IO pool
            // and Wi-Fi TX queue are never saturated (previously 10 hosts x 48 = 480 simultaneous sockets!).
            val hostSem = Semaphore(if (mode == ScanMode.OT_SAFE) 2 else 6)
            val globalPortSem = Semaphore(
                when (mode) {
                    ScanMode.DEEP -> 64
                    ScanMode.OT_SAFE -> 8
                    else -> 48
                }
            )

            coroutineScope {
                hostIps.map { ip ->
                    async {
                        hostSem.withPermit {
                            if (!isActive) return@withPermit
                            val base = hostMap[ip] ?: return@withPermit
                            val updated = try {
                                scanAndFingerprintHost(
                                    base,
                                    portsToScan,
                                    mode == ScanMode.DEEP,
                                    gatewayIp,
                                    knownDnsSet,
                                    globalPortSem,
                                    fingerprint = mode != ScanMode.OT_SAFE
                                )
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (_: Throwable) {
                                base
                            }
                            hostMap[ip] = updated
                            val c = fpDone.incrementAndGet()
                            onProgress(60 + (c * 38 / hostIps.size.coerceAtLeast(1)), "Phase 4/4: Fingerprinted $c/${hostIps.size} hosts...")
                            if (c % 4 == 0 || c == hostIps.size) {
                                onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                            }
                        }
                    }
                }.awaitAll()
            }

            // ---- Post-Stage-3 Naming Rescue Pass (Calm Low-Contention Catch-Up for Still-Unnamed Hosts) ----
            // After Stage 3 TCP port/HTTP/TLS probing finishes, sleeping Wi-Fi devices & ARP caches are 100% warm
            // and the port-scan burst has drained. Re-query DNS PTR, NetBIOS, mDNS PTR, LLMNR, Cast & SNMP
            // strictly on the small handful of hosts still missing a real name so Scan #1 names them reliably!
            if (mode != ScanMode.OT_SAFE && isActive && !isLargeSubnet) {
                val stillUnnamed = hostMap.values.filter { h ->
                    h.ip != localIp && h.aliveProbe && (h.bestName.isBlank() || h.bestName == h.ip)
                }.map { it.ip }
                if (stillUnnamed.isNotEmpty()) {
                    onProgress(97, "Resolving ${stillUnnamed.size} remaining unnamed host(s)...")
                    kotlinx.coroutines.delay(150L)
                    val rescueMdns = try {
                        ProtocolProbes.batchMdnsReversePtr(stillUnnamed, localIp, windowMs = 800L)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) { emptyMap() }
                    val rescueResolvers = buildList {
                        if (gatewayIp.isNotBlank()) add("gw_$gatewayIp" to gatewayIp)
                        env?.dnsServers?.forEach { server ->
                            if (none { it.second == server }) add("dns_$server" to server)
                        }
                    }
                    val lateArp = OuiLookup.readArpTable()
                    val rescueSem = Semaphore(4)
                    coroutineScope {
                        stillUnnamed.map { ip ->
                            async {
                                rescueSem.withPermit {
                                    if (!isActive) return@withPermit
                                    val cur = hostMap[ip] ?: return@withPermit
                                    val newPtrs = LinkedHashMap(cur.ptr)
                                    if (newPtrs.isEmpty()) {
                                        for ((lbl, srv) in rescueResolvers) {
                                            val r = ProtocolProbes.probePtrUdp(ip, srv)
                                            if (r.isNotEmpty()) newPtrs[lbl] = r
                                        }
                                        if (newPtrs.isEmpty()) {
                                            try {
                                                val hn = InetAddress.getByName(ip).canonicalHostName
                                                if (hn != ip && hn.isNotBlank()) newPtrs["sys"] = listOf(hn)
                                            } catch (_: Exception) {}
                                        }
                                    }
                                    var nb = cur.netbiosNames
                                    var mac = cur.mac.ifBlank { lateArp[ip].orEmpty() }
                                    if (nb.isEmpty()) {
                                        val (nb2, nbMac2) = ProtocolProbes.probeNetbios(ip)
                                        if (nb2.isNotEmpty()) nb = nb2
                                        if (mac.isBlank() && nbMac2.isNotBlank()) mac = nbMac2
                                    }
                                    val mdList = cur.mdnsHosts.toMutableList()
                                    val rm = rescueMdns[ip].orEmpty().ifBlank {
                                        if (mdList.isEmpty()) ProtocolProbes.probeMdnsPtr(ip) else ""
                                    }
                                    if (rm.isNotBlank() && rm !in mdList) mdList.add(rm)
                                    if (newPtrs.isEmpty() && nb.isEmpty() && mdList.isEmpty()) {
                                        val ll = ProtocolProbes.probeLlmnrPtr(ip)
                                        if (ll.isNotBlank()) mdList.add(ll)
                                    }
                                    val cast2 = if (cur.castName.isBlank()) ProtocolProbes.probeCast(ip) else null
                                    val snmp2 = if (cur.snmpSysName.isBlank()) ProtocolProbes.probeSnmp(ip) else null
                                    val vendor2 = cur.vendor.ifBlank { OuiLookup.lookupVendor(mac) }
                                    val changed = newPtrs.size > cur.ptr.size || nb.size > cur.netbiosNames.size ||
                                        mdList.size > cur.mdnsHosts.size || mac != cur.mac ||
                                        (cast2 != null && cast2.name.isNotBlank()) || (snmp2 != null && snmp2.sysName.isNotBlank())
                                    if (changed) {
                                        hostMap[ip] = enrich(
                                            cur.copy(
                                                mac = mac,
                                                vendor = vendor2,
                                                ptr = newPtrs,
                                                netbiosNames = nb,
                                                mdnsHosts = mdList,
                                                castName = cur.castName.ifBlank { cast2?.name.orEmpty() },
                                                castModel = cur.castModel.ifBlank { cast2?.model.orEmpty() },
                                                snmpSysName = cur.snmpSysName.ifBlank { snmp2?.sysName.orEmpty() },
                                                snmpSysDescr = cur.snmpSysDescr.ifBlank { snmp2?.sysDescr.orEmpty() },
                                                snmpCommunity = cur.snmpCommunity.ifBlank { snmp2?.community.orEmpty() }
                                            ),
                                            gatewayIp = gatewayIp,
                                            knownDnsServers = knownDnsSet
                                        )
                                    }
                                }
                            }
                        }.awaitAll()
                    }
                    onHostsUpdate(hostMap.values.sortedBy { it.ipNumeric() })
                }
            }

            val finalHostsRaw = hostMap.values.sortedBy { it.ipNumeric() }
            // Network-wide ARP Spoofing / Gateway MAC Impersonation check
            val gwMac = finalHostsRaw.firstOrNull { it.ip == gatewayIp }?.mac.orEmpty().lowercase()
            val finalHostsChecked = if (gwMac.isNotBlank()) {
                finalHostsRaw.map { h ->
                    if (h.ip != gatewayIp && h.mac.equals(gwMac, ignoreCase = true)) {
                        val spoofFinding = SecurityFinding(
                            severity = io.github.mrlundaa.lanscan.model.RiskLevel.CRITICAL,
                            category = "MITM / ARP Spoofing",
                            title = "Gateway MAC impersonation detected (possible ARP spoofing)",
                            detail = "${h.ip} shares MAC ${h.mac} with your gateway ($gatewayIp).",
                            explanation = "This non-gateway host is advertising the exact same hardware MAC address as your default gateway ($gatewayIp). Unless your gateway intentionally owns multiple LAN IPs, this is a classic sign of ARP spoofing / Man-in-the-Middle interception.",
                            impact = "An attacker spoofing the gateway MAC can intercept, inspect, or alter traffic for other devices on the LAN.",
                            recommendation = "Verify whether your router/gateway intentionally holds multiple IPs on this subnet. If not, check switch port MAC tables and isolate this host immediately."
                        )
                        val mergedF = (listOf(spoofFinding) + h.securityFindings).distinctBy { it.title to it.port }
                        h.copy(
                            securityFindings = mergedF,
                            riskLevel = io.github.mrlundaa.lanscan.model.RiskLevel.CRITICAL,
                            riskScore = (h.riskScore + 40).coerceAtMost(100)
                        )
                    } else h
                }
            } else finalHostsRaw

            onProgress(98, "Mapping physical switch ports (SNMP Bridge MIB)...")
            val finalHosts = try {
                SnmpPortMapper.mapHostsToSwitchPorts(finalHostsChecked)
            } catch (_: Exception) {
                finalHostsChecked
            }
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

    /**
     * Breaks target ranges into 256-IP chunks and moves the device's own /24 and the gateway's /24
     * to the front so large /16 scans show immediate local results in the first 2 seconds.
     */
    private fun buildPrioritizedChunks(
        ranges: List<LongRange>,
        localIp: String,
        gatewayIp: String,
        chunkSize: Int = 256
    ): List<List<String>> {
        val localNet24 = try { (NetworkEnv.ipv4ToInt(localIp).toLong() and 0xFFFFFF00L) } catch (_: Exception) { -1L }
        val gwNet24 = try { (NetworkEnv.ipv4ToInt(gatewayIp).toLong() and 0xFFFFFF00L) } catch (_: Exception) { -1L }

        val priorityChunks = mutableListOf<List<String>>()
        val regularChunks = mutableListOf<List<String>>()
        val seen = HashSet<Long>()

        for (r in ranges) {
            var cur = r.first
            while (cur <= r.last) {
                val end = minOf(r.last, cur + chunkSize - 1L)
                val list = ArrayList<String>((end - cur + 1L).toInt())
                var isPriority = false
                var v = cur
                while (v <= end) {
                    if (seen.add(v)) {
                        list.add(NetworkEnv.intToIpv4(v.toInt()))
                        val net24 = v and 0xFFFFFF00L
                        if (net24 == localNet24 || net24 == gwNet24) isPriority = true
                    }
                    v++
                }
                if (list.isNotEmpty()) {
                    if (isPriority) priorityChunks.add(list) else regularChunks.add(list)
                }
                cur = end + 1L
            }
        }
        return priorityChunks + regularChunks
    }

    private fun quickSinglePing(ip: String): Pair<Double?, Int?>? {
        return try {
            val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            if (p.waitFor() == 0) {
                val rtt = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                val ttl = Regex("ttl[=](\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toIntOrNull()
                rtt to ttl
            } else null
        } catch (_: Exception) { null }
    }

    private fun probeReachableStandard(ip: String, localIp: String): HostRecord? {
        if (ip == localIp) {
            return HostRecord(ip = ip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.MOBILE)
        }
        // 1) System ping (2 pings spaced 250ms apart to wake sleeping Wi-Fi DTIM devices; returns RTT & TTL!)
        try {
            val p = ProcessBuilder("/system/bin/ping", "-c", "2", "-i", "0.25", "-W", "1", ip).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            if (p.waitFor() == 0) {
                val rtt = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                val ttl = Regex("ttl[=](\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toIntOrNull()
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "ping", rttMs = rtt, ttl = ttl)
            }
        } catch (_: Exception) {}

        // 2) Fast TCP connect probes covering servers, PCs, phones, IoT, printers, AV & cameras (open OR ECONNREFUSED => alive!)
        // Short-circuit on real ARP EHOSTUNREACH (elapsed >= 80ms), but if an EHOSTUNREACH returns instantly
        // (< 80ms = stale negative ARP cache right after ping), give sleeping Wi-Fi devices 1 fresh retry!
        var retriedStaleArp = false
        for (port in STANDARD_DISCOVERY_PORTS) {
            val t0 = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 340)
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:open", rttMs = ms)
                }
            } catch (ce: ConnectException) {
                val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
                when (classifyConnectException(ce.message)) {
                    "refused" -> {
                        return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:refused", rttMs = elapsedMs)
                    }
                    "unreachable" -> {
                        if (!retriedStaleArp && elapsedMs < 80.0) {
                            retriedStaleArp = true
                            try { Thread.sleep(260L) } catch (_: Exception) {}
                            continue
                        }
                        return null
                    }

                }
            } catch (_: NoRouteToHostException) {
                val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
                if (!retriedStaleArp && elapsedMs < 80.0) {
                    retriedStaleArp = true
                    try { Thread.sleep(260L) } catch (_: Exception) {}
                    continue
                }
                return null
            } catch (_: Exception) {}
        }
        return null
    }

    private fun probeReachableOtSafe(ip: String, localIp: String): HostRecord? {
        if (ip == localIp) {
            return HostRecord(ip = ip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.MOBILE)
        }
        try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", ip)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (process.waitFor() == 0) {
                val rtt = Regex("time[=<]\\s*([\\d.]+)\\s*ms", RegexOption.IGNORE_CASE)
                    .find(output)?.groupValues?.get(1)?.toDoubleOrNull()
                val ttl = Regex("ttl[=](\\d+)", RegexOption.IGNORE_CASE)
                    .find(output)?.groupValues?.get(1)?.toIntOrNull()
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "icmp", rttMs = rtt, ttl = ttl)
            }
        } catch (_: Exception) {
            // Restricted environments may not permit the system ping binary.
        }

        for (port in OT_SAFE_DISCOVERY_PORTS) {
            try {
                Socket().use { it.connect(InetSocketAddress(ip, port), 180) }
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:open")
            } catch (e: ConnectException) {
                if (classifyConnectException(e.message) == "refused") {
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:refused")
                }
            } catch (_: Exception) {
                // Continue only through the explicit, small OT discovery allowlist.
            }
        }
        return null
    }

    /** Run a passive LAN probe safely without swallowing coroutine CancellationException or JVM Errors. */
    private inline fun <T> runPassiveProbe(default: T, block: () -> T): T = try {
        block()
    } catch (ce: CancellationException) {
        throw ce
    } catch (_: Exception) {
        default
    }

    /** High-speed zero-subprocess host probe for massive /16–/20 subnets (avoids spawning 65k ping processes). */
    private fun probeReachableFast(ip: String, localIp: String): HostRecord? {
        if (ip == localIp) {
            return HostRecord(ip = ip, aliveProbe = true, probeMethod = "local", rttMs = 0.0, ttl = 64, bestName = "This Device", category = DeviceCategory.MOBILE)
        }
        val t0 = System.nanoTime()
        try {
            if (InetAddress.getByName(ip).isReachable(150)) {
                val ms = (System.nanoTime() - t0) / 1_000_000.0
                return HostRecord(ip = ip, aliveProbe = true, probeMethod = "icmp", rttMs = ms)
            }
        } catch (_: Exception) {}

        for (port in TURBO_DISCOVERY_PORTS) {
            val ts = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), 130)
                    val ms = (System.nanoTime() - ts) / 1_000_000.0
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:open", rttMs = ms)
                }
            } catch (ce: ConnectException) {
                if ("refused" in (ce.message ?: "").lowercase()) {
                    val ms = (System.nanoTime() - ts) / 1_000_000.0
                    return HostRecord(ip = ip, aliveProbe = true, probeMethod = "tcp:$port:refused", rttMs = ms)
                }
            } catch (_: Exception) {}
        }
        return null
    }

    private suspend fun scanAndFingerprintHost(
        host: HostRecord,
        ports: List<Int>,
        deep: Boolean,
        gatewayIp: String = "",
        knownDnsServers: Set<String> = emptySet(),
        sharedPortSem: Semaphore? = null,
        fingerprint: Boolean = true
    ): HostRecord = coroutineScope {
        val openList = mutableListOf<Int>()
        val closed = AtomicInteger(0)
        val filtered = AtomicInteger(0)
        val pSem = sharedPortSem ?: Semaphore(if (deep) 96 else 36)
        val timeout = if (deep) 160 else 380

        val hits = mutableListOf<Int>()
        for (chunk in ports.chunked(256)) {
            ensureActive()
            hits.addAll(
                chunk.map { port ->
                    async(Dispatchers.IO) {
                        pSem.withPermit {
                            if (!isActive || port in ProtocolProbes.RAW_PRINTER_PORTS) return@withPermit null
                            try {
                                Socket().use { s -> s.connect(InetSocketAddress(host.ip, port), timeout) }
                                port
                            } catch (ce: ConnectException) {
                                if (classifyConnectException(ce.message) == "refused") closed.incrementAndGet() else filtered.incrementAndGet()
                                null
                            } catch (_: Exception) {
                                filtered.incrementAndGet()
                                null
                            }
                        }
                    }
                }.awaitAll().filterNotNull()
            )
        }
        hits.sort()

        openList.addAll(hits)
        // 2nd-chance wakeup retry for Wi-Fi DTIM power-save devices that missed the 380ms first burst
        if (openList.isEmpty() && !deep && fingerprint && isActive) {
            val wakeupPorts = listOf(22, 53, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 8008, 8080, 8443)
            val retryHits = wakeupPorts.map { port ->
                async(Dispatchers.IO) {
                    pSem.withPermit {
                        if (!isActive || port in ProtocolProbes.RAW_PRINTER_PORTS) return@withPermit null
                        try {
                            Socket().use { s -> s.connect(InetSocketAddress(host.ip, port), 620) }
                            port
                        } catch (_: Exception) {
                            null
                        }
                    }
                }
            }.awaitAll().filterNotNull().sorted()
            openList.addAll(retryHits)
        }
        val openSet = openList.toSet()

        // Fingerprint open ports (plus RDP TLS cert CN extraction on 3389!)
        val services = if (fingerprint) {
            val allServices = mutableListOf<ServiceInfo>()
            for (chunk in openList.chunked(32)) {
                ensureActive()
                allServices.addAll(
                    chunk.map { port ->
                        async(Dispatchers.IO) {
                            try {
                                fingerprintPort(host.ip, port)
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (_: Exception) {
                                ServiceInfo(port = port, serviceName = portName(port))
                            }
                        }
                    }.awaitAll()
                )
            }
            allServices
        } else {
            openList.map { port -> ServiceInfo(port = port, serviceName = portName(port)) }
        }

        if (!fingerprint) {
            return@coroutineScope enrich(
                host.copy(
                    services = services,
                    openCount = openList.size,
                    closedCount = closed.get(),
                    filteredCount = filtered.get(),
                    firewallStatus = if (openList.isEmpty()) "No OT-Safe ports responded" else "OT-Safe TCP connections checked",
                    deepScanned = host.deepScanned || deep
                ),
                gatewayIp = gatewayIp,
                knownDnsServers = knownDnsServers
            )
        }

        var harvestedMac = host.mac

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
        if (1400 in openSet) {
            ProtocolProbes.probeSonos(host.ip)?.let {
                smartDev = "${it.name} (${it.model})"
                if (harvestedMac.isBlank() && it.mac.isNotBlank()) harvestedMac = it.mac
            }
        } else if (8001 in openSet) {
            ProtocolProbes.probeSamsungTv(host.ip)?.let {
                smartDev = "${it.name} (${it.model})"
                if (harvestedMac.isBlank() && it.mac.isNotBlank()) harvestedMac = it.mac
            }
        } else if (8060 in openSet) {
            ProtocolProbes.probeRoku(host.ip)?.let {
                smartDev = "${it.name} (${it.model})"
                if (harvestedMac.isBlank() && it.mac.isNotBlank()) harvestedMac = it.mac
            }
        } else if (3493 in openSet) {
            ProtocolProbes.probeNutUps(host.ip)?.let { smartDev = "${it.first} (${it.second})" }
        } else if (1255 in openSet || (23 in openSet && (80 in openSet || 8080 in openSet))) {
            ProtocolProbes.probeDenonAvr(host.ip, listOf(80, 8080).filter { it in openSet }.ifEmpty { listOf(80, 8080) })
                ?.let {
                    smartDev = "${it.name} (${it.model})"
                    if (harvestedMac.isBlank() && it.mac.isNotBlank()) harvestedMac = it.mac
                }
        }
        if (smartDev.isBlank() && 80 in openSet) {
            ProtocolProbes.probeHue(host.ip)?.let {
                smartDev = "${it.name} (${it.model})"
                if (harvestedMac.isBlank() && it.mac.isNotBlank()) harvestedMac = it.mac
            }
        }
        if (smartDev.isBlank() && 7000 in openSet) {
            ProtocolProbes.probeAirPlay(host.ip)?.let { smartDev = it.second }
        }

        // Re-check Cast if 8008/8443 was discovered during port scan and Cast info is still incomplete
        var castName = host.castName
        var castModel = host.castModel
        var castMfg = ""
        if ((8008 in openSet || 8443 in openSet) && (castName.isBlank() || castModel.isBlank())) {
            ProtocolProbes.probeCast(host.ip)?.let { c ->
                if (castName.isBlank()) castName = c.name
                if (castModel.isBlank()) castModel = c.model
                castMfg = c.manufacturer
                if (harvestedMac.isBlank() && c.mac.isNotBlank()) harvestedMac = c.mac
            }
        }

        val skipGameCats = setOf(
            DeviceCategory.ROUTER_GW, DeviceCategory.SWITCH_AP, DeviceCategory.SMARTHOME,
            DeviceCategory.AUDIO_AV, DeviceCategory.TV_STREAMING, DeviceCategory.PRINTER,
            DeviceCategory.PRINTER_3D, DeviceCategory.CAMERA_SEC, DeviceCategory.VOIP_COMM,
            DeviceCategory.POWER_IOT, DeviceCategory.MOBILE
        )
        val nonGameCommonPorts = setOf(
            3000, 3128, 3260, 3306, 3389, 5432, 5900, 6379, 8000, 8006, 8008, 8009,
            8080, 8090, 8123, 8443, 9000, 9090, 9091, 9200, 10001, 11434, 19999, 32400
        )
        val gameEntries = mutableListOf<String>()
        if (host.category !in skipGameCats && host.ubntHostname.isBlank() && castName.isBlank()) {
            val dynUdpPorts = openSet.filter { it in 2300..35000 && it !in nonGameCommonPorts }
                .flatMap { listOf(it, it + 1) }.take(16)
            gameEntries.addAll(ProtocolProbes.probeGameServersUdp(host.ip, extraPorts = dynUdpPorts))

            for (mcPort in listOf(25565, 25566, 25567, 25568, 25569, 25570).filter { it in openSet }) {
                val mc = ProtocolProbes.probeMinecraft(host.ip, mcPort)
                if (mc.isNotBlank()) gameEntries.add("$mc (:$mcPort)")
            }
            if (30120 in openSet) {
                val fm = ProtocolProbes.probeFiveM(host.ip, 30120)
                if (fm.isNotBlank()) gameEntries.add(fm)
            }
            if (7777 in openSet && gameEntries.none { ":7777" in it }) {
                val stf = ProtocolProbes.probeSatisfactory(host.ip, 7777)
                gameEntries.add(stf.ifBlank { "Unreal / Game Server (:7777)" })
            }
            if (8081 in openSet) {
                val ac = ProtocolProbes.probeAssettoCorsa(host.ip, 8081)
                if (ac.isNotBlank()) gameEntries.add(ac)
            }
            if ((28016 in openSet || 28082 in openSet) && gameEntries.none { "rust" in it.lowercase() }) {
                val rport = if (28016 in openSet) 28016 else 28082
                gameEntries.add("Rust Dedicated Server (:$rport)")
            }
            if (gameEntries.isEmpty() && 10011 in openSet) {
                val ts = ProtocolProbes.probeTeamSpeak(host.ip, 10011)
                if (ts.isNotBlank()) gameEntries.add(ts)
            }
        }
        val game = gameEntries.distinct().joinToString(" · ")

        var rtsp = host.rtspInfo
        if (rtsp.isBlank()) {
            for (rp in listOf(554, 8554)) {
                if (rp in openSet) {
                    val r = ProtocolProbes.probeRtsp(host.ip, rp)
                    if (r.isNotBlank()) { rtsp = "$r (:$rp)"; break }
                }
            }
        }
        if (rtsp.isBlank() && 5060 in openSet) {
            val sip = ProtocolProbes.probeSip(host.ip, 5060)
            if (sip.isNotBlank()) smartDev = smartDev.ifBlank { "SIP ($sip)" }
        }

        val rsyncMods = if (873 in openSet) ProtocolProbes.probeRsync(host.ip, 873) else host.rsyncModules

        val dbs = buildList {
            if (3306 in openSet) add(ProtocolProbes.probeMySqlVersion(host.ip, 3306).ifBlank { "MySQL/MariaDB" })
            if (5432 in openSet) add("PostgreSQL")
            if (6379 in openSet) add("Redis")
            if (9200 in openSet) add(ProtocolProbes.probeElasticsearch(host.ip, 9200).ifBlank { "Elasticsearch" })
            if (8086 in openSet) add(ProtocolProbes.probeInfluxDb(host.ip, 8086).ifBlank { "InfluxDB" })
            if (11211 in openSet) add(ProtocolProbes.probeMemcached(host.ip, 11211).ifBlank { "Memcached" })
            if (2379 in openSet) add(ProtocolProbes.probeEtcd(host.ip, 2379).ifBlank { "etcd" })
        }

        // Vendor enrichment from newly harvested MAC, Cast manufacturer, or TLS cert Organization (O=)
        val tlsVendorHint = services.mapNotNull { it.tls?.organization }
            .firstOrNull { org ->
                org.isNotBlank() &&
                    !org.equals("Let's Encrypt", true) &&
                    !org.equals("Internet Widgits Pty Ltd", true) &&
                    !org.equals("Self-Signed", true) &&
                    org.length >= 3
            }.orEmpty()
        val finalVendor = host.vendor
            .ifBlank { OuiLookup.lookupVendor(harvestedMac) }
            .ifBlank { castMfg }
            .ifBlank { tlsVendorHint }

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

        // Wave-2 per-host HTTP/BMC probes (Shadow-AI: Ollama/LM Studio/vLLM/Open WebUI/ComfyUI/SD, Shelly, WLED, Hue, Redfish, IPMI)
        val shadowAiFindings = mutableListOf<SecurityFinding>()
        val aiIotTrigger = setOf(80, 1234, 3000, 7860, 8000, 8080, 8188, 11434)
        if (smartDev.isBlank() && openSet.any { it in aiIotTrigger }) {
            Wave2Probes.probeIotAndAiHttp(host.ip, openSet)?.let { w2 ->
                smartDev = if (w2.name.isNotBlank() && !w2.name.equals(w2.model, true)) "${w2.name} (${w2.model})" else w2.model
                if (harvestedMac.isBlank() && w2.mac.isNotBlank()) harvestedMac = w2.mac
                if (w2.aiUnauth) {
                    shadowAiFindings.add(
                        SecurityFinding(
                            severity = RiskLevel.MEDIUM,
                            category = "Shadow AI",
                            title = "Unauthenticated AI/LLM API exposed (${w2.type})",
                            detail = "${w2.model} accepts unauthenticated LAN requests on TCP/${w2.aiPort}.",
                            port = w2.aiPort,
                            explanation = "This host exposes a local AI inference API (${w2.type}) directly on the LAN without authentication.",
                            impact = "Any device on the network can run prompts, abuse GPU resources, or inspect loaded models without credentials.",
                            recommendation = "Bind ${w2.type} to 127.0.0.1 if only used locally, or place it behind an authenticated reverse proxy / VPN."
                        )
                    )
                }
            }
        }
        val bmcVendorHint = listOf("dell", "super micro", "supermicro", "hewlett", "hpe", "lenovo", "ibm", "aspeed", "raritan", "aten")
            .any { it in host.vendor.lowercase() }
        if (smartDev.isBlank() && 443 in openSet && (bmcVendorHint || host.category in setOf(DeviceCategory.SERVER, DeviceCategory.UNKNOWN))) {
            Wave2Probes.probeRedfish(host.ip, 443)?.let { rf ->
                smartDev = rf.model
            }
        }
        if (smartDev.isBlank() && bmcVendorHint) {
            Wave2Probes.probeIpmi(host.ip)?.let { ipmi ->
                smartDev = ipmi.model
            }
        }

        val unauth = ProtocolProbes.checkUnauthServices(host.ip, openSet) + Wave2Probes.checkWave2SecurityProbes(host.ip, openSet) + shadowAiFindings
        val merged = host.copy(
            mac = harvestedMac,
            vendor = finalVendor,
            castName = castName,
            castModel = castModel,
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
            rsyncModules = rsyncMods,
            dbInfo = dbs,
            deepScanned = host.deepScanned || deep
        )
        enrich(merged, unauth, gatewayIp, knownDnsServers)
    }

    private fun fingerprintPort(ip: String, port: Int): ServiceInfo {
        if (port in ProtocolProbes.RAW_PRINTER_PORTS) {
            return ServiceInfo(port = port, serviceName = "printer", banner = "Raw printer spooler (unprobed)")
        }
        if (port == 3389) {
            // RDP TLS handshake exposes the Windows computer name in the certificate CN!
            return ServiceInfo(port = port, serviceName = "rdp", tls = ProtocolProbes.probeTlsDetailed(ip, port))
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
        445 -> "smb"; 465 -> "smtps"; 554, 8554 -> "rtsp"; 631 -> "ipp"; 873 -> "rsync"
        993 -> "imaps"; 995 -> "pop3s"; 1883 -> "mqtt"; 2049 -> "nfs"; 3306 -> "mysql"
        3389 -> "rdp"; 4190 -> "sieve"; 5060 -> "sip"; 5432 -> "postgres"; 5900 -> "vnc"
        6379 -> "redis"; 6443 -> "k8s"; 8006 -> "proxmox"; 8008 -> "cast"; 9090 -> "cockpit"
        9200 -> "elastic"; 25565 -> "minecraft"
        else -> ""
    }

    private data class PassiveDiscoveryBundle(
        val mdns: Map<String, ProtocolProbes.MdnsHostResult>,
        val ssdp: Map<String, ProtocolProbes.SsdpHostResult>,
        val wsdd: Map<String, String>,
        val ubnt: Map<String, ProtocolProbes.UbntResult>,
        val mndp: Map<String, ProtocolProbes.MndpResult>,
        val roomba: Map<String, ProtocolProbes.RoombaResult>,
        val miio: Map<String, String>,
        val consoles: Map<String, ProtocolProbes.GamingConsoleResult>,
        val switches: Map<String, ProtocolProbes.ManagedSwitchResult>,
        val wave2: Map<String, Wave2Probes.Wave2DeviceResult>,
        val upnpForwards: List<io.github.mrlundaa.lanscan.model.UpnpPortForward>
    ) {
        companion object {
            fun empty() = PassiveDiscoveryBundle(
                mdns = emptyMap(),
                ssdp = emptyMap(),
                wsdd = emptyMap(),
                ubnt = emptyMap(),
                mndp = emptyMap(),
                roomba = emptyMap(),
                miio = emptyMap(),
                consoles = emptyMap(),
                switches = emptyMap(),
                wave2 = emptyMap(),
                upnpForwards = emptyList()
            )
        }
    }

    private data class PerHostPhase2(
        val ip: String,
        val rttMs: Double?,
        val ttl: Int?,
        val ptrs: Map<String, List<String>>,
        val nbNames: List<String>,
        val nbMac: String,
        val mdnsPtr: String,
        val llmnrName: String,
        val cast: ProtocolProbes.CastProbeResult?,
        val snmp: ProtocolProbes.SnmpResult?
    )

    /** Delegates classification & context-aware security evaluation to [HostClassifier]. */
    internal fun enrich(
        h: HostRecord,
        extraFindings: List<SecurityFinding> = emptyList(),
        gatewayIp: String = "",
        knownDnsServers: Set<String> = emptySet()
    ): HostRecord = HostClassifier.enrich(h, extraFindings, gatewayIp, knownDnsServers)
}
