package io.github.mrlundaa.lanscan.engine

import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs
import kotlin.random.Random

/**
 * Pure Kotlin Built-in Sysadmin Network Diagnostic Toolbox (zero root, zero external dependencies):
 * - RFC 1035 Multi-Record DNS Inspector (A, AAAA, MX, TXT, NS, SOA, CNAME, PTR) + SPF/DMARC Health
 * - Unrooted TTL-bounded Hop-by-Hop Traceroute
 * - Pure TCP:43 IANA-referral WHOIS
 * - Opt-in Public IP / rDNS / Double-NAT (CGNAT) detector
 * - IPv4 CIDR & VLAN Subnet Calculator
 * - Multi-Sample LAN Latency, RFC 3550 Jitter & Packet-Loss Monitor
 */
object NetTools {

    private val DNS_TYPES = mapOf(
        "A" to 1, "NS" to 2, "CNAME" to 5, "SOA" to 6, "PTR" to 12, "MX" to 15, "TXT" to 16, "AAAA" to 28
    )
    private val DNS_TYPE_NAMES = DNS_TYPES.entries.associate { it.value to it.key }

    data class DnsRecord(val name: String, val type: String, val ttl: Long, val value: String)
    data class DnsResult(val query: String, val server: String, val records: List<DnsRecord>, val health: List<String>)
    data class TraceHop(val hop: Int, val ip: String, val rttMs: Double?, val scope: String)
    data class WhoisResult(val query: String, val server: String, val raw: String, val error: String = "")
    data class PublicIpResult(val publicIp: String, val rdns: String, val routerWanIp: String, val cgnatStatus: String, val error: String = "")
    data class SubnetSplit(val prefix: String, val count: Int, val hostsEach: Long, val example: String)
    data class SubnetCalcResult(
        val error: String = "",
        val cidr: String = "",
        val network: String = "",
        val broadcast: String = "",
        val netmask: String = "",
        val wildcard: String = "",
        val prefixLen: Int = 24,
        val totalAddresses: Long = 0,
        val usableHosts: Long = 0,
        val firstUsable: String = "",
        val lastUsable: String = "",
        val scope: String = "",
        val splits: List<SubnetSplit> = emptyList()
    )
    data class JitterResult(
        val target: String,
        val sent: Int,
        val received: Int,
        val lossPct: Double,
        val minMs: Double?,
        val avgMs: Double?,
        val maxMs: Double?,
        val jitterMs: Double?,
        val samples: List<Double?>
    )

    // -------------------- 1. RFC 1035 Multi-Record DNS --------------------
    private fun encodeDnsName(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (lbl in name.trim().trimEnd('.').split('.')) {
            if (lbl.isEmpty()) continue
            val b = lbl.toByteArray(Charsets.UTF_8).take(63).toByteArray()
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun decodeDnsName(pkt: ByteArray, start: Int): Pair<String, Int> {
        val labels = mutableListOf<String>()
        var off = start
        var jumped = false
        var origNext = start
        val seen = mutableSetOf<Int>()
        while (off < pkt.size) {
            if (!seen.add(off)) break
            val len = pkt[off].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) origNext = off + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= pkt.size) break
                val ptr = ((len and 0x3F) shl 8) or (pkt[off + 1].toInt() and 0xFF)
                if (!jumped) {
                    origNext = off + 2
                    jumped = true
                }
                off = ptr
                continue
            }
            off++
            if (off + len > pkt.size) break
            labels.add(String(pkt, off, len, Charsets.UTF_8))
            off += len
        }
        return labels.joinToString(".") to origNext
    }

    private fun queryDnsSingle(qname: String, qtype: String, server: String, timeoutMs: Int = 2500): List<DnsRecord> {
        val code = DNS_TYPES[qtype.uppercase()] ?: return emptyList()
        val tid = Random.nextInt(1, 65534)
        val out = ByteArrayOutputStream()
        fun writeU16(v: Int) { out.write((v ushr 8) and 0xFF); out.write(v and 0xFF) }
        writeU16(tid); writeU16(0x0100); writeU16(1); writeU16(0); writeU16(0); writeU16(0)
        out.write(encodeDnsName(qname))
        writeU16(code); writeU16(1)
        val req = out.toByteArray()

        val respBytes = try {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.send(DatagramPacket(req, req.size, InetAddress.getByName(server), 53))
                val buf = ByteArray(4096)
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                dp.data.copyOf(dp.length)
            }
        } catch (_: Exception) {
            return emptyList()
        }
        if (respBytes.size < 12) return emptyList()
        fun u16(i: Int) = ((respBytes[i].toInt() and 0xFF) shl 8) or (respBytes[i + 1].toInt() and 0xFF)
        fun u32(i: Int) = ((u16(i).toLong() shl 16) or u16(i + 2).toLong())
        if (u16(0) != tid) return emptyList()
        val qdCount = u16(4)
        val anCount = u16(6)
        if (anCount == 0) return emptyList()

        var pos = 12
        repeat(qdCount) {
            val (_, next) = decodeDnsName(respBytes, pos)
            pos = next + 4
        }
        val list = mutableListOf<DnsRecord>()
        repeat(anCount) {
            if (pos >= respBytes.size) return@repeat
            val (rname, p1) = decodeDnsName(respBytes, pos)
            pos = p1
            if (pos + 10 > respBytes.size) return@repeat
            val rtype = u16(pos)
            val ttl = u32(pos + 4)
            val rdlen = u16(pos + 8)
            pos += 10
            val rstart = pos
            if (pos + rdlen > respBytes.size) return@repeat
            val rdata = respBytes.copyOfRange(pos, pos + rdlen)
            pos += rdlen
            val tname = DNS_TYPE_NAMES[rtype] ?: "TYPE$rtype"
            val value = try {
                when (rtype) {
                    1 -> if (rdata.size == 4) InetAddress.getByAddress(rdata).hostAddress.orEmpty() else ""
                    28 -> if (rdata.size == 16) InetAddress.getByAddress(rdata).hostAddress.orEmpty() else ""
                    2, 5, 12 -> decodeDnsName(respBytes, rstart).first
                    15 -> if (rdata.size >= 3) "${u16(rstart)} ${decodeDnsName(respBytes, rstart + 2).first}" else ""
                    16 -> {
                        val sb = StringBuilder()
                        var i = 0
                        while (i < rdata.size) {
                            val l = rdata[i].toInt() and 0xFF
                            i++
                            if (i + l <= rdata.size) sb.append(String(rdata, i, l, Charsets.UTF_8))
                            i += l
                        }
                        sb.toString()
                    }
                    6 -> {
                        val (mn, p2) = decodeDnsName(respBytes, rstart)
                        val (rn, _) = decodeDnsName(respBytes, p2)
                        "$mn $rn"
                    }
                    else -> rdata.joinToString("") { "%02x".format(it) }
                }
            } catch (_: Exception) {
                ""
            }
            list.add(DnsRecord(rname, tname, ttl, value))
        }
        return list
    }

    fun dnsLookup(
        target: String,
        recordTypes: List<String> = listOf("A", "AAAA", "MX", "TXT", "NS", "SOA"),
        server: String = "1.1.1.1"
    ): DnsResult {
        val q = target.trim().trimEnd('.')
        val srv = server.trim().ifBlank { "1.1.1.1" }
        if (q.isBlank()) return DnsResult("", srv, emptyList(), emptyList())

        val isIpv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(q)
        val qname = if (isIpv4) q.split('.').reversed().joinToString(".") + ".in-addr.arpa" else q
        val types = if (isIpv4) listOf("PTR") else recordTypes

        val all = mutableListOf<DnsRecord>()
        for (t in types) all.addAll(queryDnsSingle(qname, t, srv))

        val health = mutableListOf<String>()
        if (!isIpv4) {
            val spf = all.firstOrNull { it.type == "TXT" && it.value.lowercase().startsWith("v=spf1") }
            if (spf != null) {
                val pol = when {
                    "-all" in spf.value -> "strict (-all)"
                    "~all" in spf.value -> "softfail (~all)"
                    else -> "permissive"
                }
                health.add("SPF: Present ($pol)")
            } else {
                health.add("SPF: Missing")
            }
            val dmarc = queryDnsSingle("_dmarc.$qname", "TXT", srv)
            val dmHit = dmarc.firstOrNull { "v=dmarc1" in it.value.lowercase() }
            if (dmHit != null) {
                val pol = Regex("p=([a-z]+)", RegexOption.IGNORE_CASE).find(dmHit.value)?.groupValues?.get(1) ?: "set"
                health.add("DMARC: Present (policy=$pol)")
                all.addAll(dmarc)
            } else {
                health.add("DMARC: Missing")
            }
        }
        return DnsResult(q, srv, all, health)
    }

    // -------------------- 2. Unrooted Traceroute via TTL Ping --------------------
    fun classifyIpScope(ip: String): String {
        val octs = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (octs.size != 4) return "Public / IPv6"
        return when {
            octs[0] == 10 || (octs[0] == 172 && octs[1] in 16..31) || (octs[0] == 192 && octs[1] == 168) -> "LAN / Private"
            octs[0] == 100 && octs[1] in 64..127 -> "CGNAT (ISP Shared)"
            octs[0] == 127 -> "Loopback"
            else -> "Public Internet"
        }
    }

    fun runTraceroute(target: String, maxHops: Int = 18): List<TraceHop> {
        val destIp = try {
            InetAddress.getAllByName(target.trim()).firstOrNull { it is Inet4Address }?.hostAddress ?: target.trim()
        } catch (_: Exception) {
            target.trim()
        }
        val hops = mutableListOf<TraceHop>()
        val ipRx = Regex("From\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})|from\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})", RegexOption.IGNORE_CASE)
        val rttRx = Regex("time[=<]\\s*([0-9]+(?:\\.[0-9]+)?)\\s*ms", RegexOption.IGNORE_CASE)

        for (ttl in 1..maxHops.coerceIn(1, 25)) {
            val t0 = System.nanoTime()
            var hopIp = "*"
            var rtt: Double? = null
            var reached = false
            try {
                val p = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-t", ttl.toString(), "-W", "2", destIp)
                    .redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                p.waitFor()
                val elapsed = (System.nanoTime() - t0) / 1_000_000.0
                val m = ipRx.find(out)
                val found = m?.groupValues?.get(1)?.ifBlank { m.groupValues[2] }.orEmpty()
                if (found.isNotBlank()) {
                    hopIp = found
                    rtt = rttRx.find(out)?.groupValues?.get(1)?.toDoubleOrNull() ?: elapsed
                    if (found == destIp) reached = true
                }
            } catch (_: Exception) {}
            hops.add(TraceHop(ttl, hopIp, rtt, if (hopIp == "*") "Timeout / Filtered" else classifyIpScope(hopIp)))
            if (reached) break
        }
        return hops
    }

    // -------------------- 3. Pure TCP:43 WHOIS --------------------
    private fun queryWhoisServer(server: String, query: String, timeoutMs: Int = 4000): String {
        Socket().use { s ->
            s.connect(InetSocketAddress(server, 43), timeoutMs)
            s.soTimeout = timeoutMs
            s.getOutputStream().write("$query\r\n".toByteArray(Charsets.UTF_8))
            s.getOutputStream().flush()
            val br = BufferedReader(InputStreamReader(s.getInputStream()))
            val sb = StringBuilder()
            var line = br.readLine()
            while (line != null && sb.length < 32768) {
                sb.append(line).append('\n')
                line = br.readLine()
            }
            return sb.toString()
        }
    }

    fun whoisLookup(query: String): WhoisResult {
        val q = query.trim()
        if (q.isBlank()) return WhoisResult("", "", "", "Enter an IP or domain")
        return try {
            var raw = queryWhoisServer("whois.iana.org", q)
            val refer = Regex("^(?:refer|whois):\\s*([a-zA-Z0-9.\\-]+)", setOf(RegexOption.IGNORE_CASE, RegexOption.MULTILINE))
                .find(raw)?.groupValues?.get(1)?.trim() ?: "whois.iana.org"
            if (!refer.equals("whois.iana.org", ignoreCase = true)) {
                try {
                    val r2 = queryWhoisServer(refer, q)
                    if (r2.isNotBlank()) raw = r2
                } catch (_: Exception) {}
            }
            WhoisResult(q, refer, raw.trim())
        } catch (e: Exception) {
            WhoisResult(q, "whois.iana.org", "", e.message ?: "WHOIS failed")
        }
    }

    // -------------------- 4. Opt-in Public IP / Double-NAT (CGNAT) --------------------
    fun checkPublicIpAndCgnat(routerWanIp: String = ""): PublicIpResult {
        var pubIp = ""
        var err = ""
        for (url in listOf("https://api.ipify.org", "https://ifconfig.me/ip")) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 3500; readTimeout = 3500
                    setRequestProperty("User-Agent", "LANsCAN-Android/1.0")
                }
                if (conn.responseCode in 200..299) {
                    val txt = conn.inputStream.bufferedReader().use { it.readText() }.trim()
                    if (txt.isNotBlank() && txt.length < 64) {
                        pubIp = txt
                        break
                    }
                }
            } catch (e: Exception) {
                err = e.message ?: "Offline"
            } finally {
                conn?.disconnect()
            }
        }
        if (pubIp.isBlank()) {
            return PublicIpResult("", "", routerWanIp, "Unable to reach public IP service.", err)
        }
        val rdns = try {
            val h = InetAddress.getByName(pubIp).canonicalHostName
            if (h != pubIp) h else ""
        } catch (_: Exception) { "" }

        val status = when {
            routerWanIp.isBlank() -> "Public IP detected ($pubIp)."
            classifyIpScope(routerWanIp).startsWith("CGNAT") ->
                "CGNAT DETECTED! Router WAN IP ($routerWanIp) is RFC 6598 100.64.0.0/10 while Public IP is $pubIp."
            classifyIpScope(routerWanIp).startsWith("LAN") ->
                "DOUBLE NAT DETECTED! Router WAN IP ($routerWanIp) is private behind another router/modem (Public IP: $pubIp)."
            routerWanIp == pubIp ->
                "Direct Public WAN IP ($pubIp) — No CGNAT or Double NAT detected."
            else ->
                "Router WAN IP ($routerWanIp) differs from Public IP ($pubIp) — possible VPN, proxy, or ISP NAT."
        }
        return PublicIpResult(pubIp, rdns, routerWanIp, status)
    }

    // -------------------- 5. IPv4 CIDR & VLAN Subnet Calculator --------------------
    fun calculateSubnet(cidrInput: String): SubnetCalcResult {
        val raw = cidrInput.trim().let { if ('/' in it) it else "$it/24" }
        val parts = raw.split('/')
        if (parts.size != 2) return SubnetCalcResult(error = "Use format like 10.10.0.0/24")
        val octs = parts[0].split('.').mapNotNull { it.toIntOrNull() }
        val prefix = parts[1].toIntOrNull()
        if (octs.size != 4 || octs.any { it !in 0..255 } || prefix == null || prefix !in 0..32) {
            return SubnetCalcResult(error = "Invalid IPv4 CIDR: $raw")
        }
        val ipLong = ((octs[0].toLong() shl 24) or (octs[1].toLong() shl 16) or (octs[2].toLong() shl 8) or octs[3].toLong())
        val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val wildcard = mask.inv() and 0xFFFFFFFFL
        val net = ipLong and mask
        val bcast = net or wildcard
        val total = 1L shl (32 - prefix)
        val usable = if (prefix <= 30) (total - 2).coerceAtLeast(0) else total
        val first = if (prefix <= 30) net + 1 else net
        val last = if (prefix <= 30) bcast - 1 else bcast

        fun fmt(v: Long) = "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

        val splits = listOf(prefix + 1, prefix + 2, prefix + 3).filter { it <= 30 }.map { np ->
            val cnt = 1 shl (np - prefix)
            val step = 1L shl (32 - np)
            val examples = (0 until minOf(cnt, 4)).joinToString(", ") { i -> "${fmt(net + i * step)}/$np" } +
                if (cnt > 4) " …" else ""
            SubnetSplit("/$np", cnt, (step - 2).coerceAtLeast(0), examples)
        }
        val netStr = fmt(net)
        return SubnetCalcResult(
            cidr = "$netStr/$prefix",
            network = netStr,
            broadcast = fmt(bcast),
            netmask = fmt(mask),
            wildcard = fmt(wildcard),
            prefixLen = prefix,
            totalAddresses = total,
            usableHosts = usable,
            firstUsable = fmt(first),
            lastUsable = fmt(last),
            scope = classifyIpScope(netStr),
            splits = splits
        )
    }

    // -------------------- 6. Latency & RFC 3550 Jitter Monitor --------------------
    fun measureLatencyJitter(target: String, count: Int = 10): JitterResult {
        val n = count.coerceIn(2, 25)
        val samples = mutableListOf<Double?>()
        val rttRx = Regex("time[=<]\\s*([0-9]+(?:\\.[0-9]+)?)\\s*ms", RegexOption.IGNORE_CASE)
        for (i in 0 until n) {
            val t0 = System.nanoTime()
            var rtt: Double? = null
            try {
                val p = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", target.trim())
                    .redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                val rc = p.waitFor()
                rtt = rttRx.find(out)?.groupValues?.get(1)?.toDoubleOrNull()
                    ?: if (rc == 0) (System.nanoTime() - t0) / 1_000_000.0 else null
            } catch (_: Exception) {}
            samples.add(rtt)
            try { Thread.sleep(100) } catch (_: Exception) {}
        }
        val valid = samples.filterNotNull()
        val loss = ((n - valid.size).toDouble() / n) * 100.0
        val jitter = if (valid.size >= 2) {
            (1 until valid.size).map { abs(valid[it] - valid[it - 1]) }.average()
        } else if (valid.size == 1) 0.0 else null
        return JitterResult(
            target = target.trim(),
            sent = n,
            received = valid.size,
            lossPct = loss,
            minMs = valid.minOrNull(),
            avgMs = if (valid.isNotEmpty()) valid.average() else null,
            maxMs = valid.maxOrNull(),
            jitterMs = jitter,
            samples = samples
        )
    }

    // -------------------- 7. Mail Security Diagnostics (DKIM + SMTP STARTTLS / TLS 1.3) --------------------
    data class DkimRecordInfo(val selector: String, val qname: String, val keyType: String, val record: String)
    data class DkimResult(val domain: String, val found: List<DkimRecordInfo>, val summary: String)
    data class SmtpTlsResult(
        val host: String,
        val port: Int,
        val banner: String,
        val startTlsSupported: Boolean,
        val tlsVersion: String,
        val tls13Supported: Boolean,
        val cipher: String,
        val certCn: String,
        val error: String = ""
    )

    private val COMMON_DKIM_SELECTORS = listOf("default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail")

    fun checkDkim(domain: String, server: String = "1.1.1.1", selectors: List<String> = COMMON_DKIM_SELECTORS): DkimResult {
        val dom = domain.trim().trimEnd('.')
        if (dom.isBlank()) return DkimResult("", emptyList(), "Empty domain")
        val found = mutableListOf<DkimRecordInfo>()
        val kRx = Regex("k=([a-z0-9\\-]+)", RegexOption.IGNORE_CASE)
        for (sel in selectors) {
            val qname = "$sel._domainkey.$dom"
            val recs = queryDnsSingle(qname, "TXT", server, 1800)
            for (r in recs) {
                if ("v=dkim1" in r.value.lowercase() || "p=" in r.value.lowercase()) {
                    val kt = kRx.find(r.value)?.groupValues?.get(1)?.uppercase() ?: "RSA"
                    found.add(DkimRecordInfo(sel, qname, kt, r.value.take(160)))
                }
            }
        }
        val summary = if (found.isNotEmpty()) {
            "DKIM: Found ${found.size} selector(s) (${found.joinToString(", ") { it.selector }})"
        } else {
            "DKIM: No record matched common selectors (${selectors.take(5).joinToString(", ")})"
        }
        return DkimResult(dom, found, summary)
    }

    fun checkSmtpStartTls(host: String, port: Int = 587, timeoutMs: Int = 4500): SmtpTlsResult {
        val target = host.trim()
        if (target.isBlank()) return SmtpTlsResult("", port, "", false, "", false, "", "", "Empty mail server host")
        var sock: Socket? = null
        return try {
            sock = Socket()
            sock.connect(InetSocketAddress(target, port), timeoutMs)
            sock.soTimeout = timeoutMs
            val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
            val out = sock.getOutputStream()

            fun readReply(): String {
                val sb = StringBuilder()
                while (true) {
                    val ln = reader.readLine() ?: break
                    sb.appendLine(ln)
                    if (ln.length >= 4 && ln[3] == ' ') break
                }
                return sb.toString().trim()
            }

            val banner = readReply().lines().firstOrNull().orEmpty().take(120)
            out.write("EHLO lanscan.local\r\n".toByteArray())
            out.flush()
            val ehlo = readReply()
            val hasStartTls = "STARTTLS" in ehlo.uppercase()
            var tlsVer = ""
            var cipher = ""
            var certCn = ""
            if (hasStartTls) {
                out.write("STARTTLS\r\n".toByteArray())
                out.flush()
                val stRep = readReply()
                if (stRep.startsWith("220")) {
                    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    val sslSock = factory.createSocket(sock, target, port, true) as SSLSocket
                    sslSock.soTimeout = timeoutMs
                    sslSock.startHandshake()
                    tlsVer = sslSock.session.protocol.orEmpty()
                    cipher = sslSock.session.cipherSuite.orEmpty()
                    val cert = sslSock.session.peerCertificates.firstOrNull() as? X509Certificate
                    certCn = cert?.subjectX500Principal?.name?.substringAfter("CN=")?.substringBefore(",")?.trim().orEmpty()
                    try { sslSock.close() } catch (_: Exception) {}
                    sock = null
                }
            }
            SmtpTlsResult(target, port, banner, hasStartTls, tlsVer, tlsVer == "TLSv1.3", cipher, certCn)
        } catch (e: Exception) {
            SmtpTlsResult(target, port, "", false, "", false, "", "", e.message ?: "SMTP connection failed")
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    // -------------------- 8. Opt-In WAN Speed & Bufferbloat Test --------------------
    data class WanSpeedResult(
        val downloadMbps: Double,
        val durationSec: Double,
        val idleLatencyMs: Double?,
        val loadedLatencyMs: Double?,
        val bufferbloatGrade: String,
        val bufferbloatNote: String,
        val error: String = ""
    )

    fun gradeBufferbloat(idleMs: Double?, loadedMs: Double?): Pair<String, String> {
        if (idleMs == null || loadedMs == null) return "—" to "Insufficient latency samples"
        val delta = (loadedMs - idleMs).coerceAtLeast(0.0)
        return when {
            delta < 5.0 -> "A+" to "+${"%.1f".format(delta)} ms under load (Ultra-low latency)"
            delta < 30.0 -> "A" to "+${"%.1f".format(delta)} ms under load (Excellent)"
            delta < 60.0 -> "B" to "+${"%.1f".format(delta)} ms under load (Good)"
            delta < 200.0 -> "C" to "+${"%.1f".format(delta)} ms under load (Moderate bufferbloat)"
            delta < 400.0 -> "D" to "+${"%.1f".format(delta)} ms under load (Noticeable bufferbloat)"
            else -> "F" to "+${"%.1f".format(delta)} ms under load (Severe bufferbloat)"
        }
    }

    private fun tcpRttMs(host: String, port: Int = 443, timeoutMs: Int = 1800): Double? {
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
                (System.nanoTime() - t0) / 1_000_000.0
            }
        } catch (_: Exception) { null }
    }

    fun runOptInWanSpeedTest(downloadBytes: Int = 10_000_000): WanSpeedResult {
        val idleSamples = (1..4).mapNotNull { tcpRttMs("1.1.1.1", 443) }
        val idleMs = if (idleSamples.isNotEmpty()) idleSamples.average() else null
        val loadedSamples = java.util.Collections.synchronizedList(mutableListOf<Double>())
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val probeThread = Thread {
            while (running.get()) {
                tcpRttMs("1.1.1.1", 443, 1400)?.let { loadedSamples.add(it) }
                try { Thread.sleep(250) } catch (_: Exception) {}
            }
        }.apply { isDaemon = true; start() }

        var totalRead = 0L
        var err = ""
        val t0 = System.nanoTime()
        try {
            val conn = (URL("https://speed.cloudflare.com/__down?bytes=$downloadBytes").openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 15000
                setRequestProperty("User-Agent", "LANsCAN-Android-WAN-Test")
            }
            val buf = ByteArray(65536)
            conn.inputStream.use { ins ->
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    totalRead += n
                }
            }
            conn.disconnect()
        } catch (e: Exception) {
            err = e.message ?: "WAN download test failed"
        } finally {
            running.set(false)
            try { probeThread.join(1000) } catch (_: Exception) {}
        }
        val elapsedSec = ((System.nanoTime() - t0) / 1_000_000_000.0).coerceAtLeast(0.001)
        val mbps = if (totalRead > 0) (totalRead * 8.0) / (elapsedSec * 1_000_000.0) else 0.0
        val loadedMs = if (loadedSamples.isNotEmpty()) loadedSamples.average() else idleMs
        val (grade, note) = gradeBufferbloat(idleMs, loadedMs)
        return WanSpeedResult(mbps, elapsedSec, idleMs, loadedMs, grade, note, err)
    }
}
