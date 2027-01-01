package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.HostRecord
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Rich Managed Switch Front-Panel SNMP Telemetry (SNMPv2c & SNMPv3 USM authNoPriv / authPriv AES-128).
 * Pure Kotlin stdlib — reads IF-MIB port status/speed/traffic, RFC 3621 POWER-ETHERNET-MIB PoE state,
 * RFC 2790/3433 Hardware Health Sensors (CPU/Temp/Fan/PSU/Optical), and Interactive OID Walker.
 */
object SnmpTelemetry {
    private const val OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
    private const val OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
    private const val OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
    private const val OID_IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
    private const val OID_IF_OPER = "1.3.6.1.2.1.2.2.1.8"
    private const val OID_IF_IN_OCT = "1.3.6.1.2.1.2.2.1.10"
    private const val OID_IF_OUT_OCT = "1.3.6.1.2.1.2.2.1.16"
    private const val OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
    private const val OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
    private const val OID_POE_STATUS = "1.3.6.1.2.1.105.1.1.1.6"
    private const val OID_POE_CLASS = "1.3.6.1.2.1.105.1.1.1.10"
    private const val OID_POE_CISCO_MW = "1.3.6.1.4.1.9.9.402.1.2.1.7"
    private const val OID_HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
    private const val OID_ENT_PHYS_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
    private const val OID_ENT_SENSOR_TYPE = "1.3.6.1.2.1.99.1.1.1.1"
    private const val OID_ENT_SENSOR_SCALE = "1.3.6.1.2.1.99.1.1.1.2"
    private const val OID_ENT_SENSOR_PREC = "1.3.6.1.2.1.99.1.1.1.3"
    private const val OID_ENT_SENSOR_VAL = "1.3.6.1.2.1.99.1.1.1.4"

    val OID_PRESETS = listOf(
        "System Info" to "1.3.6.1.2.1.1",
        "Interfaces (IF-MIB)" to "1.3.6.1.2.1.2.2.1.2",
        "PoE Port Status" to "1.3.6.1.2.1.105.1.1.1.6",
        "Hardware Sensors" to "1.3.6.1.2.1.99.1.1.1",
        "CPU Load" to "1.3.6.1.2.1.25.3.3.1.2",
        "Bridge MAC Table" to "1.3.6.1.2.1.17.4.3.1.2"
    )

    data class OidWalkRow(val oid: String, val value: String)
    data class HardwareSensor(val name: String, val category: String, val display: String)
    data class HardwareHealthResult(val cpuAvgPct: Int?, val sensors: List<HardwareSensor>, val summary: String)

    data class SwitchPortInfo(
        val ifIndex: Int,
        val seq: Int,
        val name: String,
        val descr: String,
        val up: Boolean,
        val adminDown: Boolean,
        val speedMbps: Int,
        val speedLabel: String,
        val inMb: Double,
        val outMb: Double,
        val poeActive: Boolean,
        val poeLabel: String,
        val connectedHosts: List<String>
    )

    data class SwitchFrontPanelResult(
        val switchIp: String,
        val snmpVersion: String,
        val ports: List<SwitchPortInfo>,
        val upCount: Int,
        val poeCount: Int,
        val totalPoeWatts: Double,
        val summary: String,
        val error: String = ""
    )

    /** RFC 3414 SNMPv3 USM key localization (MD5 / SHA-1 / SHA-256). */
    fun localizeUsmKey(password: String, engineId: ByteArray, authProto: String = "SHA256"): ByteArray {
        val pw = password.toByteArray(Charsets.UTF_8)
        if (pw.isEmpty()) return ByteArray(0)
        val algo = when (authProto.uppercase().replace("-", "")) {
            "MD5" -> "MD5"
            "SHA", "SHA1" -> "SHA-1"
            else -> "SHA-256"
        }
        val md = MessageDigest.getInstance(algo)
        val buf = ByteArray(65536)
        var off = 0
        while (off < buf.size) {
            val n = minOf(pw.size, buf.size - off)
            System.arraycopy(pw, 0, buf, off, n)
            off += n
        }
        var written = 0
        while (written < 1_048_576) {
            val take = minOf(buf.size, 1_048_576 - written)
            md.update(buf, 0, take)
            written += take
        }
        val ku = md.digest()
        val md2 = MessageDigest.getInstance(algo)
        md2.update(ku)
        md2.update(engineId)
        md2.update(ku)
        return md2.digest()
    }

    private fun berLen(n: Int): ByteArray {
        if (n < 0x80) return byteArrayOf(n.toByte())
        val list = mutableListOf<Byte>()
        var v = n
        while (v > 0) {
            list.add(0, (v and 0xFF).toByte())
            v = v ushr 8
        }
        return byteArrayOf((0x80 or list.size).toByte()) + list.toByteArray()
    }

    private fun seq(tag: Int, body: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(tag); o.write(berLen(body.size)); o.write(body)
        return o.toByteArray()
    }

    private fun encInt(v: Int): ByteArray {
        if (v == 0) return byteArrayOf(0x02, 0x01, 0x00)
        val list = mutableListOf<Byte>()
        var x = v
        while (x > 0) {
            list.add(0, (x and 0xFF).toByte())
            x = x ushr 8
        }
        if ((list[0].toInt() and 0x80) != 0) list.add(0, 0x00)
        return seq(0x02, list.toByteArray())
    }

    private fun encBytes(b: ByteArray): ByteArray = seq(0x04, b)
    private fun encStr(s: String): ByteArray = encBytes(s.toByteArray(Charsets.UTF_8))

    private fun encOid(oid: String): ByteArray {
        val parts = oid.trim('.').split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size < 2) return byteArrayOf(0x06, 0x00)
        val o = ByteArrayOutputStream()
        o.write(40 * parts[0] + parts[1])
        for (i in 2 until parts.size) {
            var p = parts[i]
            if (p == 0) o.write(0) else {
                val c = mutableListOf<Int>()
                while (p > 0) { c.add(0, p and 0x7F); p = p ushr 7 }
                for (j in c.indices) o.write(if (j < c.lastIndex) (c[j] or 0x80) else c[j])
            }
        }
        return seq(0x06, o.toByteArray())
    }

    private data class Tlv(val tag: Int, val value: ByteArray, val valueStart: Int, val next: Int)
    private fun readTlv(d: ByteArray, start: Int): Tlv? {
        if (start + 2 > d.size) return null
        val tag = d[start].toInt() and 0xFF
        var pos = start + 1
        val lb = d[pos++].toInt() and 0xFF
        val len = if (lb < 0x80) lb else {
            val n = lb and 0x7F
            if (n == 0 || pos + n > d.size) return null
            var v = 0
            for (i in 0 until n) v = (v shl 8) or (d[pos + i].toInt() and 0xFF)
            pos += n; v
        }
        if (pos + len > d.size) return null
        return Tlv(tag, d.copyOfRange(pos, pos + len), pos, pos + len)
    }

    internal fun computeUsmAuthDigest(
        message: ByteArray,
        authOffset: Int,
        authLength: Int,
        engineId: ByteArray,
        authPassword: String,
        authProto: String
    ): ByteArray {
        require(authOffset >= 0 && authLength > 0 && authOffset + authLength <= message.size)
        val (algorithm, maxLength) = when (authProto.uppercase().replace("-", "")) {
            "MD5" -> "HmacMD5" to 12
            "SHA", "SHA1" -> "HmacSHA1" to 12
            else -> "HmacSHA256" to 24
        }
        require(authLength == maxLength)
        val unsigned = message.copyOf()
        unsigned.fill(0, authOffset, authOffset + authLength)
        val key = localizeUsmKey(authPassword, engineId, authProto)
        val mac = Mac.getInstance(algorithm).apply { init(SecretKeySpec(key, algorithm)) }
        return mac.doFinal(unsigned).copyOf(authLength)
    }

    internal fun verifyUsmAuthDigest(
        message: ByteArray,
        authOffset: Int,
        receivedDigest: ByteArray,
        engineId: ByteArray,
        authPassword: String,
        authProto: String
    ): Boolean {
        if (receivedDigest.isEmpty()) return false
        return runCatching {
            MessageDigest.isEqual(
                computeUsmAuthDigest(message, authOffset, receivedDigest.size, engineId, authPassword, authProto),
                receivedDigest
            )
        }.getOrDefault(false)
    }

    private fun buildV3Discovery(msgId: Int = 1): ByteArray {
        val hdr = seq(0x30, encInt(msgId) + encInt(65507) + encBytes(byteArrayOf(0x04)) + encInt(3))
        val usm = seq(0x30, encStr("") + encInt(0) + encInt(0) + encStr("") + encStr("") + encStr(""))
        val pdu = seq(0xA0, encInt(msgId) + encInt(0) + encInt(0) + seq(0x30, ByteArray(0)))
        val scoped = seq(0x30, encStr("") + encStr("") + pdu)
        return seq(0x30, encInt(3) + hdr + encBytes(usm) + scoped)
    }

    /** RFC 3826 AES-128-CFB encryption/decryption for SNMPv3 authPriv. */
    fun aes128Cfb(key16: ByteArray, iv16: ByteArray, input: ByteArray, encrypt: Boolean): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB/NoPadding")
        val mode = if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE
        cipher.init(mode, SecretKeySpec(key16.copyOf(16), "AES"), IvParameterSpec(iv16.copyOf(16)))
        return cipher.doFinal(input)
    }

    private fun buildV3AuthGetNext(
        oid: String,
        user: String,
        authPass: String,
        engineId: ByteArray,
        boots: Int,
        etime: Int,
        authProto: String,
        msgId: Int,
        privPass: String = ""
    ): ByteArray {
        val useAuth = authPass.isNotEmpty()
        val usePriv = useAuth && privPass.isNotEmpty()
        val flagByte = when {
            usePriv -> 0x07.toByte()
            useAuth -> 0x05.toByte()
            else -> 0x04.toByte()
        }
        val hdr = seq(0x30, encInt(msgId) + encInt(65507) + encBytes(byteArrayOf(flagByte)) + encInt(3))
        val (hmacAlgo, macLen) = when (authProto.uppercase().replace("-", "")) {
            "MD5" -> "HmacMD5" to 12
            "SHA", "SHA1" -> "HmacSHA1" to 12
            else -> "HmacSHA256" to 24
        }
        val vb = seq(0x30, encOid(oid) + byteArrayOf(0x05, 0x00))
        val pdu = seq(0xA1, encInt(msgId) + encInt(0) + encInt(0) + seq(0x30, vb))
        val scopedPlain = seq(0x30, encBytes(engineId) + encStr("") + pdu)
        val salt = if (usePriv) ByteArray(8).also { SecureRandom().nextBytes(it) } else ByteArray(0)
        val scopedWire = if (usePriv) {
            val privKey = localizeUsmKey(privPass, engineId, authProto).copyOf(16)
            val iv = ByteBuffer.allocate(16).putInt(boots).putInt(etime).put(salt).array()
            encBytes(aes128Cfb(privKey, iv, scopedPlain, encrypt = true))
        } else {
            scopedPlain
        }

        fun pack(digest: ByteArray): ByteArray {
            val usm = seq(0x30, encBytes(engineId) + encInt(boots) + encInt(etime) + encStr(user) + encBytes(digest) + encBytes(salt))
            return seq(0x30, encInt(3) + hdr + encBytes(usm) + scopedWire)
        }
        val raw = pack(if (useAuth) ByteArray(macLen) else ByteArray(0))
        if (!useAuth) return raw
        val kul = localizeUsmKey(authPass, engineId, authProto)
        val mac = Mac.getInstance(hmacAlgo).apply { init(SecretKeySpec(kul, hmacAlgo)) }
        val dig = mac.doFinal(raw).copyOf(macLen)
        return pack(dig)
    }

    private fun walk(
        ip: String,
        rootOid: String,
        snmpVersion: String,
        community: String,
        v3User: String,
        v3Pass: String,
        v3Proto: String,
        v3PrivPass: String = "",
        maxRows: Int = 96
    ): List<Pair<String, Any>> {
        val rows = mutableListOf<Pair<String, Any>>()
        val prefix = rootOid.trimEnd('.') + "."
        var cur = rootOid.trimEnd('.')
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket().apply { soTimeout = 700 }
            val addr = InetAddress.getByName(ip)
            val buf = ByteArray(4096)

            var engineId = ByteArray(0)
            var boots = 0
            var etime = 0
            val useV3 = snmpVersion == "3"
            require(!useV3 || v3User.isNotBlank()) { "SNMPv3 requires a username; refusing to fall back to SNMPv2c." }
            require(!useV3 || v3PrivPass.isBlank() || v3Pass.isNotBlank()) {
                "SNMPv3 privacy requires an authentication password."
            }
            require(useV3 || community.isNotBlank()) { "SNMPv2c requires an explicit community string." }
            if (useV3) {
                val disc = buildV3Discovery(1)
                sock.send(DatagramPacket(disc, disc.size, addr, 161))
                val rep = DatagramPacket(buf, buf.size)
                sock.receive(rep)
                if (rep.address != addr || rep.port != 161) return rows
                val d = rep.data.copyOf(rep.length)
                val top = readTlv(d, 0) ?: return rows
                val ver = readTlv(top.value, 0) ?: return rows
                val glob = readTlv(top.value, ver.next) ?: return rows
                val sec = readTlv(top.value, glob.next) ?: return rows
                val usm = readTlv(sec.value, 0) ?: return rows
                val eidT = readTlv(usm.value, 0) ?: return rows
                val bT = readTlv(usm.value, eidT.next) ?: return rows
                val tT = readTlv(usm.value, bT.next) ?: return rows
                engineId = eidT.value
                boots = bT.value.fold(0) { a, b -> (a shl 8) or (b.toInt() and 0xFF) }
                etime = tT.value.fold(0) { a, b -> (a shl 8) or (b.toInt() and 0xFF) }
                require(engineId.isNotEmpty()) { "SNMPv3 agent returned an empty engine ID." }
            }

            var rid = 300
            for (i in 0 until maxRows) {
                rid++
                val pkt = if (useV3) {
                    buildV3AuthGetNext(cur, v3User, v3Pass, engineId, boots, etime, v3Proto, rid, v3PrivPass)
                } else {
                    SnmpPortMapper.buildSnmpGetNext(cur, community, rid)
                }
                sock.send(DatagramPacket(pkt, pkt.size, addr, 161))
                val rp = DatagramPacket(buf, buf.size)
                sock.receive(rp)
                if (rp.address != addr || rp.port != 161) break
                val rawResp = rp.data.copyOf(rp.length)
                val vbs = if (useV3) {
                    val top = readTlv(rawResp, 0) ?: break
                    val v = readTlv(top.value, 0) ?: break
                    val g = readTlv(top.value, v.next) ?: break
                    val msgIdField = readTlv(g.value, 0) ?: break
                    if (msgIdField.value.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) } != rid) break
                    val maxSizeField = readTlv(g.value, msgIdField.next) ?: break
                    val flagsField = readTlv(g.value, maxSizeField.next) ?: break
                    val responseFlags = flagsField.value.firstOrNull()?.toInt()?.and(0xFF) ?: break
                    if (v3Pass.isNotBlank() && responseFlags and 0x01 == 0) {
                        throw SecurityException("SNMPv3 response did not use authentication.")
                    }
                    if (v3PrivPass.isNotBlank() && responseFlags and 0x02 == 0) {
                        throw SecurityException("SNMPv3 response did not use privacy.")
                    }
                    val s = readTlv(top.value, g.next) ?: break
                    if (s.tag != 0x04) break
                    val scRaw = readTlv(top.value, s.next) ?: break
                    val usmSeq = readTlv(s.value, 0) ?: break
                    if (usmSeq.tag != 0x30) break
                    val eT = readTlv(usmSeq.value, 0) ?: break
                    val bT = readTlv(usmSeq.value, eT.next) ?: break
                    val tT = readTlv(usmSeq.value, bT.next) ?: break
                    val uT = readTlv(usmSeq.value, tT.next) ?: break
                    val aT = readTlv(usmSeq.value, uT.next) ?: break
                    val pT = readTlv(usmSeq.value, aT.next) ?: break
                    if (!String(uT.value, Charsets.UTF_8).equals(v3User, ignoreCase = false)) {
                        throw SecurityException("SNMPv3 response username did not match the request.")
                    }
                    if (!eT.value.contentEquals(engineId)) {
                        throw SecurityException("SNMPv3 response engine ID did not match the discovered agent.")
                    }
                    val rBoots = bT.value.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                    val rTime = tT.value.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                    if (rBoots != boots || kotlin.math.abs(rTime - etime) > 150) {
                        throw SecurityException("SNMPv3 response is outside the engine timeliness window.")
                    }
                    if (v3Pass.isNotBlank()) {
                        val authOffset = top.valueStart + s.valueStart + usmSeq.valueStart + aT.valueStart
                        if (!verifyUsmAuthDigest(rawResp, authOffset, aT.value, eT.value, v3Pass, v3Proto)) {
                            throw SecurityException("SNMPv3 response authentication failed.")
                        }
                    } else if (aT.value.isNotEmpty()) {
                        break
                    }
                    val sc = if (v3PrivPass.isNotEmpty()) {
                        if (scRaw.tag != 0x04) {
                            throw SecurityException("SNMPv3 response ScopedPDU was not encrypted.")
                        }
                        if (pT.value.size != 8) {
                            throw SecurityException("SNMPv3 response privacy salt was invalid.")
                        }
                        val pKey = localizeUsmKey(v3PrivPass, eT.value, v3Proto).copyOf(16)
                        val iv = ByteBuffer.allocate(16).putInt(rBoots).putInt(rTime).put(pT.value).array()
                        val plain = aes128Cfb(pKey, iv, scRaw.value, encrypt = false)
                        readTlv(plain, 0) ?: throw SecurityException("SNMPv3 response ScopedPDU decryption failed.")
                    } else scRaw
                    val cEid = readTlv(sc.value, 0) ?: break
                    val cName = readTlv(sc.value, cEid.next) ?: break
                    val pdu = readTlv(sc.value, cName.next) ?: break
                    if (pdu.tag != 0xA2) break
                    val synth = seq(0x30, encInt(1) + encStr("v3") + seq(0xA2, pdu.value))
                    SnmpPortMapper.parseSnmpResponse(synth)
                } else {
                    SnmpPortMapper.parseSnmpResponse(rawResp)
                }
                if (vbs.isEmpty()) break
                val (nextOid, value) = vbs[0]
                if (!nextOid.startsWith(prefix) || nextOid == cur) break
                rows.add(nextOid to value)
                cur = nextOid
            }
        } catch (_: SocketTimeoutException) {
            if (rows.isEmpty()) throw SocketTimeoutException("SNMP request timed out for $ip.")
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
        return rows
    }

    private fun fmtSpeed(mbps: Int): String = when {
        mbps <= 0 -> "—"
        mbps >= 1000 && mbps % 1000 == 0 -> "${mbps / 1000}G"
        mbps >= 1000 -> "%.1fG".format(mbps / 1000.0)
        else -> "${mbps}M"
    }

    fun walkOidSubtree(
        switchIp: String,
        rootOid: String,
        snmpVersion: String = "2c",
        community: String = "public",
        v3User: String = "",
        v3Pass: String = "",
        v3Proto: String = "SHA256",
        v3PrivPass: String = "",
        maxRows: Int = 80
    ): List<OidWalkRow> {
        return walk(switchIp, rootOid.trim().trimStart('.'), snmpVersion, community, v3User, v3Pass, v3Proto, v3PrivPass, maxRows)
            .map { OidWalkRow(it.first, it.second.toString()) }
    }

    fun querySwitchHardwareHealth(
        switchIp: String,
        snmpVersion: String = "2c",
        community: String = "public",
        v3User: String = "",
        v3Pass: String = "",
        v3Proto: String = "SHA256",
        v3PrivPass: String = ""
    ): HardwareHealthResult {
        fun w(oid: String, lim: Int = 64) = walk(switchIp, oid, snmpVersion, community, v3User, v3Pass, v3Proto, v3PrivPass, lim)
        val cpus = w(OID_HR_PROC_LOAD, 16).mapNotNull { it.second as? Int }.filter { it in 0..100 }
        val names = w(OID_ENT_PHYS_NAME, 96).mapNotNull { r -> r.first.substringAfterLast('.').toIntOrNull()?.let { it to r.second.toString().trim() } }.toMap()
        val sType = w(OID_ENT_SENSOR_TYPE, 64).mapNotNull { r -> (r.second as? Int)?.let { v -> r.first.substringAfterLast('.').toIntOrNull()?.let { it to v } } }.toMap()
        val sScale = w(OID_ENT_SENSOR_SCALE, 64).mapNotNull { r -> (r.second as? Int)?.let { v -> r.first.substringAfterLast('.').toIntOrNull()?.let { it to v } } }.toMap()
        val sPrec = w(OID_ENT_SENSOR_PREC, 64).mapNotNull { r -> (r.second as? Int)?.let { v -> r.first.substringAfterLast('.').toIntOrNull()?.let { it to v } } }.toMap()
        val sVal = w(OID_ENT_SENSOR_VAL, 64).mapNotNull { r -> (r.second as? Int)?.let { v -> r.first.substringAfterLast('.').toIntOrNull()?.let { it to v } } }.toMap()

        val typeLabels = mapOf(3 to ("Volts AC" to "V"), 4 to ("Volts DC" to "V"), 5 to ("Amps" to "A"), 6 to ("Power" to "W"), 8 to ("Temp" to "°C"), 10 to ("Fan" to "RPM"), 14 to ("Optical" to "dBm"))
        val scaleExp = mapOf(6 to -9, 7 to -6, 8 to -3, 9 to 0, 10 to 3, 11 to 6)
        val sensors = sVal.entries.sortedBy { it.key }.map { (idx, raw) ->
            val (cat, unit) = typeLabels[sType[idx]] ?: ("Sensor" to "")
            val exp = (scaleExp[sScale[idx] ?: 9] ?: 0) - (sPrec[idx] ?: 0)
            val scaled = raw * Math.pow(10.0, exp.toDouble())
            HardwareSensor(names[idx].orEmpty().ifBlank { "$cat #$idx" }, cat, "${"%.1f".format(scaled)} $unit".trim())
        }
        val avgCpu = if (cpus.isNotEmpty()) cpus.average().toInt() else null
        val summary = when {
            avgCpu != null -> "CPU: $avgCpu% · ${sensors.size} sensor(s)"
            sensors.isNotEmpty() -> "${sensors.size} hardware sensor(s)"
            else -> "No RFC 2790/3433 hardware sensors reported"
        }
        return HardwareHealthResult(avgCpu, sensors, summary)
    }

    fun querySwitchFrontPanel(
        switchIp: String,
        hosts: List<HostRecord>,
        snmpVersion: String = "2c",
        community: String = "public",
        v3User: String = "",
        v3Pass: String = "",
        v3Proto: String = "SHA256",
        v3PrivPass: String = ""
    ): SwitchFrontPanelResult {
        fun w(oid: String, lim: Int = 96) = walk(switchIp, oid, snmpVersion, community, v3User, v3Pass, v3Proto, v3PrivPass, lim)
        val names = w(OID_IF_NAME).associate { it.first.substringAfterLast('.').toInt() to it.second.toString().trim() }
        val descrs = w(OID_IF_DESCR).associate { it.first.substringAfterLast('.').toInt() to it.second.toString().trim() }
        if (names.isEmpty() && descrs.isEmpty()) {
            return SwitchFrontPanelResult(switchIp, snmpVersion, emptyList(), 0, 0, 0.0, "No SNMP response from $switchIp (check SNMP community/v3 settings).", "No SNMP response")
        }
        val types = w(OID_IF_TYPE).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val oper = w(OID_IF_OPER).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val admin = w(OID_IF_ADMIN).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val hiSpd = w(OID_IF_HIGH_SPEED).mapNotNull { r -> (r.second as? Int)?.takeIf { it > 0 }?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val loSpd = if (hiSpd.isEmpty()) w(OID_IF_SPEED).mapNotNull { r -> (r.second as? Int)?.takeIf { it > 0 }?.let { r.first.substringAfterLast('.').toInt() to (it / 1_000_000) } }.toMap() else emptyMap()
        val inOct = w(OID_IF_IN_OCT).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val outOct = w(OID_IF_OUT_OCT).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val poeSt = w(OID_POE_STATUS, 64).mapNotNull { r -> (r.second as? Int)?.let { r.first.substringAfterLast('.').toInt() to it } }.toMap()
        val poeMw = w(OID_POE_CISCO_MW, 64).mapNotNull { r -> (r.second as? Int)?.takeIf { it > 0 }?.let { r.first.substringAfterLast('.').toInt() to (it / 1000.0) } }.toMap()

        val clientsByPort = mutableMapOf<String, MutableList<String>>()
        hosts.filter { it.upstreamSwitchIp == switchIp && it.upstreamPortName.isNotBlank() }.forEach { h ->
            val key = h.upstreamPortName.substringBefore('(').trim().lowercase()
            clientsByPort.getOrPut(key) { mutableListOf() }.add("${h.displayName()} (${h.ip})")
        }

        val allIdx = (names.keys + descrs.keys).sorted()
        val ports = mutableListOf<SwitchPortInfo>()
        var upCnt = 0
        var poeCnt = 0
        var poeWatts = 0.0
        var seq = 0

        for (idx in allIdx) {
            val pname = names[idx].orEmpty().ifBlank { descrs[idx].orEmpty().ifBlank { "Port $idx" } }
            val low = pname.lowercase()
            val itype = types[idx] ?: 6
            if (itype == 24 || low.startsWith("lo") || low.startsWith("null")) continue
            val isPhys = itype in setOf(6, 62, 69, 117) || listOf("gi", "fa", "te", "tw", "eth", "en", "swp", "sfp", "port", "ge-", "xe-", "1/", "0/").any { low.startsWith(it) }
            if (!isPhys && allIdx.size > 8) continue
            seq++
            val up = oper[idx] == 1
            if (up) upCnt++
            val spd = if (up) (hiSpd[idx] ?: loSpd[idx] ?: 0) else 0
            val wVal = poeMw[seq] ?: poeMw[idx]
            val poeActive = (poeSt[seq] == 3 || poeSt[idx] == 3 || (wVal != null && wVal > 0))
            if (poeActive) {
                poeCnt++
                if (wVal != null) poeWatts += wVal
            }
            val poeLbl = when {
                wVal != null && wVal > 0 -> "%.1fW".format(wVal)
                poeActive -> "PoE"
                else -> ""
            }
            val conn = clientsByPort[low] ?: clientsByPort["port $seq"] ?: emptyList()
            ports.add(
                SwitchPortInfo(
                    ifIndex = idx, seq = seq, name = pname, descr = descrs[idx].orEmpty().ifBlank { pname },
                    up = up, adminDown = admin[idx] == 2, speedMbps = spd, speedLabel = fmtSpeed(spd),
                    inMb = (inOct[idx] ?: 0) / (1024.0 * 1024.0), outMb = (outOct[idx] ?: 0) / (1024.0 * 1024.0),
                    poeActive = poeActive, poeLabel = poeLbl, connectedHosts = conn
                )
            )
        }
        val poePart = if (poeCnt > 0) " · $poeCnt PoE" + if (poeWatts > 0) " (${"%.1f".format(poeWatts)}W)" else "" else ""
        return SwitchFrontPanelResult(
            switchIp = switchIp, snmpVersion = snmpVersion, ports = ports, upCount = upCnt, poeCount = poeCnt,
            totalPoeWatts = poeWatts, summary = "${ports.size} ports · $upCnt UP / ${ports.size - upCnt} DOWN$poePart"
        )
    }

    // ---- Cross-Router SNMP ARP Table & Safe Printer-MIB Parsers (Pure Kotlin Stdlib) ----
    data class PrinterSupplyInfo(
        val name: String,
        val percent: Int?,
        val status: String
    )

    fun parseIpNetToMediaMacs(rows: List<Pair<String, String>>): Map<String, String> {
        val prefix = "1.3.6.1.2.1.4.22.1.2."
        val out = linkedMapOf<String, String>()
        for ((oid, raw) in rows) {
            if (!oid.startsWith(prefix)) continue
            val tail = oid.removePrefix(prefix).split(".")
            if (tail.size < 5) continue
            val octs = tail.takeLast(4)
            if (octs.any { it.toIntOrNull()?.let { n -> n in 0..255 } != true }) continue
            val clean = raw.trim().lowercase().replace("-", ":")
            val parts = clean.split(":").filter { it.isNotBlank() }
            if (parts.size == 6 && parts.all { it.length <= 2 }) {
                val mac = parts.joinToString(":") { it.padStart(2, '0') }
                if (mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff") {
                    out[octs.joinToString(".")] = mac
                }
            }
        }
        return out
    }

    fun parsePrinterSupplies(
        descrs: Map<String, String>,
        maxCap: Map<String, Int>,
        levels: Map<String, Int>
    ): List<PrinterSupplyInfo> {
        val out = mutableListOf<PrinterSupplyInfo>()
        for (key in descrs.keys.sorted()) {
            val name = descrs[key]?.trim().orEmpty()
            if (name.isBlank()) continue
            val mx = maxCap[key] ?: 0
            val lv = levels[key] ?: -1
            val pct = if (mx > 0 && lv >= 0) ((lv.toDouble() / mx.toDouble()) * 100.0).toInt().coerceIn(0, 100) else null
            val st = when {
                pct != null && pct <= 5 -> "critical"
                pct != null && pct <= 15 -> "warning"
                else -> "ok"
            }
            out.add(PrinterSupplyInfo(name = name, percent = pct, status = st))
        }
        return out
    }
}
