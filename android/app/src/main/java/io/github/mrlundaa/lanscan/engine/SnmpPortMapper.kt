package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.DiscoveryTag
import io.github.mrlundaa.lanscan.model.HostRecord
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Pure Kotlin SNMPv2c GetNextRequest Physical Switch Port Mapper
 * (IEEE 802.1D BRIDGE-MIB, Q-BRIDGE-MIB, IF-MIB). Zero root & zero external dependencies.
 */
object SnmpPortMapper {
    private const val OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
    private const val OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
    private const val OID_BRIDGE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
    private const val OID_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
    private const val OID_QFDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"

    data class PortBinding(
        val switchIp: String,
        val switchName: String,
        val portName: String,
        val vlan: Int?,
        val portMacCount: Int,
        val isUplink: Boolean
    )

    private fun berLen(n: Int): ByteArray {
        if (n < 0x80) return byteArrayOf(n.toByte())
        val bytes = mutableListOf<Byte>()
        var v = n
        while (v > 0) {
            bytes.add(0, (v and 0xFF).toByte())
            v = v ushr 8
        }
        return byteArrayOf((0x80 or bytes.size).toByte()) + bytes.toByteArray()
    }

    private fun encodeSeq(tag: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        out.write(berLen(body.size))
        out.write(body)
        return out.toByteArray()
    }

    private fun encodeInt(v: Int): ByteArray {
        if (v == 0) return byteArrayOf(0x02, 0x01, 0x00)
        val tmp = mutableListOf<Byte>()
        var x = v
        while (x > 0) {
            tmp.add(0, (x and 0xFF).toByte())
            x = x ushr 8
        }
        if ((tmp[0].toInt() and 0x80) != 0) tmp.add(0, 0x00)
        return encodeSeq(0x02, tmp.toByteArray())
    }

    private fun encodeStr(s: String): ByteArray = encodeSeq(0x04, s.toByteArray(Charsets.UTF_8))

    private fun encodeOid(oid: String): ByteArray {
        val parts = oid.trim('.').split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size < 2) return byteArrayOf(0x06, 0x00)
        val out = ByteArrayOutputStream()
        out.write(40 * parts[0] + parts[1])
        for (i in 2 until parts.size) {
            var p = parts[i]
            if (p == 0) {
                out.write(0)
            } else {
                val chunks = mutableListOf<Int>()
                while (p > 0) {
                    chunks.add(0, p and 0x7F)
                    p = p ushr 7
                }
                for (j in chunks.indices) {
                    val b = if (j < chunks.lastIndex) (chunks[j] or 0x80) else chunks[j]
                    out.write(b)
                }
            }
        }
        return encodeSeq(0x06, out.toByteArray())
    }

    fun buildSnmpGetNext(oid: String, community: String = "public", reqId: Int = 1): ByteArray {
        val vb = encodeSeq(0x30, encodeOid(oid) + byteArrayOf(0x05, 0x00))
        val vbl = encodeSeq(0x30, vb)
        val pduBody = encodeInt(reqId) + encodeInt(0) + encodeInt(0) + vbl
        val pdu = encodeSeq(0xA1, pduBody)
        return encodeSeq(0x30, encodeInt(1) + encodeStr(community) + pdu)
    }

    private data class Tlv(val tag: Int, val value: ByteArray, val nextPos: Int)

    private fun readTlv(data: ByteArray, start: Int): Tlv? {
        if (start + 2 > data.size) return null
        val tag = data[start].toInt() and 0xFF
        var pos = start + 1
        val lb = data[pos].toInt() and 0xFF
        pos++
        val len = if (lb < 0x80) {
            lb
        } else {
            val n = lb and 0x7F
            if (n == 0 || pos + n > data.size) return null
            var v = 0
            for (i in 0 until n) v = (v shl 8) or (data[pos + i].toInt() and 0xFF)
            pos += n
            v
        }
        if (pos + len > data.size) return null
        return Tlv(tag, data.copyOfRange(pos, pos + len), pos + len)
    }

    private fun decodeOid(raw: ByteArray): String {
        if (raw.isEmpty()) return ""
        val first = raw[0].toInt() and 0xFF
        val sb = StringBuilder("${first / 40}.${first % 40}")
        var v = 0
        for (i in 1 until raw.size) {
            val b = raw[i].toInt() and 0xFF
            v = (v shl 7) or (b and 0x7F)
            if ((b and 0x80) == 0) {
                sb.append('.').append(v)
                v = 0
            }
        }
        return sb.toString()
    }

    fun parseSnmpResponse(data: ByteArray): List<Pair<String, Any>> {
        val res = mutableListOf<Pair<String, Any>>()
        val top = readTlv(data, 0) ?: return res
        if (top.tag != 0x30) return res
        val ver = readTlv(top.value, 0) ?: return res
        val comm = readTlv(top.value, ver.nextPos) ?: return res
        val pdu = readTlv(top.value, comm.nextPos) ?: return res
        if (pdu.tag != 0xA2) return res
        val reqId = readTlv(pdu.value, 0) ?: return res
        val errStat = readTlv(pdu.value, reqId.nextPos) ?: return res
        val errVal = errStat.value.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
        if (errVal != 0) return res
        val errIdx = readTlv(pdu.value, errStat.nextPos) ?: return res
        val vbl = readTlv(pdu.value, errIdx.nextPos) ?: return res
        if (vbl.tag != 0x30) return res
        var pos = 0
        while (pos < vbl.value.size) {
            val vb = readTlv(vbl.value, pos) ?: break
            pos = vb.nextPos
            if (vb.tag != 0x30) continue
            val oidTlv = readTlv(vb.value, 0) ?: continue
            if (oidTlv.tag != 0x06) continue
            val oidStr = decodeOid(oidTlv.value)
            val valTlv = readTlv(vb.value, oidTlv.nextPos) ?: continue
            if (valTlv.tag in setOf(0x80, 0x81, 0x82)) continue
            val decoded: Any = when (valTlv.tag) {
                0x02, 0x41, 0x42, 0x43 -> valTlv.value.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                0x04 -> String(valTlv.value, Charsets.UTF_8)
                0x06 -> decodeOid(valTlv.value)
                else -> valTlv.value
            }
            res.add(oidStr to decoded)
        }
        return res
    }

    fun extractMacFromFdbOid(oid: String, baseOid: String, vlanPrefixed: Boolean): Pair<String, Int?>? {
        val prefix = baseOid.trimEnd('.') + "."
        if (!oid.startsWith(prefix)) return null
        val nums = oid.removePrefix(prefix).split('.').mapNotNull { it.toIntOrNull() }
        val vlan: Int?
        val macOctets: List<Int>
        if (vlanPrefixed) {
            if (nums.size != 7) return null
            vlan = nums[0]
            macOctets = nums.subList(1, 7)
        } else {
            if (nums.size != 6) return null
            vlan = null
            macOctets = nums
        }
        if (macOctets.any { it !in 0..255 }) return null
        val mac = macOctets.joinToString(":") { "%02x".format(it) }
        if (mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff") return null
        return mac to vlan
    }

    private fun walkSubtree(ip: String, rootOid: String, community: String, timeoutMs: Int, maxRows: Int): List<Pair<String, Any>> {
        val rows = mutableListOf<Pair<String, Any>>()
        val prefix = rootOid.trimEnd('.') + "."
        var cur = rootOid.trimEnd('.')
        var reqId = 200
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket()
            sock.soTimeout = timeoutMs
            val addr = InetAddress.getByName(ip)
            val buf = ByteArray(4096)
            for (i in 0 until maxRows) {
                reqId++
                val pkt = buildSnmpGetNext(cur, community, reqId)
                sock.send(DatagramPacket(pkt, pkt.size, addr, 161))
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val vbs = parseSnmpResponse(resp.data.copyOf(resp.length))
                if (vbs.isEmpty()) break
                val (nextOid, value) = vbs[0]
                if (!nextOid.startsWith(prefix) || nextOid == cur) break
                rows.add(nextOid to value)
                cur = nextOid
            }
        } catch (_: Exception) {
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
        return rows
    }

    fun mapHostsToSwitchPorts(hosts: List<HostRecord>, community: String = "public"): List<HostRecord> {
        // Only walk devices that actually answered SNMP in Stage 2 (prevents 25s+ timeout stalls on SNMP-disabled switches)
        val candidates = hosts.filter {
            it.diffStatus != DiffStatus.OFFLINE && (
                it.snmpSysName.isNotBlank() || it.snmpSysDescr.isNotBlank()
                )
        }.take(10)
        if (candidates.isEmpty()) return hosts

        val switchMacs = candidates.mapNotNull { it.mac.lowercase().ifBlank { null } }.toSet()
        val bestByMac = mutableMapOf<String, PortBinding>()

        for (sw in candidates) {
            val comm = sw.snmpCommunity.ifBlank { community }
            val ifNames = mutableMapOf<Int, String>()
            for ((oid, v) in walkSubtree(sw.ip, OID_IF_NAME, comm, 550, 96)) {
                val idx = oid.substringAfterLast('.').toIntOrNull() ?: continue
                val s = v.toString().trim()
                if (s.isNotBlank()) ifNames[idx] = s
            }
            if (ifNames.isEmpty()) {
                for ((oid, v) in walkSubtree(sw.ip, OID_IF_DESCR, comm, 550, 96)) {
                    val idx = oid.substringAfterLast('.').toIntOrNull() ?: continue
                    val s = v.toString().trim()
                    if (s.isNotBlank()) ifNames[idx] = s
                }
            }
            val bpToIf = mutableMapOf<Int, Int>()
            for ((oid, v) in walkSubtree(sw.ip, OID_BRIDGE_PORT_IFINDEX, comm, 550, 96)) {
                val bp = oid.substringAfterLast('.').toIntOrNull() ?: continue
                val iv = (v as? Int) ?: continue
                if (iv > 0) bpToIf[bp] = iv
            }

            val entries = mutableMapOf<String, Triple<String, Int?, Int>>() // mac -> (portName, vlan, bridgePort)
            for ((oid, v) in walkSubtree(sw.ip, OID_QFDB_PORT, comm, 550, 200)) {
                val bp = (v as? Int) ?: continue
                if (bp <= 0) continue
                val (mac, vlan) = extractMacFromFdbOid(oid, OID_QFDB_PORT, true) ?: continue
                val pname = ifNames[bpToIf[bp] ?: bp] ?: "Port $bp"
                entries[mac] = Triple(pname, vlan, bp)
            }
            if (entries.isEmpty()) {
                for ((oid, v) in walkSubtree(sw.ip, OID_FDB_PORT, comm, 550, 200)) {
                    val bp = (v as? Int) ?: continue
                    if (bp <= 0) continue
                    val (mac, _) = extractMacFromFdbOid(oid, OID_FDB_PORT, false) ?: continue
                    val pname = ifNames[bpToIf[bp] ?: bp] ?: "Port $bp"
                    entries[mac] = Triple(pname, null, bp)
                }
            }
            if (entries.isEmpty()) continue

            val portCounts = mutableMapOf<String, Int>()
            entries.values.forEach { portCounts[it.first] = (portCounts[it.first] ?: 0) + 1 }
            val swName = sw.displayName()
            for ((mac, triple) in entries) {
                if (sw.mac.equals(mac, ignoreCase = true)) continue
                val cnt = portCounts[triple.first] ?: 1
                val binding = PortBinding(
                    switchIp = sw.ip,
                    switchName = swName,
                    portName = triple.first,
                    vlan = triple.second,
                    portMacCount = cnt,
                    isUplink = cnt > 4 && mac !in switchMacs
                )
                val prev = bestByMac[mac]
                if (prev == null || binding.portMacCount < prev.portMacCount) {
                    bestByMac[mac] = binding
                }
            }
        }

        if (bestByMac.isEmpty()) return hosts
        return hosts.map { h ->
            val hit = h.mac.lowercase().let { if (it.isNotBlank()) bestByMac[it] else null }
            if (hit == null || hit.switchIp == h.ip) {
                h
            } else {
                val vlanS = hit.vlan?.let { " (VLAN $it)" }.orEmpty()
                val uplinkS = if (hit.isUplink) " [via uplink]" else ""
                val tags = if (DiscoveryTag.SNMP in h.discoveryTags) h.discoveryTags else h.discoveryTags + DiscoveryTag.SNMP
                h.copy(
                    upstreamSwitchIp = hit.switchIp,
                    upstreamPortName = "${hit.portName}$vlanS",
                    switchPort = "${hit.switchName} · ${hit.portName}$vlanS$uplinkS",
                    discoveryTags = tags
                )
            }
        }
    }
}
