package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.HttpProbeInfo
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.ServiceInfo
import io.github.mrlundaa.lanscan.model.TlsCertInfo
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLDecoder

/**
 * Zero-Cloud Android Companion Client for self-hosted LANsCAN `--web` Hubs.
 * Connects directly over LAN, WireGuard, or Tailscale using standard HTTP/JSON + optional Bearer token.
 */
object HubSyncClient {

    data class HubStatus(
        val ok: Boolean,
        val version: String = "",
        val target: String = "",
        val gateway: String = "",
        val hostCount: Int = 0,
        val lastScanAt: String = "",
        val scanning: Boolean = false,
        val error: String = ""
    )

    data class HubSnapshot(
        val ok: Boolean,
        val status: HubStatus? = null,
        val hosts: List<HostRecord> = emptyList(),
        val events: List<AppPreferences.TimelineEvent> = emptyList(),
        val error: String = ""
    )

    /** Parse either a `lanscan://hub?url=...&token=...` pairing URI or a direct `http(s)://host:port` URL. */
    fun parsePairingInput(raw: String, fallbackToken: String = ""): Pair<String, String> {
        val trimmed = raw.trim()
        if (trimmed.isBlank()) return "" to fallbackToken.trim()
        if (trimmed.lowercase().startsWith("lanscan://")) {
            val qIdx = trimmed.indexOf('?')
            if (qIdx >= 0 && qIdx + 1 < trimmed.length) {
                val params = mutableMapOf<String, String>()
                for (pair in trimmed.substring(qIdx + 1).split('&')) {
                    val eq = pair.indexOf('=')
                    if (eq > 0) {
                        val k = URLDecoder.decode(pair.substring(0, eq), "UTF-8").lowercase()
                        val v = URLDecoder.decode(pair.substring(eq + 1), "UTF-8")
                        params[k] = v
                    }
                }
                val u = normalizeHubUrl(params["url"].orEmpty())
                val t = params["token"]?.trim().takeUnless { it.isNullOrBlank() } ?: fallbackToken.trim()
                return u to t
            }
        }
        return normalizeHubUrl(trimmed) to fallbackToken.trim()
    }

    fun normalizeHubUrl(raw: String): String {
        val s = raw.trim().trimEnd('/')
        if (s.isBlank()) return ""
        return if (s.startsWith("http://", ignoreCase = true) || s.startsWith("https://", ignoreCase = true)) {
            s
        } else {
            "http://$s"
        }
    }

    fun validateHubTransport(rawUrl: String): String? {
        val normalized = normalizeHubUrl(rawUrl)
        if (normalized.isBlank()) return null
        val uri = try {
            URI(normalized)
        } catch (_: Exception) {
            return "Invalid Hub URL."
        }
        val host = uri.host?.trim('[', ']')?.lowercase().orEmpty()
        if (host.isBlank() || uri.userInfo != null) return "Hub URL must contain a host and must not embed credentials."
        if (uri.scheme.equals("https", ignoreCase = true)) return null
        if (!uri.scheme.equals("http", ignoreCase = true)) return "Hub URL must use HTTP or HTTPS."
        if (isLocalHost(host)) return null
        return "Remote Hub URLs must use HTTPS. HTTP is allowed only for a local/private LAN or VPN address."
    }

    private fun isLocalHost(host: String): Boolean {
        if (host == "localhost" || host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".internal")) return true
        if (host == "::1" || host.startsWith("fc", true) || host.startsWith("fd", true) || host.startsWith("fe80:", true)) return true
        val ip = try {
            NetworkEnv.ipv4ToInt(host).toLong() and 0xFFFFFFFFL
        } catch (_: Exception) {
            return false
        }
        val first = ((ip shr 24) and 0xFF).toInt()
        val second = ((ip shr 16) and 0xFF).toInt()
        return first == 10 ||
            (first == 172 && second in 16..31) ||
            (first == 192 && second == 168) ||
            (first == 100 && second in 64..127) ||
            first == 127 ||
            (first == 169 && second == 254)
    }

    private fun httpRequest(urlStr: String, method: String, token: String, timeoutMs: Int = 7000): Pair<Int, String> {
        validateHubTransport(urlStr)?.let { throw IllegalArgumentException(it) }
        require(token.none { it == '\r' || it == '\n' }) { "Bearer token contains invalid line breaks." }
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "LANsCAN-Android-HubSync/1.6")
            if (token.isNotBlank()) {
                setRequestProperty("Authorization", "Bearer ${token.trim()}")
            }
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
            code to body
        } finally {
            conn.disconnect()
        }
    }

    fun fetchHubStatus(hubUrl: String, token: String = ""): HubStatus {
        val base = normalizeHubUrl(hubUrl)
        if (base.isBlank()) return HubStatus(ok = false, error = "Hub URL is empty.")
        return try {
            val (code, body) = httpRequest("$base/api/status", "GET", token)
            if (code == 401) return HubStatus(ok = false, error = "Unauthorized (check Bearer token).")
            if (code !in 200..299) return HubStatus(ok = false, error = "Hub returned HTTP $code")
            val obj = JSONObject(body)
            HubStatus(
                ok = true,
                version = obj.optString("version", ""),
                target = obj.optString("target", ""),
                gateway = obj.optString("gateway", ""),
                hostCount = obj.optInt("host_count", 0),
                lastScanAt = obj.optString("last_scan_at", ""),
                scanning = obj.optBoolean("scanning", false)
            )
        } catch (e: Exception) {
            HubStatus(ok = false, error = e.message ?: "Connection failed")
        }
    }

    fun triggerRemoteScan(hubUrl: String, token: String = ""): Pair<Boolean, String> {
        val base = normalizeHubUrl(hubUrl)
        if (base.isBlank()) return false to "Hub URL is empty."
        return try {
            val (code, _) = httpRequest("$base/api/scan", "POST", token)
            if (code == 401) false to "Unauthorized (check Bearer token)."
            else if (code in 200..299) true to "Remote scan started on Hub"
            else false to "Hub returned HTTP $code"
        } catch (e: Exception) {
            false to (e.message ?: "Request failed")
        }
    }

    fun fetchHubSnapshot(hubUrl: String, token: String = ""): HubSnapshot {
        val base = normalizeHubUrl(hubUrl)
        if (base.isBlank()) return HubSnapshot(ok = false, error = "Hub URL is empty.")
        val status = fetchHubStatus(base, token)
        if (!status.ok) return HubSnapshot(ok = false, status = status, error = status.error)
        return try {
            val (hCode, hBody) = httpRequest("$base/api/hosts", "GET", token, timeoutMs = 10000)
            if (hCode !in 200..299) {
                return HubSnapshot(ok = false, status = status, error = "Failed to fetch /api/hosts (HTTP $hCode)")
            }
            val hosts = parseHubHostsJson(hBody)
            val events = try {
                val (eCode, eBody) = httpRequest("$base/api/events", "GET", token)
                if (eCode in 200..299) parseHubEventsJson(eBody) else emptyList()
            } catch (_: Exception) {
                emptyList()
            }
            HubSnapshot(ok = true, status = status, hosts = hosts, events = events)
        } catch (e: Exception) {
            HubSnapshot(ok = false, status = status, error = e.message ?: "Sync failed")
        }
    }

    fun parseHubHostsJson(rawJson: String): List<HostRecord> {
        val arr = JSONArray(rawJson)
        val out = mutableListOf<HostRecord>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val map = jsonObjectToMap(o)
            buildHostFromMap(map)?.let { out.add(it) }
        }
        return out.sortedBy { it.ipNumeric() }
    }

    private fun jsonObjectToMap(o: JSONObject): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        val keys = o.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = o.opt(k)
            map[k] = when (v) {
                JSONObject.NULL -> null
                is JSONObject -> jsonObjectToMap(v)
                is JSONArray -> (0 until v.length()).map { idx ->
                    when (val el = v.opt(idx)) {
                        JSONObject.NULL -> null
                        is JSONObject -> jsonObjectToMap(el)
                        else -> el
                    }
                }
                else -> v
            }
        }
        return map
    }

    @Suppress("UNCHECKED_CAST")
    fun buildHostFromMap(o: Map<String, Any?>): HostRecord? {
        val ip = (o["ip"] as? String)?.trim().orEmpty()
        if (ip.isBlank()) return null

        val svcs = mutableListOf<ServiceInfo>()
        for (rawS in (o["services"] as? List<*>) ?: emptyList<Any?>()) {
            val so = rawS as? Map<String, Any?> ?: continue
            val httpObj = so["http"] as? Map<String, Any?>
            val httpInfo = if (httpObj != null) {
                val hHints = ((httpObj["hints"] as? List<*>) ?: emptyList<Any?>())
                    .mapNotNull { it as? String }
                    .filter { it.isNotBlank() }
                HttpProbeInfo(
                    scheme = (httpObj["scheme"] as? String) ?: "http",
                    status = (httpObj["status"] as? Number)?.toInt() ?: 0,
                    title = (httpObj["title"] as? String) ?: "",
                    server = (httpObj["server"] as? String) ?: "",
                    location = (httpObj["location"] as? String) ?: "",
                    authHeader = (httpObj["auth"] as? String) ?: "",
                    hints = hHints
                )
            } else null

            val tlsObj = so["tls"] as? Map<String, Any?>
            val tlsInfo = if (tlsObj != null) {
                TlsCertInfo(
                    cn = (tlsObj["cn"] as? String) ?: "",
                    issuer = (tlsObj["issuer"] as? String) ?: "",
                    organization = (tlsObj["organization"] as? String) ?: "",
                    notAfter = (tlsObj["not_after"] as? String) ?: "",
                    daysLeft = (tlsObj["days_left"] as? Number)?.toInt(),
                    selfSigned = (tlsObj["self_signed"] as? Boolean) ?: false,
                    tlsVersion = (tlsObj["tls_version"] as? String) ?: ""
                )
            } else null

            svcs.add(
                ServiceInfo(
                    port = (so["port"] as? Number)?.toInt() ?: 0,
                    proto = (so["proto"] as? String) ?: "tcp",
                    serviceName = (so["nmap_svc"] as? String) ?: "",
                    banner = (so["banner"] as? String) ?: "",
                    tls = tlsInfo,
                    http = httpInfo
                )
            )
        }

        val findings = mutableListOf<SecurityFinding>()
        for (rawF in (o["security_findings"] as? List<*>) ?: emptyList<Any?>()) {
            val fo = rawF as? Map<String, Any?> ?: continue
            val sevKey = ((fo["severity"] as? String) ?: "low").lowercase()
            val sev = RiskLevel.entries.firstOrNull { it.key == sevKey } ?: RiskLevel.LOW
            findings.add(
                SecurityFinding(
                    severity = sev,
                    category = (fo["category"] as? String) ?: "Security",
                    title = (fo["title"] as? String) ?: "",
                    detail = (fo["detail"] as? String) ?: "",
                    port = (fo["port"] as? Number)?.toInt(),
                    explanation = (fo["explanation"] as? String) ?: "",
                    impact = (fo["impact"] as? String) ?: "",
                    recommendation = (fo["recommendation"] as? String) ?: ""
                )
            )
        }

        val riskKey = ((o["risk_level"] as? String) ?: "clean").lowercase()
        val riskLvl = RiskLevel.entries.firstOrNull { it.key == riskKey } ?: RiskLevel.CLEAN
        val diffKey = ((o["diff_status"] as? String) ?: "online").lowercase()
        val diffSt = DiffStatus.entries.firstOrNull { it.key == diffKey } ?: DiffStatus.ONLINE

        val hvObj = o["hypervisor"] as? Map<String, Any?>
        val hvBadge = if (hvObj != null && (hvObj["role"] as? String) == "guest") {
            val gtype = if ((hvObj["guest_type"] as? String) == "qemu") "VM" else "LXC"
            "$gtype ${hvObj["vmid"] ?: ""}".trim()
        } else ""

        val upPort = ((o["upstream_port_name"] as? String) ?: "").ifBlank { hvBadge }
        val upSwitch = ((o["upstream_switch_ip"] as? String) ?: "")
            .ifBlank { (hvObj?.get("parent_ip") as? String).orEmpty() }

        return HostRecord(
            ip = ip,
            aliveProbe = (o["alive_probe"] as? Boolean) ?: (diffSt != DiffStatus.OFFLINE),
            probeMethod = (o["probe_method"] as? String) ?: "hub",
            mac = (o["mac"] as? String) ?: "",
            vendor = (o["vendor"] as? String) ?: "",
            rttMs = (o["rtt_ms"] as? Number)?.toDouble(),
            ttl = (o["ttl"] as? Number)?.toInt(),
            osGuess = (o["os_guess"] as? String) ?: "",
            firewallStatus = (o["firewall_status"] as? String) ?: "",
            switchPort = (o["switch_port"] as? String) ?: "",
            upstreamSwitchIp = upSwitch,
            upstreamPortName = upPort,
            services = svcs,
            deepScanned = (o["deep_scanned"] as? Boolean) ?: false,
            bestName = (o["best_name"] as? String) ?: "",
            summary = (o["summary"] as? String) ?: "",
            category = DeviceCategory.fromKey((o["category"] as? String) ?: "unknown"),
            categoryOverride = (o["category_override"] as? String) ?: "",
            dnsMismatch = (o["dns_mismatch"] as? Boolean) ?: false,
            securityFindings = findings,
            riskLevel = riskLvl,
            riskScore = (o["risk_score"] as? Number)?.toInt() ?: 0,
            customLabel = (o["custom_label"] as? String) ?: "",
            notes = (o["notes"] as? String) ?: "",
            diffStatus = diffSt,
            diffDetails = (o["diff_details"] as? String) ?: ""
        )
    }

    fun parseHubEventsJson(rawJson: String): List<AppPreferences.TimelineEvent> {
        val arr = JSONArray(rawJson)
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(
                    AppPreferences.TimelineEvent(
                        timestamp = o.optString("timestamp", ""),
                        network = o.optString("network", ""),
                        eventType = o.optString("event_type", ""),
                        severity = o.optString("severity", "low"),
                        ip = o.optString("ip", ""),
                        mac = o.optString("mac", ""),
                        name = o.optString("name", ""),
                        detail = o.optString("detail", "")
                    )
                )
            }
        }
    }
}
