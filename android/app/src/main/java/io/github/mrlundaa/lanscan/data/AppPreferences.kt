package io.github.mrlundaa.lanscan.data

import android.content.Context
import io.github.mrlundaa.lanscan.model.BaselineHost
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RememberedNetwork
import io.github.mrlundaa.lanscan.model.ThemeMode
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class HostAnnotation(
    val label: String = "",
    val notes: String = "",
    val categoryOverride: String = ""
)

class AppPreferences(context: Context) {
    private val prefs = context.getSharedPreferences("lanscan_prefs", Context.MODE_PRIVATE)

    var themeMode: ThemeMode
        get() = ThemeMode.fromKey(prefs.getString("theme_mode", ThemeMode.SYSTEM.key))
        set(value) = prefs.edit().putString("theme_mode", value.key).apply()

    var palettePreset: ColorPalettePreset
        get() = ColorPalettePreset.fromKey(prefs.getString("palette_preset", ColorPalettePreset.VIBRANT.key))
        set(value) = prefs.edit().putString("palette_preset", value.key).apply()

    var subtleRowTint: Boolean
        get() = prefs.getBoolean("subtle_row_tint", true)
        set(value) = prefs.edit().putBoolean("subtle_row_tint", value).apply()

    var autoCheckUpdates: Boolean
        get() = prefs.getBoolean("auto_check_updates", true)
        set(value) = prefs.edit().putBoolean("auto_check_updates", value).apply()

    var skippedUpdateVersion: String
        get() = prefs.getString("skipped_update_version", "") ?: ""
        set(value) = prefs.edit().putString("skipped_update_version", value.trim()).apply()

    var disclaimerAcceptedVersion: Int
        get() = prefs.getInt("disclaimer_accepted_version", 0)
        set(value) = prefs.edit().putInt("disclaimer_accepted_version", value).apply()

    var quietHoursEnabled: Boolean
        get() = prefs.getBoolean("quiet_hours_enabled", false)
        set(value) = prefs.edit().putBoolean("quiet_hours_enabled", value).apply()

    var quietHoursStart: String
        get() = prefs.getString("quiet_hours_start", "02:00") ?: "02:00"
        set(value) = prefs.edit().putString("quiet_hours_start", value.trim().ifBlank { "02:00" }).apply()

    var quietHoursEnd: String
        get() = prefs.getString("quiet_hours_end", "04:00") ?: "04:00"
        set(value) = prefs.edit().putString("quiet_hours_end", value.trim().ifBlank { "04:00" }).apply()

    // ---- Zero-Cloud 24/7 LANsCAN Hub Companion Sync ----
    var hubUrl: String
        get() = prefs.getString("hub_sync_url", "") ?: ""
        set(value) = prefs.edit().putString("hub_sync_url", value.trim()).apply()

    var hubToken: String
        get() = prefs.getString("hub_sync_token", "") ?: ""
        set(value) = prefs.edit().putString("hub_sync_token", value.trim()).apply()

    fun getAnnotation(key: String): HostAnnotation {
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        return try {
            val obj = JSONObject(raw).optJSONObject(key) ?: return HostAnnotation()
            HostAnnotation(
                label = obj.optString("label", ""),
                notes = obj.optString("notes", ""),
                categoryOverride = obj.optString("category_override", "")
            )
        } catch (_: Exception) {
            HostAnnotation()
        }
    }

    fun saveAnnotation(key: String, label: String, notes: String, categoryOverride: String = "") {
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val lbl = label.trim()
        val nts = notes.trim()
        val ov = categoryOverride.trim()
        if (lbl.isBlank() && nts.isBlank() && ov.isBlank()) {
            root.remove(key)
        } else {
            val entry = JSONObject()
                .put("label", lbl)
                .put("notes", nts)
            if (ov.isNotBlank()) entry.put("category_override", ov)
            root.put(key, entry)
        }
        prefs.edit().putString("annotations_json", root.toString()).apply()
    }

    fun getCustomCategories(): List<CustomCategory> {
        val raw = prefs.getString("custom_categories_json", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val id = o.optString("id", "").trim()
                    val label = o.optString("label", "").trim()
                    if (id.isNotBlank() && label.isNotBlank()) {
                        add(
                            CustomCategory(
                                id = id,
                                label = label,
                                shortLabel = o.optString("short", "").ifBlank { label.take(14) },
                                colorHex = o.optString("color", "#6366F1").ifBlank { "#6366F1" }
                            )
                        )
                    }
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveCustomCategories(list: List<CustomCategory>) {
        val arr = JSONArray()
        for (c in list) {
            arr.put(
                JSONObject()
                    .put("id", c.id)
                    .put("label", c.label)
                    .put("short", c.shortLabel)
                    .put("color", c.colorHex)
            )
        }
        prefs.edit().putString("custom_categories_json", arr.toString()).apply()
    }

    fun addCustomCategory(label: String, colorHex: String): CustomCategory {
        val clean = label.trim()
        val slug = clean.lowercase().replace(Regex("[^a-z0-9]+"), "_").trim('_').ifBlank { "group" }
        val current = getCustomCategories().toMutableList()
        val existing = current.map { it.id }.toSet()
        var cid = "custom_$slug"
        var n = 2
        while (cid in existing) {
            cid = "custom_${slug}_$n"
            n++
        }
        val created = CustomCategory(
            id = cid,
            label = clean,
            shortLabel = clean.take(14),
            colorHex = if (colorHex.startsWith("#")) colorHex else "#6366F1"
        )
        current.add(created)
        saveCustomCategories(current)
        return created
    }

    fun deleteCustomCategory(id: String) {
        val remaining = getCustomCategories().filterNot { it.id == id }
        saveCustomCategories(remaining)
        // Clear any host overrides referencing this deleted custom category
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        try {
            val root = JSONObject(raw)
            var changed = false
            val keys = root.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val entry = root.optJSONObject(k) ?: continue
                if (entry.optString("category_override", "") == id) {
                    entry.remove("category_override")
                    changed = true
                }
            }
            if (changed) prefs.edit().putString("annotations_json", root.toString()).apply()
        } catch (_: Exception) {}
    }

    // ------------------------------------------------------------------
    // Per-Network Memory & Change Monitoring Baselines
    // ------------------------------------------------------------------
    companion object {
        fun makeNetworkId(targetRange: String, gatewayIp: String = ""): String {
            val rng = targetRange.trim().replace(Regex("\\s+"), "").lowercase()
            val gw = gatewayIp.trim().lowercase()
            return if (gw.isNotBlank()) "$rng@$gw" else rng
        }

        private fun nowIso(): String =
            SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
    }

    fun getRememberedNetworks(): List<RememberedNetwork> {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        return try {
            val root = JSONObject(raw)
            val list = mutableListOf<RememberedNetwork>()
            val keys = root.keys()
            while (keys.hasNext()) {
                val id = keys.next()
                val obj = root.optJSONObject(id) ?: continue
                val hostsArr = obj.optJSONArray("hosts") ?: JSONArray()
                val bHosts = buildList {
                    for (i in 0 until hostsArr.length()) {
                        val ho = hostsArr.optJSONObject(i) ?: continue
                        val portsArr = ho.optJSONArray("ports") ?: JSONArray()
                        val ports = buildList {
                            for (p in 0 until portsArr.length()) add(portsArr.optInt(p))
                        }
                        add(
                            BaselineHost(
                                ip = ho.optString("ip", ""),
                                mac = ho.optString("mac", ""),
                                bestName = ho.optString("name", ""),
                                vendor = ho.optString("vendor", ""),
                                categoryKey = ho.optString("cat", "unknown"),
                                openPorts = ports,
                                riskLevelKey = ho.optString("risk", "clean")
                            )
                        )
                    }
                }
                list.add(
                    RememberedNetwork(
                        id = id,
                        name = obj.optString("name", id),
                        targetRange = obj.optString("range", ""),
                        gatewayIp = obj.optString("gw", ""),
                        lastUpdated = obj.optString("updated", ""),
                        scanCount = obj.optInt("scans", 1),
                        hosts = bHosts
                    )
                )
            }
            list.sortedByDescending { it.lastUpdated }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun findRememberedNetwork(targetRange: String, gatewayIp: String = ""): RememberedNetwork? {
        val all = getRememberedNetworks()
        val exactId = makeNetworkId(targetRange, gatewayIp)
        all.firstOrNull { it.id == exactId }?.let { return it }
        val cleanRange = targetRange.trim().replace(Regex("\\s+"), "").lowercase()
        return all.firstOrNull { it.targetRange.trim().replace(Regex("\\s+"), "").lowercase() == cleanRange }
    }

    fun saveNetworkBaseline(
        targetRange: String,
        gatewayIp: String,
        hosts: List<HostRecord>,
        customIds: Set<String> = emptySet(),
        name: String = ""
    ): RememberedNetwork {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val id = makeNetworkId(targetRange, gatewayIp)
        val prev = root.optJSONObject(id)
        val prevScans = prev?.optInt("scans", 0) ?: 0
        val label = name.trim().ifBlank { prev?.optString("name", "").orEmpty().ifBlank { targetRange.trim() } }
        val updated = nowIso()

        val active = hosts.filter { it.diffStatus != DiffStatus.OFFLINE }
        val hostsArr = JSONArray()
        val baselineHosts = mutableListOf<BaselineHost>()
        for (h in active) {
            val ports = h.openPorts()
            val pArr = JSONArray()
            ports.forEach { pArr.put(it) }
            val effCat = h.effectiveCategoryKey(customIds)
            hostsArr.put(
                JSONObject()
                    .put("ip", h.ip)
                    .put("mac", h.mac)
                    .put("name", h.bestName)
                    .put("vendor", h.vendor)
                    .put("cat", effCat)
                    .put("ports", pArr)
                    .put("risk", h.riskLevel.key)
            )
            baselineHosts.add(BaselineHost(h.ip, h.mac, h.bestName, h.vendor, effCat, ports, h.riskLevel.key))
        }

        val entry = JSONObject()
            .put("name", label)
            .put("range", targetRange.trim())
            .put("gw", gatewayIp.trim())
            .put("updated", updated)
            .put("scans", prevScans + 1)
            .put("hosts", hostsArr)
        root.put(id, entry)
        prefs.edit().putString("remembered_networks_json", root.toString()).apply()

        return RememberedNetwork(
            id = id,
            name = label,
            targetRange = targetRange.trim(),
            gatewayIp = gatewayIp.trim(),
            lastUpdated = updated,
            scanCount = prevScans + 1,
            hosts = baselineHosts
        )
    }

    fun touchNetworkScan(targetRange: String, gatewayIp: String) {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { return }
        val id = makeNetworkId(targetRange, gatewayIp)
        val entry = root.optJSONObject(id) ?: return
        entry.put("scans", entry.optInt("scans", 1) + 1)
        prefs.edit().putString("remembered_networks_json", root.toString()).apply()
    }

    fun deleteRememberedNetwork(id: String) {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { return }
        root.remove(id)
        prefs.edit().putString("remembered_networks_json", root.toString()).apply()
    }

    // ------------------------------------------------------------------
    // Authorized Finding Whitelist / Suppression & Watchdog Settings
    // ------------------------------------------------------------------
    fun getSuppressedFindingKeys(): Set<Pair<String, String>> {
        val raw = prefs.getString("suppressed_findings_json", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            val out = mutableSetOf<Pair<String, String>>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val hid = o.optString("host_id", "").trim().lowercase()
                val tl = o.optString("title", "").trim().lowercase()
                if (hid.isNotBlank() && tl.isNotBlank()) out.add(hid to tl)
            }
            out
        } catch (_: Exception) { emptySet() }
    }

    fun suppressFinding(hostId: String, title: String) {
        val hid = hostId.trim().lowercase()
        val tl = title.trim()
        if (hid.isBlank() || tl.isBlank()) return
        val raw = prefs.getString("suppressed_findings_json", "[]") ?: "[]"
        val arr = try { JSONArray(raw) } catch (_: Exception) { JSONArray() }
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("host_id").equals(hid, true) && o.optString("title").equals(tl, true)) return
        }
        arr.put(JSONObject().put("host_id", hid).put("title", tl))
        prefs.edit().putString("suppressed_findings_json", arr.toString()).apply()
    }

    fun unsuppressFinding(hostId: String, title: String) {
        val hid = hostId.trim().lowercase()
        val tl = title.trim().lowercase()
        val raw = prefs.getString("suppressed_findings_json", "[]") ?: "[]"
        val arr = try { JSONArray(raw) } catch (_: Exception) { JSONArray() }
        val kept = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (!(o.optString("host_id").equals(hid, true) && o.optString("title").equals(tl, true))) {
                kept.put(o)
            }
        }
        prefs.edit().putString("suppressed_findings_json", kept.toString()).apply()
    }

    var watchdogIntervalMin: Int
        get() = prefs.getInt("watchdog_interval_min", 0)
        set(value) = prefs.edit().putInt("watchdog_interval_min", value.coerceAtLeast(0)).apply()

    var watchdogWebhookUrl: String
        get() = prefs.getString("watchdog_webhook_url", "") ?: ""
        set(value) = prefs.edit().putString("watchdog_webhook_url", value.trim()).apply()

    // ------------------------------------------------------------------
    // Chronological Event Timeline & Per-Host Uptime History
    // ------------------------------------------------------------------
    data class TimelineEvent(
        val timestamp: String,
        val network: String,
        val eventType: String,
        val severity: String,
        val ip: String,
        val mac: String,
        val name: String,
        val detail: String
    )

    fun getTimelineEvents(limit: Int = 200): List<TimelineEvent> {
        val raw = prefs.getString("timeline_events_json", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            val out = mutableListOf<TimelineEvent>()
            val count = minOf(arr.length(), limit)
            for (i in 0 until count) {
                val o = arr.optJSONObject(i) ?: continue
                out.add(
                    TimelineEvent(
                        timestamp = o.optString("ts", ""),
                        network = o.optString("net", ""),
                        eventType = o.optString("type", ""),
                        severity = o.optString("sev", "low"),
                        ip = o.optString("ip", ""),
                        mac = o.optString("mac", ""),
                        name = o.optString("name", ""),
                        detail = o.optString("detail", "")
                    )
                )
            }
            out
        } catch (_: Exception) { emptyList() }
    }

    fun clearTimelineEvents() {
        prefs.edit().putString("timeline_events_json", "[]").apply()
    }

    fun recordTimelineEvents(targetRange: String, diffedHosts: List<HostRecord>) {
        val now = nowIso()
        val newObjs = mutableListOf<JSONObject>()
        for (h in diffedHosts) {
            when (h.diffStatus) {
                DiffStatus.NEW -> newObjs.add(
                    JSONObject().put("ts", now).put("net", targetRange).put("type", "HOST_JOINED")
                        .put("sev", if (h.riskLevel.order >= 3) "high" else "medium")
                        .put("ip", h.ip).put("mac", h.mac).put("name", h.displayName())
                        .put("detail", "New device joined (${h.vendor.ifBlank { "Unknown vendor" }})")
                )
                DiffStatus.OFFLINE -> newObjs.add(
                    JSONObject().put("ts", now).put("net", targetRange).put("type", "HOST_OFFLINE")
                        .put("sev", "low")
                        .put("ip", h.ip).put("mac", h.mac).put("name", h.displayName())
                        .put("detail", "Baseline device went offline")
                )
                DiffStatus.CHANGED -> if (h.diffDetails.isNotBlank()) {
                    val dl = h.diffDetails.lowercase()
                    val (t, sev) = when {
                        "mac changed" in dl -> "MAC_CHANGED" to "critical"
                        "risk escalated" in dl -> "RISK_ESCALATED" to "high"
                        "+ports" in dl || "-ports" in dl -> "PORTS_CHANGED" to "medium"
                        else -> "HOST_CHANGED" to "low"
                    }
                    newObjs.add(
                        JSONObject().put("ts", now).put("net", targetRange).put("type", t).put("sev", sev)
                            .put("ip", h.ip).put("mac", h.mac).put("name", h.displayName())
                            .put("detail", h.diffDetails)
                    )
                }
                else -> {}
            }
        }
        if (newObjs.isEmpty()) return
        val prevRaw = prefs.getString("timeline_events_json", "[]") ?: "[]"
        val prevArr = try { JSONArray(prevRaw) } catch (_: Exception) { JSONArray() }
        val merged = JSONArray()
        newObjs.forEach { merged.put(it) }
        for (i in 0 until minOf(prevArr.length(), 400 - newObjs.size)) {
            merged.put(prevArr.opt(i))
        }
        prefs.edit().putString("timeline_events_json", merged.toString()).apply()
    }

    fun recordUptimeSample(targetRange: String, hosts: List<HostRecord>) {
        val raw = prefs.getString("uptime_stats_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val key = targetRange.trim().replace(Regex("\\s+"), "").lowercase().ifBlank { "default" }
        val netObj = root.optJSONObject(key) ?: JSONObject()
        val total = netObj.optInt("total", 0) + 1
        netObj.put("total", total)
        val hmap = netObj.optJSONObject("hosts") ?: JSONObject()
        for (h in hosts) {
            if (h.diffStatus == DiffStatus.OFFLINE) continue
            val hid = (h.mac.ifBlank { h.ip }).trim().lowercase()
            hmap.put(hid, hmap.optInt(hid, 0) + 1)
        }
        netObj.put("hosts", hmap)
        root.put(key, netObj)
        prefs.edit().putString("uptime_stats_json", root.toString()).apply()
    }

    fun getHostUptimeMap(targetRange: String): Map<String, Double> {
        val raw = prefs.getString("uptime_stats_json", "{}") ?: "{}"
        return try {
            val root = JSONObject(raw)
            val key = targetRange.trim().replace(Regex("\\s+"), "").lowercase().ifBlank { "default" }
            val netObj = root.optJSONObject(key) ?: return emptyMap()
            val total = netObj.optInt("total", 1).coerceAtLeast(1)
            val hmap = netObj.optJSONObject("hosts") ?: return emptyMap()
            val out = mutableMapOf<String, Double>()
            val it = hmap.keys()
            while (it.hasNext()) {
                val hid = it.next()
                val seen = hmap.optInt(hid, 0)
                out[hid] = ((seen.toDouble() / total) * 100.0).coerceAtMost(100.0)
            }
            out
        } catch (_: Exception) { emptyMap() }
    }

    // ---- Custom Editable Topology Links (parentIp, linkType='lan'|'wifi', portLabel) ----
    data class TopologyLinkOverride(val parentIp: String, val linkType: String = "lan", val portLabel: String = "")

    fun getTopologyLinks(): Map<String, TopologyLinkOverride> {
        val raw = prefs.getString("topology_links_json", "{}") ?: "{}"
        return try {
            val root = JSONObject(raw)
            val out = mutableMapOf<String, TopologyLinkOverride>()
            val it = root.keys()
            while (it.hasNext()) {
                val ip = it.next()
                val o = root.optJSONObject(ip) ?: continue
                out[ip] = TopologyLinkOverride(
                    parentIp = o.optString("parent", ""),
                    linkType = o.optString("type", "lan"),
                    portLabel = o.optString("port", "")
                )
            }
            out
        } catch (_: Exception) { emptyMap() }
    }

    fun saveTopologyLink(ip: String, parentIp: String, linkType: String, portLabel: String) {
        val raw = prefs.getString("topology_links_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        root.put(ip, JSONObject().put("parent", parentIp).put("type", linkType).put("port", portLabel.trim()))
        prefs.edit().putString("topology_links_json", root.toString()).apply()
    }

    fun clearTopologyLink(ip: String) {
        val raw = prefs.getString("topology_links_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        root.remove(ip)
        prefs.edit().putString("topology_links_json", root.toString()).apply()
    }

    // ---- Per-IP Lease History Audit Log & IP-Conflict Detection ----
    data class IpHolderRecord(
        val mac: String,
        val name: String,
        val vendor: String,
        val firstSeen: String,
        val lastSeen: String,
        val seenCount: Int
    )

    fun recordIpHistory(hosts: List<HostRecord>) {
        val raw = prefs.getString("ip_history_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val now = nowIso()
        for (h in hosts) {
            if (h.diffStatus == DiffStatus.OFFLINE || h.ip.isBlank()) continue
            val macL = h.mac.trim().lowercase()
            val arr = root.optJSONArray(h.ip) ?: JSONArray()
            var matched = false
            for (i in 0 until arr.length()) {
                val e = arr.optJSONObject(i) ?: continue
                if (macL.isNotBlank() && e.optString("mac", "").lowercase() == macL) {
                    e.put("last_seen", now)
                    e.put("seen_count", e.optInt("seen_count", 1) + 1)
                    if (h.displayName() != "(Unnamed)") e.put("name", h.displayName())
                    if (h.vendor.isNotBlank()) e.put("vendor", h.vendor)
                    matched = true
                    break
                }
            }
            if (!matched) {
                arr.put(
                    JSONObject()
                        .put("mac", macL)
                        .put("name", h.displayName())
                        .put("vendor", h.vendor)
                        .put("first_seen", now)
                        .put("last_seen", now)
                        .put("seen_count", 1)
                )
            }
            root.put(h.ip, arr)
        }
        prefs.edit().putString("ip_history_json", root.toString()).apply()
    }

    fun getIpHistory(ip: String): List<IpHolderRecord> {
        val raw = prefs.getString("ip_history_json", "{}") ?: "{}"
        return try {
            val arr = JSONObject(raw).optJSONArray(ip.trim()) ?: return emptyList()
            buildList {
                for (i in 0 until arr.length()) {
                    val e = arr.optJSONObject(i) ?: continue
                    add(
                        IpHolderRecord(
                            mac = e.optString("mac", ""),
                            name = e.optString("name", ""),
                            vendor = e.optString("vendor", ""),
                            firstSeen = e.optString("first_seen", ""),
                            lastSeen = e.optString("last_seen", ""),
                            seenCount = e.optInt("seen_count", 1)
                        )
                    )
                }
            }.sortedByDescending { it.lastSeen }
        } catch (_: Exception) {
            emptyList()
        }
    }
}
