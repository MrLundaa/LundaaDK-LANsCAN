package io.github.mrlundaa.lanscan.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.core.content.edit
import io.github.mrlundaa.lanscan.model.BaselineHost
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RememberedNetwork
import io.github.mrlundaa.lanscan.model.ThemeMode
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class HostAnnotation(
    val label: String = "",
    val notes: String = "",
    val categoryOverride: String = ""
)

internal const val TIMELINE_LIMIT = 400

internal fun canArchiveTimeline(currentCount: Int, undoCount: Int): Boolean =
    currentCount.toLong() + undoCount <= TIMELINE_LIMIT

internal fun <T> mergeTimelineUndo(current: List<T>, saved: List<T>, limit: Int = TIMELINE_LIMIT): Pair<List<T>, List<T>> {
    val combined = current + saved
    return combined.take(limit) to combined.drop(limit)
}

class AppPreferences(context: Context) {
    private val prefs = context.getSharedPreferences("lanscan_prefs", Context.MODE_PRIVATE)
    private val secretKeyAlias = "lanscan_local_secrets_v1"

    fun consumeSecretRecoveryReset(): Boolean {
        val had = prefs.getBoolean("secret_recovery_notice", false)
        if (had) {
            prefs.edit { remove("secret_recovery_notice") }
        }
        return had
    }

    var themeMode: ThemeMode
        get() = ThemeMode.fromKey(prefs.getString("theme_mode", ThemeMode.SYSTEM.key))
        set(value) = prefs.edit { putString("theme_mode", value.key) }

    var palettePreset: ColorPalettePreset
        get() = ColorPalettePreset.fromKey(prefs.getString("palette_preset", ColorPalettePreset.VIBRANT.key))
        set(value) = prefs.edit { putString("palette_preset", value.key) }

    var subtleRowTint: Boolean
        get() = prefs.getBoolean("subtle_row_tint", true)
        set(value) = prefs.edit { putBoolean("subtle_row_tint", value) }

    var autoCheckUpdates: Boolean
        get() = prefs.getBoolean("auto_check_updates", true)
        set(value) = prefs.edit { putBoolean("auto_check_updates", value) }

    var skippedUpdateVersion: String
        get() = prefs.getString("skipped_update_version", "") ?: ""
        set(value) = prefs.edit { putString("skipped_update_version", value.trim()) }

    var disclaimerAcceptedVersion: Int
        get() = prefs.getInt("disclaimer_accepted_version", 0)
        set(value) = prefs.edit { putInt("disclaimer_accepted_version", value) }

    var quietHoursEnabled: Boolean
        get() = prefs.getBoolean("quiet_hours_enabled", false)
        set(value) = prefs.edit { putBoolean("quiet_hours_enabled", value) }

    var quietHoursStart: String
        get() = prefs.getString("quiet_hours_start", "02:00") ?: "02:00"
        set(value) = prefs.edit { putString("quiet_hours_start", value.trim().ifBlank { "02:00" }) }

    var quietHoursEnd: String
        get() = prefs.getString("quiet_hours_end", "04:00") ?: "04:00"
        set(value) = prefs.edit { putString("quiet_hours_end", value.trim().ifBlank { "04:00" }) }

    // ---- Zero-Cloud 24/7 LANsCAN Hub Companion Sync ----
    var hubUrl: String
        get() = prefs.getString("hub_sync_url", "") ?: ""
        set(value) = prefs.edit { putString("hub_sync_url", value.trim()) }

    var hubToken: String
        get() = getSecret("hub_sync_token")
        set(value) = putSecret("hub_sync_token", value.trim())

    fun getAnnotation(key: String): HostAnnotation {
        return getAnnotations()[key] ?: HostAnnotation()
    }

    fun getAnnotations(): Map<String, HostAnnotation> {
        val raw = prefs.getString("annotations_json", "{}") ?: "{}"
        return try {
            val root = JSONObject(raw)
            buildMap {
                val keys = root.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    val obj = root.optJSONObject(key) ?: continue
                    put(
                        key,
                        HostAnnotation(
                            label = obj.optString("label", ""),
                            notes = obj.optString("notes", ""),
                            categoryOverride = obj.optString("category_override", "")
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun getSecret(key: String): String {
        val stored = prefs.getString(key, "").orEmpty()
        if (stored.isBlank()) return ""
        if (!stored.startsWith("enc:v1:")) {
            runCatching { putSecret(key, stored) }
                .onFailure { Log.w("LanScanPrefs", "Could not re-encrypt legacy secret for $key.", it) }
            return stored
        }
        return try {
            val parts = stored.split(':')
            require(parts.size == 4 && parts[0] == "enc" && parts[1] == "v1")
            val iv = Base64.decode(parts[2], Base64.NO_WRAP)
            val ciphertext = Base64.decode(parts[3], Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, loadOrCreateSecretKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        } catch (e: Exception) {
            Log.w("LanScanPrefs", "Stored secret for $key could not be decrypted; clearing so app can recover.", e)
            prefs.edit {
                remove(key)
                putBoolean("secret_recovery_notice", true)
            }
            ""
        }
    }

    private fun putSecret(key: String, value: String) {
        if (value.isBlank()) {
            prefs.edit { remove(key) }
            return
        }
        fun encryptOnce(resetKey: Boolean): String {
            if (resetKey) deleteSecretKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, loadOrCreateSecretKey())
            val ciphertext = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            return "enc:v1:${Base64.encodeToString(cipher.iv, Base64.NO_WRAP)}:${Base64.encodeToString(ciphertext, Base64.NO_WRAP)}"
        }
        val encoded = try {
            encryptOnce(resetKey = false)
        } catch (firstErr: Exception) {
            try {
                Log.w("LanScanPrefs", "Keystore encryption failed for $key; regenerating key and retrying once.", firstErr)
                encryptOnce(resetKey = true)
            } catch (e: Exception) {
                throw IllegalStateException("Unable to encrypt LANsCAN secret for local storage.", e)
            }
        }
        prefs.edit { putString(key, encoded) }
    }

    private fun deleteSecretKey() {
        runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (keyStore.containsAlias(secretKeyAlias)) {
                keyStore.deleteEntry(secretKeyAlias)
            }
        }
    }

    private fun loadOrCreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(secretKeyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                secretKeyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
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
        prefs.edit { putString("annotations_json", root.toString()) }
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
        prefs.edit { putString("custom_categories_json", arr.toString()) }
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
            if (changed) prefs.edit { putString("annotations_json", root.toString()) }
        } catch (_: Exception) {}
    }

    // ------------------------------------------------------------------
    // Per-Network Memory & Change Monitoring Baselines
    // ------------------------------------------------------------------
    companion object {
        private val timelineLock = Any()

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
                        hosts = bHosts,
                        scanMode = obj.optString("mode", "")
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
        return all.firstOrNull { it.id == exactId }
    }

    fun saveNetworkBaseline(
        targetRange: String,
        gatewayIp: String,
        hosts: List<HostRecord>,
        customIds: Set<String> = emptySet(),
        name: String = "",
        scanMode: String = ""
    ): RememberedNetwork {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val id = makeNetworkId(targetRange, gatewayIp)
        val prev = root.optJSONObject(id)
        val prevScans = prev?.optInt("scans", 0) ?: 0
        val label = name.trim().ifBlank { prev?.optString("name", "").orEmpty().ifBlank { targetRange.trim() } }
        val cleanMode = scanMode.trim().ifBlank { prev?.optString("mode", "").orEmpty() }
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
            .put("mode", cleanMode)
            .put("updated", updated)
            .put("scans", prevScans + 1)
            .put("hosts", hostsArr)
        root.put(id, entry)
        prefs.edit { putString("remembered_networks_json", root.toString()) }

        return RememberedNetwork(
            id = id,
            name = label,
            targetRange = targetRange.trim(),
            gatewayIp = gatewayIp.trim(),
            lastUpdated = updated,
            scanCount = prevScans + 1,
            hosts = baselineHosts,
            scanMode = cleanMode
        )
    }

    fun touchNetworkScan(targetRange: String, gatewayIp: String) {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { return }
        val id = makeNetworkId(targetRange, gatewayIp)
        val entry = root.optJSONObject(id) ?: return
        entry.put("scans", entry.optInt("scans", 1) + 1)
        prefs.edit { putString("remembered_networks_json", root.toString()) }
    }

    fun deleteRememberedNetwork(id: String) {
        val raw = prefs.getString("remembered_networks_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { return }
        root.remove(id)
        prefs.edit { putString("remembered_networks_json", root.toString()) }
    }

    // ------------------------------------------------------------------
    // Authorized Finding Whitelist / Suppression & Watchdog Settings
    // ------------------------------------------------------------------
    data class WatchdogSnapshot(
        val hostKeys: Set<String> = emptySet(),
        val findingKeys: Set<String> = emptySet()
    )

    private fun JSONArray?.toStringSet(): Set<String> =
        this?.let { array ->
            (0 until array.length())
                .mapNotNull { array.optString(it).takeIf(String::isNotBlank) }
                .toSet()
        } ?: emptySet()

    fun getWatchdogSnapshot(targetRange: String, gatewayIp: String): WatchdogSnapshot {
        val raw = prefs.getString("watchdog_snapshots_json", "{}") ?: "{}"
        return try {
            val entry = JSONObject(raw).optJSONObject(makeNetworkId(targetRange, gatewayIp))
                ?: return WatchdogSnapshot()
            WatchdogSnapshot(
                hostKeys = entry.optJSONArray("hosts").toStringSet(),
                findingKeys = entry.optJSONArray("findings").toStringSet()
            )
        } catch (_: Exception) {
            WatchdogSnapshot()
        }
    }

    fun saveWatchdogSnapshot(
        targetRange: String,
        gatewayIp: String,
        snapshot: WatchdogSnapshot
    ) {
        val raw = prefs.getString("watchdog_snapshots_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val id = makeNetworkId(targetRange, gatewayIp)
        root.put(
            id,
            JSONObject()
                .put("updated", nowIso())
                .put("hosts", JSONArray(snapshot.hostKeys.sorted()))
                .put("findings", JSONArray(snapshot.findingKeys.sorted()))
        )
        if (root.length() > 32) {
            val oldest = root.keys().asSequence()
                .filter { it != id }
                .minByOrNull { root.optJSONObject(it)?.optString("updated").orEmpty() }
            if (oldest != null) root.remove(oldest)
        }
        prefs.edit { putString("watchdog_snapshots_json", root.toString()) }
    }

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
        prefs.edit { putString("suppressed_findings_json", arr.toString()) }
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
        prefs.edit { putString("suppressed_findings_json", kept.toString()) }
    }

    var watchdogIntervalMin: Int
        get() = prefs.getInt("watchdog_interval_min", 0)
        set(value) = prefs.edit { putInt("watchdog_interval_min", value.coerceAtLeast(0)) }

    var watchdogWebhookUrl: String
        get() = getSecret("watchdog_webhook_url")
        set(value) = putSecret("watchdog_webhook_url", value.trim())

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

    private fun timelineArray(key: String): JSONArray {
        val label = if (key == "timeline_undo_json") "Undo history" else "local timeline"
        val array = try {
            JSONArray(prefs.getString(key, "[]") ?: "[]")
        } catch (e: JSONException) {
            throw IllegalStateException("Stored $label is unreadable; the data was not changed.", e)
        }
        for (i in 0 until array.length()) {
            check(array.optJSONObject(i) != null) { "Stored $label contains an invalid event; the data was not changed." }
        }
        return array
    }

    fun getTimelineEvents(limit: Int = 200): List<TimelineEvent> = synchronized(timelineLock) {
            val arr = timelineArray("timeline_events_json")
            val out = mutableListOf<TimelineEvent>()
            val count = minOf(arr.length(), limit)
            for (i in 0 until count) {
                val o = arr.optJSONObject(i)
                    ?: throw IllegalStateException("Stored local timeline contains an invalid event; the data was not changed.")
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
    }

    fun timelineUndoCount(): Int = synchronized(timelineLock) {
        timelineArray("timeline_undo_json").length()
    }

    fun readTimeline(): Pair<Result<List<TimelineEvent>>, Result<Int>> = synchronized(timelineLock) {
        val events = try { Result.success(getTimelineEvents(TIMELINE_LIMIT)) } catch (e: Exception) { Result.failure(e) }
        val undo = try { Result.success(timelineUndoCount()) } catch (e: Exception) { Result.failure(e) }
        events to undo
    }

    fun discardTimelineUndo() = synchronized(timelineLock) {
        check(prefs.edit().remove("timeline_undo_json").commit()) { "Could not delete the undo history" }
    }

    fun discardCurrentTimeline() = synchronized(timelineLock) {
        check(prefs.edit().remove("timeline_events_json").commit()) { "Could not delete the local timeline" }
    }

    fun clearTimelineForUndo(): Int = synchronized(timelineLock) {
        val current = timelineArray("timeline_events_json")
        val previous = timelineArray("timeline_undo_json")
        check(canArchiveTimeline(current.length(), previous.length())) {
            "Undo history has room for $TIMELINE_LIMIT events. Restore or permanently delete saved events before clearing; no events were changed."
        }
        val snapshot = JSONArray()
        for (i in 0 until current.length()) snapshot.put(current.get(i))
        for (i in 0 until previous.length()) snapshot.put(previous.get(i))
        check(prefs.edit().putString("timeline_events_json", "[]")
            .putString("timeline_undo_json", snapshot.toString()).commit()) { "Could not save the cleared timeline" }
        snapshot.length()
    }

    fun restoreTimelineFromUndo(): Int = synchronized(timelineLock) {
        val current = timelineArray("timeline_events_json")
        val saved = timelineArray("timeline_undo_json")
        check(current.length() < TIMELINE_LIMIT || saved.length() == 0) {
            "The local timeline is full. Permanently delete current events to make room, or keep the saved Undo history."
        }
        val (toRestore, overflow) = mergeTimelineUndo(
            (0 until current.length()).map { current.get(it) },
            (0 until saved.length()).map { saved.get(it) }
        )
        val restored = JSONArray()
        val remaining = JSONArray()
        toRestore.forEach { restored.put(it) }
        overflow.forEach { remaining.put(it) }
        check(prefs.edit().putString("timeline_events_json", restored.toString())
            .putString("timeline_undo_json", remaining.toString()).commit()) { "Could not save the restored timeline" }
        remaining.length()
    }

    fun recordTimelineEvents(targetRange: String, diffedHosts: List<HostRecord>, gatewayIp: String = "") = synchronized(timelineLock) {
        val now = nowIso()
        val newObjs = mutableListOf<JSONObject>()
        for (h in diffedHosts) {
            when (h.diffStatus) {
                DiffStatus.NEW -> newObjs.add(
                    JSONObject().put("ts", now).put("net", makeNetworkId(targetRange, gatewayIp)).put("type", "HOST_JOINED")
                        .put("sev", if (h.riskLevel.order >= 3) "high" else "medium")
                        .put("ip", h.ip).put("mac", h.mac).put("name", h.displayName())
                        .put("detail", "New device joined (${h.vendor.ifBlank { "Unknown vendor" }})")
                )
                DiffStatus.OFFLINE -> newObjs.add(
                    JSONObject().put("ts", now).put("net", makeNetworkId(targetRange, gatewayIp)).put("type", "HOST_OFFLINE")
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
                        JSONObject().put("ts", now).put("net", makeNetworkId(targetRange, gatewayIp)).put("type", t).put("sev", sev)
                            .put("ip", h.ip).put("mac", h.mac).put("name", h.displayName())
                            .put("detail", h.diffDetails)
                    )
                }
                else -> {}
            }
        }
        if (newObjs.isEmpty()) return@synchronized
        val prevArr = timelineArray("timeline_events_json")
        val merged = JSONArray()
        newObjs.take(TIMELINE_LIMIT).forEach { merged.put(it) }
        for (i in 0 until minOf(prevArr.length(), TIMELINE_LIMIT - merged.length())) {
            merged.put(prevArr.opt(i))
        }
        check(prefs.edit().putString("timeline_events_json", merged.toString()).commit()) { "Could not save timeline events" }
    }

    fun recordUptimeSample(targetRange: String, hosts: List<HostRecord>, gatewayIp: String = "") {
        val raw = prefs.getString("uptime_stats_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val key = makeNetworkId(targetRange, gatewayIp).ifBlank { "default" }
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
        netObj.put("_updated", nowIso())
        root.put(key, netObj)
        trimOldestNetworks(root, key)
        prefs.edit { putString("uptime_stats_json", root.toString()) }
    }

    fun getHostUptimeMap(targetRange: String, gatewayIp: String = ""): Map<String, Double> {
        val raw = prefs.getString("uptime_stats_json", "{}") ?: "{}"
        return try {
            val root = JSONObject(raw)
            val key = makeNetworkId(targetRange, gatewayIp).ifBlank { "default" }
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
        prefs.edit { putString("topology_links_json", root.toString()) }
    }

    fun clearTopologyLink(ip: String) {
        val raw = prefs.getString("topology_links_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        root.remove(ip)
        prefs.edit { putString("topology_links_json", root.toString()) }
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

    fun recordIpHistory(targetRange: String, hosts: List<HostRecord>, gatewayIp: String = "") {
        val raw = prefs.getString("ip_history_json", "{}") ?: "{}"
        val root = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
        val now = nowIso()
        val networkId = makeNetworkId(targetRange, gatewayIp)
        val network = root.optJSONObject(networkId) ?: JSONObject()
        for (h in hosts) {
            if (h.diffStatus == DiffStatus.OFFLINE || h.ip.isBlank()) continue
            val macL = h.mac.trim().lowercase()
            val arr = network.optJSONArray(h.ip) ?: JSONArray()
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
            while (arr.length() > 32) arr.remove(0)
            network.put(h.ip, arr)
        }
        network.put("_updated", now)
        val ipKeys = network.keys().asSequence().filter { it != "_updated" }.toList()
        if (ipKeys.size > 4096) {
            val keys = ipKeys
            val oldest = keys.sortedBy { ip ->
                val arr = network.optJSONArray(ip)
                arr?.optJSONObject(arr.length() - 1)?.optString("last_seen").orEmpty()
            }
            oldest.take(ipKeys.size - 4096).forEach(network::remove)
        }
        root.put(networkId, network)
        trimOldestNetworks(root, networkId)
        prefs.edit { putString("ip_history_json", root.toString()) }
    }

    private fun trimOldestNetworks(root: JSONObject, keepId: String) {
        while (root.length() > 32) {
            val oldest = root.keys().asSequence()
                .filter { it != keepId }
                .minByOrNull { root.optJSONObject(it)?.optString("_updated").orEmpty() }
                ?: return
            root.remove(oldest)
        }
    }

    fun getIpHistory(ip: String, targetRange: String, gatewayIp: String = ""): List<IpHolderRecord> {
        val raw = prefs.getString("ip_history_json", "{}") ?: "{}"
        return try {
            val arr = JSONObject(raw).optJSONObject(makeNetworkId(targetRange, gatewayIp))
                ?.optJSONArray(ip.trim()) ?: return emptyList()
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
