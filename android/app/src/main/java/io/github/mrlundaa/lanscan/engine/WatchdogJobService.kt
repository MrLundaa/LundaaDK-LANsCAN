package io.github.mrlundaa.lanscan.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import io.github.mrlundaa.lanscan.MainActivity
import io.github.mrlundaa.lanscan.R
import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Zero-dependency Wi-Fi Watchdog Monitor using Android's native JobScheduler + NotificationManager.
 * Periodically scans the active Wi-Fi LAN in Quick mode, diffs against the remembered baseline,
 * and alerts via local notification + optional Webhook (Discord/Slack/ntfy/Gotify/JSON) on new
 * unknown guests or High/Critical security findings.
 */
class WatchdogJobService : JobService() {
    private var scanJob: Job? = null

    companion object {
        private const val JOB_ID = 7401
        private const val CHANNEL_ID = "lanscan_watchdog_alerts"
        private const val TAG = "LanScanWatchdog"

        fun schedule(context: Context, intervalMinutes: Int) {
            val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (intervalMinutes <= 0) {
                js.cancel(JOB_ID)
                return
            }
            val periodMs = (intervalMinutes.coerceAtLeast(15) * 60_000L)
            val builder = JobInfo.Builder(JOB_ID, ComponentName(context, WatchdogJobService::class.java))
                .setPeriodic(periodMs)
                .setPersisted(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setRequiredNetwork(
                    NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                        .build()
                )
            } else {
                builder.setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
            }
            val info = builder.build()
            js.schedule(info)
        }

        fun isInQuietHours(startHhMm: String, endHhMm: String, hour: Int, minute: Int): Boolean {
            fun parse(s: String): Int? {
                val p = s.trim().split(":")
                if (p.size != 2) return null
                val h = p[0].toIntOrNull() ?: return null
                val m = p[1].toIntOrNull() ?: return null
                return if (h in 0..23 && m in 0..59) h * 60 + m else null
            }
            val st = parse(startHhMm) ?: return false
            val en = parse(endHhMm) ?: return false
            if (st == en) return false
            val cur = hour * 60 + minute
            return if (st < en) cur in st until en else (cur >= st || cur < en)
        }

        fun sendWebhookAlert(webhookUrl: String, title: String, lines: List<String>, severity: String = "high"): Pair<Boolean, String> {
            val url = webhookUrl.trim()
            if (!url.startsWith("http://") && !url.startsWith("https://")) return false to "Invalid URL"
            HubSyncClient.validateHubTransport(url)?.let { return false to it }
            val bodyText = lines.take(15).joinToString("\n")
            val urlL = url.lowercase()
            var conn: HttpURLConnection? = null
            return try {
                conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    doOutput = true
                    connectTimeout = 5000
                    readTimeout = 5000
                    setRequestProperty("User-Agent", "LANsCAN-Android-Watchdog/1.0")
                }
                val payload: ByteArray = when {
                    "discord.com/api/webhooks" in urlL || "discordapp.com/api/webhooks" in urlL -> {
                        conn.setRequestProperty("Content-Type", "application/json")
                        val col = if (severity == "critical") 0xEF4444 else if (severity == "high") 0xF97316 else 0xF59E0B
                        JSONObject()
                            .put("username", "LANsCAN Watchdog")
                            .put("embeds", JSONArray().put(JSONObject().put("title", title).put("description", bodyText).put("color", col)))
                            .toString().toByteArray(Charsets.UTF_8)
                    }
                    "hooks.slack.com" in urlL -> {
                        conn.setRequestProperty("Content-Type", "application/json")
                        JSONObject().put("text", "*$title*\n$bodyText").toString().toByteArray(Charsets.UTF_8)
                    }
                    "ntfy.sh" in urlL || "/ntfy/" in urlL -> {
                        conn.setRequestProperty("Title", title.take(120))
                        conn.setRequestProperty("Priority", if (severity == "critical") "urgent" else "high")
                        bodyText.toByteArray(Charsets.UTF_8)
                    }
                    else -> {
                        conn.setRequestProperty("Content-Type", "application/json")
                        val arr = JSONArray()
                        lines.forEach { arr.put(it) }
                        JSONObject().put("source", "LANsCAN-Android").put("severity", severity).put("title", title).put("alerts", arr)
                            .toString().toByteArray(Charsets.UTF_8)
                    }
                }
                conn.outputStream.use { it.write(payload) }
                val code = conn.responseCode
                (code in 200..299) to "HTTP $code"
            } catch (e: Exception) {
                false to (e.message ?: "Error")
            } finally {
                conn?.disconnect()
            }
        }
    }

    override fun onStartJob(params: JobParameters?): Boolean {
        val prefs = AppPreferences(applicationContext)
        if (prefs.watchdogIntervalMin <= 0) return false

        scanJob = CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val env = NetworkEnv.detectActiveNetwork(applicationContext)
                if (env == null || env.rangeStr.isBlank()) {
                    return@launch
                }
                val baseline = prefs.findRememberedNetwork(env.rangeStr, env.gatewayIp)
                val previous = prefs.getWatchdogSnapshot(env.rangeStr, env.gatewayIp)
                val suppressed = prefs.getSuppressedFindingKeys()
                val scanner = LanScanner(applicationContext)
                val rawHosts = scanner.runScan(
                    targetRange = env.rangeStr,
                    env = env,
                    mode = ScanMode.QUICK,
                    onProgress = { _, _ -> },
                    onHostsUpdate = {}
                )
                val hosts = rawHosts.map { h ->
                    HostClassifier.enrich(h, gatewayIp = env.gatewayIp, knownDnsServers = env.dnsServers.toSet(), suppressedKeys = suppressed)
                }
                val cal = java.util.Calendar.getInstance()
                val quiet = prefs.quietHoursEnabled && isInQuietHours(
                    prefs.quietHoursStart,
                    prefs.quietHoursEnd,
                    cal.get(java.util.Calendar.HOUR_OF_DAY),
                    cal.get(java.util.Calendar.MINUTE)
                )
                val baselinePairs = baseline?.hosts.orEmpty().map { it.ip to it.mac }
                val alerts = WatchdogAlertEvaluator.evaluateAlerts(
                    hosts,
                    baselinePairs,
                    previous,
                    reportNewHosts = baseline != null
                )
                if (baseline == null && hosts.isNotEmpty()) {
                    prefs.saveNetworkBaseline(
                        env.rangeStr,
                        env.gatewayIp,
                        hosts,
                        prefs.getCustomCategories().map { it.id }.toSet(),
                        scanMode = ScanMode.QUICK.name
                    )
                }
                if (alerts.isNotEmpty()) {
                    val title = "LANsCAN Watchdog: ${alerts.size} network alert(s)"
                    if (!quiet) {
                        postNotification(title, alerts.take(4).joinToString("\n"))
                        val wh = prefs.watchdogWebhookUrl
                        if (wh.isNotBlank()) {
                            val (ok, message) = sendWebhookAlert(
                                wh,
                                title,
                                alerts,
                                severity = if (alerts.any { "[CRITICAL]" in it }) "critical" else "high"
                            )
                            if (!ok) Log.e(TAG, "Webhook delivery failed: $message")
                        }
                    }
                }
                if (!quiet || alerts.isEmpty()) {
                    prefs.saveWatchdogSnapshot(
                        env.rangeStr,
                        env.gatewayIp,
                        WatchdogAlertEvaluator.currentSnapshot(hosts)
                    )
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                Log.e(TAG, "Watchdog scan failed", e)
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        scanJob?.cancel()
        return true
    }

    private fun postNotification(title: String, body: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val ch = NotificationChannel(CHANNEL_ID, "LANsCAN Watchdog Alerts", NotificationManager.IMPORTANCE_HIGH)
        nm.createNotificationChannel(ch)
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_radar)
            .setContentTitle(title)
            .setContentText(body.lines().firstOrNull().orEmpty())
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        try {
            nm.notify(7401, notif)
        } catch (_: SecurityException) {
            Log.w(TAG, "Notification permission is not granted.")
        }
    }
}

internal object WatchdogAlertEvaluator {
    fun evaluateAlerts(
        hosts: List<HostRecord>,
        baselinePairs: List<Pair<String, String>>,
        previous: AppPreferences.WatchdogSnapshot = AppPreferences.WatchdogSnapshot(),
        reportNewHosts: Boolean = baselinePairs.isNotEmpty()
    ): List<String> {
        val out = mutableListOf<String>()
        val knownIps = baselinePairs.map { it.first }.toSet()
        val knownMacs = baselinePairs.map { it.second.lowercase() }.filter { it.isNotBlank() }.toSet()
        for (h in hosts) {
            val hostKey = h.mac.ifBlank { h.ip }.lowercase()
            if (reportNewHosts && h.ip !in knownIps &&
                (h.mac.isBlank() || h.mac.lowercase() !in knownMacs) &&
                hostKey !in previous.hostKeys
            ) {
                out.add("New device: ${h.displayName()} (${h.ip}) — ${h.vendor.ifBlank { h.category.shortLabel }}")
            }
            for (f in h.securityFindings) {
                val findingKey = "$hostKey|${f.category.lowercase()}|${f.title.lowercase()}"
                if ((f.severity == RiskLevel.CRITICAL || f.severity == RiskLevel.HIGH) && findingKey !in previous.findingKeys) {
                    out.add("[${f.severity.name}] ${f.title} on ${h.ip}")
                }
            }
        }
        return out
    }

    fun currentSnapshot(hosts: List<HostRecord>): AppPreferences.WatchdogSnapshot {
        val hostKeys = hosts.map { it.mac.ifBlank { it.ip }.lowercase() }.toSet()
        val findingKeys = hosts.flatMap { host ->
            val hostKey = host.mac.ifBlank { host.ip }.lowercase()
            host.securityFindings
                .filter { it.severity == RiskLevel.CRITICAL || it.severity == RiskLevel.HIGH }
                .map { "$hostKey|${it.category.lowercase()}|${it.title.lowercase()}" }
        }.toSet()
        return AppPreferences.WatchdogSnapshot(hostKeys, findingKeys)
    }
}
