package io.github.mrlundaa.lanscan.engine

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class UpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val hasUpdate: Boolean,
    val releaseUrl: String,
    val apkDownloadUrl: String,
    val assetName: String = "",
    val notes: String = "",
    val publishedAt: String = ""
)

/**
 * Lightweight GitHub Releases update checker for FOSS builds.
 * Zero telemetry — read-only GET to GitHub's public /releases/latest API.
 */
object UpdateChecker {
    private const val API_URL = "https://api.github.com/repos/MrLundaa/LundaaDK-LANsCAN/releases/latest"
    private const val RELEASES_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN/releases/latest"

    fun parseSemVer(v: String): Triple<Int, Int, Int> {
        val m = Regex("v?(\\d+)\\.(\\d+)\\.(\\d+)").find(v) ?: return Triple(0, 0, 0)
        return Triple(
            m.groupValues[1].toIntOrNull() ?: 0,
            m.groupValues[2].toIntOrNull() ?: 0,
            m.groupValues[3].toIntOrNull() ?: 0
        )
    }

    fun isNewer(latest: String, current: String): Boolean {
        val (lMaj, lMin, lPat) = parseSemVer(latest)
        val (cMaj, cMin, cPat) = parseSemVer(current)
        return when {
            lMaj != cMaj -> lMaj > cMaj
            lMin != cMin -> lMin > cMin
            else -> lPat > cPat
        }
    }

    fun checkLatestRelease(currentVersion: String): UpdateInfo? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(API_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 8000
                instanceFollowRedirects = true
                requestMethod = "GET"
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "LANsCAN-Android/$currentVersion")
            }
            if (conn.responseCode !in 200..299) return null
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val j = JSONObject(body)
            val tag = j.optString("tag_name", "").trim()
            val latest = tag.removePrefix("v").removePrefix("V")
            if (latest.isBlank()) return null
            val htmlUrl = j.optString("html_url", RELEASES_URL).ifBlank { RELEASES_URL }
            val notes = j.optString("body", "").trim()
            val published = j.optString("published_at", "").take(10)

            var apkUrl = ""
            var assetName = ""
            val assets = j.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val n = a.optString("name", "")
                    val u = a.optString("browser_download_url", "")
                    if (n.endsWith(".apk", ignoreCase = true) && u.isNotBlank()) {
                        assetName = n
                        apkUrl = u
                        break
                    }
                }
            }
            UpdateInfo(
                currentVersion = currentVersion,
                latestVersion = latest,
                hasUpdate = isNewer(latest, currentVersion),
                releaseUrl = htmlUrl,
                apkDownloadUrl = apkUrl.ifBlank { htmlUrl },
                assetName = assetName,
                notes = notes,
                publishedAt = published
            )
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
