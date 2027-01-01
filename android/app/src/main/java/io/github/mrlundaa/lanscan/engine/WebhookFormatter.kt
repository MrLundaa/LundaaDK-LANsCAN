package io.github.mrlundaa.lanscan.engine

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Builds Watchdog webhook requests for each supported service.
 * Mirrors desktop `netscan/watchdog.py:send_webhook_alert()` so both platforms send the same payloads.
 */
internal object WebhookFormatter {

    data class Request(
        val url: String,
        val contentType: String?,
        val headers: Map<String, String>,
        val body: String
    )

    fun build(webhookUrl: String, title: String, lines: List<String>, severity: String): Request {
        val url = webhookUrl.trim()
        val urlL = url.lowercase()
        val bodyText = lines.take(15).joinToString("\n")
        val urgent = severity == "critical" || severity == "high"
        val json = "application/json"
        return when {
            "discord.com/api/webhooks" in urlL || "discordapp.com/api/webhooks" in urlL -> {
                val color = when (severity) {
                    "critical" -> 0xEF4444
                    "high" -> 0xF97316
                    else -> 0xF59E0B
                }
                val embed = JSONObject().put("title", title).put("description", bodyText.take(3800)).put("color", color)
                Request(url, json, emptyMap(), JSONObject().put("username", "LANsCAN Watchdog").put("embeds", JSONArray().put(embed)).toString())
            }
            "hooks.slack.com" in urlL ->
                Request(url, json, emptyMap(), JSONObject().put("text", "*$title*\n$bodyText").toString())
            "api.telegram.org/bot" in urlL -> {
                // Telegram needs chat_id in the body; users paste it as a query parameter on the bot URL.
                val base = withoutQuery(url)
                val target = if (base.lowercase().endsWith("/sendmessage")) base else base.trimEnd('/') + "/sendMessage"
                val body = JSONObject().put("chat_id", queryParam(url, "chat_id")).put("text", "$title\n$bodyText".take(4000))
                Request(target, json, emptyMap(), body.toString())
            }
            "api.pushover.net/1/messages.json" in urlL -> {
                val form = listOf(
                    "token" to queryParam(url, "token"),
                    "user" to queryParam(url, "user"),
                    "title" to title.take(250),
                    "message" to bodyText.take(1024),
                    "priority" to if (urgent) "1" else "0"
                ).joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, "UTF-8")}" }
                Request(withoutQuery(url), "application/x-www-form-urlencoded", emptyMap(), form)
            }
            "webhook.office.com" in urlL || "powerplatform.com" in urlL -> {
                val card = JSONObject()
                    .put("@type", "MessageCard")
                    .put("summary", title)
                    .put("themeColor", if (severity == "critical") "EF4444" else "F97316")
                    .put("title", title)
                    .put("text", bodyText.replace("\n", "<br>"))
                Request(url, json, emptyMap(), card.toString())
            }
            "ntfy.sh" in urlL || "/ntfy/" in urlL -> {
                val priority = when (severity) {
                    "critical" -> "urgent"
                    "high" -> "high"
                    else -> "default"
                }
                Request(url, null, mapOf("Title" to title.take(120), "Priority" to priority, "Tags" to "shield,warning"), bodyText)
            }
            "/message" in urlL && "token=" in urlL -> {
                // Gotify rejects requests without a "message" field.
                val body = JSONObject().put("title", title).put("message", bodyText).put("priority", if (urgent) 8 else 5)
                Request(url, json, emptyMap(), body.toString())
            }
            else -> {
                val alerts = JSONArray().apply { lines.forEach { put(it) } }
                val body = JSONObject()
                    .put("source", "LANsCAN-Android")
                    .put("severity", severity)
                    .put("title", title)
                    .put("message", bodyText)
                    .put("alerts", alerts)
                Request(url, json, emptyMap(), body.toString())
            }
        }
    }

    private fun withoutQuery(url: String): String {
        val u = URI(url)
        return URI(u.scheme, u.authority, u.path, null, null).toString()
    }

    private fun queryParam(url: String, name: String): String =
        URI(url).rawQuery.orEmpty().split('&').firstNotNullOfOrNull { part ->
            val key = part.substringBefore('=')
            if (URLDecoder.decode(key, "UTF-8") == name) URLDecoder.decode(part.substringAfter('=', ""), "UTF-8") else null
        }.orEmpty()
}
