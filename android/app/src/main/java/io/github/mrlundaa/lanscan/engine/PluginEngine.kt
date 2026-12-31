package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.SecurityFinding

/**
 * Declarative Zero-Code-Execution Discovery Rule Engine (Pure Kotlin Stdlib).
 * Mirrors LANsCAN Desktop's JSON Discovery Plugin SDK (`plugin_sdk.py`) so custom
 * host classification & policy rules stay 100% safe and cross-platform.
 */
object PluginEngine {

    data class DeclarativeRule(
        val id: String,
        val name: String,
        val portsAny: List<Int> = emptyList(),
        val portsAll: List<Int> = emptyList(),
        val httpTitleRegex: String = "",
        val hostnameRegex: String = "",
        val vendorRegex: String = "",
        val macPrefix: String = "",
        val applyCategory: DeviceCategory? = null,
        val applySummaryTag: String = "",
        val findingSeverity: RiskLevel? = null,
        val findingTitle: String = "",
        val findingDetail: String = "",
        val findingRecommendation: String = ""
    )

    fun matches(rule: DeclarativeRule, host: HostRecord): Boolean {
        val openPorts = host.openPorts().toSet()
        if (rule.portsAny.isNotEmpty() && rule.portsAny.none { it in openPorts }) return false
        if (rule.portsAll.isNotEmpty() && rule.portsAll.any { it !in openPorts }) return false
        if (rule.macPrefix.isNotBlank() && !host.mac.lowercase().startsWith(rule.macPrefix.lowercase())) return false

        if (rule.httpTitleRegex.isNotBlank()) {
            val titles = host.services.mapNotNull { it.http?.title }.joinToString(" | ")
            if (!Regex(rule.httpTitleRegex, RegexOption.IGNORE_CASE).containsMatchIn(titles)) return false
        }
        if (rule.hostnameRegex.isNotBlank()) {
            val names = (listOf(host.bestName) + host.netbiosNames + host.mdnsHosts).joinToString(" | ")
            if (!Regex(rule.hostnameRegex, RegexOption.IGNORE_CASE).containsMatchIn(names)) return false
        }
        if (rule.vendorRegex.isNotBlank()) {
            if (!Regex(rule.vendorRegex, RegexOption.IGNORE_CASE).containsMatchIn(host.vendor)) return false
        }
        return true
    }

    fun applyRules(host: HostRecord, rules: List<DeclarativeRule>): HostRecord {
        if (rules.isEmpty()) return host
        var updated = host
        for (r in rules) {
            if (!matches(r, updated)) continue
            val newCat = if (r.applyCategory != null && updated.categoryOverride.isBlank()) r.applyCategory else updated.category
            val newSummary = if (r.applySummaryTag.isNotBlank() && r.applySummaryTag !in updated.summary) {
                if (updated.summary.isBlank()) r.applySummaryTag else "${updated.summary} · ${r.applySummaryTag}"
            } else {
                updated.summary
            }
            val newFindings = updated.securityFindings.toMutableList()
            var newRisk = updated.riskLevel
            if (r.findingTitle.isNotBlank() && newFindings.none { it.title == r.findingTitle }) {
                val sev = r.findingSeverity ?: RiskLevel.LOW
                newFindings.add(
                    SecurityFinding(
                        severity = sev,
                        category = "Plugin: ${r.name}",
                        title = r.findingTitle,
                        detail = r.findingDetail.ifBlank { "Matched custom rule '${r.name}'." },
                        explanation = "Custom declarative discovery rule '${r.name}' flagged this host.",
                        impact = "Per user-defined security policy.",
                        recommendation = r.findingRecommendation.ifBlank { "Verify host configuration per local policy." }
                    )
                )
                if (sev.ordinal > newRisk.ordinal) newRisk = sev
            }
            updated = updated.copy(
                category = newCat,
                summary = newSummary,
                securityFindings = newFindings,
                riskLevel = newRisk
            )
        }
        return updated
    }
}
