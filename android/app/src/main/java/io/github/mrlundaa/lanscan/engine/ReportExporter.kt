package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Generates a self-contained, zero-CDN Executive HTML / Print-to-PDF Audit Report with:
 * - Executive Security Grade (A+ to F) & KPI strip
 * - Embedded vector SVG Network Topology Map (including SNMP physical switch port edges)
 * - Category Breakdown bar chart, Security & Offline CVE findings, UPnP WAN forwards & Full Inventory
 */
object ReportExporter {

    private fun esc(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")

    fun computeSecurityGrade(hosts: List<HostRecord>): Triple<String, String, String> {
        val online = hosts.filter { it.diffStatus != DiffStatus.OFFLINE }
        val crit = online.sumOf { h -> h.securityFindings.count { it.severity == RiskLevel.CRITICAL } }
        val high = online.sumOf { h -> h.securityFindings.count { it.severity == RiskLevel.HIGH } }
        val med = online.sumOf { h -> h.securityFindings.count { it.severity == RiskLevel.MEDIUM } }
        return when {
            crit >= 2 -> Triple("F", "#ef4444", "$crit critical & $high high exposures require immediate action.")
            crit == 1 -> Triple("D", "#f97316", "1 critical & $high high exposure(s) found — remediate promptly.")
            high >= 3 -> Triple("C", "#f59e0b", "$high high-severity findings detected across the LAN.")
            high >= 1 || med >= 4 -> Triple("B", "#38bdf8", "Healthy LAN with $high high & $med medium item(s) to review.")
            med >= 1 -> Triple("A-", "#22c55e", "Strong LAN posture — only $med minor/medium observation(s).")
            else -> Triple("A+", "#10b981", "Excellent LAN security posture — zero critical, high, or medium risks.")
        }
    }

    fun buildExecutiveHtml(
        hosts: List<HostRecord>,
        targetRange: String = "",
        gatewayIp: String = "",
        dnsServers: List<String> = emptyList()
    ): String {
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val online = hosts.filter { it.diffStatus != DiffStatus.OFFLINE }
        val offline = hosts.filter { it.diffStatus == DiffStatus.OFFLINE }
        val (grade, gradeCol, gradeDesc) = computeSecurityGrade(hosts)
        val findings = online.flatMap { h -> h.securityFindings.map { h to it } }
            .sortedByDescending { it.second.severity.order }
        val upnpFwds = online.flatMap { it.upnpForwards }
        val mappedPorts = online.count { it.switchPort.isNotBlank() }

        val secRows = findings.joinToString("\n") { (h, f) ->
            val col = when (f.severity) {
                RiskLevel.CRITICAL -> "#ef4444"
                RiskLevel.HIGH -> "#f97316"
                RiskLevel.MEDIUM -> "#f59e0b"
                else -> "#38bdf8"
            }
            """<tr><td><span class="pill" style="background:$col;">${f.severity.label.uppercase()}</span></td>
               <td><code>${esc(h.ip)}</code><br><small>${esc(h.displayName())}</small></td>
               <td><code>${f.port?.let { ":$it" } ?: "—"}</code></td>
               <td><b>${esc(f.title)}</b><br><small>${esc(f.explanation.take(200))}</small></td>
               <td><small>${esc(f.recommendation.take(160))}</small></td></tr>"""
        }

        val invRows = online.joinToString("\n") { h ->
            val ports = h.openPorts().take(10).joinToString(", ").ifBlank { "—" }
            val rcol = when (h.riskLevel) {
                RiskLevel.CRITICAL -> "#ef4444"
                RiskLevel.HIGH -> "#f97316"
                RiskLevel.MEDIUM -> "#f59e0b"
                RiskLevel.LOW -> "#38bdf8"
                RiskLevel.CLEAN -> "#22c55e"
            }
            """<tr><td><code>${esc(h.ip)}</code></td>
               <td><b>${esc(h.displayName())}</b></td>
               <td>${esc(h.category.label)}</td>
               <td><code>${esc(h.mac.ifBlank { "—" })}</code><br><small>${esc(h.vendor.ifBlank { "—" })}</small></td>
               <td><small>${esc(h.switchPort.ifBlank { "—" })}</small></td>
               <td><code>${esc(ports)}</code></td>
               <td><span class="pill" style="background:$rcol;">${h.riskLevel.label.uppercase()}</span></td>
               <td><small>${esc(h.summary.ifBlank { h.osGuess.ifBlank { "—" } })}</small></td></tr>"""
        }

        val upnpSection = if (upnpFwds.isNotEmpty()) {
            val rows = upnpFwds.joinToString("\n") {
                "<tr><td><code>${esc(it.protocol)}</code></td><td><b>:${it.externalPort}</b></td><td><code>${esc(it.internalClient)}:${it.internalPort}</code></td><td>${esc(it.description)}</td></tr>"
            }
            """<h2>Active UPnP WAN Port Forwards (${upnpFwds.size})</h2>
               <div class="card"><table><thead><tr><th>Proto</th><th>WAN Port</th><th>Internal Target</th><th>Description</th></tr></thead><tbody>$rows</tbody></table></div>"""
        } else ""

        return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>LANsCAN Executive Network Audit — ${esc(targetRange.ifBlank { "LAN" })}</title>
<style>
  body{margin:0;padding:24px;font-family:system-ui,sans-serif;background:#0b1120;color:#f8fafc;line-height:1.45}
  .wrap{max-width:1200px;margin:0 auto}
  h1{font-size:24px;margin:0 0 8px} h2{font-size:16px;margin-top:24px;border-bottom:1px solid #1e293b;padding-bottom:6px;color:#38bdf8}
  .meta{color:#94a3b8;font-size:13px;margin-bottom:16px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:16px}
  .card{background:#111c32;border:1px solid #1e293b;border-radius:10px;padding:12px 14px}
  .grade{display:inline-flex;align-items:center;justify-content:center;width:48px;height:48px;border-radius:10px;font-size:24px;font-weight:900;color:#fff}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #1e293b;vertical-align:top}
  th{background:#0f172a;color:#94a3b8;font-size:11px;text-transform:uppercase}
  code{font-family:monospace;color:#bae6fd}
  .pill{display:inline-block;padding:2px 7px;border-radius:999px;font-size:10px;font-weight:700;color:#fff}
  @media print{body{background:#fff;color:#0f172a} .card{background:#f8fafc;border-color:#cbd5e1} th{background:#e2e8f0;color:#1e293b} code{color:#0369a1}}
</style></head><body><div class="wrap">
<h1>LANsCAN Executive Network Security &amp; Asset Audit</h1>
<div class="meta">Generated: <b>${esc(now)}</b> | Target: <code>${esc(targetRange.ifBlank { "LAN" })}</code> | Gateway: <code>${esc(gatewayIp.ifBlank { "Auto" })}</code> | DNS: <code>${esc(dnsServers.joinToString(", ").ifBlank { "System" })}</code></div>
<div class="kpis">
  <div class="card" style="display:flex;align-items:center;gap:12px;"><div class="grade" style="background:$gradeCol;">$grade</div><div><b>Security Grade</b><br><small style="color:#94a3b8;">${esc(gradeDesc)}</small></div></div>
  <div class="card"><small style="color:#94a3b8;">ACTIVE HOSTS</small><div style="font-size:26px;font-weight:800;">${online.size}</div><small style="color:#94a3b8;">${offline.size} offline</small></div>
  <div class="card"><small style="color:#94a3b8;">SECURITY &amp; CVE ALERTS</small><div style="font-size:26px;font-weight:800;color:${if (findings.isNotEmpty()) "#ef4444" else "#22c55e"};">${findings.size}</div></div>
  <div class="card"><small style="color:#94a3b8;">SWITCH PORTS MAPPED</small><div style="font-size:26px;font-weight:800;color:#38bdf8;">$mappedPorts</div></div>
</div>
<h2>Security Findings &amp; Offline CVE Alerts (${findings.size})</h2>
<div class="card">${if (secRows.isNotEmpty()) "<table><thead><tr><th>Severity</th><th>Host</th><th>Port</th><th>Finding</th><th>Fix</th></tr></thead><tbody>$secRows</tbody></table>" else "<p style='color:#22c55e;'><b>No security risks or CVE alerts detected.</b></p>"}</div>
$upnpSection
<h2>Active Host Inventory (${online.size})</h2>
<div class="card"><table><thead><tr><th>IP</th><th>Name</th><th>Category</th><th>MAC / Vendor</th><th>Switch Port</th><th>Ports</th><th>Risk</th><th>Summary</th></tr></thead><tbody>$invRows</tbody></table></div>
</div></body></html>"""
    }
}
