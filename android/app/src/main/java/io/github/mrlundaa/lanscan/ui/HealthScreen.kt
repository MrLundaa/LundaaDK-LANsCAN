package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun HealthDashboardScreen(
    state: MainUiState,
    vm: MainViewModel,
    onJumpToHost: (String, Boolean) -> Unit,
    onCopy: (String, String) -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }
    var dnsFmt by remember { mutableStateOf("adguard") }
    var showRiskLegend by remember { mutableStateOf(false) }

    val allFindings = remember(state.hosts) {
        state.hosts.flatMap { h -> h.securityFindings.map { Triple(h.ip, h.displayName(), it) } }
            .sortedByDescending { it.third.severity.order }
    }
    val allCerts = remember(state.hosts) {
        state.hosts.flatMap { h -> h.services.mapNotNull { s -> s.tls?.let { Triple(h.ip, s.port, it) } } }
            .sortedBy { it.third.daysLeft ?: 99999 }
    }
    val ptrHave = state.hosts.count { it.ptr.isNotEmpty() }
    val ptrPct = if (state.hosts.isNotEmpty()) (ptrHave * 100 / state.hosts.size) else 0
    val largeText = LocalDensity.current.fontScale >= 1.3f
    var showNetworkDetails by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // Live Wi-Fi & Network Link Card (zero location permission needed)
        state.env?.let { env ->
            val cardModifier = if (largeText) Modifier.fillMaxWidth().heightIn(min = 48.dp)
                .semantics { stateDescription = if (showNetworkDetails) "Expanded" else "Collapsed" }
                .clickable(role = Role.Button) { showNetworkDetails = !showNetworkDetails } else Modifier.fillMaxWidth()
            Card(cardModifier, shape = RoundedCornerShape(10.dp)) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Wifi, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                        Text(
                            if (largeText) "${env.transportType} Link" else "${env.transportType} Link · ${env.localIp}/${env.prefixLen}",
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            modifier = Modifier.weight(1f)
                        )
                        if (!largeText && env.wifiStandard.isNotBlank()) {
                            BadgePill(env.wifiStandard.substringBefore(" ("), MaterialTheme.colorScheme.primary)
                        }
                        if (largeText) {
                            Icon(
                                if (showNetworkDetails) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                contentDescription = if (showNetworkDetails) "Hide network details" else "Show network details"
                            )
                        }
                    }
                    if (!largeText || showNetworkDetails) {
                    if (largeText) Text("${env.localIp}/${env.prefixLen}", fontFamily = FontFamily.Monospace)
                    val metrics = buildList {
                        env.wifiRssiDbm?.let { rssi ->
                            val qual = when {
                                rssi >= -55 -> "Excellent"
                                rssi >= -67 -> "Good"
                                rssi >= -75 -> "Fair"
                                else -> "Weak"
                            }
                            add("Signal: $rssi dBm ($qual)")
                        }
                        env.wifiLinkSpeedMbps?.let { add("${it} Mbps") }
                        env.wifiFrequencyMhz?.let { f ->
                            val band = when {
                                f >= 5925 -> "6 GHz"
                                f >= 4900 -> "5 GHz"
                                else -> "2.4 GHz"
                            }
                            val ch = env.wifiChannel?.let { " Ch $it" }.orEmpty()
                            add("$band$ch")
                        }
                    }
                    if (metrics.isNotEmpty()) {
                        Text(metrics.joinToString("  ·  "), fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                    val netLine = buildList {
                        if (env.gatewayIp.isNotBlank()) add("GW: ${env.gatewayIp}")
                        if (env.dnsServers.isNotEmpty()) add("DNS: ${env.dnsServers.take(2).joinToString(", ")}")
                        if (env.dnsDomain.isNotBlank()) add("Domain: ${env.dnsDomain}")
                    }.joinToString("  ·  ")
                    if (netLine.isNotBlank()) {
                        Text(netLine, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, fontFamily = FontFamily.Monospace)
                    }
                    }
                }
            }
        }

        // KPI Summary Row
        if (largeText) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                KpiCard("Hosts", "${state.hosts.size}", Color(0xFF3B82F6), Modifier.weight(1f))
                KpiCard("Findings", "${allFindings.size}", Color(0xFFEF4444), Modifier.weight(1f))
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                KpiCard("TLS Certs", "${allCerts.size}", Color(0xFFF59E0B), Modifier.weight(1f))
                KpiCard("rDNS", "$ptrPct%", Color(0xFF10B981), Modifier.weight(1f))
            }
        } else {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                KpiCard("Hosts", "${state.hosts.size}", Color(0xFF3B82F6), Modifier.weight(1f))
                KpiCard("Findings", "${allFindings.size}", Color(0xFFEF4444), Modifier.weight(1f))
                KpiCard("TLS Certs", "${allCerts.size}", Color(0xFFF59E0B), Modifier.weight(1f))
                KpiCard("rDNS", "$ptrPct%", Color(0xFF10B981), Modifier.weight(1f))
            }
        }

        ToolSelector("Health", listOf("Findings (${allFindings.size})", "TLS (${allCerts.size})", "Firewall", "DNS Fixes"), subTab) { subTab = it }

        when (subTab) {
            0 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .semantics { stateDescription = if (showRiskLegend) "Expanded" else "Collapsed" }
                            .clickable(role = Role.Button) { showRiskLegend = !showRiskLegend },
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Default.Info, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                                Text(
                                    "What do risk warnings mean?",
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp,
                                    modifier = Modifier.weight(1f)
                                )
                                Icon(
                                    if (showRiskLegend) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                    contentDescription = null
                                )
                            }
                            if (showRiskLegend) {
                                HorizontalDivider()
                                listOf(RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW).forEach { lvl ->
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Top) {
                                        RiskPill(lvl)
                                        Text(lvl.guide, fontSize = 13.sp, lineHeight = 18.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                                    }
                                }
                            } else {
                                Text(
                                    "Tap any finding below to see what is going on, why it matters, and what to do.",
                                    fontSize = 13.sp,
                                    lineHeight = 18.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
                if (allFindings.isEmpty()) {
                    item {
                        Text(
                            if (state.hosts.isEmpty()) "No hosts scanned yet. Run a scan to see available findings."
                            else "No findings in the available scan results. Checks depend on discovered services and scan mode; no findings do not guarantee that a device or network is safe.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(8.dp)
                        )
                    }
                } else {
                    items(allFindings) { (ip, name, f) ->
                        SecurityFindingCard(
                            finding = f,
                            hostHeader = "$ip · $name",
                            initiallyExpanded = allFindings.size <= 3,
                            onInspectHost = { onJumpToHost(ip, true) }
                        )
                    }
                }
            }
            1 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(allCerts) { (ip, port, c) ->
                    Card(Modifier.fillMaxWidth().clickable { onJumpToHost(ip, false) }) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text("$ip:$port  ·  CN=${c.cn.ifBlank { "—" }}", fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            val dStr = c.daysLeft?.let { if (it < 0) "EXPIRED ${-it}d ago" else "${it}d left" } ?: ""
                            Text("${c.tlsVersion} · Issuer: ${c.issuer} · $dStr (${c.notAfter})", fontSize = 13.sp, lineHeight = 18.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
            2 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                val allFwds = state.hosts.flatMap { h -> h.upnpForwards.map { h to it } }
                if (allFwds.isNotEmpty()) {
                    item {
                        Card(
                            Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = Color(0xFFF97316).copy(alpha = 0.14f))
                        ) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    "Active UPnP WAN Port Forwards (${allFwds.size})",
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.sp,
                                    color = LocalLanScanSemantics.current.warning
                                )
                                allFwds.forEach { (h, fw) ->
                                    Text(
                                        "${fw.protocol} :${fw.externalPort} → ${h.ip}:${fw.internalPort} (${fw.description.ifBlank { "UPnP" }})",
                                        fontSize = 12.sp,
                                        fontFamily = FontFamily.Monospace,
                                        modifier = Modifier.clickable { onJumpToHost(h.ip, true) }
                                    )
                                }
                            }
                        }
                    }
                }
                items(state.hosts) { h ->
                    Card(Modifier.fillMaxWidth().clickable { onJumpToHost(h.ip, false) }) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text("${h.ip} · ${h.displayName()}", fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text("${h.firewallStatus.ifBlank { "—" }}  ·  ${h.osGuess.ifBlank { "—" }}", fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            RiskPill(h.riskLevel)
                        }
                    }
                }
            }
            3 -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    FilterChip(selected = dnsFmt == "adguard", onClick = { dnsFmt = "adguard" }, label = { Text("AdGuard YAML", fontSize = 11.sp) })
                    FilterChip(selected = dnsFmt == "hosts", onClick = { dnsFmt = "hosts" }, label = { Text("/etc/hosts", fontSize = 11.sp) })
                    FilterChip(selected = dnsFmt == "dnsmasq", onClick = { dnsFmt = "dnsmasq" }, label = { Text("dnsmasq", fontSize = 11.sp) })
                    OutlinedButton(onClick = { onCopy(vm.generateDnsFixes(dnsFmt), "DNS Fixes") }) {
                        Text("Copy", fontSize = 12.sp)
                    }
                }
                Surface(tonalElevation = 2.dp, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth().weight(1f)) {
                    Text(
                        vm.generateDnsFixes(dnsFmt),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        modifier = Modifier.verticalScroll(rememberScrollState()).padding(10.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun KpiCard(title: String, value: String, accent: Color, modifier: Modifier) {
    Card(modifier = modifier, shape = RoundedCornerShape(10.dp)) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(Modifier.width(4.dp).fillMaxHeight().background(accent))
            Column(Modifier.padding(horizontal = 8.dp, vertical = 6.dp)) {
                Text(title, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
        }
    }
}
