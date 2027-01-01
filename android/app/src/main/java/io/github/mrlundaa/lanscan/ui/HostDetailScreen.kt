package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Category
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.NetworkPing
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.launch
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.PingResult
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun HostDetailInspector(
    host: HostRecord,
    state: MainUiState,
    initialDetailTab: Int = 0,
    deepScanning: Boolean,
    pinging: Boolean,
    pingResult: PingResult?,
    onOpenUrl: (String) -> Unit,
    onCopy: (String, String) -> Unit,
    onDeepScan: (HostRecord) -> Unit,
    onPing: (HostRecord) -> Unit,
    onWol: (HostRecord) -> Unit,
    onSaveNotes: (HostRecord, String, String, String) -> Unit,
    onSetCategory: (HostRecord, String) -> Unit,
    onCreateCustomCategory: (String, String) -> CustomCategory?,
    onToggleSuppressFinding: (HostRecord, String, Boolean) -> Unit = { _, _, _ -> }
) {
    val palette = LocalLanScanPalette.current
    val effCatKey = host.effectiveCategoryKey(state.validCustomIds())
    val accent = palette.categoryColorForKey(effCatKey, state.customCategories)
    val pagerState = rememberPagerState(initialPage = initialDetailTab.coerceIn(0, 3), pageCount = { 4 })
    val pagerScope = rememberCoroutineScope()
    LaunchedEffect(host.ip, initialDetailTab) {
        val target = initialDetailTab.coerceIn(0, 3)
        if (pagerState.currentPage != target) pagerState.scrollToPage(target)
    }
    var labelEdit by remember(host.ip) { mutableStateOf(host.customLabel) }
    var notesEdit by remember(host.ip) { mutableStateOf(host.notes) }
    var showCategoryDialog by remember(host.ip) { mutableStateOf(false) }

    if (showCategoryDialog) {
        CategoryPickerDialog(
            host = host,
            state = state,
            onDismiss = { showCategoryDialog = false },
            onSelect = { ov ->
                onSetCategory(host, ov)
                showCategoryDialog = false
            },
            onCreateCustomAndAssign = { name, hex ->
                val created = onCreateCustomCategory(name, hex)
                if (created != null) onSetCategory(host, created.id)
                showCategoryDialog = false
            }
        )
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // Header Card
        Card(
            border = BorderStroke(1.dp, accent.copy(alpha = 0.6f)),
            shape = RoundedCornerShape(12.dp)
        ) {
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
                Box(Modifier.width(6.dp).fillMaxHeight().background(accent))
                Column(Modifier.weight(1f).padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(host.displayName(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                        Box(Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp).clickable(role = Role.Button, onClickLabel = "Open security details") { pagerScope.launch { pagerState.animateScrollToPage(1) } }, contentAlignment = Alignment.Center) {
                            RiskPill(host.riskLevel)
                        }
                    }
                    Text("IP: ${host.ip}${host.rttMs?.let { "  (%.2f ms)".format(it) }.orEmpty()}", fontFamily = FontFamily.Monospace, fontSize = 12.5.sp)
                    if (host.mac.isNotBlank()) Text("MAC: ${host.mac}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    if (host.vendor.isNotBlank()) Text("Vendor: ${host.vendor}", fontSize = 12.sp)
                    if (host.osGuess.isNotBlank()) Text("OS: ${host.osGuess}", fontSize = 12.sp)
                    if (host.firewallStatus.isNotBlank()) Text("Firewall: ${host.firewallStatus}", fontSize = 12.sp)
                    if (host.switchPort.isNotBlank()) {
                        Text(
                            "Switch Port: ${host.switchPort}",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = LocalLanScanSemantics.current.ok
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val catLbl = state.categoryLabel(effCatKey) + if (host.categoryOverride.isNotBlank()) " (Manual) ▾" else " ▾"
                        CategoryPill(
                            label = catLbl,
                            color = accent,
                            categoryKey = effCatKey,
                            onClick = { showCategoryDialog = true }
                        )
                        Text("Tap to change", fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        // Dedicated Game Server Banner (visible sysadmin/policy callout)
        if (host.gameServer.isNotBlank() && "teamspeak" !in host.gameServer.lowercase()) {
            val gsColor = palette.categoryColor(io.github.mrlundaa.lanscan.model.DeviceCategory.GAME_SERVER)
            Surface(
                color = gsColor.copy(alpha = 0.15f),
                border = BorderStroke(1.2.dp, gsColor.copy(alpha = 0.75f)),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    BadgePill("GAME SERVER", gsColor)
                    Text(
                        host.gameServer,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Change Monitor Callout Card in Host Detail (for NEW / CHANGED / OFFLINE hosts)
        if (host.diffStatus != DiffStatus.ONLINE) {
            val dc = palette.statusColor(host.diffStatus)
            Surface(
                color = dc.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, dc.copy(alpha = 0.65f)),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    BadgePill(host.diffStatus.label, dc)
                    Text(
                        host.diffDetails.ifBlank { "Detected change since network baseline" },
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Quick Risk Summary Callout (one tap jumps directly to Security explanations)
        if (host.securityFindings.isNotEmpty() && pagerState.currentPage != 1) {
            val riskColor = palette.riskColor(host.riskLevel)
            val topFinding = host.securityFindings.first()
            Card(
                modifier = Modifier.fillMaxWidth().clickable { pagerScope.launch { pagerState.animateScrollToPage(1) } },
                colors = CardDefaults.cardColors(containerColor = riskColor.copy(alpha = 0.13f)),
                border = BorderStroke(1.dp, riskColor.copy(alpha = 0.55f)),
                shape = RoundedCornerShape(10.dp)
            ) {
                Row(
                    Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Default.Info, contentDescription = null, tint = riskColor, modifier = Modifier.size(18.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            "${host.riskLevel.label} Risk: ${topFinding.title}" +
                                if (host.securityFindings.size > 1) " (+${host.securityFindings.size - 1} more)" else "",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp
                        )
                        Text(
                            "Tap to read what is going on and what to do.",
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // Quick Actions
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            host.webUrls().take(3).forEach { (lbl, url) ->
                AssistChip(
                    onClick = { onOpenUrl(url) },
                    leadingIcon = { Icon(Icons.Default.OpenInBrowser, null, modifier = Modifier.size(16.dp)) },
                    label = { Text(lbl, fontSize = 12.sp) }
                )
            }
            if (host.hasSsh()) {
                AssistChip(
                    onClick = { onOpenUrl("ssh://${host.ip}:${host.sshPort()}") },
                    label = { Text("SSH :${host.sshPort()}", fontSize = 12.sp) }
                )
            }
            if (host.hasRdp()) {
                AssistChip(
                    onClick = { onOpenUrl("rdp://${host.ip}:3389") },
                    label = { Text("RDP :3389", fontSize = 12.sp) }
                )
            }
            if (host.hasVnc()) {
                AssistChip(
                    onClick = { onOpenUrl("vnc://${host.ip}:${host.vncPort()}") },
                    label = { Text("VNC :${host.vncPort()}", fontSize = 12.sp) }
                )
            }
            if (host.hasSmb()) {
                AssistChip(
                    onClick = { onOpenUrl("smb://${host.ip}") },
                    label = { Text("SMB Shares", fontSize = 12.sp) }
                )
            }
            AssistChip(
                onClick = { onCopy(host.ip, "IP") },
                leadingIcon = { Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp)) },
                label = { Text("Copy IP", fontSize = 12.sp) }
            )
            if (host.mac.isNotBlank()) {
                AssistChip(
                    onClick = { onCopy(host.mac, "MAC") },
                    leadingIcon = { Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp)) },
                    label = { Text("Copy MAC", fontSize = 12.sp) }
                )
                AssistChip(
                    onClick = { onWol(host) },
                    leadingIcon = { Icon(Icons.Default.PowerSettingsNew, null, modifier = Modifier.size(16.dp)) },
                    label = { Text("Wake-on-LAN", fontSize = 12.sp) }
                )
            }
            AssistChip(
                enabled = !pinging,
                onClick = { onPing(host) },
                leadingIcon = { Icon(Icons.Default.NetworkPing, null, modifier = Modifier.size(16.dp)) },
                label = { Text(if (pinging) "Pinging..." else "Ping (5x)", fontSize = 12.sp) }
            )
            AssistChip(
                onClick = { showCategoryDialog = true },
                leadingIcon = { Icon(Icons.Default.Category, null, modifier = Modifier.size(16.dp)) },
                label = { Text("Category", fontSize = 12.sp) }
            )
            AssistChip(
                enabled = !deepScanning,
                onClick = { onDeepScan(host) },
                leadingIcon = { Icon(Icons.Default.Radar, null, modifier = Modifier.size(16.dp)) },
                label = { Text(if (deepScanning) "Scanning 1–65535..." else "Deep Scan (1–65535)", fontSize = 12.sp) }
            )
        }

        // Live Ping Diagnostics Result Card
        if (pingResult != null) {
            Surface(
                tonalElevation = 2.dp,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Default.NetworkPing, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                    Column {
                        Text("Live Ping Diagnostics", fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                        Text(pingResult.summary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        // Discovery Sources FlowRow
        if (host.discoveryTags.isNotEmpty()) {
            Card(shape = RoundedCornerShape(10.dp)) {
                Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Discovery Sources", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        host.discoveryTags.forEach { tag ->
                            BadgePill(tag.fullLabel, palette.discoveryColor(tag))
                        }
                    }
                }
            }
        }

        // Swipeable Sub-Tabs: Ports | Security | Protocols | Notes
        ScrollableTabRow(selectedTabIndex = pagerState.currentPage, edgePadding = 0.dp) {
            Tab(selected = pagerState.currentPage == 0, onClick = { pagerScope.launch { pagerState.animateScrollToPage(0) } }, text = { Text("Ports (${host.services.size})", fontSize = 11.sp) })
            Tab(selected = pagerState.currentPage == 1, onClick = { pagerScope.launch { pagerState.animateScrollToPage(1) } }, text = { Text("Security (${host.securityFindings.size})", fontSize = 11.sp) })
            Tab(selected = pagerState.currentPage == 2, onClick = { pagerScope.launch { pagerState.animateScrollToPage(2) } }, text = { Text("Protocols", fontSize = 11.sp) })
            Tab(selected = pagerState.currentPage == 3, onClick = { pagerScope.launch { pagerState.animateScrollToPage(3) } }, text = { Text("Notes", fontSize = 11.sp) })
        }

        HorizontalPager(
            state = pagerState,
            verticalAlignment = Alignment.Top,
            modifier = Modifier.fillMaxWidth()
        ) { page ->
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                when (page) {
                    0 -> {
                        if (host.services.isEmpty()) {
                            Text("No open TCP ports detected.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                        } else {
                            host.services.forEach { s ->
                                Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(8.dp)) {
                                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                            Text(":${s.port}/${s.proto}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                            if (s.serviceName.isNotBlank()) Text(s.serviceName, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                                        }
                                        s.http?.let { ht ->
                                            val txt = listOf(ht.hints.joinToString(", "), ht.title, ht.server).filter { it.isNotBlank() }.joinToString(" · ")
                                            if (txt.isNotBlank()) Text(txt, fontSize = 12.sp)
                                        }
                                        s.tls?.let { tl ->
                                            val exp = tl.daysLeft?.let { if (it < 0) "EXPIRED ${-it}d" else "${it}d left" }.orEmpty()
                                            Text("TLS ${tl.tlsVersion} · CN=${tl.cn.ifBlank { "—" }} · $exp", fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                        }
                                        if (s.banner.isNotBlank()) {
                                            Text(s.banner, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    1 -> {
                        val rkColor = palette.riskColor(host.riskLevel)
                        Surface(
                            color = rkColor.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, rkColor.copy(alpha = 0.45f)),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(
                                    "Host Risk Level: ${host.riskLevel.label.uppercase()}",
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.5.sp
                                )
                                Text(
                                    host.riskLevel.guide,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        if (host.securityFindings.isEmpty()) {
                            Text(
                                "No security issues detected on the scanned ports of this device.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 13.sp
                            )
                        } else {
                            host.securityFindings.forEach { f ->
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    SecurityFindingCard(
                                        finding = f,
                                        hostHeader = null,
                                        initiallyExpanded = host.securityFindings.size <= 3,
                                        onInspectHost = null
                                    )
                                    TextButton(
                                        onClick = { onToggleSuppressFinding(host, f.title, true) },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                    ) {
                                        Text("✓ Authorize / Suppress on this host", fontSize = 11.5.sp)
                                    }
                                }
                            }
                        }
                        if (host.suppressedFindings.isNotEmpty()) {
                            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                            Text(
                                "Authorized / Suppressed (${host.suppressedFindings.size})",
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            host.suppressedFindings.forEach { sf ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(sf.title, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                                    TextButton(onClick = { onToggleSuppressFinding(host, sf.title, false) }) {
                                        Text("Restore", fontSize = 11.sp)
                                    }
                                }
                            }
                        }
                    }
                    2 -> {
                        val protoText = buildString {
                            appendLine("Probe: ${host.probeMethod}  |  Deep: ${if (host.deepScanned) "Yes" else "No"}")
                            if (host.ptr.isNotEmpty()) {
                                appendLine("\n[Reverse DNS / PTR]")
                                host.ptr.forEach { (k, v) -> appendLine("  $k: ${v.joinToString(", ")}") }
                            }
                            if (host.mdnsHosts.isNotEmpty() || host.mdnsServices.isNotEmpty() || host.mdnsTxt.isNotEmpty()) {
                                appendLine("\n[mDNS / Bonjour]")
                                if (host.mdnsHosts.isNotEmpty()) appendLine("  hosts: ${host.mdnsHosts.joinToString(", ")}")
                                if (host.mdnsTxt.isNotEmpty()) {
                                    appendLine("  txt: " + host.mdnsTxt.entries.take(10).joinToString(", ") { "${it.key}=${it.value}" })
                                }
                                host.mdnsServices.take(10).forEach { appendLine("  • $it") }
                            }
                            if (host.netbiosNames.isNotEmpty()) appendLine("\n[NetBIOS]\n  ${host.netbiosNames.joinToString(", ")}")
                            if (host.ubntHostname.isNotBlank() || host.ubntModel.isNotBlank()) {
                                appendLine("\n[Ubiquiti Discovery]\n  ${host.ubntHostname} / ${host.ubntModel} (${host.ubntFirmware})")
                            }
                            if (host.mndpInfo.isNotBlank()) appendLine("\n[MikroTik MNDP]\n  ${host.mndpInfo}")
                            if (host.snmpSysDescr.isNotBlank()) appendLine("\n[SNMP (${host.snmpCommunity})]\n  ${host.snmpSysName}\n  ${host.snmpSysDescr}")
                            if (host.ippModel.isNotBlank()) appendLine("\n[IPP Printer]\n  ${host.ippModel}")
                            if (host.castName.isNotBlank() || host.castModel.isNotBlank()) appendLine("\n[Google Cast]\n  ${host.castName} (${host.castModel})")
                            if (host.wsddInfo.isNotBlank()) appendLine("\n[WS-Discovery / ONVIF]\n  ${host.wsddInfo}")
                            if (host.ssdpFriendly.isNotEmpty()) appendLine("\n[SSDP / UPnP]\n  ${host.ssdpFriendly.joinToString("\n  ")}")
                            if (host.gameServer.isNotBlank()) appendLine("\n[Game Server]\n  ${host.gameServer}")
                            if (host.upnpForwards.isNotEmpty()) {
                                appendLine("\n[Active UPnP WAN Port Forwards]")
                                host.upnpForwards.forEach { fw ->
                                    appendLine("  • ${fw.protocol} :${fw.externalPort} -> :${fw.internalPort} (${fw.description.ifBlank { "UPnP" }})")
                                }
                            }
                            if (host.rsyncModules.isNotEmpty()) appendLine("\n[rsync Modules]\n  ${host.rsyncModules.joinToString(", ")}")
                        }
                        Surface(tonalElevation = 2.dp, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Text(protoText.trim(), fontFamily = FontFamily.Monospace, fontSize = 11.5.sp, modifier = Modifier.padding(10.dp))
                        }
                    }
                    3 -> {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text("Device Category", style = MaterialTheme.typography.labelLarge)
                                Text(
                                    if (host.categoryOverride.isBlank()) "Auto-detected: ${host.category.label}"
                                    else "Manual: ${state.categoryLabel(effCatKey)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            OutlinedButton(onClick = { showCategoryDialog = true }) {
                                Text("Change")
                            }
                        }
                        OutlinedTextField(
                            value = labelEdit,
                            onValueChange = { labelEdit = it },
                            label = { Text("Custom Name / Label") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = notesEdit,
                            onValueChange = { notesEdit = it },
                            label = { Text("Notes") },
                            minLines = 3,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(onClick = { onSaveNotes(host, labelEdit, notesEdit, host.categoryOverride) }) {
                            Text("Save Label & Notes")
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun SecurityFindingCard(
    finding: SecurityFinding,
    hostHeader: String?,
    initiallyExpanded: Boolean,
    onInspectHost: (() -> Unit)?
) {
    val palette = LocalLanScanPalette.current
    val sevColor = palette.riskColor(finding.severity)
    var expanded by remember(finding.title, finding.port, hostHeader) { mutableStateOf(initiallyExpanded) }
    val hasRichHelp = finding.explanation.isNotBlank() || finding.impact.isNotBlank() || finding.recommendation.isNotBlank()

    Card(
        modifier = Modifier.fillMaxWidth().clickable { if (hasRichHelp) expanded = !expanded },
        border = BorderStroke(0.8.dp, sevColor.copy(alpha = 0.45f)),
        shape = RoundedCornerShape(10.dp)
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top
            ) {
                RiskPill(finding.severity)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    if (!hostHeader.isNullOrBlank()) {
                        Text(
                            hostHeader,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Text(
                        finding.title + (finding.port?.let { " (:$it)" } ?: ""),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.5.sp,
                        lineHeight = 20.sp
                    )
                    Text(
                        "${finding.category} · ${finding.detail}",
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (hasRichHelp) {
                    Icon(
                        if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = if (expanded) "Hide explanation" else "Show explanation",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (expanded && hasRichHelp) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))
                if (finding.explanation.isNotBlank()) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text("What is going on", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text(finding.explanation, fontSize = 13.5.sp, lineHeight = 19.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (finding.impact.isNotBlank()) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text("Why it matters", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text(finding.impact, fontSize = 13.5.sp, lineHeight = 19.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (finding.recommendation.isNotBlank()) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text("What to do", fontWeight = FontWeight.Bold, fontSize = 13.5.sp, color = MaterialTheme.colorScheme.primary)
                        Text(finding.recommendation, fontSize = 13.5.sp, lineHeight = 19.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (onInspectHost != null) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        OutlinedButton(
                            onClick = onInspectHost,
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Text("Inspect Host", fontSize = 13.sp)
                        }
                    }
                }
            } else if (!expanded && hasRichHelp) {
                Text(
                    "Tap to read what is going on & how to fix",
                    fontSize = 12.5.sp,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}
