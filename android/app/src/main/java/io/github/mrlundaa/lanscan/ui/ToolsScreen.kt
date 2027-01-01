package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import io.github.mrlundaa.lanscan.ui.theme.parseHexColor
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import io.github.mrlundaa.lanscan.engine.NetTools
import io.github.mrlundaa.lanscan.engine.NetworkEnv
import io.github.mrlundaa.lanscan.engine.SnmpTelemetry
import io.github.mrlundaa.lanscan.engine.SpeedTest
import io.github.mrlundaa.lanscan.engine.SpyCheck
import io.github.mrlundaa.lanscan.engine.WifiHeatmap
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.data.TIMELINE_LIMIT
import io.github.mrlundaa.lanscan.data.canArchiveTimeline
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics
import io.github.mrlundaa.lanscan.ui.theme.contrastOn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Unified Android Sysadmin Tools Screen:
 * Tab 0: Visual /24 IPAM grid and no-response address candidates
 * Tab 1: Visual Switch Front-Panel (SNMPv2c & SNMPv3 USM + PoE Telemetry)
 * Tab 2: Chronological Network Event Timeline & Per-Host Uptime %
 * Tab 3: Built-in Diagnostic Toolbox (DNS + SPF/DMARC, Traceroute, WHOIS/CGNAT, Subnet Calc, Jitter, LAN Speed Test, Wi-Fi Signal Graph)
 * Tab 4: 1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Check
 */
@Composable
fun ToolsScreen(
    state: MainUiState,
    modifier: Modifier = Modifier,
    isVisible: Boolean = true,
    onSelectHost: (HostRecord) -> Unit,
    onOpenTopology: () -> Unit,
    onClearTimeline: () -> Unit = {},
    onUndoClearTimeline: () -> Unit = {},
    onDiscardTimelineUndo: () -> Unit = {},
    onDiscardCurrentTimeline: () -> Unit = {},
    onRefreshTimeline: () -> Unit = {},
    onCopy: (String, String) -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }
    LaunchedEffect(isVisible, subTab) {
        if (isVisible && subTab == 2) onRefreshTimeline()
    }

    Column(modifier.fillMaxSize()) {
        ToolSelector("Tools", listOf("IPAM Grid", "Switch Panel", "Timeline", "Net Tools", "Spy-Cam"), subTab) {
            subTab = it
        }

        when (subTab) {
            0 -> IpamGridTab(state, onSelectHost, onOpenTopology, onCopy)
            1 -> SwitchFrontPanelTab(state)
            2 -> TimelineTab(state, onSelectHost, onClearTimeline, onUndoClearTimeline, onDiscardTimelineUndo, onDiscardCurrentTimeline)
            3 -> NetToolsTab(state, onCopy, isVisible)
            4 -> SpyCheckTab(state, onSelectHost)
        }
    }
}

@Composable
internal fun ToolSelector(title: String, choices: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
        OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
            Text("$title: ${choices[selected]}", modifier = Modifier.weight(1f))
            Icon(Icons.Default.ArrowDropDown, contentDescription = "Choose $title")
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            choices.forEachIndexed { index, label ->
                DropdownMenuItem(text = { Text(label) }, onClick = {
                    expanded = false
                    onSelect(index)
                })
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SwitchFrontPanelTab(state: MainUiState) {
    val scope = rememberCoroutineScope()
    val largeText = LocalDensity.current.fontScale >= 1.3f
    val switches = remember(state.hosts) {
        state.hosts.filter { it.category in setOf(DeviceCategory.SWITCH_AP, DeviceCategory.ROUTER_GW) || it.snmpSysName.isNotBlank() }
    }
    var switchIp by remember(switches) { mutableStateOf(switches.firstOrNull()?.ip ?: state.env?.gatewayIp.orEmpty()) }
    var useV3 by remember { mutableStateOf(false) }
    var community by remember { mutableStateOf("") }
    var v3User by remember { mutableStateOf("") }
    var v3Pass by remember { mutableStateOf("") }
    var v3PrivPass by remember { mutableStateOf("") }
    var v3Proto by remember { mutableStateOf("SHA256") }
    var busy by remember { mutableStateOf(false) }
    var res by remember { mutableStateOf<SnmpTelemetry.SwitchFrontPanelResult?>(null) }
    var hwRes by remember { mutableStateOf<SnmpTelemetry.HardwareHealthResult?>(null) }
    var oidInput by remember { mutableStateOf(SnmpTelemetry.OID_PRESETS.first().second) }
    var oidBusy by remember { mutableStateOf(false) }
    var oidRows by remember { mutableStateOf<List<SnmpTelemetry.OidWalkRow>>(emptyList()) }
    var snmpError by remember { mutableStateOf("") }
    var showSwitchGuide by remember { mutableStateOf(false) }
    val credentialsError = when {
        useV3 && v3User.isBlank() -> "Enter an SNMPv3 username."
        useV3 && v3PrivPass.isNotBlank() && v3Pass.isBlank() -> "SNMPv3 privacy requires an authentication password."
        !useV3 && community.isBlank() -> "Enter the SNMPv2c community string."
        else -> ""
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // Collapsible Setup Guide for Managed Switches
        Card(
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)),
            modifier = Modifier.fillMaxWidth().clickable { showSwitchGuide = !showSwitchGuide }
        ) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(
                    if (showSwitchGuide) "First-Time Switch Setup Guide (Tap to hide)" else "First-Time Switch Setup Guide (Tap to expand)",
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.5.sp,
                    color = MaterialTheme.colorScheme.primary
                )
                if (showSwitchGuide) {
                    Text("Managed switches need read-only SNMP (UDP 161) turned on once before ports appear:", fontSize = 12.5.sp)
                    Text("• UniFi: Settings → System → Advanced → SNMP → Enable SNMPv1/v2c (e.g. 'public') or SNMPv3.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("• TP-Link Omada / JetStream: Settings → Services → SNMP → Enable read-only.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("• Netgear Smart: System → SNMP → Enable & set Read-Only community.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("• Cisco / Aruba: `snmp-server community public RO` (or SNMPv3 SHA256/AES128).", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("• MikroTik: IP → SNMP → Enabled.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("Note: Unmanaged (dumb) switches do not have an IP or SNMP.", fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (switches.isNotEmpty()) {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                switches.forEach { sw ->
                    FilterChip(
                        selected = switchIp == sw.ip,
                        onClick = { switchIp = sw.ip },
                        label = { Text("${sw.displayName().take(16)} (${sw.ip})", fontSize = 11.5.sp) }
                    )
                }
            }
        }

        Card(shape = RoundedCornerShape(12.dp)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = switchIp, onValueChange = { switchIp = it }, label = { Text("Managed Switch IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    FilterChip(selected = !useV3, onClick = { useV3 = false }, label = { Text("SNMPv2c") })
                    FilterChip(selected = useV3, onClick = { useV3 = true }, label = { Text("SNMPv3 (USM)") })
                    if (useV3) {
                        listOf("SHA256", "SHA1").forEach { p ->
                            FilterChip(selected = v3Proto == p, onClick = { v3Proto = p }, label = { Text(p, fontSize = 11.sp) })
                        }
                    }
                }
                if (!useV3) {
                    OutlinedTextField(
                        value = community,
                        onValueChange = { community = it },
                        label = { Text("Community String (avoid public)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    OutlinedTextField(value = v3User, onValueChange = { v3User = it }, label = { Text("SNMPv3 Username") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = v3Pass, onValueChange = { v3Pass = it }, label = { Text("Auth Password (optional)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = v3PrivPass, onValueChange = { v3PrivPass = it }, label = { Text("AES-128 Priv Password (authPriv, optional)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                }
                Button(
                    enabled = !busy && switchIp.isNotBlank() && credentialsError.isBlank(),
                    onClick = {
                        snmpError = ""
                        busy = true
                        scope.launch {
                            try {
                                val ver = if (useV3) "3" else "2c"
                                res = withContext(Dispatchers.IO) {
                                    SnmpTelemetry.querySwitchFrontPanel(
                                        switchIp = switchIp.trim(),
                                        hosts = state.hosts,
                                        snmpVersion = ver,
                                        community = community,
                                        v3User = v3User.trim(),
                                        v3Pass = v3Pass,
                                        v3Proto = v3Proto,
                                        v3PrivPass = v3PrivPass
                                    )
                                }
                                hwRes = withContext(Dispatchers.IO) {
                                    SnmpTelemetry.querySwitchHardwareHealth(
                                        switchIp = switchIp.trim(),
                                        snmpVersion = ver,
                                        community = community,
                                        v3User = v3User.trim(),
                                        v3Pass = v3Pass,
                                        v3Proto = v3Proto,
                                        v3PrivPass = v3PrivPass
                                    )
                                }
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (e: Exception) {
                                snmpError = e.message ?: "SNMP query failed."
                            } finally {
                                busy = false
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(if (busy) "Querying Switch Ports & Sensors..." else "Query Switch Front-Panel (IF-MIB + PoE + Health)") }
                if (snmpError.isNotBlank()) {
                    Text(snmpError, color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                }
            }
        }

        res?.let { r ->
            Text(r.summary, fontWeight = FontWeight.Bold, fontSize = 13.sp, color = if (r.error.isNotBlank()) LocalLanScanSemantics.current.warning else MaterialTheme.colorScheme.primary)
            if (r.ports.isNotEmpty()) {
                // Visual Switch Faceplate Grid (4 ports per row on phone)
                Card(shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = Color(0xFF0B1120))) {
                    Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        val columns = if (LocalDensity.current.fontScale >= 1.3f) 2 else 4
                        r.ports.chunked(columns).forEach { rowPorts ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                rowPorts.forEach { p ->
                                    val bg = if (p.up) Color(0xFF0F2E1F) else Color(0xFF151E2E)
                                    val borderCol = when {
                                        p.poeActive -> Color(0xFFF59E0B)
                                        p.up -> Color(0xFF22C55E)
                                        else -> Color(0xFF334155)
                                    }
                                    Surface(
                                        color = bg,
                                        border = BorderStroke(1.6.dp, borderCol),
                                        shape = RoundedCornerShape(6.dp),
                                        modifier = Modifier.weight(1f).semantics(mergeDescendants = true) {}
                                    ) {
                                        Column(Modifier.padding(6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                            Text(p.name.take(9), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp, color = Color.White)
                                            Text(if (p.up) p.speedLabel else "DOWN", fontSize = 12.sp, color = if (p.up) Color(0xFF4ADE80) else Color(0xFFCBD5E1))
                                            if (p.poeActive) Text("⚡ ${p.poeLabel}", fontSize = 12.sp, color = Color(0xFFFBBF24))
                                            if (p.connectedHosts.isNotEmpty()) Text(p.connectedHosts.first().take(12), fontSize = 12.sp, color = Color(0xFFBAE6FD))
                                        }
                                    }
                                }
                                repeat(columns - rowPorts.size) { Spacer(Modifier.weight(1f)) }
                            }
                        }
                    }
                }
            }
        }

        hwRes?.let { hw ->
            Card(shape = RoundedCornerShape(10.dp)) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Hardware Health — ${hw.summary}", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    hw.sensors.take(12).forEach { s ->
                        Text("• ${s.name} (${s.category}): ${s.display}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
            }
        }

        // Interactive SNMP OID Subtree Explorer
        Card(shape = RoundedCornerShape(12.dp)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Interactive SNMP OID Explorer", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SnmpTelemetry.OID_PRESETS.forEach { (lbl, oid) ->
                        FilterChip(selected = oidInput == oid, onClick = { oidInput = oid }, label = { Text(lbl, fontSize = 11.sp) })
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = oidInput, onValueChange = { oidInput = it }, label = { Text("Root OID") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                    Button(
                        modifier = Modifier.align(Alignment.CenterVertically),
                        enabled = !oidBusy && switchIp.isNotBlank() && oidInput.isNotBlank() && credentialsError.isBlank(),
                        onClick = {
                            snmpError = ""
                            oidBusy = true
                            scope.launch {
                                try {
                                    oidRows = withContext(Dispatchers.IO) {
                                        SnmpTelemetry.walkOidSubtree(
                                            switchIp = switchIp.trim(),
                                            rootOid = oidInput.trim(),
                                            snmpVersion = if (useV3) "3" else "2c",
                                            community = community,
                                            v3User = v3User.trim(),
                                            v3Pass = v3Pass,
                                            v3Proto = v3Proto,
                                            v3PrivPass = v3PrivPass
                                        )
                                    }
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (e: Exception) {
                                    snmpError = e.message ?: "SNMP walk failed."
                                } finally {
                                    oidBusy = false
                                }
                            }
                        }
                    ) { Text(if (oidBusy) "..." else "Walk") }
                }
                if (oidRows.isNotEmpty()) {
                    oidRows.take(30).forEach { r ->
                        Text("${r.oid} = ${r.value}", fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TimelineTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit,
    onClearTimeline: () -> Unit,
    onUndoClearTimeline: () -> Unit,
    onDiscardTimelineUndo: () -> Unit,
    onDiscardCurrentTimeline: () -> Unit
) {
    var mode by remember { mutableIntStateOf(0) } // 0 = Events, 1 = Uptime %
    var showHub by remember(state.hubTimelineEvents) { mutableStateOf(state.hubTimelineEvents != null) }
    var confirmClear by remember { mutableStateOf(false) }
    var confirmDiscard by remember { mutableStateOf(false) }
    var confirmDiscardCurrent by remember { mutableStateOf(false) }
    val events = if (showHub) state.hubTimelineEvents.orEmpty() else state.timelineEvents
    val semantic = LocalLanScanSemantics.current
    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear event timeline?") },
            text = { Text("Clear local events across all networks, including events not shown here? Cleared events remain stored for Undo until restored or permanently deleted. Uptime history and Hub events are not removed.") },
            confirmButton = {
                TextButton(onClick = { confirmClear = false; onClearTimeline() }) { Text("Clear events") }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } }
        )
    }
    if (confirmDiscard) {
        AlertDialog(
            onDismissRequest = { confirmDiscard = false },
            title = { Text("Permanently delete cleared events?") },
            text = { Text("This deletes all saved Undo data, including any unreadable data. It cannot be restored.") },
            confirmButton = { TextButton(onClick = { confirmDiscard = false; onDiscardTimelineUndo() }) { Text("Delete permanently") } },
            dismissButton = { TextButton(onClick = { confirmDiscard = false }) { Text("Cancel") } }
        )
    }
    if (confirmDiscardCurrent) {
        AlertDialog(
            onDismissRequest = { confirmDiscardCurrent = false },
            title = { Text("Permanently delete current local events?") },
            text = { Text("All current local events, including any unreadable data, will be permanently deleted. Saved Undo history and Hub events will be kept.") },
            confirmButton = { TextButton(onClick = { confirmDiscardCurrent = false; onDiscardCurrentTimeline() }) { Text("Delete current events") } },
            dismissButton = { TextButton(onClick = { confirmDiscardCurrent = false }) { Text("Cancel") } }
        )
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            FilterChip(selected = mode == 0, onClick = { mode = 0 }, label = { Text("Events (${events.size} loaded)") })
            FilterChip(selected = mode == 1, onClick = { mode = 1 }, label = { Text("Uptime % (${state.hostUptimes.size})") })
            if (mode == 0 && !showHub && state.timelineEvents.isNotEmpty()) {
                TextButton(
                    enabled = !state.timelineBusy && state.timelineReadError == null && state.timelineUndoError == null &&
                        canArchiveTimeline(state.timelineEvents.size, state.timelineUndoCount),
                    onClick = { confirmClear = true }
                ) { Text("Clear") }
            }
        }

        if (mode == 0) {
            if (state.hubTimelineEvents != null) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !showHub, onClick = { showHub = false }, label = { Text("Local") })
                    FilterChip(selected = showHub, onClick = { showHub = true }, label = { Text("Hub (last sync)") })
                }
            }
            if (!showHub && state.timelineBusy) Text("Loading local timeline…")
            if (!showHub && state.timelineReadError != null) {
                Text(state.timelineReadError, color = MaterialTheme.colorScheme.error)
            }
            if (!showHub && state.timelineUndoError != null) {
                Text(state.timelineUndoError, color = MaterialTheme.colorScheme.error)
            }
            if (!showHub && (state.timelineUndoCount > 0 || state.timelineUndoError != null)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (state.timelineUndoError == null) Text("${state.timelineUndoCount} cleared event(s) still stored for Undo.")
                    TextButton(
                        enabled = !state.timelineBusy && state.timelineReadError == null && state.timelineUndoError == null && state.timelineEvents.size < TIMELINE_LIMIT,
                        onClick = onUndoClearTimeline
                    ) { Text("Undo") }
                    TextButton(enabled = !state.timelineBusy, onClick = { confirmDiscard = true }) { Text("Delete Undo permanently") }
                }
            }
            if (!showHub && state.timelineUndoError == null && state.timelineUndoCount > 0 &&
                !canArchiveTimeline(state.timelineEvents.size, state.timelineUndoCount)) {
                Text("Undo can hold $TIMELINE_LIMIT events. Restore or delete saved events before clearing more; if the timeline is full, delete current events to make room.")
            }
            if (!showHub && (state.timelineReadError != null ||
                    (state.timelineUndoCount > 0 && !canArchiveTimeline(state.timelineEvents.size, state.timelineUndoCount)))) {
                TextButton(enabled = !state.timelineBusy, onClick = { confirmDiscardCurrent = true }) { Text("Delete current events permanently") }
            }
            if (events.isEmpty() && (showHub || (!state.timelineBusy && state.timelineReadError == null))) {
                Card(shape = RoundedCornerShape(10.dp)) {
                    Text("No timeline events recorded yet. Run multiple scans to automatically track joins, departures, MAC/port changes, and risk escalations.", fontSize = 12.5.sp, modifier = Modifier.padding(14.dp))
                }
            } else {
                if (events.size > 100) {
                    Text(
                        "Showing latest 100 of ${events.size} loaded ${if (showHub) "Hub" else "local"} events.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                events.take(100).forEach { ev ->
                    val col = when (ev.severity) {
                        "critical", "high" -> semantic.danger
                        "medium" -> semantic.warning
                        else -> semantic.info
                    }
                    val matchHost = state.hosts.firstOrNull { it.ip == ev.ip }
                    Card(
                        border = BorderStroke(1.dp, col.copy(alpha = 0.55f)),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth().clickable(enabled = matchHost != null) { matchHost?.let(onSelectHost) }
                    ) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(timelineEventLabel(ev.eventType), color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text("Severity: ${ev.severity.uppercase()}", color = col, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                            Text(ev.timestamp, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text("${ev.name} (${ev.ip})", fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            Text(ev.detail, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        } else {
            val sorted = remember(state.hostUptimes) { state.hostUptimes.entries.sortedByDescending { it.value } }
            if (sorted.isEmpty()) {
                Card(shape = RoundedCornerShape(10.dp)) {
                    Text("Per-host Uptime % appears after scanning a network.", fontSize = 12.5.sp, modifier = Modifier.padding(14.dp))
                }
            } else {
                sorted.forEach { (hid, pct) ->
                    val hMatch = state.hosts.firstOrNull { it.mac.equals(hid, true) || it.ip == hid }
                    val col = if (pct >= 90) semantic.ok else if (pct >= 50) semantic.warning else semantic.danger
                    Card(shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                            Column(Modifier.weight(1f)) {
                                Text(hMatch?.displayName() ?: hid, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(hid, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Text("${"%.1f".format(pct)}%", color = col, fontWeight = FontWeight.ExtraBold, fontSize = 15.sp)
                        }
                    }
                }
            }
        }
    }
}

internal fun timelineEventLabel(code: String): String = when (code) {
    "HOST_JOINED" -> "Device Joined"
    "HOST_OFFLINE" -> "Device Went Offline"
    "MAC_CHANGED" -> "MAC Address Changed"
    "PORTS_CHANGED" -> "Open Ports Changed"
    "RISK_ESCALATED" -> "Risk Level Escalated"
    "HOST_CHANGED" -> "Host Details Changed"
    "IP_CONFLICT" -> "IP Address Conflict"
    "ISP_OUTAGE" -> "ISP Outage"
    "ISP_RECOVERED" -> "ISP Recovered"
    "SERVICE_DOWN" -> "Service Down"
    "SERVICE_UP" -> "Service Recovered"
    else -> code.replace('_', ' ')
}

internal fun ipamColumnCount(widthDp: Float, fontScale: Float): Int =
    ((widthDp + 4f) / (60f * maxOf(1f, fontScale) + 4f)).toInt().coerceIn(2, 6)

internal fun nextIpamCandidate(prefix: String, startOctet: Int, observed: Set<String>, scannedRanges: List<LongRange>): String? {
    require(startOctet in 0..255)
    if (scannedRanges.isEmpty()) return null
    return ((startOctet..255) + (0 until startOctet)).firstNotNullOfOrNull { octet ->
        val ip = "$prefix.$octet"
        ip.takeIf { it !in observed && NetworkEnv.ipInRanges(it, scannedRanges) }
    }
}

@Composable
private fun IpamGridTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit,
    onOpenTopology: () -> Unit,
    onCopy: (String, String) -> Unit
) {
    val palette = LocalLanScanPalette.current
    val semantic = LocalLanScanSemantics.current
    val customIds = state.validCustomIds()
    val byIp = remember(state.hosts) { state.hosts.associateBy { it.ip } }
    val rangeToDisplay = state.lastScanTargetRange.ifBlank { state.hubResultsTarget ?: state.targetRange }
    val prefixes = remember(state.hosts, rangeToDisplay) {
        val set = linkedSetOf<String>()
        state.hosts.forEach { h ->
            val p = h.ip.split('.')
            if (p.size == 4) set.add("${p[0]}.${p[1]}.${p[2]}")
        }
        if (set.isEmpty()) {
            val tok = rangeToDisplay.replace('-', '/').substringBefore('/').trim()
            val p = tok.split('.')
            if (p.size == 4) set.add("${p[0]}.${p[1]}.${p[2]}") else set.add("192.168.1")
        }
        set.toList()
    }
    var selectedPrefix by remember(prefixes) { mutableStateOf(prefixes.first()) }
    var startOctet by remember { mutableIntStateOf(10) }

    val scannedRanges = remember(state.lastScanTargetRange) {
        try {
            NetworkEnv.parseTargetRanges(state.lastScanTargetRange)
        } catch (_: IllegalArgumentException) {
            emptyList()
        }
    }
    fun wasInLastScan(ip: String): Boolean =
        scannedRanges.isNotEmpty() && NetworkEnv.ipInRanges(ip, scannedRanges)
    val onlineCnt = remember(byIp, selectedPrefix) {
        (0..255).count { o -> byIp["$selectedPrefix.$o"]?.let { it.diffStatus != DiffStatus.OFFLINE } == true }
    }
    val offlineCnt = remember(byIp, selectedPrefix) {
        (0..255).count { o -> byIp["$selectedPrefix.$o"]?.diffStatus == DiffStatus.OFFLINE }
    }
    val used = onlineCnt + offlineCnt
    val utilPct = (used / 256.0) * 100.0
    val noResponseCount = remember(byIp, selectedPrefix, scannedRanges, state.scanning) {
        if (state.scanning) 0 else
            (0..255).count { octet ->
                val ip = "$selectedPrefix.$octet"
                ip !in byIp && wasInLastScan(ip)
            }
    }
    val nextCandidate = remember(byIp, selectedPrefix, startOctet, scannedRanges, state.scanning) {
        if (state.scanning) null else
            nextIpamCandidate(selectedPrefix, startOctet, byIp.keys, scannedRanges)
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (prefixes.size > 1) {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                prefixes.forEach { p ->
                    FilterChip(
                        selected = p == selectedPrefix,
                        onClick = { selectedPrefix = p },
                        label = { Text("$p.0/24", fontFamily = FontFamily.Monospace, fontSize = 12.sp) }
                    )
                }
            }
        }

        Card(shape = RoundedCornerShape(12.dp)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("$selectedPrefix.0/24 known addresses", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text("%.1f%% known (including offline baseline)".format(utilPct), fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
                Text(
                    "Responding: $onlineCnt  •  Offline baseline: $offlineCnt  •  No response in last scan: ${if (state.scanning || scannedRanges.isEmpty()) "unavailable" else noResponseCount}",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (state.scanning || scannedRanges.isEmpty()) {
                    Text(
                        if (state.scanning) "Scan in progress; unobserved addresses cannot yet be classified."
                        else "Scan coverage is unavailable for these results; unobserved addresses are not candidates.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Next unobserved candidate:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(6.dp),
                        modifier = Modifier.heightIn(min = 48.dp).clickable(enabled = nextCandidate != null, onClickLabel = "Copy candidate address") {
                            nextCandidate?.let { onCopy(it, "Candidate IP — verify DHCP before assigning") }
                        }
                    ) {
                        Row(Modifier.heightIn(min = 48.dp).padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(nextCandidate ?: "No scanned candidate", color = MaterialTheme.colorScheme.onSurfaceVariant, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            if (nextCandidate != null) Icon(Icons.Default.ContentCopy, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
                        }
                    }
                    if (state.hosts.isNotEmpty()) {
                        OutlinedButton(onClick = onOpenTopology) {
                            Icon(Icons.Default.Hub, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Topology")
                        }
                    }
                }
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(10, 50, 100, 200).forEach { off ->
                        FilterChip(selected = startOctet == off, onClick = { startOctet = off }, label = { Text("from .$off", fontSize = 11.sp) })
                    }
                }
            }
        }

        Text("ON: responding · OFF: offline baseline · MED/HIGH/CRIT: risk · NO: no response · N/A: coverage unknown or not scanned", color = MaterialTheme.colorScheme.onSurfaceVariant)
        val fontScale = LocalDensity.current.fontScale
        Card(shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
            BoxWithConstraints(Modifier.fillMaxWidth().padding(8.dp)) {
                val colsCount = ipamColumnCount(maxWidth.value, fontScale)
                val rowsCount = (256 + colsCount - 1) / colsCount
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    for (row in 0 until rowsCount) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            for (col in 0 until colsCount) {
                                val octet = row * colsCount + col
                                if (octet >= 256) {
                                    Spacer(Modifier.weight(1f))
                                    continue
                                }
                                val ip = "$selectedPrefix.$octet"
                                val h = byIp[ip]
                                val offline = h?.diffStatus == DiffStatus.OFFLINE
                                val scanned = !state.scanning && wasInLastScan(ip)
                                val stateLabel = when {
                                    offline -> "Offline baseline device"
                                    h != null && h.riskLevel == RiskLevel.CRITICAL -> "Responding, critical risk"
                                    h != null && h.riskLevel == RiskLevel.HIGH -> "Responding, high risk"
                                    h != null && h.riskLevel == RiskLevel.MEDIUM -> "Responding, medium risk"
                                    h != null -> "Responding"
                                    scanned -> "No response in last scan; candidate only, verify DHCP and reservations"
                                    state.scanning -> "Scan in progress; coverage unknown"
                                    else -> "Scan coverage unknown or address not included"
                                }
                                val marker = when {
                                    offline -> "OFF"
                                    h != null && h.riskLevel == RiskLevel.CRITICAL -> "CRIT"
                                    h != null && h.riskLevel == RiskLevel.HIGH -> "HIGH"
                                    h != null && h.riskLevel == RiskLevel.MEDIUM -> "MED"
                                    h != null -> "ON"
                                    scanned -> "NO"
                                    else -> "N/A"
                                }
                                val bg = when {
                                    !scanned && h == null -> MaterialTheme.colorScheme.background
                                    h == null -> MaterialTheme.colorScheme.surfaceVariant
                                    offline -> MaterialTheme.colorScheme.surfaceContainerHigh
                                    else -> palette.categoryColorForKey(h.effectiveCategoryKey(customIds), state.customCategories).compositeOver(MaterialTheme.colorScheme.surface)
                                }
                                val fg = if (h != null && !offline) contrastOn(bg) else MaterialTheme.colorScheme.onSurface
                                val border = when {
                                    h != null && !offline && h.riskLevel.order >= RiskLevel.HIGH.order -> BorderStroke(2.dp, MaterialTheme.colorScheme.error)
                                    h != null && !offline && h.riskLevel == RiskLevel.MEDIUM -> BorderStroke(2.dp, semantic.warning)
                                    else -> BorderStroke(1.dp, MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Surface(
                                    color = bg,
                                    border = border,
                                    shape = RoundedCornerShape(6.dp),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 56.dp)
                                        .semantics(mergeDescendants = true) { contentDescription = "$ip, $stateLabel" }
                                        .clickable(
                                            enabled = h != null || scanned,
                                            onClickLabel = if (h != null) "Inspect device" else "Copy candidate address"
                                        ) {
                                            if (h != null) onSelectHost(h) else onCopy(ip, "Unobserved candidate — verify DHCP before assigning")
                                        }
                                ) {
                                    Column(
                                        Modifier.fillMaxWidth().padding(horizontal = 2.dp, vertical = 6.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.Center
                                    ) {
                                        Text(".$octet", fontSize = 12.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = fg, maxLines = 1, textAlign = TextAlign.Center)
                                        Text(marker, fontSize = 12.sp, color = fg, maxLines = 1, textAlign = TextAlign.Center)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Text(
            "Tap a host to inspect it. A no-response address is only a candidate; verify DHCP leases and reservations before assigning it.",
            fontSize = 11.5.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NetToolsTab(
    state: MainUiState,
    onCopy: (String, String) -> Unit,
    isVisible: Boolean
) {
    val scope = rememberCoroutineScope()
    val semantic = LocalLanScanSemantics.current
    val largeText = LocalDensity.current.fontScale >= 1.3f
    var toolMode by remember { mutableIntStateOf(0) } // 0=DNS, 1=Trace, 2=WHOIS/CGNAT, 3=Subnet, 4=Jitter

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        ToolSelector("Network tool", listOf("DNS + Mail", "Traceroute", "WHOIS & CGNAT", "Subnet Calc", "Jitter", "LAN & WAN Speed", "Wi-Fi & Heatmap", "mDNS Explorer"), toolMode) { toolMode = it }

        when (toolMode) {
            0 -> {
                var query by remember { mutableStateOf("cloudflare.com") }
                var server by remember { mutableStateOf(state.env?.dnsServers?.firstOrNull() ?: "1.1.1.1") }
                var smtpHost by remember { mutableStateOf("") }
                var busy by remember { mutableStateOf(false) }
                var res by remember { mutableStateOf<NetTools.DnsResult?>(null) }
                var dkimRes by remember { mutableStateOf<NetTools.DkimResult?>(null) }
                var smtpRes by remember { mutableStateOf<NetTools.SmtpTlsResult?>(null) }

                OutlinedTextField(value = query, onValueChange = { query = it }, label = { Text("Domain or IP (PTR)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = server, onValueChange = { server = it }, label = { Text("DNS Server") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                    Button(
                        modifier = Modifier.align(Alignment.CenterVertically),
                        enabled = !busy && query.isNotBlank(),
                        onClick = {
                            busy = true
                            scope.launch {
                                res = withContext(Dispatchers.IO) { NetTools.dnsLookup(query, server = server) }
                                busy = false
                            }
                        }
                    ) { Text(if (busy) "..." else "Query") }
                }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !busy && query.isNotBlank(),
                        onClick = {
                            busy = true
                            scope.launch {
                                dkimRes = withContext(Dispatchers.IO) { NetTools.checkDkim(query, server = server) }
                                busy = false
                            }
                        }
                    ) { Text("Check DKIM", fontSize = 11.5.sp) }
                    OutlinedTextField(value = smtpHost, onValueChange = { smtpHost = it }, label = { Text("SMTP Host (:587)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedButton(
                        enabled = !busy && (smtpHost.isNotBlank() || query.isNotBlank()),
                        onClick = {
                            busy = true
                            val h = smtpHost.ifBlank { query }
                            scope.launch {
                                smtpRes = withContext(Dispatchers.IO) { NetTools.checkSmtpStartTls(h, 587) }
                                busy = false
                            }
                        }
                    ) { Text("SMTP TLS", fontSize = 11.5.sp) }
                }
                dkimRes?.let { d ->
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(d.summary, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            d.found.forEach { f -> Text("• ${f.qname} (${f.keyType})", fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
                        }
                    }
                }
                smtpRes?.let { s ->
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            if (s.error.isNotBlank()) {
                                Text("SMTP ${s.host}:${s.port} error: ${s.error}", color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                            } else {
                                Text("SMTP ${s.host}:${s.port} · STARTTLS: ${if (s.startTlsSupported) "Yes" else "No"} · ${s.tlsVersion.ifBlank { "Plain" }}", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                if (s.cipher.isNotBlank()) Text("Cipher: ${s.cipher} · CN: ${s.certCn.ifBlank { "—" }}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                            }
                        }
                    }
                }
                res?.let { r ->
                    if (r.health.isNotEmpty()) {
                        Card(shape = RoundedCornerShape(10.dp)) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Email / Domain Health", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                r.health.forEach { Text("• $it", fontSize = 12.sp) }
                            }
                        }
                    }
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Records (${r.records.size}) via ${r.server}", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                            if (r.records.isEmpty()) Text("No records returned.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            r.records.forEach { rec ->
                                Text("[${rec.type}] ${rec.value}  (${rec.ttl}s)", fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                            }
                        }
                    }
                }
            }
            1 -> {
                var target by remember { mutableStateOf("1.1.1.1") }
                var busy by remember { mutableStateOf(false) }
                var hops by remember { mutableStateOf<List<NetTools.TraceHop>>(emptyList()) }

                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Target Host / IP") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                    Button(
                        modifier = Modifier.align(Alignment.CenterVertically),
                        enabled = !busy && target.isNotBlank(),
                        onClick = {
                            busy = true
                            scope.launch {
                                hops = withContext(Dispatchers.IO) { NetTools.runTraceroute(target, maxHops = 18) }
                                busy = false
                            }
                        }
                    ) { Text(if (busy) "Tracing..." else "Trace") }
                }
                if (hops.isNotEmpty()) {
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            hops.forEach { h ->
                                val rttS = h.rttMs?.let { "%.1f ms".format(it) } ?: "—"
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text("#${h.hop}  ${h.ip}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                                    Text("$rttS  ·  ${h.scope}", fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
            }
            2 -> {
                var query by remember { mutableStateOf("1.1.1.1") }
                var busyWhois by remember { mutableStateOf(false) }
                var whoisRes by remember { mutableStateOf<NetTools.WhoisResult?>(null) }
                var busyPub by remember { mutableStateOf(false) }
                var pubRes by remember { mutableStateOf<NetTools.PublicIpResult?>(null) }
                var routerWanIp by remember { mutableStateOf("") }

                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Public IP & CGNAT / Double-NAT Check (Opt-in)", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Text(
                            "Enter the WAN/Internet address shown in your router settings to compare it with your public IP. Without it, only the public IP can be reported.",
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedTextField(
                            value = routerWanIp,
                            onValueChange = { routerWanIp = it.trim() },
                            label = { Text("Router WAN IPv4 (optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            enabled = !busyPub,
                            onClick = {
                                busyPub = true
                                scope.launch {
                                    pubRes = withContext(Dispatchers.IO) { NetTools.checkPublicIpAndCgnat(routerWanIp) }
                                    busyPub = false
                                }
                            }
                        ) { Text(if (busyPub) "Checking..." else "Check Public IP") }
                        pubRes?.let { p ->
                            if (p.publicIp.isNotBlank()) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("Public IP: ${p.publicIp}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                                    TextButton(onClick = { onCopy(p.publicIp, "Public IP") }) { Text("Copy") }
                                }
                                if (p.rdns.isNotBlank()) Text("rDNS: ${p.rdns}", fontSize = 12.sp)
                            }
                            Text(p.cgnatStatus, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }

                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, label = { Text("WHOIS IP / Domain") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                    Button(
                        modifier = Modifier.align(Alignment.CenterVertically),
                        enabled = !busyWhois && query.isNotBlank(),
                        onClick = {
                            busyWhois = true
                            scope.launch {
                                whoisRes = withContext(Dispatchers.IO) { NetTools.whoisLookup(query) }
                                busyWhois = false
                            }
                        }
                    ) { Text(if (busyWhois) "..." else "WHOIS") }
                }
                whoisRes?.let { w ->
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Text(
                            if (w.error.isNotBlank()) "Error: ${w.error}" else "# ${w.server}\n${w.raw.take(4000)}",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
            }
            3 -> {
                var cidr by remember { mutableStateOf(state.env?.let { "${it.localIp}/${it.prefixLen}" } ?: "192.168.1.0/24") }
                val calc = remember(cidr) { NetTools.calculateSubnet(cidr) }
                OutlinedTextField(value = cidr, onValueChange = { cidr = it }, label = { Text("IPv4 CIDR (e.g. 10.10.0.0/24)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (calc.error.isNotBlank()) {
                            Text(calc.error, color = MaterialTheme.colorScheme.error)
                        } else {
                            Text("CIDR: ${calc.cidr} (${calc.scope})", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                            Text("Network: ${calc.network}  •  Broadcast: ${calc.broadcast}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                            Text("Mask: ${calc.netmask}  •  Wildcard: ${calc.wildcard}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                            Text("Usable: ${calc.firstUsable} — ${calc.lastUsable} (${calc.usableHosts} hosts)", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                            if (calc.splits.isNotEmpty()) {
                                HorizontalDivider(Modifier.padding(vertical = 6.dp))
                                Text("VLAN Splits", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                calc.splits.forEach { sp ->
                                    Text("${sp.prefix}: ${sp.count} subnets × ${sp.hostsEach} hosts (${sp.example})", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
            4 -> {
                var target by remember { mutableStateOf(state.env?.gatewayIp?.ifBlank { "1.1.1.1" } ?: "1.1.1.1") }
                var busy by remember { mutableStateOf(false) }
                var jit by remember { mutableStateOf<NetTools.JitterResult?>(null) }

                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Gateway / LAN Host / IP") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                    Button(
                        modifier = Modifier.align(Alignment.CenterVertically),
                        enabled = !busy && target.isNotBlank(),
                        onClick = {
                            busy = true
                            scope.launch {
                                jit = withContext(Dispatchers.IO) { NetTools.measureLatencyJitter(target, 10) }
                                busy = false
                            }
                        }
                    ) { Text(if (busy) "Testing..." else "Test 10×") }
                }
                jit?.let { j ->
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                if (j.avgMs != null) {
                                    "${j.received}/${j.sent} replies (${"%.0f".format(j.lossPct)}% loss) · min ${"%.1f".format(j.minMs)} / avg ${"%.1f".format(j.avgMs)} / max ${"%.1f".format(j.maxMs)} ms · Jitter: ${"%.2f".format(j.jitterMs ?: 0.0)} ms"
                                } else {
                                    "100% packet loss to ${j.target}"
                                },
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Canvas(
                                modifier = Modifier.fillMaxWidth().height(110.dp).background(Color(0xFF0B1120), RoundedCornerShape(8.dp))
                            ) {
                                val valid = j.samples.filterNotNull()
                                val maxV = (valid.maxOrNull() ?: 10.0).coerceAtLeast(1.0) * 1.15
                                val padX = 20f
                                val padY = 18f
                                val w = (size.width - 2 * padX).coerceAtLeast(1f)
                                val h = (size.height - 2 * padY).coerceAtLeast(1f)
                                val step = w / (j.samples.size - 1).coerceAtLeast(1)
                                val pts = j.samples.mapIndexed { idx, v ->
                                    val x = padX + idx * step
                                    if (v == null) {
                                        drawLine(Color(0xFFEF4444), Offset(x, padY), Offset(x, size.height - padY), strokeWidth = 3f)
                                        null
                                    } else {
                                        val y = size.height - padY - ((v / maxV) * h).toFloat()
                                        Offset(x, y)
                                    }
                                }
                                for (i in 1 until pts.size) {
                                    val a = pts[i - 1]
                                    val b = pts[i]
                                    if (a != null && b != null) drawLine(Color(0xFF38BDF8), a, b, strokeWidth = 4f)
                                }
                                pts.filterNotNull().forEach { pt -> drawCircle(Color(0xFF38BDF8), radius = 6f, center = pt) }
                            }
                        }
                    }
                }
            }
            5 -> {
                val detectedServers = remember(state.hosts) {
                    state.hosts.filter { h -> h.services.any { it.port == SpeedTest.DEFAULT_PORT || it.port == 5201 } }
                }
                var srvIp by remember(detectedServers) { mutableStateOf(detectedServers.firstOrNull()?.ip.orEmpty()) }
                var portStr by remember { mutableStateOf(SpeedTest.DEFAULT_PORT.toString()) }
                var busy by remember { mutableStateOf(false) }
                var stRes by remember { mutableStateOf<SpeedTest.SpeedTestResult?>(null) }
                var wanBusy by remember { mutableStateOf(false) }
                var wanRes by remember { mutableStateOf<NetTools.WanSpeedResult?>(null) }

                // 1) WAN Internet Speed & Bufferbloat — works immediately with 1 tap, ZERO setup!
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("1-Tap Internet (WAN) Speed & Bufferbloat Test", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text("No setup needed! Measures your ISP download speed and latency-under-load (Bufferbloat A+ to F). Zero background traffic — only runs when you tap below.", fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Button(
                            enabled = !wanBusy,
                            onClick = {
                                wanBusy = true
                                scope.launch {
                                    wanRes = withContext(Dispatchers.IO) { NetTools.runOptInWanSpeedTest(10_000_000) }
                                    wanBusy = false
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text(if (wanBusy) "Measuring WAN & Bufferbloat..." else "Run Internet Speed & Bufferbloat Test") }
                        wanRes?.let { w ->
                            if (w.error.isNotBlank()) {
                                Text(w.error, color = MaterialTheme.colorScheme.error, fontSize = 12.5.sp)
                            } else {
                                Text("↓ WAN: ${"%.1f".format(w.downloadMbps)} Mbps  •  Bufferbloat Grade: ${w.bufferbloatGrade}", fontWeight = FontWeight.ExtraBold, color = semantic.info, fontSize = 14.sp)
                                Text("${w.bufferbloatNote} (Idle ${w.idleLatencyMs?.let { "%.1f ms".format(it) } ?: "—"} → Loaded ${w.loadedLatencyMs?.let { "%.1f ms".format(it) } ?: "—"})", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }

                // 2) Local LAN-to-LAN Wi-Fi Speed Test — with crystal-clear 2-step setup guide!
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Local LAN / Wi-Fi Throughput Test (Requires PC Server)", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(
                            "How to use (2 steps):\n" +
                                "1. On your Windows/Linux/macOS PC running LANsCAN, open Tools → Toolbox → LAN & WAN Speed and click 'Start Local SpeedTest Server (:5209)' (or run `lanscan --speedtest-server`).\n" +
                                "2. Enter that PC's LAN IP below (not your router IP) and tap Run.",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (detectedServers.isNotEmpty()) {
                            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                detectedServers.forEach { h ->
                                    FilterChip(
                                        selected = srvIp == h.ip,
                                        onClick = { srvIp = h.ip },
                                        label = { Text("Detected: ${h.displayName()} (${h.ip})", fontSize = 11.5.sp) }
                                    )
                                }
                            }
                        }
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = srvIp, onValueChange = { srvIp = it }, label = { Text("LANsCAN Desktop PC IP") }, placeholder = { Text("e.g. 10.10.0.25") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(2f))
                            OutlinedTextField(value = portStr, onValueChange = { portStr = it }, label = { Text("Port") }, singleLine = true, modifier = if (largeText) Modifier.fillMaxWidth() else Modifier.weight(1f))
                        }
                        Button(
                            enabled = !busy && srvIp.isNotBlank(),
                            onClick = {
                                busy = true
                                val p = portStr.toIntOrNull() ?: SpeedTest.DEFAULT_PORT
                                scope.launch {
                                    stRes = withContext(Dispatchers.IO) { SpeedTest.runLanSpeedTest(srvIp.trim(), p, 3.0) }
                                    busy = false
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text(if (busy) "Streaming 3s Up + 3s Down..." else "Run Local LAN Speed Test") }
                        stRes?.let { r ->
                            if (r.error.isNotBlank()) {
                                Text(r.error, color = MaterialTheme.colorScheme.error, fontSize = 12.5.sp)
                            } else {
                                Text(
                                    "↓ Download: ${"%.1f".format(r.downloadMbps)} Mbps   •   ↑ Upload: ${"%.1f".format(r.uploadMbps)} Mbps" +
                                        (r.rttMs?.let { "   •   RTT: ${"%.2f".format(it)} ms" }.orEmpty()),
                                    fontWeight = FontWeight.ExtraBold,
                                    color = semantic.ok,
                                    fontSize = 14.sp
                                )
                            }
                        }
                    }
                }
            }
            6 -> {
                val ctx = androidx.compose.ui.platform.LocalContext.current
                var samples by remember { mutableStateOf<List<Int>>(emptyList()) }
                var liveEnv by remember { mutableStateOf(state.env) }
                var heatmapPins by remember { mutableStateOf<List<WifiHeatmap.HeatmapSample>>(emptyList()) }
                val hmGrid = remember(heatmapPins) {
                    if (heatmapPins.size >= 3) WifiHeatmap.interpolateGrid(heatmapPins, cols = 28, rows = 20) else emptyList()
                }
                val hmSummary = remember(heatmapPins) { WifiHeatmap.summarize(heatmapPins) }

                LaunchedEffect(isVisible) {
                    while (isVisible) {
                        val cur = withContext(Dispatchers.IO) { NetworkEnv.detectActiveNetwork(ctx) }
                        liveEnv = cur
                        cur?.wifiRssiDbm?.let { rssi ->
                            samples = (samples + rssi).takeLast(30)
                        }
                        delay(1000L)
                    }
                }
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Live Wi-Fi Link & Signal Stability Monitor (Zero Location Perm)", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        val e = liveEnv
                        Text(
                            "RSSI: ${e?.wifiRssiDbm?.let { "$it dBm" } ?: "—"}  •  Link: ${e?.wifiLinkSpeedMbps?.let { "$it Mbps" } ?: "—"}  •  Ch: ${e?.wifiChannel ?: "—"} (${e?.wifiFrequencyMhz?.let { "$it MHz" } ?: "—"})  •  ${e?.wifiStandard.orEmpty()}",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp
                        )
                        Canvas(modifier = Modifier.fillMaxWidth().height(110.dp)
                            .semantics { contentDescription = "Wi-Fi signal graph, ${samples.size} samples; current signal ${e?.wifiRssiDbm?.let { "$it dBm" } ?: "unavailable"}." }
                            .background(Color(0xFF0B1120), RoundedCornerShape(8.dp))) {
                            if (samples.isNotEmpty()) {
                                val padX = 16f; val padY = 16f
                                val w = (size.width - 2 * padX).coerceAtLeast(1f)
                                val h = (size.height - 2 * padY).coerceAtLeast(1f)
                                val step = w / (samples.size - 1).coerceAtLeast(1)
                                val pts = samples.mapIndexed { i, dbm ->
                                    val clamped = dbm.coerceIn(-95, -30)
                                    val frac = (clamped - (-95f)) / 65f
                                    Offset(padX + i * step, size.height - padY - frac * h)
                                }
                                for (i in 1 until pts.size) {
                                    drawLine(Color(0xFF22C55E), pts[i - 1], pts[i], strokeWidth = 4f)
                                }
                                pts.forEach { pt -> drawCircle(Color(0xFF4ADE80), radius = 5f, center = pt) }
                            }
                        }
                    }
                }

                // Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Painter
                var activeRoomLabel by remember { mutableStateOf("Router/AP") }
                val currentRssi by rememberUpdatedState(liveEnv?.wifiRssiDbm)
                val currentRoom by rememberUpdatedState(activeRoomLabel)
                var showPositionControls by remember { mutableStateOf(false) }
                var pinX by remember { mutableFloatStateOf(0.5f) }
                var pinY by remember { mutableFloatStateOf(0.5f) }
                val summaryText = heatmapSummaryText(hmSummary)
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Column(Modifier.fillMaxWidth()) {
                            Text("2D Wi-Fi Floorplan Heatmap Painter", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                TextButton(enabled = heatmapPins.isNotEmpty(), onClick = { heatmapPins = heatmapPins.dropLast(1) }) { Text("Undo", fontSize = 12.sp) }
                                TextButton(enabled = heatmapPins.isNotEmpty(), onClick = { heatmapPins = emptyList() }) { Text("Clear", fontSize = 12.sp) }
                            }
                        }
                        if (heatmapPins.size < 2) {
                            Text(
                                "How to map your Wi-Fi (3 steps):\n" +
                                    "1. Stand next to your Router/AP first and tap its position on the grid.\n" +
                                    "2. Walk to each room, wait 3 seconds for dBm above to settle, pick a room tag below, and tap your spot.\n" +
                                    "3. After 5–8 pins, Green = Strong, Yellow = Fair, Red = Dead Zone.",
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("Router/AP", "Living", "Office", "Bedroom", "Kitchen", "Hallway").forEach { rm ->
                                FilterChip(selected = activeRoomLabel == rm, onClick = { activeRoomLabel = rm }, label = { Text(rm, fontSize = 11.5.sp) })
                            }
                        }
                        Text(
                            summaryText,
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (liveEnv?.wifiRssiDbm == null) {
                            Text("Wi-Fi signal is unavailable; a heatmap pin cannot be recorded until a signal reading is available.", color = semantic.warning)
                        }
                        Canvas(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp)
                                .semantics {
                                    contentDescription = "Wi-Fi heatmap. $summaryText Use position controls to record a reading without tapping the map."
                                }
                                .background(Color(0xFF0B1120), RoundedCornerShape(10.dp))
                                .pointerInput(Unit) {
                                    detectTapGestures { pos ->
                                        val nx = (pos.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                        val ny = (pos.y / size.height.coerceAtLeast(1)).coerceIn(0f, 1f)
                                        currentRssi?.let { curRssi ->
                                            heatmapPins = heatmapPins + WifiHeatmap.HeatmapSample(nx, ny, curRssi, currentRoom)
                                        }
                                    }
                                }
                        ) {
                            // Room grid lines
                            val gx = size.width / 6f
                            val gy = size.height / 4f
                            for (i in 1..5) drawLine(Color(0xFF1E293B), Offset(gx * i, 0f), Offset(gx * i, size.height), 1.5f)
                            for (j in 1..3) drawLine(Color(0xFF1E293B), Offset(0f, gy * j), Offset(size.width, gy * j), 1.5f)

                            if (hmGrid.isNotEmpty()) {
                                val rows = hmGrid.size
                                val cols = hmGrid[0].size
                                val cw = size.width / cols
                                val ch = size.height / rows
                                for (r in 0 until rows) {
                                    for (c in 0 until cols) {
                                        drawRect(
                                            color = Color(WifiHeatmap.rssiToArgb(hmGrid[r][c], alpha = 155)),
                                            topLeft = Offset(c * cw, r * ch),
                                            size = Size(cw + 1f, ch + 1f)
                                        )
                                    }
                                }
                            }
                            heatmapPins.forEach { pin ->
                                val cx = pin.x * size.width
                                val cy = pin.y * size.height
                                drawCircle(Color.White, radius = 9f, center = Offset(cx, cy))
                                drawCircle(Color(WifiHeatmap.rssiToArgb(pin.rssiDbm.toDouble(), alpha = 255)), radius = 6.5f, center = Offset(cx, cy))
                            }
                        }
                        Text("Walk room-to-room and tap your position on the floorplan grid above to pin live Wi-Fi dBm (vendor-neutral — works with any router/AP).", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        OutlinedButton(onClick = { showPositionControls = !showPositionControls }) {
                            Text(if (showPositionControls) "Hide position controls" else "Set position without the map")
                        }
                        if (showPositionControls) {
                            Text("Horizontal position: ${(pinX * 100).toInt()}% from left")
                            Slider(value = pinX, onValueChange = { pinX = it }, modifier = Modifier.semantics { contentDescription = "Horizontal position from left" })
                            Text("Vertical position: ${(pinY * 100).toInt()}% from top")
                            Slider(value = pinY, onValueChange = { pinY = it }, modifier = Modifier.semantics { contentDescription = "Vertical position from top" })
                            Button(enabled = currentRssi != null, onClick = {
                                currentRssi?.let { heatmapPins = heatmapPins + WifiHeatmap.HeatmapSample(pinX, pinY, it, currentRoom) }
                            }) { Text("Record current reading") }
                        }
                        if (heatmapPins.isNotEmpty()) {
                            Text("Recorded readings", fontWeight = FontWeight.SemiBold)
                            heatmapPins.forEachIndexed { index, pin ->
                                Text("${index + 1}. ${pin.label}: ${pin.rssiDbm} dBm, ${(pin.x * 100).toInt()}% from left, ${(pin.y * 100).toInt()}% from top")
                            }
                        }
                    }
                }
            }
            7 -> {
                var mdnsFilter by remember { mutableStateOf("") }
                val entries = remember(state.hosts, mdnsFilter) {
                    val q = mdnsFilter.trim().lowercase()
                    buildList {
                        for (h in state.hosts) {
                            val txtSummary = h.mdnsTxt.entries.take(8).joinToString(", ") { "${it.key}=${it.value}" }
                            val svcs = if (h.mdnsServices.isNotEmpty()) h.mdnsServices else if (h.mdnsHosts.isNotEmpty()) listOf("mDNS Host (${h.mdnsHosts.first()})") else emptyList()
                            for (svc in svcs) {
                                val blob = "$svc ${h.displayName()} ${h.ip} $txtSummary".lowercase()
                                if (q.isBlank() || q in blob) {
                                    add(Triple(svc, "${h.displayName()} (${h.ip})", txtSummary))
                                }
                            }
                        }
                    }.sortedBy { it.first.lowercase() }
                }
                OutlinedTextField(
                    value = mdnsFilter,
                    onValueChange = { mdnsFilter = it },
                    label = { Text("Filter mDNS / Bonjour services (_airplay, _matter, _http...)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("${entries.size} advertised Bonjour / mDNS service(s) across ${state.hosts.size} hosts", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                if (entries.isEmpty()) {
                    Card(shape = RoundedCornerShape(10.dp)) {
                        Text(
                            when {
                                state.hosts.isEmpty() -> "Run a LAN scan first to browse discovered Bonjour / mDNS services."
                                mdnsFilter.isNotBlank() -> "No discovered Bonjour / mDNS services match this filter."
                                else -> "No Bonjour / mDNS services were discovered in the available scan results."
                            },
                            fontSize = 12.sp,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                } else {
                    entries.take(80).forEach { (svc, hostLbl, txt) ->
                        Card(shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(svc, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                                Text(hostLbl, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                if (txt.isNotBlank()) Text(txt, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}

internal fun heatmapSummaryText(summary: WifiHeatmap.HeatmapSummary): String {
    if (summary.sampleCount == 0) return summary.advice
    val measured = "${summary.sampleCount} readings · Min ${summary.minDbm} dBm · Avg ${"%.1f".format(summary.avgDbm)} dBm · Max ${summary.maxDbm} dBm"
    val strong = summary.strongPct
    val fair = summary.fairPct
    val weak = summary.weakPct
    val estimate = if (strong != null && fair != null && weak != null) {
        "\nEstimated grid: Strong ${"%.0f".format(strong)}% · Fair ${"%.0f".format(fair)}% · Weak ${"%.0f".format(weak)}%"
    } else ""
    return "$measured$estimate\n${summary.advice}"
}

@Composable
private fun SpyCheckTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit
) {
    val semantic = LocalLanScanSemantics.current
    val scope = rememberCoroutineScope()
    var probing by remember { mutableStateOf(false) }
    var extraPorts by remember(state.hubResultsTarget) { mutableStateOf<Map<String, List<Int>>>(emptyMap()) }
    val report = remember(state.hosts, extraPorts, state.env, state.hubResultsTarget, state.hubResultsGateway) {
        SpyCheck.analyzeHiddenCameras(
            hosts = state.hosts,
            extraPorts = extraPorts,
            localIp = state.resultsLocalIp(),
            gatewayIp = state.resultsGateway()
        )
    }
    val verdictCol = parseHexColor(report.verdictHex)

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Card(
            border = BorderStroke(2.dp, verdictCol),
            colors = CardDefaults.cardColors(containerColor = verdictCol.copy(alpha = 0.12f)),
            shape = RoundedCornerShape(12.dp)
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    if (report.high.isEmpty() && report.medium.isEmpty()) {
                        if (report.totalChecked == 0) "NO DEVICES CHECKED" else "NO SIGNATURES FOUND"
                    } else report.verdict,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 18.sp
                )
                if (report.high.isEmpty() && report.medium.isEmpty()) {
                    Text("No camera-related signatures found among ${report.totalChecked} active host(s).", fontSize = 12.5.sp)
                } else {
                    Text(report.summary, fontSize = 12.5.sp)
                }
                Text("Network checks can miss offline, SD-card-only, cellular, or hidden wired cameras. Physically inspect the area when privacy matters.", fontSize = 12.sp)
                Text("Deep probing checks up to 128 active devices.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (state.showsHubResults()) {
                    Text("Deep probing is unavailable for Hub results because this phone may not reach the Hub's network. Run a local scan to probe from this phone.", fontSize = 12.sp, color = semantic.warning)
                }
                Button(
                    enabled = !probing && state.hosts.isNotEmpty() && !state.showsHubResults(),
                    onClick = {
                        // Demo addresses are invented; never send real probes to them.
                        if (state.demoData) return@Button
                        probing = true
                        val ips = state.hosts.filter { it.diffStatus != DiffStatus.OFFLINE && it.ip != state.env?.localIp }.map { it.ip }
                        scope.launch {
                            extraPorts = SpyCheck.probeSpycamPorts(ips)
                            probing = false
                        }
                    }
                ) {
                    Text(if (probing) "Probing covert camera ports..." else "Deep-Probe Covert Camera Ports (${SpyCheck.SPYCAM_PORTS.size} ports)")
                }
            }
        }

        val flagged = report.high + report.medium
        if (flagged.isNotEmpty()) {
            Text("Flagged Devices (${flagged.size})", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            flagged.forEach { d ->
                val col = if (d.level == "high") semantic.danger else semantic.warning
                val matchHost = state.hosts.firstOrNull { it.ip == d.ip }
                Card(
                    border = BorderStroke(1.dp, col.copy(alpha = 0.7f)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().clickable(enabled = matchHost != null) { matchHost?.let(onSelectHost) }
                ) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                            Text("${d.name} (${d.ip})", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text(if (d.level == "high") "HIGH" else "REVIEW", color = col, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                        }
                        Text("Vendor: ${d.vendor}  •  MAC: ${d.mac}", fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        d.reasons.forEach { r -> Text("• $r", fontSize = 12.sp) }
                    }
                }
            }
        }

        Card(shape = RoundedCornerShape(10.dp)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Physical Privacy Inspection Tips", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                report.tips.forEach { tip -> Text("• $tip", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
        }
    }
}
