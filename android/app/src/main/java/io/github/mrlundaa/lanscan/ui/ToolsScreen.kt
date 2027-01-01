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
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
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
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Unified Android Sysadmin Tools Screen:
 * Tab 0: Visual /24 IPAM Subnet Utilization Heatmap Grid + Next Free Static IP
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
    onCopy: (String, String) -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }

    Column(modifier.fillMaxSize()) {
        ScrollableTabRow(selectedTabIndex = subTab, edgePadding = 6.dp) {
            Tab(selected = subTab == 0, onClick = { subTab = 0 }, text = { Text("IPAM Grid", fontSize = 12.sp) }, icon = { Icon(Icons.Default.GridView, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 1, onClick = { subTab = 1 }, text = { Text("Switch Panel", fontSize = 12.sp) }, icon = { Icon(Icons.Default.Dns, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 2, onClick = { subTab = 2 }, text = { Text("Timeline", fontSize = 12.sp) }, icon = { Icon(Icons.Default.History, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 3, onClick = { subTab = 3 }, text = { Text("Net Tools", fontSize = 12.sp) }, icon = { Icon(Icons.Default.Speed, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 4, onClick = { subTab = 4 }, text = { Text("Spy-Cam", fontSize = 12.sp) }, icon = { Icon(Icons.Default.Shield, null, Modifier.size(16.dp)) })
        }

        when (subTab) {
            0 -> IpamGridTab(state, onSelectHost, onOpenTopology, onCopy)
            1 -> SwitchFrontPanelTab(state)
            2 -> TimelineTab(state, onSelectHost, onClearTimeline)
            3 -> NetToolsTab(state, onCopy, isVisible)
            4 -> SpyCheckTab(state, onSelectHost)
        }
    }
}

@Composable
private fun SwitchFrontPanelTab(state: MainUiState) {
    val scope = rememberCoroutineScope()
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
    var showSwitchGuide by remember { mutableStateOf(true) }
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
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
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
            Text(r.summary, fontWeight = FontWeight.Bold, fontSize = 13.sp, color = if (r.error.isNotBlank()) Color(0xFFF59E0B) else MaterialTheme.colorScheme.primary)
            if (r.ports.isNotEmpty()) {
                // Visual Switch Faceplate Grid (4 ports per row on phone)
                Card(shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = Color(0xFF0B1120))) {
                    Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        r.ports.chunked(4).forEach { rowPorts ->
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
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Column(Modifier.padding(6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                            Text(p.name.take(9), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 10.sp, color = Color.White)
                                            Text(if (p.up) p.speedLabel else "DOWN", fontSize = 9.5.sp, color = if (p.up) Color(0xFF4ADE80) else Color(0xFF64748B))
                                            if (p.poeActive) Text("⚡ ${p.poeLabel}", fontSize = 9.sp, color = Color(0xFFFBBF24))
                                            if (p.connectedHosts.isNotEmpty()) Text(p.connectedHosts.first().take(12), fontSize = 8.5.sp, color = Color(0xFFBAE6FD), maxLines = 1)
                                        }
                                    }
                                }
                                repeat(4 - rowPorts.size) { Spacer(Modifier.weight(1f)) }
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
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = oidInput, onValueChange = { oidInput = it }, label = { Text("Root OID") }, singleLine = true, modifier = Modifier.weight(1f))
                    Button(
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

@Composable
private fun TimelineTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit,
    onClearTimeline: () -> Unit
) {
    var mode by remember { mutableIntStateOf(0) } // 0 = Events, 1 = Uptime %
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = mode == 0, onClick = { mode = 0 }, label = { Text("Events (${state.timelineEvents.size})") })
            FilterChip(selected = mode == 1, onClick = { mode = 1 }, label = { Text("Uptime % (${state.hostUptimes.size})") })
            Spacer(Modifier.weight(1f))
            if (mode == 0 && state.timelineEvents.isNotEmpty()) {
                TextButton(onClick = onClearTimeline) { Text("Clear") }
            }
        }

        if (mode == 0) {
            if (state.timelineEvents.isEmpty()) {
                Card(shape = RoundedCornerShape(10.dp)) {
                    Text("No timeline events recorded yet. Run multiple scans to automatically track joins, departures, MAC/port changes, and risk escalations.", fontSize = 12.5.sp, modifier = Modifier.padding(14.dp))
                }
            } else {
                state.timelineEvents.take(100).forEach { ev ->
                    val col = when (ev.severity) {
                        "critical" -> Color(0xFFEF4444)
                        "high" -> Color(0xFFF97316)
                        "medium" -> Color(0xFFF59E0B)
                        else -> Color(0xFF38BDF8)
                    }
                    val matchHost = state.hosts.firstOrNull { it.ip == ev.ip }
                    Card(
                        border = BorderStroke(1.dp, col.copy(alpha = 0.55f)),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth().clickable(enabled = matchHost != null) { matchHost?.let(onSelectHost) }
                    ) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(ev.eventType, color = col, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                                Text(ev.timestamp, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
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
                    val col = if (pct >= 90) Color(0xFF22C55E) else if (pct >= 50) Color(0xFFF59E0B) else Color(0xFFEF4444)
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

@Composable
private fun IpamGridTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit,
    onOpenTopology: () -> Unit,
    onCopy: (String, String) -> Unit
) {
    val palette = LocalLanScanPalette.current
    val customIds = state.validCustomIds()
    val byIp = remember(state.hosts) { state.hosts.associateBy { it.ip } }
    val rangeToDisplay = state.lastScanTargetRange.ifBlank { state.targetRange }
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
        (1..254).count { o -> byIp["$selectedPrefix.$o"]?.let { it.diffStatus != DiffStatus.OFFLINE } == true }
    }
    val offlineCnt = remember(byIp, selectedPrefix) {
        (1..254).count { o -> byIp["$selectedPrefix.$o"]?.diffStatus == DiffStatus.OFFLINE }
    }
    val used = onlineCnt + offlineCnt
    val utilPct = (used / 254.0) * 100.0
    val noResponseCount = remember(byIp, selectedPrefix, scannedRanges, state.scanning) {
        if (state.scanning) 0 else
            (1..254).count { octet ->
                val ip = "$selectedPrefix.$octet"
                ip !in byIp && wasInLastScan(ip)
            }
    }
    val nextCandidate = remember(byIp, selectedPrefix, startOctet, scannedRanges, state.scanning) {
        if (state.scanning) null else
            ((startOctet..254) + (1 until startOctet)).firstOrNull { octet ->
                val ip = "$selectedPrefix.$octet"
                ip !in byIp && wasInLastScan(ip)
            }?.let { "$selectedPrefix.$it" }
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
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                    Text("$selectedPrefix.0/24 Utilization", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text("%.1f%% used".format(utilPct), fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
                }
                Text(
                    "Responding: $onlineCnt  •  Offline baseline: $offlineCnt  •  No response in last scan: $noResponseCount",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Next unobserved candidate:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Surface(
                        color = Color(0xFF1E293B),
                        shape = RoundedCornerShape(6.dp),
                        modifier = Modifier.clickable(enabled = nextCandidate != null) {
                            nextCandidate?.let { onCopy(it, "Candidate IP — verify DHCP before assigning") }
                        }
                    ) {
                        Row(Modifier.padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(nextCandidate ?: "No scanned candidate", color = Color(0xFFCBD5E1), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            if (nextCandidate != null) Icon(Icons.Default.ContentCopy, null, tint = Color(0xFFCBD5E1), modifier = Modifier.size(13.dp))
                        }
                    }
                    Spacer(Modifier.weight(1f))
                    if (state.hosts.isNotEmpty()) {
                        OutlinedButton(onClick = onOpenTopology, contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp), modifier = Modifier.height(30.dp)) {
                            Icon(Icons.Default.Hub, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Topology", fontSize = 11.5.sp)
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(10, 50, 100, 200).forEach { off ->
                        FilterChip(selected = startOctet == off, onClick = { startOctet = off }, label = { Text("from .$off", fontSize = 11.sp) })
                    }
                }
            }
        }

        var compactGrid by remember { mutableStateOf(false) }
        val colsCount = if (compactGrid) 16 else 8
        val rowsCount = 256 / colsCount
        val cellHeight = if (compactGrid) 26.dp else 44.dp
        val cellFontSize = if (compactGrid) 9.sp else 12.sp

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Grid Size:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            FilterChip(selected = !compactGrid, onClick = { compactGrid = false }, label = { Text("Large (8×32 · Finger-friendly)", fontSize = 11.5.sp) })
            FilterChip(selected = compactGrid, onClick = { compactGrid = true }, label = { Text("Compact (16×16)", fontSize = 11.5.sp) })
        }

        // Responsive IPAM Heatmap Grid (.0 to .255) — defaults to big finger-friendly 8x32 cells on phones!
        Card(shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = Color(0xFF0B1120))) {
            Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                for (row in 0 until rowsCount) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        for (col in 0 until colsCount) {
                            val octet = row * colsCount + col
                            val ip = "$selectedPrefix.$octet"
                            val h = byIp[ip]
                            val bg = when {
                                octet == 0 || octet == 255 -> Color(0xFF0F172A)
                                h == null -> Color(0xFF151E2E)
                                h.diffStatus == DiffStatus.OFFLINE -> Color(0xFF334155)
                                else -> palette.categoryColorForKey(h.effectiveCategoryKey(customIds), state.customCategories)
                            }
                            val border = when {
                                h != null && h.riskLevel.order >= RiskLevel.HIGH.order -> BorderStroke(1.8.dp, Color(0xFFEF4444))
                                h != null && h.riskLevel == RiskLevel.MEDIUM -> BorderStroke(1.5.dp, Color(0xFFF59E0B))
                                else -> null
                            }
                            Surface(
                                color = bg,
                                border = border,
                                shape = RoundedCornerShape(6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(cellHeight)
                                    .clickable(enabled = octet in 1..254 && (h != null || wasInLastScan(ip))) {
                                        if (h != null) onSelectHost(h) else onCopy(ip, "Unobserved candidate — verify DHCP before assigning")
                                    }
                            ) {
                                Column(
                                    Modifier.fillMaxSize().padding(horizontal = 2.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.Center
                                ) {
                                    Text(
                                        if (compactGrid) "$octet" else ".$octet",
                                        fontSize = cellFontSize,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = if (h != null) FontWeight.Bold else FontWeight.Normal,
                                        color = if (h != null) Color.White else Color(0xFF64748B),
                                        textAlign = TextAlign.Center
                                    )
                                    if (!compactGrid && h != null) {
                                        Text(
                                            h.displayName().take(6),
                                            fontSize = 8.5.sp,
                                            color = Color.White.copy(alpha = 0.85f),
                                            maxLines = 1,
                                            textAlign = TextAlign.Center
                                        )
                                    } else if (!compactGrid && octet in 1..254) {
                                        Text(
                                            if (wasInLastScan(ip)) "No reply" else "Not scanned",
                                            fontSize = 7.sp,
                                            color = Color(0xFF94A3B8),
                                            maxLines = 1,
                                            textAlign = TextAlign.Center
                                        )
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

@Composable
private fun NetToolsTab(
    state: MainUiState,
    onCopy: (String, String) -> Unit,
    isVisible: Boolean
) {
    val scope = rememberCoroutineScope()
    var toolMode by remember { mutableIntStateOf(0) } // 0=DNS, 1=Trace, 2=WHOIS/CGNAT, 3=Subnet, 4=Jitter

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("DNS + Mail", "Traceroute", "WHOIS & CGNAT", "Subnet Calc", "Jitter", "LAN & WAN Speed", "Wi-Fi & Heatmap", "mDNS Explorer").forEachIndexed { idx, lbl ->
                FilterChip(selected = toolMode == idx, onClick = { toolMode = idx }, label = { Text(lbl, fontSize = 12.sp) })
            }
        }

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
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = server, onValueChange = { server = it }, label = { Text("DNS Server") }, singleLine = true, modifier = Modifier.weight(1f))
                    Button(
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
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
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
                    OutlinedTextField(value = smtpHost, onValueChange = { smtpHost = it }, label = { Text("SMTP Host (:587)") }, singleLine = true, modifier = Modifier.weight(1f))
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

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Target Host / IP") }, singleLine = true, modifier = Modifier.weight(1f))
                    Button(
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

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, label = { Text("WHOIS IP / Domain") }, singleLine = true, modifier = Modifier.weight(1f))
                    Button(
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

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Gateway / LAN Host / IP") }, singleLine = true, modifier = Modifier.weight(1f))
                    Button(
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
                                Text("↓ WAN: ${"%.1f".format(w.downloadMbps)} Mbps  •  Bufferbloat Grade: ${w.bufferbloatGrade}", fontWeight = FontWeight.ExtraBold, color = Color(0xFF38BDF8), fontSize = 14.sp)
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
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(value = srvIp, onValueChange = { srvIp = it }, label = { Text("LANsCAN Desktop PC IP") }, placeholder = { Text("e.g. 10.10.0.25") }, singleLine = true, modifier = Modifier.weight(2f))
                            OutlinedTextField(value = portStr, onValueChange = { portStr = it }, label = { Text("Port") }, singleLine = true, modifier = Modifier.weight(1f))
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
                                    color = Color(0xFF4ADE80),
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
                val hmGrid = remember(heatmapPins) { WifiHeatmap.interpolateGrid(heatmapPins, cols = 28, rows = 20) }
                val hmSummary = remember(heatmapPins) { WifiHeatmap.summarize(heatmapPins) }

                LaunchedEffect(isVisible) {
                    while (isVisible) {
                        val cur = NetworkEnv.detectActiveNetwork(ctx)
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
                        Canvas(modifier = Modifier.fillMaxWidth().height(110.dp).background(Color(0xFF0B1120), RoundedCornerShape(8.dp))) {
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
                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("2D Wi-Fi Floorplan Heatmap Painter", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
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
                            if (hmSummary.sampleCount == 0) hmSummary.advice
                            else "${hmSummary.sampleCount} pins · Strong ${"%.0f".format(hmSummary.strongPct)}% · Fair ${"%.0f".format(hmSummary.fairPct)}% · Weak ${"%.0f".format(hmSummary.weakPct)}%\n${hmSummary.advice}",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Canvas(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp)
                                .background(Color(0xFF0B1120), RoundedCornerShape(10.dp))
                                .pointerInput(liveEnv?.wifiRssiDbm, activeRoomLabel) {
                                    detectTapGestures { pos ->
                                        val nx = (pos.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                        val ny = (pos.y / size.height.coerceAtLeast(1)).coerceIn(0f, 1f)
                                        val curRssi = liveEnv?.wifiRssiDbm ?: -62
                                        heatmapPins = heatmapPins + WifiHeatmap.HeatmapSample(nx, ny, curRssi, activeRoomLabel)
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
                        Text("Run a LAN scan first to browse all advertised Bonjour / mDNS services and TXT records.", fontSize = 12.sp, modifier = Modifier.padding(12.dp))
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

@Composable
private fun SpyCheckTab(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit
) {
    val scope = rememberCoroutineScope()
    var probing by remember { mutableStateOf(false) }
    var extraPorts by remember { mutableStateOf<Map<String, List<Int>>>(emptyMap()) }
    val report = remember(state.hosts, extraPorts, state.env) {
        SpyCheck.analyzeHiddenCameras(
            hosts = state.hosts,
            extraPorts = extraPorts,
            localIp = state.env?.localIp.orEmpty(),
            gatewayIp = state.env?.gatewayIp.orEmpty()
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
                Text(report.verdict, color = verdictCol, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                Text(report.summary, fontSize = 12.5.sp)
                Button(
                    enabled = !probing && state.hosts.isNotEmpty(),
                    onClick = {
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
                val col = if (d.level == "high") Color(0xFFEF4444) else Color(0xFFF59E0B)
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
