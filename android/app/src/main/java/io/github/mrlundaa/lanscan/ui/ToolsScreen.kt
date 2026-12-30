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
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.engine.NetTools
import io.github.mrlundaa.lanscan.engine.SpyCheck
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Unified Android Sysadmin Tools Screen:
 * Tab 0: Visual /24 IPAM Subnet Utilization Heatmap Grid + Next Free Static IP
 * Tab 1: Built-in Diagnostic Toolbox (DNS + SPF/DMARC, Traceroute, WHOIS/CGNAT, Subnet Calc, Latency/Jitter)
 * Tab 2: 1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Check
 */
@Composable
fun ToolsScreen(
    state: MainUiState,
    onSelectHost: (HostRecord) -> Unit,
    onOpenTopology: () -> Unit,
    onCopy: (String, String) -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }

    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = subTab) {
            Tab(selected = subTab == 0, onClick = { subTab = 0 }, text = { Text("IPAM Grid", fontSize = 12.5.sp) }, icon = { Icon(Icons.Default.GridView, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 1, onClick = { subTab = 1 }, text = { Text("Net Tools", fontSize = 12.5.sp) }, icon = { Icon(Icons.Default.Speed, null, Modifier.size(16.dp)) })
            Tab(selected = subTab == 2, onClick = { subTab = 2 }, text = { Text("Spy-Cam", fontSize = 12.5.sp) }, icon = { Icon(Icons.Default.Shield, null, Modifier.size(16.dp)) })
        }

        when (subTab) {
            0 -> IpamGridTab(state, onSelectHost, onOpenTopology, onCopy)
            1 -> NetToolsTab(state, onCopy)
            2 -> SpyCheckTab(state, onSelectHost)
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
    val prefixes = remember(state.hosts, state.targetRange) {
        val set = linkedSetOf<String>()
        state.hosts.forEach { h ->
            val p = h.ip.split('.')
            if (p.size == 4) set.add("${p[0]}.${p[1]}.${p[2]}")
        }
        if (set.isEmpty()) {
            val tok = state.targetRange.replace('-', '/').substringBefore('/').trim()
            val p = tok.split('.')
            if (p.size == 4) set.add("${p[0]}.${p[1]}.${p[2]}") else set.add("192.168.1")
        }
        set.toList()
    }
    var selectedPrefix by remember(prefixes) { mutableStateOf(prefixes.first()) }
    var startOctet by remember { mutableIntStateOf(10) }

    val onlineCnt = remember(byIp, selectedPrefix) {
        (1..254).count { o -> byIp["$selectedPrefix.$o"]?.let { it.diffStatus != DiffStatus.OFFLINE } == true }
    }
    val offlineCnt = remember(byIp, selectedPrefix) {
        (1..254).count { o -> byIp["$selectedPrefix.$o"]?.diffStatus == DiffStatus.OFFLINE }
    }
    val used = onlineCnt + offlineCnt
    val free = (254 - used).coerceAtLeast(0)
    val utilPct = (used / 254.0) * 100.0
    val nextFree = remember(byIp, selectedPrefix, startOctet) {
        ((startOctet..254) + (1 until startOctet)).firstOrNull { "$selectedPrefix.$it" !in byIp }?.let { "$selectedPrefix.$it" }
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
                Text("Online: $onlineCnt  •  Offline baseline: $offlineCnt  •  Free usable: $free / 254", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Next Free Static IP:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Surface(
                        color = Color(0xFF0F291E),
                        shape = RoundedCornerShape(6.dp),
                        modifier = Modifier.clickable(enabled = nextFree != null) { nextFree?.let { onCopy(it, "Free IP") } }
                    ) {
                        Row(Modifier.padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(nextFree ?: "Full", color = Color(0xFF4ADE80), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            if (nextFree != null) Icon(Icons.Default.ContentCopy, null, tint = Color(0xFF4ADE80), modifier = Modifier.size(13.dp))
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

        // 16x16 Heatmap Grid (.0 to .255)
        Card(shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = Color(0xFF0B1120))) {
            Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                for (row in 0 until 16) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                        for (col in 0 until 16) {
                            val octet = row * 16 + col
                            val ip = "$selectedPrefix.$octet"
                            val h = byIp[ip]
                            val bg = when {
                                octet == 0 || octet == 255 -> Color(0xFF0F172A)
                                h == null -> Color(0xFF151E2E)
                                h.diffStatus == DiffStatus.OFFLINE -> Color(0xFF334155)
                                else -> palette.categoryColorForKey(h.effectiveCategoryKey(customIds), state.customCategories)
                            }
                            val border = when {
                                h != null && h.riskLevel.order >= RiskLevel.HIGH.order -> BorderStroke(1.6.dp, Color(0xFFEF4444))
                                h != null && h.riskLevel == RiskLevel.MEDIUM -> BorderStroke(1.4.dp, Color(0xFFF59E0B))
                                else -> null
                            }
                            Surface(
                                color = bg,
                                border = border,
                                shape = RoundedCornerShape(4.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(26.dp)
                                    .clickable(enabled = octet in 1..254) {
                                        if (h != null) onSelectHost(h) else onCopy(ip, "Free IP")
                                    }
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(
                                        "$octet",
                                        fontSize = 9.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = if (h != null) FontWeight.Bold else FontWeight.Normal,
                                        color = if (h != null) Color.White else Color(0xFF64748B),
                                        textAlign = TextAlign.Center
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        Text(
            "Tap any colored host cell to inspect details, or tap any dark free cell to copy its IP.",
            fontSize = 11.5.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun NetToolsTab(
    state: MainUiState,
    onCopy: (String, String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var toolMode by remember { mutableIntStateOf(0) } // 0=DNS, 1=Trace, 2=WHOIS/CGNAT, 3=Subnet, 4=Jitter

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("DNS + SPF", "Traceroute", "WHOIS & CGNAT", "Subnet Calc", "Latency & Jitter").forEachIndexed { idx, lbl ->
                FilterChip(selected = toolMode == idx, onClick = { toolMode = idx }, label = { Text(lbl, fontSize = 12.sp) })
            }
        }

        when (toolMode) {
            0 -> {
                var query by remember { mutableStateOf("cloudflare.com") }
                var server by remember { mutableStateOf(state.env?.dnsServers?.firstOrNull() ?: "1.1.1.1") }
                var busy by remember { mutableStateOf(false) }
                var res by remember { mutableStateOf<NetTools.DnsResult?>(null) }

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

                Card(shape = RoundedCornerShape(10.dp)) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Public IP & CGNAT / Double-NAT Check (Opt-in)", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Button(
                            enabled = !busyPub,
                            onClick = {
                                busyPub = true
                                scope.launch {
                                    pubRes = withContext(Dispatchers.IO) { NetTools.checkPublicIpAndCgnat("") }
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
    val verdictCol = Color(android.graphics.Color.parseColor(report.verdictHex))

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
