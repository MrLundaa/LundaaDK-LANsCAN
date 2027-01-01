package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CenterFocusStrong
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ZoomIn
import androidx.compose.material.icons.filled.ZoomOut
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import kotlin.math.ceil
import kotlin.math.sqrt

private data class TopoNode(
    val host: HostRecord,
    val rect: Rect
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TopologyScreen(
    hosts: List<HostRecord>,
    gatewayIp: String,
    categoryColorOf: (HostRecord) -> Color,
    onSelectHost: (HostRecord) -> Unit,
    onClose: () -> Unit
) {
    val ctx = LocalContext.current
    val prefs = remember { AppPreferences(ctx) }
    var overrides by remember { mutableStateOf(prefs.getTopologyLinks()) }
    var editingHost by remember { mutableStateOf<HostRecord?>(null) }

    val activeHosts = remember(hosts) { hosts.filter { it.diffStatus != DiffStatus.OFFLINE } }
    val totalFwds = remember(activeHosts) { activeHosts.sumOf { it.upnpForwards.size } }

    var scale by remember { mutableFloatStateOf(0.85f) }
    var pan by remember { mutableStateOf(Offset.Zero) }

    val gwHost = remember(activeHosts, gatewayIp) {
        activeHosts.firstOrNull { gatewayIp.isNotBlank() && it.ip == gatewayIp }
            ?: activeHosts.firstOrNull { it.category == DeviceCategory.ROUTER_GW }
    }
    val infraHosts = remember(activeHosts, gwHost) {
        activeHosts.filter { it !== gwHost && it.category in setOf(DeviceCategory.SWITCH_AP, DeviceCategory.ROUTER_GW, DeviceCategory.DNS_SERVER) }
    }
    val clientHosts = remember(activeHosts, gwHost, infraHosts) {
        activeHosts.filter { it !== gwHost && it !in infraHosts }.sortedWith(compareBy({ it.category.ordinal }, { it.ipNumeric() }))
    }
    val topologyNodes = remember(gwHost, infraHosts, clientHosts) {
        val result = mutableListOf<TopoNode>()
        val nodeW = 240f
        val nodeH = 74f
        fun add(host: HostRecord, x: Float, y: Float) {
            result.add(TopoNode(host, Rect(x - nodeW / 2f, y - nodeH / 2f, x + nodeW / 2f, y + nodeH / 2f)))
        }

        gwHost?.let { add(it, 0f, 140f) }
        val infraY = 300f
        if (infraHosts.isNotEmpty()) {
            val gap = 270f
            val startX = -((infraHosts.size - 1) * gap) / 2f
            infraHosts.forEachIndexed { index, host -> add(host, startX + index * gap, infraY) }
        }
        val clientY0 = if (infraHosts.isNotEmpty()) 470f else 300f
        val columns = ceil(sqrt(clientHosts.size.coerceAtLeast(1) * 1.4)).toInt().coerceIn(3, 6)
        val colGap = 265f
        val rowGap = 104f
        clientHosts.forEachIndexed { index, host ->
            val row = index / columns
            val column = index % columns
            val rowLength = minOf(columns, clientHosts.size - row * columns)
            val startX = -((rowLength - 1) * colGap) / 2f
            add(host, startX + column * colGap, clientY0 + row * rowGap)
        }
        result
    }

    // Long-press Edit Link Dialog (Upstream Switch/AP + Wired LAN vs Wireless Wi-Fi + Port Label)
    editingHost?.let { target ->
        val gwIp = gwHost?.ip.orEmpty()
        val cur = overrides[target.ip]
        val defaultParent = cur?.parentIp?.ifBlank { gwIp } ?: target.upstreamSwitchIp.ifBlank { gwIp }
        val defaultType = cur?.linkType ?: if (target.upstreamSwitchIp.isBlank() && target.category in setOf(DeviceCategory.MOBILE, DeviceCategory.SMARTHOME, DeviceCategory.TV_STREAMING, DeviceCategory.AUDIO_AV, DeviceCategory.CAMERA_SEC)) "wifi" else "lan"
        var chosenParent by remember(target.ip) { mutableStateOf(defaultParent) }
        var chosenType by remember(target.ip) { mutableStateOf(defaultType) }
        var portLabel by remember(target.ip) { mutableStateOf(cur?.portLabel ?: target.upstreamPortName) }

        val parents = remember(activeHosts, target.ip) {
            activeHosts.filter { it.ip != target.ip && it.category in setOf(DeviceCategory.ROUTER_GW, DeviceCategory.SWITCH_AP, DeviceCategory.DNS_SERVER, DeviceCategory.SERVER) }
        }

        AlertDialog(
            onDismissRequest = { editingHost = null },
            title = { Text("Edit Connection — ${target.displayName()}", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Connection Type:", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(selected = chosenType == "lan", onClick = { chosenType = "lan" }, label = { Text("Wired (LAN)") })
                        FilterChip(selected = chosenType == "wifi", onClick = { chosenType = "wifi" }, label = { Text("Wireless (Wi-Fi)") })
                    }
                    Text("Connected Upstream To:", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        parents.forEach { p ->
                            FilterChip(
                                selected = chosenParent == p.ip,
                                onClick = { chosenParent = p.ip },
                                label = { Text("${p.displayName().take(15)} (${p.ip})", fontSize = 11.5.sp) }
                            )
                        }
                    }
                    OutlinedTextField(
                        value = portLabel,
                        onValueChange = { portLabel = it },
                        label = { Text("Port / AP Label (e.g. Port 4, Living Room AP)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    prefs.saveTopologyLink(target.ip, chosenParent, chosenType, portLabel)
                    overrides = prefs.getTopologyLinks()
                    editingHost = null
                }) { Text("Save Link") }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (target.ip in overrides) {
                        TextButton(onClick = {
                            prefs.clearTopologyLink(target.ip)
                            overrides = prefs.getTopologyLinks()
                            editingHost = null
                        }) { Text("Reset") }
                    }
                    TextButton(onClick = { editingHost = null }) { Text("Cancel") }
                }
            }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Network Topology Map", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            "${activeHosts.size} hosts • Tap to inspect · Long-press any device to edit LAN/Wi-Fi & Switch",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onClose) { Icon(Icons.Default.Close, contentDescription = "Close") }
                },
                actions = {
                    IconButton(onClick = { scale = (scale * 1.2f).coerceAtMost(2.5f) }) {
                        Icon(Icons.Default.ZoomIn, contentDescription = "Zoom In")
                    }
                    IconButton(onClick = { scale = (scale / 1.2f).coerceAtLeast(0.35f) }) {
                        Icon(Icons.Default.ZoomOut, contentDescription = "Zoom Out")
                    }
                    IconButton(onClick = { scale = 0.85f; pan = Offset.Zero }) {
                        Icon(Icons.Default.CenterFocusStrong, contentDescription = "Reset")
                    }
                }
            )
        }
    ) { pad ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .background(Color(0xFF0B1120))
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .pointerInput(Unit) {
                        detectTransformGestures { _, gesturePan, gestureZoom, _ ->
                            scale = (scale * gestureZoom).coerceIn(0.35f, 2.5f)
                            pan += gesturePan
                        }
                    }
                    .pointerInput(topologyNodes, scale, pan) {
                        detectTapGestures(
                            onTap = { tap ->
                                val cx = size.width / 2f
                                val worldX = (tap.x - cx - pan.x) / scale
                                val worldY = (tap.y - 80f - pan.y) / scale
                                val hit = topologyNodes.firstOrNull { it.rect.contains(Offset(worldX, worldY)) }
                                if (hit != null) onSelectHost(hit.host)
                            },
                            onLongPress = { tap ->
                                val cx = size.width / 2f
                                val worldX = (tap.x - cx - pan.x) / scale
                                val worldY = (tap.y - 80f - pan.y) / scale
                                val hit = topologyNodes.firstOrNull { it.rect.contains(Offset(worldX, worldY)) }
                                if (hit != null) editingHost = hit.host
                            }
                        )
                    }
            ) {
                val originX = size.width / 2f + pan.x
                val originY = 80f + pan.y
                fun toScreen(wx: Float, wy: Float) = Offset(originX + wx * scale, originY + wy * scale)

                val nodeW = 240f
                val nodeH = 74f
                val dashEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f)

                val textPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = android.graphics.Color.WHITE
                    textSize = 24f * scale
                    isFakeBoldText = true
                }
                val subPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = 0xFF94A3B8.toInt()
                    textSize = 18f * scale
                }

                // Tier 0: Internet / WAN Cloud
                val inetPos = toScreen(0f, 0f)
                drawRoundRect(
                    color = Color(0xFF1E293B),
                    topLeft = Offset(inetPos.x - 105f * scale, inetPos.y - 28f * scale),
                    size = Size(210f * scale, 56f * scale),
                    cornerRadius = CornerRadius(28f * scale, 28f * scale)
                )
                drawRoundRect(
                    color = Color(0xFF38BDF8),
                    topLeft = Offset(inetPos.x - 105f * scale, inetPos.y - 28f * scale),
                    size = Size(210f * scale, 56f * scale),
                    cornerRadius = CornerRadius(28f * scale, 28f * scale),
                    style = Stroke(width = 2.5f * scale)
                )
                drawContext.canvas.nativeCanvas.drawText("Internet / WAN", inetPos.x - 75f * scale, inetPos.y + 8f * scale, textPaint)

                fun drawHostCard(h: HostRecord, wx: Float, wy: Float) {
                    val catCol = categoryColorOf(h)
                    val borderCol = when {
                        h.riskLevel == RiskLevel.CRITICAL -> Color(0xFFEF4444)
                        h.riskLevel == RiskLevel.HIGH -> Color(0xFFF97316)
                        h.riskLevel == RiskLevel.MEDIUM || h.upnpForwards.isNotEmpty() -> Color(0xFFF59E0B)
                        else -> catCol
                    }
                    val worldRect = Rect(wx - nodeW / 2f, wy - nodeH / 2f, wx + nodeW / 2f, wy + nodeH / 2f)
                    val tl = toScreen(worldRect.left, worldRect.top)
                    val sz = Size(nodeW * scale, nodeH * scale)
                    drawRoundRect(Color(0xFF111C32), tl, sz, CornerRadius(12f * scale, 12f * scale))
                    drawRoundRect(catCol, tl, Size(8f * scale, nodeH * scale), CornerRadius(4f * scale, 4f * scale))
                    drawRoundRect(borderCol, tl, sz, CornerRadius(12f * scale, 12f * scale), style = Stroke(width = (if (h.riskLevel.order >= 2) 3.2f else 2f) * scale))
                    val nc = drawContext.canvas.nativeCanvas
                    nc.drawText(h.displayName().take(18), tl.x + 16f * scale, tl.y + 30f * scale, textPaint)
                    nc.drawText(h.ip, tl.x + 16f * scale, tl.y + 56f * scale, subPaint)
                }

                // Tier 1: Primary Gateway
                val gwY = 140f
                drawLine(Color(0xFF38BDF8), toScreen(0f, 28f), toScreen(0f, gwY - nodeH / 2f), strokeWidth = 3f * scale)
                val posByIp = mutableMapOf<String, Pair<Float, Float>>()
                if (gwHost != null) {
                    posByIp[gwHost.ip] = 0f to gwY
                    drawHostCard(gwHost, 0f, gwY)
                }

                // Tier 2: Managed Switches, APs, DNS & Secondary Shadow NAT Routers
                val infraY = 300f
                if (infraHosts.isNotEmpty()) {
                    val gap = 270f
                    val startX = -((infraHosts.size - 1) * gap) / 2f
                    infraHosts.forEachIndexed { i, h ->
                        val cx = startX + i * gap
                        posByIp[h.ip] = cx to infraY
                        val ov = overrides[h.ip]
                        val parentPt = ov?.parentIp?.let { posByIp[it] } ?: (0f to gwY)
                        val isShadow = h.category == DeviceCategory.ROUTER_GW
                        val isWifi = ov?.linkType == "wifi"
                        drawLine(
                            color = when {
                                isShadow -> Color(0xFFF59E0B)
                                isWifi -> Color(0xFFA855F7)
                                else -> Color(0xFF0EA5E9)
                            },
                            start = toScreen(parentPt.first, parentPt.second + nodeH / 2f),
                            end = toScreen(cx, infraY - nodeH / 2f),
                            strokeWidth = 2.4f * scale,
                            pathEffect = if (isShadow || isWifi) dashEffect else null
                        )
                        drawHostCard(h, cx, infraY)
                    }
                }

                // Tier 3: Clients grid (uses manual overrides OR SNMP switch ports OR Wi-Fi heuristics!)
                val clientY0 = if (infraHosts.isNotEmpty()) 470f else 300f
                val cols = ceil(sqrt(clientHosts.size.coerceAtLeast(1) * 1.4)).toInt().coerceIn(3, 6)
                val colGap = 265f
                val rowGap = 104f
                val portPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = 0xFF4ADE80.toInt()
                    textSize = 15f * scale
                }
                val wifiPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = 0xFFD8B4FE.toInt()
                    textSize = 15f * scale
                }
                clientHosts.forEachIndexed { idx, h ->
                    val row = idx / cols
                    val ci = idx % cols
                    val rowLen = minOf(cols, clientHosts.size - row * cols)
                    val sx = -((rowLen - 1) * colGap) / 2f
                    val cx = sx + ci * colGap
                    val cy = clientY0 + row * rowGap

                    val ov = overrides[h.ip]
                    val parentIp = ov?.parentIp?.ifBlank { h.upstreamSwitchIp } ?: h.upstreamSwitchIp
                    val isWifi = (ov?.linkType == "wifi") || (ov == null && parentIp.isBlank() && h.category in setOf(DeviceCategory.MOBILE, DeviceCategory.SMARTHOME, DeviceCategory.TV_STREAMING, DeviceCategory.AUDIO_AV, DeviceCategory.CAMERA_SEC))
                    val lblText = ov?.portLabel?.ifBlank { if (isWifi) "Wi-Fi" else "" } ?: h.upstreamPortName.ifBlank { if (isWifi) "Wi-Fi" else "" }

                    val parentPos = posByIp[parentIp] ?: posByIp[gwHost?.ip.orEmpty()] ?: (0f to gwY)
                    val p1 = toScreen(parentPos.first, parentPos.second + nodeH / 2f)
                    val p2 = toScreen(cx, cy - nodeH / 2f)
                    val edgeCol = when {
                        isWifi -> Color(0xFFA855F7)
                        parentIp.isNotBlank() -> Color(0xFF22C55E)
                        else -> Color(0xFF334155)
                    }
                    drawLine(
                        color = edgeCol,
                        start = p1,
                        end = p2,
                        strokeWidth = (if (parentIp.isNotBlank() || isWifi) 2.2f else 1.5f) * scale,
                        pathEffect = if (isWifi) dashEffect else null
                    )
                    if (lblText.isNotBlank()) {
                        drawContext.canvas.nativeCanvas.drawText(
                            lblText.take(16),
                            (p1.x + p2.x) / 2f - 24f * scale,
                            (p1.y + p2.y) / 2f,
                            if (isWifi) wifiPaint else portPaint
                        )
                    }
                    if (h.upnpForwards.isNotEmpty()) {
                        drawLine(Color(0xFFF97316), p2, toScreen(0f, 28f), strokeWidth = 2f * scale, pathEffect = dashEffect)
                    }
                    drawHostCard(h, cx, cy)
                }
            }

            // Bottom legend bar
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(12.dp),
                shape = RoundedCornerShape(14.dp),
                color = Color(0xDD111C32)
            ) {
                Text(
                    "Solid Green = Wired LAN · Dashed Purple = Wi-Fi · Long-press any device to edit connection" +
                        if (totalFwds > 0) " · Orange = $totalFwds WAN Fwd" else "",
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    fontSize = 11.5.sp,
                    color = Color(0xFFCBD5E1)
                )
            }
        }
    }
}
