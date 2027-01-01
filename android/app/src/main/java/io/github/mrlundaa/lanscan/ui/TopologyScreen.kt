package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics
import kotlin.math.ceil
import kotlin.math.sqrt

private data class TopoNode(
    val host: HostRecord,
    val rect: Rect
)

internal fun zoomPanAroundCenter(pan: Offset, oldScale: Float, newScale: Float, viewportHeight: Float): Offset {
    return zoomPanAroundPoint(pan, oldScale, newScale, Offset(0f, viewportHeight / 2f), 0f)
}

internal fun zoomPanAroundPoint(pan: Offset, oldScale: Float, newScale: Float, anchor: Offset, viewportWidth: Float): Offset {
    val base = Offset(viewportWidth / 2f, 80f)
    val ratio = newScale / oldScale
    return (anchor - base) * (1f - ratio) + pan * ratio
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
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
    var showList by remember { mutableStateOf(false) }
    var viewport by remember { mutableStateOf(IntSize.Zero) }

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
    fun fitGraph() {
        if (viewport.width == 0 || viewport.height == 0) return
        val left = minOf(-105f, topologyNodes.minOfOrNull { it.rect.left } ?: -105f)
        val right = maxOf(105f, topologyNodes.maxOfOrNull { it.rect.right } ?: 105f)
        val top = -28f
        val bottom = maxOf(28f, topologyNodes.maxOfOrNull { it.rect.bottom } ?: 28f)
        scale = minOf(viewport.width / (right - left + 80f), viewport.height / (bottom - top + 80f)).coerceIn(0.05f, 2.5f)
        pan = Offset(-(left + right) * scale / 2f, (viewport.height - (bottom - top) * scale) / 2f - top * scale - 80f)
    }
    LaunchedEffect(topologyNodes, viewport, showList) {
        if (!showList) fitGraph()
    }
    val graphBackground = MaterialTheme.colorScheme.background
    val graphCard = MaterialTheme.colorScheme.surfaceContainer
    val graphText = MaterialTheme.colorScheme.onSurface
    val graphSubText = MaterialTheme.colorScheme.onSurfaceVariant
    val graphAccent = MaterialTheme.colorScheme.primary
    val semantic = LocalLanScanSemantics.current
    fun zoomBy(factor: Float) {
        val next = (scale * factor).coerceIn(0.05f, 2.5f)
        pan = zoomPanAroundCenter(pan, scale, next, viewport.height.toFloat())
        scale = next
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
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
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
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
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
                    Text("Topology", fontWeight = FontWeight.Bold, maxLines = 1)
                },
                navigationIcon = {
                    IconButton(onClick = onClose) { Icon(Icons.Default.Close, contentDescription = "Close") }
                },
                actions = {
                    TextButton(onClick = { showList = !showList }) { Text(if (showList) "Map" else "Device list") }
                }
            )
        }
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad)) {
            if (showList) {
                Text("${activeHosts.size} active devices", modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
                LazyColumn(contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(activeHosts, key = { it.ip }) { host ->
                        val override = overrides[host.ip]
                        val parentIp = override?.parentIp?.ifBlank { host.upstreamSwitchIp.ifBlank { gwHost?.ip.orEmpty() } }
                            ?: host.upstreamSwitchIp.ifBlank { gwHost?.ip.orEmpty() }
                        val parent = activeHosts.firstOrNull { it.ip == parentIp }
                        val inferredWifi = host.upstreamSwitchIp.isBlank() && host.category in setOf(DeviceCategory.MOBILE, DeviceCategory.SMARTHOME, DeviceCategory.TV_STREAMING, DeviceCategory.AUDIO_AV, DeviceCategory.CAMERA_SEC)
                        val type = override?.linkType ?: if (inferredWifi) "wifi" else "lan"
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(host.displayName(), fontWeight = FontWeight.Bold)
                                Text(host.ip, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text("Risk: ${host.riskLevel.label}")
                                if (host == gwHost) {
                                    Text("Gateway")
                                } else {
                                    val parentLabel = parent?.let { "${it.displayName()} (${it.ip})" } ?: parentIp.ifBlank { "Unknown" }
                                    val inferred = if (override == null && host.upstreamSwitchIp.isBlank()) " (inferred)" else ""
                                    Text("Upstream: $parentLabel$inferred")
                                    Text("Connection: ${if (type == "wifi") "Wi-Fi" else "Wired"}${if (override == null) " (inferred)" else ""}")
                                    val port = override?.portLabel?.ifBlank { host.upstreamPortName } ?: host.upstreamPortName
                                    if (port.isNotBlank()) Text("Port / AP: $port")
                                }
                                TextButton(onClick = { onSelectHost(host) }) { Text("Inspect device") }
                                TextButton(onClick = { editingHost = host }) { Text("Edit connection") }
                            }
                        }
                    }
                }
            } else {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
                IconButton(onClick = { zoomBy(1.2f) }) {
                    Icon(Icons.Default.ZoomIn, contentDescription = "Zoom in")
                }
                IconButton(onClick = { zoomBy(1f / 1.2f) }) {
                    Icon(Icons.Default.ZoomOut, contentDescription = "Zoom out")
                }
                TextButton(onClick = { fitGraph() }) {
                    Icon(Icons.Default.CenterFocusStrong, contentDescription = null)
                    Text("Fit")
                }
            }
            Text("Tap a device to inspect; long-press to edit. Use Device list for accessible details.", modifier = Modifier.padding(horizontal = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(graphBackground)
            ) {
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .semantics { contentDescription = "Network topology map with ${activeHosts.size} active devices. Use Device list for accessible device and connection details." }
                    .onSizeChanged { viewport = it }
                    .pointerInput(Unit) {
                        detectTransformGestures { centroid, gesturePan, gestureZoom, _ ->
                            val next = (scale * gestureZoom).coerceIn(0.05f, 2.5f)
                            pan = zoomPanAroundPoint(pan, scale, next, centroid, size.width.toFloat()) + gesturePan
                            scale = next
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
                    color = graphText.toArgb()
                    textSize = 24f * scale
                    isFakeBoldText = true
                }
                val subPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = graphSubText.toArgb()
                    textSize = 18f * scale
                }

                // Tier 0: Internet / WAN Cloud
                val inetPos = toScreen(0f, 0f)
                drawRoundRect(
                    color = graphCard,
                    topLeft = Offset(inetPos.x - 105f * scale, inetPos.y - 28f * scale),
                    size = Size(210f * scale, 56f * scale),
                    cornerRadius = CornerRadius(28f * scale, 28f * scale)
                )
                drawRoundRect(
                    color = graphAccent,
                    topLeft = Offset(inetPos.x - 105f * scale, inetPos.y - 28f * scale),
                    size = Size(210f * scale, 56f * scale),
                    cornerRadius = CornerRadius(28f * scale, 28f * scale),
                    style = Stroke(width = 2.5f * scale)
                )
                val internetLabel = "Internet / WAN"
                drawContext.canvas.nativeCanvas.drawText(internetLabel, inetPos.x - textPaint.measureText(internetLabel) / 2f, inetPos.y + 8f * scale, textPaint)

                fun drawHostCard(h: HostRecord, wx: Float, wy: Float) {
                    val catCol = categoryColorOf(h)
                    val borderCol = when {
                        h.riskLevel == RiskLevel.CRITICAL || h.riskLevel == RiskLevel.HIGH -> semantic.danger
                        h.riskLevel == RiskLevel.MEDIUM || h.upnpForwards.isNotEmpty() -> semantic.warning
                        else -> graphAccent
                    }
                    val worldRect = Rect(wx - nodeW / 2f, wy - nodeH / 2f, wx + nodeW / 2f, wy + nodeH / 2f)
                    val tl = toScreen(worldRect.left, worldRect.top)
                    val sz = Size(nodeW * scale, nodeH * scale)
                    drawRoundRect(graphCard, tl, sz, CornerRadius(12f * scale, 12f * scale))
                    drawRoundRect(catCol, tl, Size(8f * scale, nodeH * scale), CornerRadius(4f * scale, 4f * scale))
                    drawRoundRect(borderCol, tl, sz, CornerRadius(12f * scale, 12f * scale), style = Stroke(width = (if (h.riskLevel.order >= 2) 3.2f else 2f) * scale))
                    val nc = drawContext.canvas.nativeCanvas
                    val riskLabel = when (h.riskLevel) {
                        RiskLevel.CRITICAL -> "CRIT"
                        RiskLevel.HIGH -> "HIGH"
                        RiskLevel.MEDIUM -> "MED"
                        else -> if (h.upnpForwards.isNotEmpty()) "UPnP" else ""
                    }
                    val riskPaint = android.graphics.Paint(subPaint).apply {
                        color = borderCol.toArgb()
                        isFakeBoldText = true
                        textAlign = android.graphics.Paint.Align.RIGHT
                    }
                    val available = ((nodeW - 32f) * scale - if (riskLabel.isNotEmpty()) riskPaint.measureText(riskLabel) + 8f * scale else 0f).coerceAtLeast(0f)
                    val name = h.displayName()
                    val ellipsis = "…"
                    val visibleName = if (textPaint.measureText(name) <= available) name else {
                        val count = textPaint.breakText(name, true, (available - textPaint.measureText(ellipsis)).coerceAtLeast(0f), null)
                        if (count > 0) name.take(count) + ellipsis else ""
                    }
                    nc.drawText(visibleName, tl.x + 16f * scale, tl.y + 30f * scale, textPaint)
                    if (riskLabel.isNotEmpty()) {
                        nc.drawText(riskLabel, tl.x + (nodeW - 8f) * scale, tl.y + 30f * scale, riskPaint)
                    }
                    nc.drawText(h.ip, tl.x + 16f * scale, tl.y + 56f * scale, subPaint)
                }

                // Tier 1: Primary Gateway
                val gwY = 140f
                if (gwHost != null) {
                    drawLine(graphAccent, toScreen(0f, 28f), toScreen(0f, gwY - nodeH / 2f), strokeWidth = 3f * scale)
                }
                val posByIp = topologyNodes.associate { it.host.ip to (it.rect.center.x to it.rect.center.y) }

                // Tier 2: Managed Switches, APs, DNS & Secondary Shadow NAT Routers
                val infraY = 300f
                if (infraHosts.isNotEmpty()) {
                    val gap = 270f
                    val startX = -((infraHosts.size - 1) * gap) / 2f
                    infraHosts.forEachIndexed { i, h ->
                        val cx = startX + i * gap
                        val ov = overrides[h.ip]
                        val parentIp = ov?.parentIp?.ifBlank { gwHost?.ip.orEmpty() } ?: gwHost?.ip.orEmpty()
                        val parentPt = if (parentIp != h.ip) posByIp[parentIp] else null
                        val isShadow = h.category == DeviceCategory.ROUTER_GW
                        val isWifi = ov?.linkType == "wifi"
                        if (parentPt != null) {
                            drawLine(
                                color = when {
                                    isShadow -> semantic.warning
                                    isWifi -> semantic.wireWifi
                                    else -> semantic.wireLan
                                },
                                start = toScreen(parentPt.first, parentPt.second + nodeH / 2f),
                                end = toScreen(cx, infraY - nodeH / 2f),
                                strokeWidth = 2.4f * scale,
                                pathEffect = if (isShadow || isWifi) dashEffect else null
                            )
                        }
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
                val labels = mutableListOf<Triple<String, Offset, Boolean>>()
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

                    val parentPos = when {
                        parentIp == h.ip -> null
                        parentIp.isBlank() -> posByIp[gwHost?.ip.orEmpty()]
                        else -> posByIp[parentIp]
                    }
                    val p2 = toScreen(cx, cy - nodeH / 2f)
                    val edgeCol = when {
                        isWifi -> semantic.wireWifi
                        parentIp.isNotBlank() -> semantic.wireLan
                        else -> graphSubText
                    }
                    if (parentPos != null) {
                        val p1 = toScreen(parentPos.first, parentPos.second + nodeH / 2f)
                        drawLine(
                            color = edgeCol,
                            start = p1,
                            end = p2,
                            strokeWidth = (if (parentIp.isNotBlank() || isWifi) 2.2f else 1.5f) * scale,
                            pathEffect = if (isWifi) dashEffect else null
                        )
                        if (lblText.isNotBlank()) {
                            labels.add(Triple(lblText.take(16), Offset((p1.x + p2.x) / 2f, (p1.y + p2.y) / 2f), isWifi))
                        }
                    }
                    if (h.upnpForwards.isNotEmpty()) {
                        drawLine(semantic.wireWan, p2, toScreen(0f, 28f), strokeWidth = 2f * scale, pathEffect = dashEffect)
                    }
                }
                labels.forEach { (text, position, wifi) ->
                    val paint = if (wifi) wifiPaint else portPaint
                    paint.color = graphText.toArgb()
                    val width = paint.measureText(text)
                    val fm = paint.fontMetrics
                    val height = fm.descent - fm.ascent + 8f * scale
                    val topLeft = Offset(position.x - width / 2f - 6f * scale, position.y - height / 2f)
                    val labelSize = Size(width + 12f * scale, height)
                    drawRoundRect(graphCard, topLeft, labelSize, CornerRadius(5f * scale))
                    drawRoundRect(graphSubText, topLeft, labelSize, CornerRadius(5f * scale), style = Stroke(width = 1.5f * scale))
                    drawContext.canvas.nativeCanvas.drawText(text, position.x - width / 2f, position.y - (fm.ascent + fm.descent) / 2f, paint)
                }
                topologyNodes.forEach { node -> drawHostCard(node.host, node.rect.center.x, node.rect.center.y) }
            }

            }
            Text(
                "Solid = wired · Dashed purple = Wi-Fi" + if (totalFwds > 0) " · Orange = $totalFwds WAN forwards" else "",
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            }
        }
    }
}
