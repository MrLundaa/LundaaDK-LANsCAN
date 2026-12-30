package io.github.mrlundaa.lanscan.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import kotlin.math.ceil
import kotlin.math.sqrt

private data class TopoNode(
    val host: HostRecord,
    val rect: Rect,
    val catColor: Color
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
    val activeHosts = remember(hosts) { hosts.filter { it.diffStatus != DiffStatus.OFFLINE } }
    val totalFwds = remember(activeHosts) { activeHosts.sumOf { it.upnpForwards.size } }

    var scale by remember { mutableFloatStateOf(0.85f) }
    var pan by remember { mutableStateOf(Offset.Zero) }
    var nodesState by remember { mutableStateOf<List<TopoNode>>(emptyList()) }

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

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Network Topology Map", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            "${activeHosts.size} active hosts" + if (totalFwds > 0) " • $totalFwds UPnP WAN forward(s)" else " • Pinch/drag to explore, tap any device",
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
                    .pointerInput(nodesState, scale, pan) {
                        detectTapGestures { tap ->
                            val cx = size.width / 2f
                            val worldX = (tap.x - cx - pan.x) / scale
                            val worldY = (tap.y - 80f - pan.y) / scale
                            val hit = nodesState.firstOrNull { it.rect.contains(Offset(worldX, worldY)) }
                            if (hit != null) onSelectHost(hit.host)
                        }
                    }
            ) {
                val originX = size.width / 2f + pan.x
                val originY = 80f + pan.y
                fun toScreen(wx: Float, wy: Float) = Offset(originX + wx * scale, originY + wy * scale)

                val nodeW = 240f
                val nodeH = 74f
                val builtNodes = mutableListOf<TopoNode>()
                val dashEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f)

                val textPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = android.graphics.Color.WHITE
                    textSize = 24f * scale
                    isFakeBoldText = true
                }
                val subPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = android.graphics.Color.parseColor("#94A3B8")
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
                    builtNodes.add(TopoNode(h, worldRect, catCol))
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
                if (gwHost != null) {
                    drawHostCard(gwHost, 0f, gwY)
                }

                // Tier 2: Managed Switches, APs, DNS & Secondary Shadow NAT Routers
                val infraY = 300f
                val infraPosByIp = mutableMapOf<String, Pair<Float, Float>>()
                if (infraHosts.isNotEmpty()) {
                    val gap = 270f
                    val startX = -((infraHosts.size - 1) * gap) / 2f
                    infraHosts.forEachIndexed { i, h ->
                        val cx = startX + i * gap
                        infraPosByIp[h.ip] = cx to infraY
                        val isShadow = h.category == DeviceCategory.ROUTER_GW
                        drawLine(
                            color = if (isShadow) Color(0xFFF59E0B) else Color(0xFF0EA5E9),
                            start = toScreen(0f, gwY + nodeH / 2f),
                            end = toScreen(cx, infraY - nodeH / 2f),
                            strokeWidth = 2.4f * scale,
                            pathEffect = if (isShadow) dashEffect else null
                        )
                        drawHostCard(h, cx, infraY)
                    }
                }

                // Tier 3: Clients grid (uses real SNMP physical switch-to-client edges when mapped!)
                val clientY0 = if (infraHosts.isNotEmpty()) 470f else 300f
                val cols = ceil(sqrt(clientHosts.size.coerceAtLeast(1) * 1.4)).toInt().coerceIn(3, 6)
                val colGap = 265f
                val rowGap = 104f
                val hubPt = toScreen(0f, if (infraHosts.isNotEmpty()) infraY + nodeH / 2f + 26f else gwY + nodeH / 2f)
                if (infraHosts.isNotEmpty()) {
                    drawLine(Color(0xFF334155), toScreen(0f, gwY + nodeH / 2f), hubPt, strokeWidth = 2f * scale)
                }
                val portPaint = android.graphics.Paint().apply {
                    isAntiAlias = true
                    color = android.graphics.Color.parseColor("#4ADE80")
                    textSize = 15f * scale
                }
                clientHosts.forEachIndexed { idx, h ->
                    val row = idx / cols
                    val ci = idx % cols
                    val rowLen = minOf(cols, clientHosts.size - row * cols)
                    val sx = -((rowLen - 1) * colGap) / 2f
                    val cx = sx + ci * colGap
                    val cy = clientY0 + row * rowGap
                    val swPos = h.upstreamSwitchIp.takeIf { it.isNotBlank() }?.let { infraPosByIp[it] }
                    when {
                        swPos != null -> {
                            val p1 = toScreen(swPos.first, swPos.second + nodeH / 2f)
                            val p2 = toScreen(cx, cy - nodeH / 2f)
                            drawLine(Color(0xFF22C55E), p1, p2, strokeWidth = 2.4f * scale)
                            if (h.upstreamPortName.isNotBlank()) {
                                drawContext.canvas.nativeCanvas.drawText(
                                    h.upstreamPortName.take(14),
                                    (p1.x + p2.x) / 2f - 24f * scale,
                                    (p1.y + p2.y) / 2f,
                                    portPaint
                                )
                            }
                        }
                        gwHost != null && h.upstreamSwitchIp == gwHost.ip -> {
                            drawLine(Color(0xFF22C55E), toScreen(0f, gwY + nodeH / 2f), toScreen(cx, cy - nodeH / 2f), strokeWidth = 2.4f * scale)
                        }
                        row == 0 -> {
                            drawLine(Color(0xFF1E293B), hubPt, toScreen(cx, cy - nodeH / 2f), strokeWidth = 1.6f * scale)
                        }
                    }
                    if (h.upnpForwards.isNotEmpty()) {
                        drawLine(Color(0xFFF97316), toScreen(cx, cy - nodeH / 2f), toScreen(0f, 28f), strokeWidth = 2f * scale, pathEffect = dashEffect)
                    }
                    drawHostCard(h, cx, cy)
                }
                nodesState = builtNodes
            }

            // Bottom legend bar
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(12.dp),
                shape = RoundedCornerShape(14.dp),
                color = Color(0xCC111C32)
            ) {
                Text(
                    "Border color: Category · Amber dashed = Shadow NAT / WAN Forward · Red/Orange = High/Critical Risk",
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    fontSize = 11.sp,
                    color = Color(0xFFCBD5E1)
                )
            }
        }
    }
}
