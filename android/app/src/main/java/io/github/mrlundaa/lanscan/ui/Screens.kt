package io.github.mrlundaa.lanscan.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.BuildConfig
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.ThemeMode
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.contrastOn

private const val REPO_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN"
private const val SPONSOR_URL = "https://github.com/sponsors/MrLundaa"
private const val AUTHOR_URL = "https://github.com/MrLundaa"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LanScanApp(vm: MainViewModel) {
    val state by vm.state.collectAsState()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val isTablet = LocalConfiguration.current.screenWidthDp >= 840
    var activeTab by remember { mutableIntStateOf(0) } // 0 = Hosts, 1 = Health & Security, 2 = Settings
    var preferredDetailTab by remember { mutableIntStateOf(0) }

    LaunchedEffect(state.toastMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.toastMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            vm.clearMessages()
        }
    }

    val riskAlertCount = state.hosts.count { it.riskLevel.order >= RiskLevel.MEDIUM.order }

    // On phones, if a host is selected in tab 0, show dedicated Host Detail screen
    if (!isTablet && activeTab == 0 && state.selectedHost() != null) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = { Text(state.selectedHost()!!.displayName(), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    navigationIcon = {
                        IconButton(onClick = { vm.selectHost(null) }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                        }
                    }
                )
            }
        ) { pad ->
            Box(Modifier.padding(pad).fillMaxSize()) {
                HostDetailInspector(
                    host = state.selectedHost()!!,
                    initialDetailTab = preferredDetailTab,
                    deepScanning = state.deepScanningIp == state.selectedHost()!!.ip,
                    onOpenUrl = { openUrl(context, it) },
                    onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) },
                    onDeepScan = { vm.deepScanHost(it) },
                    onWol = { vm.sendWakeOnLan(it) },
                    onSaveNotes = { h, l, n -> vm.saveHostNotes(h, l, n) }
                )
            }
        }
        return
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Radar, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column {
                            Text("LANsCAN", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                            Text(
                                "v${BuildConfig.VERSION_NAME} · by MrLundaa (LundaaDK)",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = {
                        val next = when (state.themeMode) {
                            ThemeMode.SYSTEM -> ThemeMode.DARK
                            ThemeMode.DARK -> ThemeMode.LIGHT
                            ThemeMode.LIGHT -> ThemeMode.SYSTEM
                        }
                        vm.setThemeMode(next)
                    }) {
                        Icon(
                            if (state.themeMode == ThemeMode.DARK) Icons.Default.DarkMode else Icons.Default.LightMode,
                            contentDescription = "Toggle Theme"
                        )
                    }
                    if (state.hosts.isNotEmpty()) {
                        IconButton(onClick = { shareText(context, "LANsCAN Report", vm.exportMarkdown()) }) {
                            Icon(Icons.Default.Share, contentDescription = "Share Report")
                        }
                    }
                    if (BuildConfig.ALLOW_EXTERNAL_DONATION) {
                        IconButton(onClick = { activeTab = 2 }) {
                            Icon(Icons.Default.Favorite, contentDescription = "Support", tint = Color(0xFFEC4899))
                        }
                    }
                }
            )
        },
        bottomBar = {
            if (!isTablet) {
                NavigationBar {
                    NavigationBarItem(
                        selected = activeTab == 0,
                        onClick = { activeTab = 0 },
                        icon = { Icon(Icons.Default.Lan, null) },
                        label = { Text("Hosts (${state.hosts.size})") }
                    )
                    NavigationBarItem(
                        selected = activeTab == 1,
                        onClick = { activeTab = 1 },
                        icon = { Icon(Icons.Default.Security, null) },
                        label = { Text(if (riskAlertCount > 0) "Security ($riskAlertCount)" else "Health") }
                    )
                    NavigationBarItem(
                        selected = activeTab == 2,
                        onClick = { activeTab = 2 },
                        icon = { Icon(Icons.Default.Settings, null) },
                        label = { Text("Settings") }
                    )
                }
            }
        }
    ) { padding ->
        Row(Modifier.padding(padding).fillMaxSize()) {
            if (isTablet) {
                NavigationRail {
                    NavigationRailItem(
                        selected = activeTab == 0,
                        onClick = { activeTab = 0 },
                        icon = { Icon(Icons.Default.Lan, null) },
                        label = { Text("Hosts") }
                    )
                    NavigationRailItem(
                        selected = activeTab == 1,
                        onClick = { activeTab = 1 },
                        icon = { Icon(Icons.Default.Security, null) },
                        label = { Text("Health") }
                    )
                    NavigationRailItem(
                        selected = activeTab == 2,
                        onClick = { activeTab = 2 },
                        icon = { Icon(Icons.Default.Settings, null) },
                        label = { Text("Settings") }
                    )
                }
            }

            Box(Modifier.weight(1f).fillMaxHeight()) {
                when (activeTab) {
                    0 -> HostsWorkspace(
                        state = state,
                        vm = vm,
                        isTablet = isTablet,
                        context = context,
                        preferredDetailTab = preferredDetailTab,
                        onSelectHostFromList = { ip ->
                            preferredDetailTab = 0
                            vm.selectHost(ip)
                        }
                    )
                    1 -> HealthDashboardScreen(
                        state = state,
                        vm = vm,
                        onJumpToHost = { ip, focusSecurity ->
                            preferredDetailTab = if (focusSecurity) 1 else 0
                            vm.selectHost(ip)
                            activeTab = 0
                        },
                        onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) }
                    )
                    2 -> SettingsAndSupportScreen(
                        state = state,
                        vm = vm,
                        onOpenUrl = { openUrl(context, it) },
                        onShareMd = { shareText(context, "LANsCAN Report", vm.exportMarkdown()) }
                    )
                }
            }
        }
    }
}

@Composable
private fun HostsWorkspace(
    state: MainUiState,
    vm: MainViewModel,
    isTablet: Boolean,
    context: Context,
    preferredDetailTab: Int,
    onSelectHostFromList: (String) -> Unit
) {
    Column(Modifier.fillMaxSize()) {
        // ---- Top Scan Command Bar (mirrors Desktop LANsCAN) ----
        Surface(tonalElevation = 2.dp, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    OutlinedTextField(
                        value = state.targetRange,
                        onValueChange = { vm.setTargetRange(it) },
                        label = { Text("Target Range / CIDR") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        trailingIcon = {
                            IconButton(onClick = { vm.refreshNetworkEnv() }) {
                                Icon(Icons.Default.Refresh, contentDescription = "Detect Wi-Fi Subnet")
                            }
                        }
                    )
                    Button(
                        onClick = { vm.startOrStopScan() },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (state.scanning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        ),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp)
                    ) {
                        Icon(if (state.scanning) Icons.Default.Stop else Icons.Default.Radar, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (state.scanning) "Stop" else "Scan", fontWeight = FontWeight.Bold)
                    }
                }

                // Scan Mode Selector
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    ScanMode.entries.forEach { mode ->
                        FilterChip(
                            selected = state.scanMode == mode,
                            onClick = { vm.setScanMode(mode) },
                            label = { Text(mode.label, fontSize = 12.sp) }
                        )
                    }
                }

                if (state.scanning || state.deepScanningIp != null) {
                    LinearProgressIndicator(
                        progress = { state.progressPct / 100f },
                        modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp))
                    )
                    Text(state.progressMessage, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // ---- Color-Coded Category Filter Chips (desktop signature look) ----
        val palette = LocalLanScanPalette.current
        LazyRow(
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            item {
                FilterChip(
                    selected = state.categoryFilter == null,
                    onClick = { vm.setCategoryFilter(null) },
                    label = { Text("All (${state.hosts.size})", fontWeight = FontWeight.SemiBold) }
                )
            }
            items(DeviceCategory.entries) { cat ->
                val count = state.hosts.count { it.category == cat }
                val c = palette.categoryColor(cat)
                val selected = state.categoryFilter == cat
                FilterChip(
                    selected = selected,
                    onClick = { vm.setCategoryFilter(if (selected) null else cat) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = c,
                        selectedLabelColor = contrastOn(c),
                        containerColor = c.copy(alpha = 0.14f)
                    ),
                    border = FilterChipDefaults.filterChipBorder(
                        enabled = true,
                        selected = selected,
                        borderColor = c.copy(alpha = 0.65f)
                    ),
                    label = { Text("${cat.shortLabel} ($count)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                )
            }
        }

        // ---- Search & Quick Filters ----
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = { vm.setSearchQuery(it) },
                placeholder = { Text("Filter IP, name, port, service, risk...", fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Default.Search, null, modifier = Modifier.size(18.dp)) },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
        }
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(selected = state.onlyWeb, onClick = { vm.toggleWeb() }, label = { Text("Web UI", fontSize = 12.sp) })
            FilterChip(selected = state.onlySsh, onClick = { vm.toggleSsh() }, label = { Text("SSH", fontSize = 12.sp) })
            FilterChip(selected = state.onlyRisks, onClick = { vm.toggleRisks() }, label = { Text("Security Risks", fontSize = 12.sp) })
            FilterChip(selected = state.onlyDnsMismatch, onClick = { vm.toggleDnsMismatch() }, label = { Text("DNS Mismatch", fontSize = 12.sp) })
        }

        HorizontalDivider(Modifier.padding(top = 4.dp))

        val filtered = state.filteredHosts()

        // ---- Main Content: Adaptive Split-Pane on Tablets, Single List on Phones ----
        Row(Modifier.weight(1f).fillMaxWidth()) {
            if (filtered.isEmpty()) {
                Box(Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.Center) {
                    Text(
                        if (state.hosts.isEmpty()) "Tap 'Scan' to discover devices on your network." else "No hosts match the current filters.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(24.dp)
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(if (isTablet) 1.25f else 1f).fillMaxHeight(),
                    contentPadding = PaddingValues(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(filtered, key = { it.ip }) { host ->
                        HostRowCard(
                            host = host,
                            selected = host.ip == state.selectedIp,
                            subtleTint = state.subtleRowTint,
                            onClick = { onSelectHostFromList(host.ip) }
                        )
                    }
                }
            }

            if (isTablet) {
                Box(
                    Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                )
                Box(Modifier.weight(0.95f).fillMaxHeight()) {
                    val sel = state.selectedHost()
                    if (sel == null) {
                        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Text(
                                "Select a host to inspect ports, security findings, and quick actions.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(24.dp)
                            )
                        }
                    } else {
                        HostDetailInspector(
                            host = sel,
                            initialDetailTab = preferredDetailTab,
                            deepScanning = state.deepScanningIp == sel.ip,
                            onOpenUrl = { openUrl(context, it) },
                            onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) },
                            onDeepScan = { vm.deepScanHost(it) },
                            onWol = { vm.sendWakeOnLan(it) },
                            onSaveNotes = { h, l, n -> vm.saveHostNotes(h, l, n) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HostRowCard(
    host: HostRecord,
    selected: Boolean,
    subtleTint: Boolean,
    onClick: () -> Unit
) {
    val palette = LocalLanScanPalette.current
    val accent = if (host.diffStatus != DiffStatus.ONLINE) palette.statusColor(host.diffStatus) else palette.categoryColor(host.category)
    val bgColor = when {
        selected -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        subtleTint -> accent.copy(alpha = 0.11f)
        else -> MaterialTheme.colorScheme.surface
    }

    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = bgColor),
        border = BorderStroke(if (selected) 1.5.dp else 0.7.dp, if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
        shape = RoundedCornerShape(10.dp)
    ) {
        Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
            // Signature Desktop Left Color Accent Bar
            Box(Modifier.width(5.dp).fillMaxHeight().background(accent))

            Column(Modifier.weight(1f).padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        host.ip,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                    Text(
                        host.displayName(),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    host.rttMs?.let {
                        Text(
                            "%.1fms".format(it),
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    CategoryPill(host.category)
                    val ports = host.openPorts()
                    val portSummary = buildString {
                        if (ports.isNotEmpty()) {
                            append("[${ports.take(4).joinToString(",")}${if (ports.size > 4) " +${ports.size - 4}" else ""}] ")
                        }
                        append(host.summary)
                    }.trim().ifBlank { "—" }
                    Text(
                        portSummary,
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    if (host.riskLevel != RiskLevel.CLEAN) {
                        RiskPill(host.riskLevel)
                    }
                    if (host.diffStatus == DiffStatus.NEW) {
                        BadgePill("NEW", palette.statusColor(DiffStatus.NEW))
                    }
                }
            }
        }
    }
}

@Composable
private fun CategoryPill(cat: DeviceCategory) {
    val c = LocalLanScanPalette.current.categoryColor(cat)
    Surface(
        color = c.copy(alpha = 0.20f),
        border = BorderStroke(1.dp, c.copy(alpha = 0.75f)),
        shape = RoundedCornerShape(50)
    ) {
        Row(
            Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(Modifier.size(6.dp).clip(CircleShape).background(c))
            Text(cat.shortLabel, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun RiskPill(risk: RiskLevel) {
    val c = LocalLanScanPalette.current.riskColor(risk)
    BadgePill(risk.label.uppercase(), c)
}

@Composable
private fun BadgePill(text: String, bg: Color) {
    Surface(color = bg, shape = RoundedCornerShape(6.dp)) {
        Text(
            text,
            color = contrastOn(bg),
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HostDetailInspector(
    host: HostRecord,
    initialDetailTab: Int = 0,
    deepScanning: Boolean,
    onOpenUrl: (String) -> Unit,
    onCopy: (String, String) -> Unit,
    onDeepScan: (HostRecord) -> Unit,
    onWol: (HostRecord) -> Unit,
    onSaveNotes: (HostRecord, String, String) -> Unit
) {
    val palette = LocalLanScanPalette.current
    val accent = palette.categoryColor(host.category)
    var detailTab by remember(host.ip, initialDetailTab) { mutableIntStateOf(initialDetailTab) }
    var labelEdit by remember(host.ip) { mutableStateOf(host.customLabel) }
    var notesEdit by remember(host.ip) { mutableStateOf(host.notes) }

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
                        Box(Modifier.clickable { detailTab = 1 }) {
                            RiskPill(host.riskLevel)
                        }
                    }
                    Text("IP: ${host.ip}${host.rttMs?.let { "  (%.2f ms)".format(it) }.orEmpty()}", fontFamily = FontFamily.Monospace, fontSize = 12.5.sp)
                    if (host.mac.isNotBlank()) Text("MAC: ${host.mac}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    if (host.osGuess.isNotBlank()) Text("OS: ${host.osGuess}", fontSize = 12.sp)
                    if (host.firewallStatus.isNotBlank()) Text("Firewall: ${host.firewallStatus}", fontSize = 12.sp)
                    CategoryPill(host.category)
                }
            }
        }

        // Quick Risk Summary Callout (one tap jumps directly to Security explanations)
        if (host.securityFindings.isNotEmpty() && detailTab != 1) {
            val riskColor = palette.riskColor(host.riskLevel)
            val topFinding = host.securityFindings.first()
            Card(
                modifier = Modifier.fillMaxWidth().clickable { detailTab = 1 },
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
                enabled = !deepScanning,
                onClick = { onDeepScan(host) },
                leadingIcon = { Icon(Icons.Default.Radar, null, modifier = Modifier.size(16.dp)) },
                label = { Text(if (deepScanning) "Scanning 1–65535..." else "Deep Scan (1–65535)", fontSize = 12.sp) }
            )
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

        // Sub-Tabs: Ports | Security | Protocols | Notes
        TabRow(selectedTabIndex = detailTab) {
            Tab(selected = detailTab == 0, onClick = { detailTab = 0 }, text = { Text("Ports (${host.services.size})", fontSize = 11.sp) })
            Tab(selected = detailTab == 1, onClick = { detailTab = 1 }, text = { Text("Security (${host.securityFindings.size})", fontSize = 11.sp) })
            Tab(selected = detailTab == 2, onClick = { detailTab = 2 }, text = { Text("Protocols", fontSize = 11.sp) })
            Tab(selected = detailTab == 3, onClick = { detailTab = 3 }, text = { Text("Notes", fontSize = 11.sp) })
        }

        when (detailTab) {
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
                // Host Risk Level Explanation Banner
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
                        SecurityFindingCard(
                            finding = f,
                            hostHeader = null,
                            initiallyExpanded = host.securityFindings.size <= 3,
                            onInspectHost = null
                        )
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
                    if (host.netbiosNames.isNotEmpty()) appendLine("\n[NetBIOS]\n  ${host.netbiosNames.joinToString(", ")}")
                    if (host.ubntHostname.isNotBlank() || host.ubntModel.isNotBlank()) {
                        appendLine("\n[Ubiquiti Discovery]\n  ${host.ubntHostname} / ${host.ubntModel} (${host.ubntFirmware})")
                    }
                    if (host.mndpInfo.isNotBlank()) appendLine("\n[MikroTik MNDP]\n  ${host.mndpInfo}")
                    if (host.snmpSysDescr.isNotBlank()) appendLine("\n[SNMP (${host.snmpCommunity})]\n  ${host.snmpSysName}\n  ${host.snmpSysDescr}")
                    if (host.ippModel.isNotBlank()) appendLine("\n[IPP Printer]\n  ${host.ippModel}")
                    if (host.castName.isNotBlank()) appendLine("\n[Google Cast]\n  ${host.castName} (${host.castModel})")
                    if (host.wsddInfo.isNotBlank()) appendLine("\n[WS-Discovery / ONVIF]\n  ${host.wsddInfo}")
                    if (host.ssdpFriendly.isNotEmpty()) appendLine("\n[SSDP / UPnP]\n  ${host.ssdpFriendly.joinToString("\n  ")}")
                    if (host.gameServer.isNotBlank()) appendLine("\n[Game Server]\n  ${host.gameServer}")
                }
                Surface(tonalElevation = 2.dp, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Text(protoText.trim(), fontFamily = FontFamily.Monospace, fontSize = 11.5.sp, modifier = Modifier.padding(10.dp))
                }
            }
            3 -> {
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
                Button(onClick = { onSaveNotes(host, labelEdit, notesEdit) }) {
                    Text("Save Label & Notes")
                }
            }
        }
    }
}

@Composable
private fun SecurityFindingCard(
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
        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top
            ) {
                RiskPill(finding.severity)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    if (!hostHeader.isNullOrBlank()) {
                        Text(
                            hostHeader,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Text(
                        finding.title + (finding.port?.let { " (:$it)" } ?: ""),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp
                    )
                    Text(
                        "${finding.category} · ${finding.detail}",
                        fontSize = 12.sp,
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
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("What is going on", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        Text(finding.explanation, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (finding.impact.isNotBlank()) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Why it matters", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        Text(finding.impact, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (finding.recommendation.isNotBlank()) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("What to do", fontWeight = FontWeight.Bold, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                        Text(finding.recommendation, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (onInspectHost != null) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        OutlinedButton(
                            onClick = onInspectHost,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                        ) {
                            Text("Inspect Host", fontSize = 12.sp)
                        }
                    }
                }
            } else if (!expanded && hasRichHelp) {
                Text(
                    "Tap to read what is going on & how to fix",
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}

@Composable
private fun HealthDashboardScreen(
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

    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // KPI Summary Row
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            KpiCard("Hosts", "${state.hosts.size}", Color(0xFF3B82F6), Modifier.weight(1f))
            KpiCard("Findings", "${allFindings.size}", Color(0xFFEF4444), Modifier.weight(1f))
            KpiCard("TLS Certs", "${allCerts.size}", Color(0xFFF59E0B), Modifier.weight(1f))
            KpiCard("rDNS", "$ptrPct%", Color(0xFF10B981), Modifier.weight(1f))
        }

        TabRow(selectedTabIndex = subTab) {
            Tab(selected = subTab == 0, onClick = { subTab = 0 }, text = { Text("Findings (${allFindings.size})", fontSize = 11.sp) })
            Tab(selected = subTab == 1, onClick = { subTab = 1 }, text = { Text("TLS (${allCerts.size})", fontSize = 11.sp) })
            Tab(selected = subTab == 2, onClick = { subTab = 2 }, text = { Text("Firewall", fontSize = 11.sp) })
            Tab(selected = subTab == 3, onClick = { subTab = 3 }, text = { Text("DNS Fixes", fontSize = 11.sp) })
        }

        when (subTab) {
            0 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth().clickable { showRiskLegend = !showRiskLegend },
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
                                        Text(lvl.guide, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                                    }
                                }
                            } else {
                                Text(
                                    "Tap any finding below to see what is going on, why it matters, and what to do.",
                                    fontSize = 11.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
                if (allFindings.isEmpty()) {
                    item {
                        Text(
                            "No security findings detected across active hosts.",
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
            1 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(allCerts) { (ip, port, c) ->
                    Card(Modifier.fillMaxWidth().clickable { onJumpToHost(ip, false) }) {
                        Column(Modifier.padding(10.dp)) {
                            Text("$ip:$port  ·  CN=${c.cn.ifBlank { "—" }}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            val dStr = c.daysLeft?.let { if (it < 0) "EXPIRED ${-it}d ago" else "${it}d left" } ?: ""
                            Text("${c.tlsVersion} · Issuer: ${c.issuer} · $dStr (${c.notAfter})", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
            2 -> LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(state.hosts) { h ->
                    Card(Modifier.fillMaxWidth().clickable { onJumpToHost(h.ip, false) }) {
                        Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Column(Modifier.weight(1f)) {
                                Text("${h.ip} · ${h.displayName()}", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text("${h.firewallStatus.ifBlank { "—" }}  ·  ${h.osGuess.ifBlank { "—" }}", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            RiskPill(h.riskLevel)
                        }
                    }
                }
            }
            3 -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    FilterChip(selected = dnsFmt == "adguard", onClick = { dnsFmt = "adguard" }, label = { Text("AdGuard YAML", fontSize = 11.sp) })
                    FilterChip(selected = dnsFmt == "hosts", onClick = { dnsFmt = "hosts" }, label = { Text("/etc/hosts", fontSize = 11.sp) })
                    FilterChip(selected = dnsFmt == "dnsmasq", onClick = { dnsFmt = "dnsmasq" }, label = { Text("dnsmasq", fontSize = 11.sp) })
                    Spacer(Modifier.weight(1f))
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsAndSupportScreen(
    state: MainUiState,
    vm: MainViewModel,
    onOpenUrl: (String) -> Unit,
    onShareMd: () -> Unit
) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("Appearance & Colors", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)

        // Material 3 Light / Dark / System Theme Toggle
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Theme Mode", style = MaterialTheme.typography.labelLarge)
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    ThemeMode.entries.forEachIndexed { idx, mode ->
                        SegmentedButton(
                            selected = state.themeMode == mode,
                            onClick = { vm.setThemeMode(mode) },
                            shape = SegmentedButtonDefaults.itemShape(idx, ThemeMode.entries.size)
                        ) {
                            Text(mode.label)
                        }
                    }
                }

                HorizontalDivider()
                Text("Discovery & Category Color Palette", style = MaterialTheme.typography.labelLarge)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ColorPalettePreset.entries.forEach { preset ->
                        FilterChip(
                            selected = state.palettePreset == preset,
                            onClick = { vm.setPalettePreset(preset) },
                            label = { Text(preset.label) }
                        )
                    }
                }

                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Subtle Category Row Tinting", style = MaterialTheme.typography.bodyMedium)
                    Switch(checked = state.subtleRowTint, onCheckedChange = { vm.setSubtleRowTint(it) })
                }
            }
        }

        // Export
        if (state.hosts.isNotEmpty()) {
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                    Column(Modifier.weight(1f)) {
                        Text("Export Scan Report", fontWeight = FontWeight.SemiBold)
                        Text("Share grouped Markdown report via Android Share Sheet", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Button(onClick = onShareMd) {
                        Icon(Icons.Default.Share, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Share")
                    }
                }
            }
        }

        // ♥ Support LANsCAN (GitHub Sponsors — shown in FOSS flavor; compliant with Play Policy in Play flavor)
        if (BuildConfig.ALLOW_EXTERNAL_DONATION) {
            Card(
                Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, Color(0xFFEC4899).copy(alpha = 0.6f))
            ) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Default.Favorite, null, tint = Color(0xFFEC4899))
                        Text("Support LANsCAN", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    }
                    Text(
                        "LANsCAN is 100% free, open-source (GPLv3), ad-free, and telemetry-free — with every feature unlocked forever. " +
                            "If it helped you map or secure your network, you can support ongoing development directly on GitHub:",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onOpenUrl(SPONSOR_URL) },
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFEC4899), contentColor = Color.White)
                        ) {
                            Icon(Icons.Default.Favorite, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Sponsor on GitHub")
                        }
                        OutlinedButton(onClick = { onOpenUrl(REPO_URL) }) {
                            Icon(Icons.Default.Star, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Star Repo")
                        }
                    }
                }
            }
        }

        // About & Legal Notices (GPLv3 + Authorized Use)
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Default.Shield, null, tint = MaterialTheme.colorScheme.primary)
                    Text("About LANsCAN v${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
                Text("Developed by MrLundaa (LundaaDK)", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Text("Build: ${BuildConfig.FLAVOR_LABEL}", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    "Copyright (C) 2026 MrLundaa (LundaaDK). Licensed under the GNU General Public License v3.0 or later (GPL-3.0-or-later). " +
                        "Provided with ABSOLUTELY NO WARRANTY.",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    "Authorized Use Only: Only scan networks and hosts you own or have explicit permission to test.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onOpenUrl(AUTHOR_URL) }) { Text("GitHub Profile") }
                    OutlinedButton(onClick = { onOpenUrl(REPO_URL) }) { Text("Source Code") }
                }
            }
        }
    }
}

private fun openUrl(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    } catch (_: Exception) {}
}

private fun copyToClipboard(context: Context, text: String, label: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

private fun shareText(context: Context, title: String, content: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, title)
        putExtra(Intent.EXTRA_TEXT, content)
    }
    context.startActivity(Intent.createChooser(intent, "Share $title"))
}
