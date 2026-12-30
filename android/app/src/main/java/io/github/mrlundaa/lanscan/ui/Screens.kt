package io.github.mrlundaa.lanscan.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Category
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.NetworkPing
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
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.BuildConfig
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.PingResult
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.ThemeMode
import io.github.mrlundaa.lanscan.ui.theme.CUSTOM_CATEGORY_SWATCHES
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.contrastOn
import io.github.mrlundaa.lanscan.ui.theme.parseHexColor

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
                val sel = state.selectedHost()!!
                HostDetailInspector(
                    host = sel,
                    state = state,
                    initialDetailTab = preferredDetailTab,
                    deepScanning = state.deepScanningIp == sel.ip,
                    pinging = state.pingingIp == sel.ip,
                    pingResult = state.pingResults[sel.ip],
                    onOpenUrl = { openUrl(context, it) },
                    onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) },
                    onDeepScan = { vm.deepScanHost(it) },
                    onPing = { vm.runPingDiagnostics(it) },
                    onWol = { vm.sendWakeOnLan(it) },
                    onSaveNotes = { h, l, n, ov -> vm.saveHostNotes(h, l, n, ov) },
                    onSetCategory = { h, ov -> vm.setHostCategory(h, ov) },
                    onCreateCustomCategory = { name, col -> vm.addCustomCategory(name, col) }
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

        // ---- Update Available Notification Banner (FOSS builds only) ----
        val upd = state.availableUpdate
        var showUpdateDialog by remember { mutableStateOf(false) }
        if (BuildConfig.ALLOW_SELF_UPDATE && upd != null && !state.updateBannerDismissed) {
            Surface(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.85f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)),
                shape = RoundedCornerShape(10.dp)
            ) {
                Row(
                    Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Default.SystemUpdate, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Update available: v${upd.latestVersion}", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                        Text(
                            "Installed: v${BuildConfig.VERSION_NAME} · Tap to view & download",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Button(
                        onClick = { showUpdateDialog = true },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                        modifier = Modifier.height(30.dp)
                    ) {
                        Text("Update", fontSize = 11.5.sp)
                    }
                    TextButton(
                        onClick = { vm.dismissUpdateBanner(skipVersion = false) },
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                        modifier = Modifier.height(30.dp)
                    ) {
                        Text("Later", fontSize = 11.5.sp)
                    }
                }
            }
        }
        if (showUpdateDialog && upd != null) {
            AlertDialog(
                onDismissRequest = { showUpdateDialog = false },
                title = { Text("LANsCAN v${upd.latestVersion} Available", fontWeight = FontWeight.Bold) },
                text = {
                    Column(
                        Modifier.verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            "Installed: v${BuildConfig.VERSION_NAME} → Latest: v${upd.latestVersion}" +
                                if (upd.publishedAt.isNotBlank()) " (${upd.publishedAt})" else "",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        if (upd.notes.isNotBlank()) {
                            Surface(tonalElevation = 2.dp, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Text(upd.notes.take(1000), fontSize = 11.5.sp, modifier = Modifier.padding(8.dp))
                            }
                        }
                    }
                },
                confirmButton = {
                    Button(onClick = {
                        showUpdateDialog = false
                        openUrl(context, upd.apkDownloadUrl)
                    }) {
                        Text(if (upd.assetName.isNotBlank()) "Download APK" else "Open Release")
                    }
                },
                dismissButton = {
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = {
                            showUpdateDialog = false
                            vm.dismissUpdateBanner(skipVersion = true)
                        }) { Text("Skip") }
                        TextButton(onClick = { showUpdateDialog = false }) { Text("Later") }
                    }
                }
            )
        }

        // ---- Color-Coded Granular Category Filter Chips (16 built-in + custom) ----
        val palette = LocalLanScanPalette.current
        val customIds = state.validCustomIds()
        var showAllCategories by remember { mutableStateOf(false) }
        var showNewCatDialog by remember { mutableStateOf(false) }
        val allKeys = state.allCategoryKeys()
        val countsByKey = remember(state.hosts, state.customCategories) {
            state.hosts.groupingBy { it.effectiveCategoryKey(customIds) }.eachCount()
        }
        val visibleCats = allKeys.filter { (k, _) ->
            showAllCategories || (countsByKey[k] ?: 0) > 0 || k in customIds || state.categoryFilterKey == k
        }
        val hiddenCount = allKeys.size - visibleCats.size

        LazyRow(
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            item {
                FilterChip(
                    selected = state.categoryFilterKey == null,
                    onClick = { vm.setCategoryFilter(null) },
                    label = { Text("All (${state.hosts.size})", fontWeight = FontWeight.SemiBold) }
                )
            }
            items(visibleCats, key = { it.first }) { (key, _) ->
                val count = countsByKey[key] ?: 0
                val c = palette.categoryColorForKey(key, state.customCategories)
                val selected = state.categoryFilterKey == key
                FilterChip(
                    selected = selected,
                    onClick = { vm.setCategoryFilter(if (selected) null else key) },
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
                    label = { Text("${state.categoryShortLabel(key)} ($count)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                )
            }
            if (hiddenCount > 0 || showAllCategories) {
                item {
                    AssistChip(
                        onClick = { showAllCategories = !showAllCategories },
                        label = { Text(if (showAllCategories) "Hide Empty" else "+$hiddenCount More", fontSize = 11.5.sp) }
                    )
                }
            }
            item {
                AssistChip(
                    onClick = { showNewCatDialog = true },
                    leadingIcon = { Icon(Icons.Default.Add, null, modifier = Modifier.size(15.dp)) },
                    label = { Text("Category", fontSize = 11.5.sp) }
                )
            }
        }

        if (showNewCatDialog) {
            CreateCustomCategoryDialog(
                onDismiss = { showNewCatDialog = false },
                onCreate = { name, hex ->
                    vm.addCustomCategory(name, hex)
                    showNewCatDialog = false
                }
            )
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
        val changeCount = state.hosts.count { it.diffStatus != DiffStatus.ONLINE }
        val newCount = state.hosts.count { it.diffStatus == DiffStatus.NEW }
        val changedCount = state.hosts.count { it.diffStatus == DiffStatus.CHANGED }
        val offlineCount = state.hosts.count { it.diffStatus == DiffStatus.OFFLINE }

        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            if (changeCount > 0) {
                FilterChip(
                    selected = state.onlyChanges,
                    onClick = { vm.toggleChanges() },
                    label = { Text("Changes ($changeCount)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                )
            }
            FilterChip(selected = state.onlyWeb, onClick = { vm.toggleWeb() }, label = { Text("Web UI", fontSize = 12.sp) })
            FilterChip(selected = state.onlySsh, onClick = { vm.toggleSsh() }, label = { Text("SSH", fontSize = 12.sp) })
            FilterChip(selected = state.onlyRisks, onClick = { vm.toggleRisks() }, label = { Text("Security Risks", fontSize = 12.sp) })
            FilterChip(selected = state.onlyDnsMismatch, onClick = { vm.toggleDnsMismatch() }, label = { Text("DNS Mismatch", fontSize = 12.sp) })
            if (offlineCount > 0) {
                FilterChip(selected = state.showOffline, onClick = { vm.toggleShowOffline() }, label = { Text("Offline ($offlineCount)", fontSize = 12.sp) })
            }
        }

        // ---- Network Memory & Intruder/Change Monitor Banner ----
        if (changeCount > 0) {
            val bannerAccent = if (changedCount > 0 || offlineCount > 0) Color(0xFFF59E0B) else Color(0xFF22C55E)
            val summaryParts = buildList {
                if (newCount > 0) add("$newCount NEW")
                if (changedCount > 0) add("$changedCount CHANGED")
                if (offlineCount > 0) add("$offlineCount OFFLINE")
            }.joinToString(" · ")
            Surface(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                color = bannerAccent.copy(alpha = 0.13f),
                border = BorderStroke(1.dp, bannerAccent.copy(alpha = 0.65f)),
                shape = RoundedCornerShape(10.dp)
            ) {
                Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(Modifier.size(8.dp).clip(CircleShape).background(bannerAccent))
                        Text(
                            "Network Changes: $summaryParts",
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { vm.toggleChanges() },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                            modifier = Modifier.height(30.dp)
                        ) {
                            Text(if (state.onlyChanges) "Show All" else "Changes Only", fontSize = 11.5.sp)
                        }
                        Button(
                            onClick = { vm.acceptCurrentAsBaseline() },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                            modifier = Modifier.height(30.dp)
                        ) {
                            Text("Accept Baseline", fontSize = 11.5.sp)
                        }
                    }
                }
            }
        } else if (state.activeNetworkBaseline != null && state.hosts.isNotEmpty() && !state.scanning) {
            val base = state.activeNetworkBaseline
            Surface(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 3.dp),
                color = Color(0xFF22C55E).copy(alpha = 0.11f),
                border = BorderStroke(0.8.dp, Color(0xFF22C55E).copy(alpha = 0.45f)),
                shape = RoundedCornerShape(8.dp)
            ) {
                Row(
                    Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF22C55E)))
                    Text(
                        "Remembered Network · No changes detected (baseline ${base.lastUpdated})",
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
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
                            state = state,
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
                            state = state,
                            initialDetailTab = preferredDetailTab,
                            deepScanning = state.deepScanningIp == sel.ip,
                            pinging = state.pingingIp == sel.ip,
                            pingResult = state.pingResults[sel.ip],
                            onOpenUrl = { openUrl(context, it) },
                            onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) },
                            onDeepScan = { vm.deepScanHost(it) },
                            onPing = { vm.runPingDiagnostics(it) },
                            onWol = { vm.sendWakeOnLan(it) },
                            onSaveNotes = { h, l, n, ov -> vm.saveHostNotes(h, l, n, ov) },
                            onSetCategory = { h, ov -> vm.setHostCategory(h, ov) },
                            onCreateCustomCategory = { name, col -> vm.addCustomCategory(name, col) }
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
    state: MainUiState,
    selected: Boolean,
    subtleTint: Boolean,
    onClick: () -> Unit
) {
    val palette = LocalLanScanPalette.current
    val effCatKey = host.effectiveCategoryKey(state.validCustomIds())
    val hasDiff = host.diffStatus != DiffStatus.ONLINE
    val diffColor = palette.statusColor(host.diffStatus)
    val accent = if (hasDiff) diffColor else palette.categoryColorForKey(effCatKey, state.customCategories)
    val bgColor = when {
        selected -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        hasDiff -> diffColor.copy(alpha = if (host.diffStatus == DiffStatus.OFFLINE) 0.08f else 0.14f)
        subtleTint -> accent.copy(alpha = 0.11f)
        else -> MaterialTheme.colorScheme.surface
    }
    val borderStroke = when {
        selected -> BorderStroke(1.6.dp, MaterialTheme.colorScheme.primary)
        hasDiff -> BorderStroke(1.4.dp, diffColor.copy(alpha = 0.85f))
        else -> BorderStroke(0.7.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
    }

    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = bgColor),
        border = borderStroke,
        shape = RoundedCornerShape(10.dp)
    ) {
        Box(Modifier.fillMaxWidth()) {
            // Sleek corner-patch triangle for NEW / CHANGED / OFFLINE hosts
            if (hasDiff) {
                Canvas(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .size(18.dp)
                ) {
                    val path = Path().apply {
                        moveTo(0f, 0f)
                        lineTo(size.width, 0f)
                        lineTo(size.width, size.height)
                        close()
                    }
                    drawPath(path, color = diffColor)
                }
            }

            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
                // Signature Desktop Left Color Accent Bar
                Box(Modifier.width(5.dp).fillMaxHeight().background(accent))

                Column(Modifier.weight(1f).padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (hasDiff) {
                            // Subtle halo status dot beside IP
                            Box(
                                modifier = Modifier.size(11.dp).clip(CircleShape).background(diffColor.copy(alpha = 0.28f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Box(Modifier.size(6.dp).clip(CircleShape).background(diffColor))
                            }
                        }
                        Text(
                            host.ip,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            color = if (host.diffStatus == DiffStatus.OFFLINE) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            host.displayName(),
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            color = if (host.diffStatus == DiffStatus.OFFLINE) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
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
                        CategoryPill(
                            label = state.categoryShortLabel(effCatKey),
                            color = palette.categoryColorForKey(effCatKey, state.customCategories)
                        )
                        val ports = host.openPorts()
                        val portSummary = buildString {
                            if (ports.isNotEmpty()) {
                                append("[${ports.take(4).joinToString(",")}${if (ports.size > 4) " +${ports.size - 4}" else ""}] ")
                            }
                            append(host.summary.ifBlank { host.vendor })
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
                        if (hasDiff) {
                            BadgePill(host.diffStatus.label, diffColor)
                        }
                    }

                    if (hasDiff && host.diffDetails.isNotBlank()) {
                        Text(
                            host.diffDetails,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Medium,
                            color = diffColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CategoryPill(label: String, color: Color, onClick: (() -> Unit)? = null) {
    Surface(
        modifier = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier,
        color = color.copy(alpha = 0.20f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.75f)),
        shape = RoundedCornerShape(50)
    ) {
        Row(
            Modifier.padding(horizontal = 8.dp, vertical = 2.5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(Modifier.size(6.dp).clip(CircleShape).background(color))
            Text(label, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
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
    onCreateCustomCategory: (String, String) -> CustomCategory?
) {
    val palette = LocalLanScanPalette.current
    val effCatKey = host.effectiveCategoryKey(state.validCustomIds())
    val accent = palette.categoryColorForKey(effCatKey, state.customCategories)
    var detailTab by remember(host.ip, initialDetailTab) { mutableIntStateOf(initialDetailTab) }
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
                        Box(Modifier.clickable { detailTab = 1 }) {
                            RiskPill(host.riskLevel)
                        }
                    }
                    Text("IP: ${host.ip}${host.rttMs?.let { "  (%.2f ms)".format(it) }.orEmpty()}", fontFamily = FontFamily.Monospace, fontSize = 12.5.sp)
                    if (host.mac.isNotBlank()) Text("MAC: ${host.mac}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    if (host.vendor.isNotBlank()) Text("Vendor: ${host.vendor}", fontSize = 12.sp)
                    if (host.osGuess.isNotBlank()) Text("OS: ${host.osGuess}", fontSize = 12.sp)
                    if (host.firewallStatus.isNotBlank()) Text("Firewall: ${host.firewallStatus}", fontSize = 12.sp)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val catLbl = state.categoryLabel(effCatKey) + if (host.categoryOverride.isNotBlank()) " (Manual) ▾" else " ▾"
                        CategoryPill(
                            label = catLbl,
                            color = accent,
                            onClick = { showCategoryDialog = true }
                        )
                        Text("Tap to change", fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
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
        // Live Wi-Fi & Network Link Card (WiFiman-style local diagnostics, zero location permission needed!)
        state.env?.let { env ->
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(10.dp)) {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Wifi, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                        Text(
                            "${env.transportType} Link · ${env.localIp}/${env.prefixLen}",
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            modifier = Modifier.weight(1f)
                        )
                        if (env.wifiStandard.isNotBlank()) {
                            BadgePill(env.wifiStandard.substringBefore(" ("), MaterialTheme.colorScheme.primary)
                        }
                    }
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

        // Custom Device Categories Manager
        var showCreateCat by remember { mutableStateOf(false) }
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Custom Device Categories", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                        Text(
                            "Create your own categories in addition to the 16 built-in types.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    OutlinedButton(onClick = { showCreateCat = true }) {
                        Icon(Icons.Default.Add, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Add")
                    }
                }
                if (state.customCategories.isEmpty()) {
                    Text(
                        "No custom categories yet. Tap Add to create one (e.g. Lab Gear, Studio Audio, Kids' Devices).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    state.customCategories.forEach { cc ->
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            CategoryPill(label = cc.label, color = parseHexColor(cc.colorHex))
                            IconButton(onClick = { vm.deleteCustomCategory(cc.id) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Delete ${cc.label}", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
        if (showCreateCat) {
            CreateCustomCategoryDialog(
                onDismiss = { showCreateCat = false },
                onCreate = { name, hex ->
                    vm.addCustomCategory(name, hex)
                    showCreateCat = false
                }
            )
        }

        // Remembered Networks Manager
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Remembered Networks (${state.rememberedNetworks.size})", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                Text(
                    "LANsCAN automatically remembers each subnet you scan and highlights new, changed, or missing devices on future scans.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (state.rememberedNetworks.isEmpty()) {
                    Text(
                        "No remembered networks yet. Run a scan to save your first baseline.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    state.rememberedNetworks.forEach { net ->
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(net.name, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(
                                    "${net.hosts.size} hosts · ${net.scanCount} scan(s) · baseline ${net.lastUpdated}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            IconButton(onClick = { vm.forgetRememberedNetwork(net.id) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Forget ${net.name}", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }

        // App Updates (FOSS flavor only — Google Play handles updates on Play flavor)
        if (BuildConfig.ALLOW_SELF_UPDATE) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.SystemUpdate, null, tint = MaterialTheme.colorScheme.primary)
                        Text("App Updates", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Check for updates on startup", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Checks GitHub Releases (read-only, zero tracking)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = state.autoCheckUpdates, onCheckedChange = { vm.setAutoCheckUpdates(it) })
                    }
                    val upd = state.availableUpdate
                    if (upd != null) {
                        Text(
                            "New version available: v${upd.latestVersion} (installed: v${BuildConfig.VERSION_NAME})",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !state.checkingUpdates,
                            onClick = { vm.checkForUpdates(manual = true) }
                        ) {
                            Text(if (state.checkingUpdates) "Checking..." else "Check for Updates Now")
                        }
                        if (upd != null) {
                            Button(onClick = { onOpenUrl(upd.apkDownloadUrl) }) {
                                Text("Download v${upd.latestVersion}")
                            }
                        }
                    }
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CreateCustomCategoryDialog(
    onDismiss: () -> Unit,
    onCreate: (String, String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var selectedHex by remember { mutableStateOf(CUSTOM_CATEGORY_SWATCHES.first()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("New Custom Category", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Category Name") },
                    placeholder = { Text("e.g. Lab Gear, Studio Audio...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("Color", style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CUSTOM_CATEGORY_SWATCHES.forEach { hex ->
                        val col = parseHexColor(hex)
                        val isSel = hex == selectedHex
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(col)
                                .clickable { selectedHex = hex },
                            contentAlignment = Alignment.Center
                        ) {
                            if (isSel) {
                                Icon(Icons.Default.Check, null, tint = contrastOn(col), modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
                if (name.isNotBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Preview:", style = MaterialTheme.typography.labelSmall)
                        CategoryPill(label = name.trim(), color = parseHexColor(selectedHex))
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = name.isNotBlank(),
                onClick = { onCreate(name.trim(), selectedHex) }
            ) {
                Text("Create")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun CategoryPickerDialog(
    host: HostRecord,
    state: MainUiState,
    onDismiss: () -> Unit,
    onSelect: (String) -> Unit,
    onCreateCustomAndAssign: (String, String) -> Unit
) {
    val palette = LocalLanScanPalette.current
    var showCreate by remember { mutableStateOf(false) }

    if (showCreate) {
        CreateCustomCategoryDialog(
            onDismiss = { showCreate = false },
            onCreate = onCreateCustomAndAssign
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Set Category — ${host.displayName()}", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
        text = {
            Column(
                Modifier.fillMaxWidth().height(360.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Surface(
                    modifier = Modifier.fillMaxWidth().clickable { onSelect("") },
                    color = if (host.categoryOverride.isBlank()) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Auto-detect (${host.category.label})", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        if (host.categoryOverride.isBlank()) Icon(Icons.Default.Check, null, modifier = Modifier.size(18.dp))
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 2.dp))
                state.allCategoryKeys().forEach { (key, label) ->
                    val col = palette.categoryColorForKey(key, state.customCategories)
                    val isSelected = host.categoryOverride == key
                    Surface(
                        modifier = Modifier.fillMaxWidth().clickable { onSelect(key) },
                        color = if (isSelected) col.copy(alpha = 0.22f) else Color.Transparent,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(
                            Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Box(Modifier.size(10.dp).clip(CircleShape).background(col))
                            Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f), fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal)
                            if (isSelected) Icon(Icons.Default.Check, null, modifier = Modifier.size(18.dp), tint = col)
                        }
                    }
                }
            }
        },
        confirmButton = {
            OutlinedButton(onClick = { showCreate = true }) {
                Icon(Icons.Default.Add, null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("New Custom")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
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
