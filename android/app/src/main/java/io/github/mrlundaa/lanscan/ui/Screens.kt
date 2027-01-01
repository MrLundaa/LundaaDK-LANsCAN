package io.github.mrlundaa.lanscan.ui

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.defaultMinSize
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Category
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.DevicesOther
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.NetworkPing
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.SdStorage
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Speaker
import androidx.compose.material.icons.filled.SportsEsports
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Tv
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VideogameAsset
import androidx.compose.material.icons.filled.ViewInAr
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.zIndex
import java.io.File
import java.io.IOException
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.launch
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import io.github.mrlundaa.lanscan.BuildConfig
import io.github.mrlundaa.lanscan.engine.NetworkEnv
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.ThemeMode
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanPalette
import io.github.mrlundaa.lanscan.ui.theme.contrastOn

private fun shareHtmlReport(context: Context, title: String, content: String): String? {
    val directory = File(context.cacheDir, "reports")
    if (!directory.isDirectory && !directory.mkdirs()) return "Could not create the report cache directory."
    val report = File(directory, "lanscan-executive-report.html")
    return try {
        report.writeText(content, Charsets.UTF_8)
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", report)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/html"
            putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newUri(context.contentResolver, title, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Share or print $title"))
        null
    } catch (e: IOException) {
        "Could not write HTML report: ${e.message ?: "I/O error"}"
    } catch (e: IllegalArgumentException) {
        "Could not share HTML report: ${e.message ?: "invalid content URI"}"
    } catch (e: ActivityNotFoundException) {
        "No app is available to share the HTML report."
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun LanScanApp(vm: MainViewModel) {
    val state by vm.state.collectAsState()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val snackbarHostState = remember { SnackbarHostState() }
    val isTablet = LocalConfiguration.current.screenWidthDp >= 840
    val compactHeader = LocalDensity.current.fontScale >= 1.3f || LocalConfiguration.current.screenWidthDp < 360
    var showHeaderMenu by remember { mutableStateOf(false) }
    var activeTab by remember { mutableIntStateOf(0) } // 0 = Hosts, 1 = Health & Security, 2 = Tools, 3 = Settings
    var toolsMounted by remember { mutableStateOf(false) }
    LaunchedEffect(activeTab) {
        if (activeTab == 2 && !toolsMounted) {
            toolsMounted = true
        }
    }
    var preferredDetailTab by remember { mutableIntStateOf(0) }
    var showTopology by remember { mutableStateOf(false) }
    var showExportDialog by remember { mutableStateOf(false) }
    var showUpdateDialog by remember { mutableStateOf(false) }
    var lastBackPressMs by remember { mutableLongStateOf(0L) }
    val appScope = rememberCoroutineScope()

    // Re-check network & updates whenever the user opens/resumes the app from background
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                vm.onAppResumed()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(state.toastMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.toastMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            vm.clearMessages()
        }
    }

    val riskAlertCount = state.hosts.count { it.riskLevel.order >= RiskLevel.MEDIUM.order }
    val hasActiveHostFilters = state.searchQuery.isNotBlank() ||
        state.categoryFilterKey != null ||
        state.onlyWeb || state.onlySsh || state.onlyRisks || state.onlyDnsMismatch || state.onlyChanges || !state.showOffline

    // First-launch Authorized Use & Defensive Ethics Agreement (shown once until accepted)
    if (!state.disclaimerAccepted) {
        AlertDialog(
            onDismissRequest = {},
            properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false),
            icon = { Icon(Icons.Default.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
            title = { Text("Authorized Use Notice", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "LANsCAN is a defensive network visibility and sysadmin auditing tool designed to help you inventory and protect your own network.",
                        fontSize = 13.sp
                    )
                    Text(
                        "• Authorized Networks Only: Only scan networks and devices you own or have explicit written authorization to administer.",
                        fontSize = 12.5.sp
                    )
                    Text(
                        "• Defensive Purpose: Intended for troubleshooting, spotting unauthorized guests or shadow-IT services, and hardening your LAN — never for unauthorized access.",
                        fontSize = 12.5.sp
                    )
                    Text(
                        "• 100% Local & Private: All scanning runs locally on your device with zero telemetry.",
                        fontSize = 12.5.sp
                    )
                    Text(
                        "• User Responsibility: You are solely responsible for complying with applicable laws and IT policies.",
                        fontSize = 12.5.sp
                    )
                }
            },
            confirmButton = {
                Button(onClick = { vm.acceptDisclaimer() }) {
                    Text("I Understand & Agree")
                }
            },
            dismissButton = {
                TextButton(onClick = { (context as? Activity)?.finish() }) {
                    Text("Decline & Exit")
                }
            }
        )
    }

    // On phones, if a host is selected in tab 0, show dedicated Host Detail screen
    val selectedPhoneHost = state.selectedHost()
    if (!isTablet && activeTab == 0 && selectedPhoneHost != null) {
        // Intercept Android system back / edge swipe-back so it returns to Hosts list instead of exiting!
        BackHandler {
            vm.selectHost(null)
        }
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = { Text(selectedPhoneHost.displayName(), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    navigationIcon = {
                        IconButton(onClick = { vm.selectHost(null) }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                        }
                    }
                )
            }
        ) { pad ->
            Box(Modifier.padding(pad).fillMaxSize()) {
                val sel = selectedPhoneHost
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
                    onCreateCustomCategory = { name, col -> vm.addCustomCategory(name, col) },
                    onToggleSuppressFinding = { h, title, sup -> vm.toggleSuppressFinding(h, title, sup) }
                )
            }
        }
        return
    }

    // Interactive Network Topology Map full-screen overlay
    if (showTopology) {
        val palette = LocalLanScanPalette.current
        BackHandler { showTopology = false }
        TopologyScreen(
            hosts = state.hosts,
            gatewayIp = state.resultsGateway(),
            categoryColorOf = { h ->
                palette.categoryColorForKey(h.effectiveCategoryKey(state.validCustomIds()), state.customCategories)
            },
            onSelectHost = { h ->
                showTopology = false
                preferredDetailTab = 0
                vm.selectHost(h.ip)
            },
            onClose = { showTopology = false }
        )
        return
    }

    // Intercept system back / edge swipe-back on main screens:
    // 1) Non-default tab -> return to Hosts tab
    // 2) Active search/filters -> clear filters
    // 3) Clean Hosts root -> require double-back within 2.5s to prevent accidental app exit
    BackHandler {
        when {
            activeTab != 0 -> activeTab = 0
            hasActiveHostFilters -> vm.resetHostFilters()
            else -> {
                val now = System.currentTimeMillis()
                if (now - lastBackPressMs < 2500L) {
                    (context as? Activity)?.finish()
                } else {
                    lastBackPressMs = now
                    appScope.launch {
                        snackbarHostState.showSnackbar("Swipe or press back again to exit LANsCAN")
                    }
                }
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                        Surface(
                            color = Color(0xFF2563EB).copy(alpha = 0.22f),
                            border = BorderStroke(1.dp, LocalLanScanSemantics.current.info),
                            shape = RoundedCornerShape(9.dp),
                            modifier = Modifier.size(34.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(Icons.Default.Radar, contentDescription = null, tint = LocalLanScanSemantics.current.info, modifier = Modifier.size(20.dp))
                            }
                        }
                        Column {
                            Text("LANsCAN", fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                            if (!compactHeader) {
                                Text(
                                    "v${BuildConfig.VERSION_NAME} · by MrLundaa (LundaaDK)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                },
                actions = {
                    if (compactHeader) {
                        Box {
                            IconButton(onClick = { showHeaderMenu = true }) {
                                Icon(Icons.Default.MoreVert, contentDescription = "More actions")
                            }
                            DropdownMenu(expanded = showHeaderMenu, onDismissRequest = { showHeaderMenu = false }) {
                                if (BuildConfig.ALLOW_SELF_UPDATE && state.availableUpdate != null) {
                                    DropdownMenuItem(text = { Text("Update available") }, onClick = {
                                        showHeaderMenu = false
                                        showUpdateDialog = true
                                    })
                                }
                                DropdownMenuItem(text = { Text("Change theme") }, onClick = {
                                    showHeaderMenu = false
                                    vm.setThemeMode(when (state.themeMode) {
                                        ThemeMode.SYSTEM -> ThemeMode.DARK
                                        ThemeMode.DARK -> ThemeMode.LIGHT
                                        ThemeMode.LIGHT -> ThemeMode.SYSTEM
                                    })
                                })
                                if (state.hosts.isNotEmpty()) {
                                    DropdownMenuItem(text = { Text("Topology map") }, onClick = {
                                        showHeaderMenu = false
                                        showTopology = true
                                    })
                                    DropdownMenuItem(text = { Text("Export / share report") }, onClick = {
                                        showHeaderMenu = false
                                        showExportDialog = true
                                    })
                                }
                                if (BuildConfig.ALLOW_EXTERNAL_DONATION) {
                                    DropdownMenuItem(text = { Text("Support") }, onClick = {
                                        showHeaderMenu = false
                                        activeTab = 3
                                    })
                                }
                            }
                        }
                    } else {
                    if (BuildConfig.ALLOW_SELF_UPDATE && state.availableUpdate != null) {
                        IconButton(onClick = { showUpdateDialog = true }) {
                            Icon(
                                Icons.Default.SystemUpdate,
                                contentDescription = "Update Available",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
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
                        IconButton(onClick = { showTopology = true }) {
                            Icon(Icons.Default.Hub, contentDescription = "Topology Map")
                        }
                        IconButton(onClick = { showExportDialog = true }) {
                            Icon(Icons.Default.Share, contentDescription = "Export / Share Report")
                        }
                    }
                    if (BuildConfig.ALLOW_EXTERNAL_DONATION) {
                        IconButton(onClick = { activeTab = 3 }) {
                            Icon(Icons.Default.Favorite, contentDescription = "Support", tint = LocalLanScanSemantics.current.support)
                        }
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
                        label = { Text("Hosts", maxLines = 1) }
                    )
                    NavigationBarItem(
                        selected = activeTab == 1,
                        onClick = { activeTab = 1 },
                        icon = {
                            BadgedBox(badge = {
                                if (riskAlertCount > 0) Badge { Text("$riskAlertCount") }
                            }) {
                                Icon(Icons.Default.Security, contentDescription = if (riskAlertCount > 0) "$riskAlertCount devices with risk alerts" else null)
                            }
                        },
                        label = { Text("Health", maxLines = 1) }
                    )
                    NavigationBarItem(
                        selected = activeTab == 2,
                        onClick = { activeTab = 2 },
                        icon = { Icon(Icons.Default.Build, null) },
                        label = { Text("Tools", maxLines = 1) }
                    )
                    NavigationBarItem(
                        selected = activeTab == 3,
                        onClick = { activeTab = 3 },
                        icon = { Icon(Icons.Default.Settings, contentDescription = if (compactHeader) "Settings" else null) },
                        label = { Text(if (compactHeader) "Prefs" else "Settings", maxLines = 1) }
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
                        icon = { Icon(Icons.Default.Build, null) },
                        label = { Text("Tools") }
                    )
                    NavigationRailItem(
                        selected = activeTab == 3,
                        onClick = { activeTab = 3 },
                        icon = { Icon(Icons.Default.Settings, null) },
                        label = { Text("Settings") }
                    )
                }
            }

            Column(Modifier.weight(1f).fillMaxHeight()) {
                // Global Update Available Banner (visible across Hosts, Health, and Settings tabs)
                val upd = state.availableUpdate
                if (BuildConfig.ALLOW_SELF_UPDATE && upd != null && !state.updateBannerDismissed) {
                    Surface(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.90f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.70f)),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Column(
                            Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Default.SystemUpdate, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                                Column(Modifier.weight(1f)) {
                                    Text("Update available: v${upd.latestVersion}", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                                    Text(
                                        "Installed: v${BuildConfig.VERSION_NAME} · Tap to view & download",
                                        fontSize = 11.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = { showUpdateDialog = true },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text("Update", fontSize = 11.5.sp)
                                }
                                TextButton(
                                    onClick = { vm.dismissUpdateBanner(skipVersion = false) },
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text("Later", fontSize = 11.5.sp)
                                }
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
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                TextButton(onClick = {
                                    showUpdateDialog = false
                                    vm.dismissUpdateBanner(skipVersion = true)
                                }) { Text("Skip") }
                                TextButton(onClick = { showUpdateDialog = false }) { Text("Later") }
                            }
                        }
                    )
                }

                if (showExportDialog) {
                    AlertDialog(
                        onDismissRequest = { showExportDialog = false },
                        title = { Text("Export Audit Report", fontWeight = FontWeight.Bold) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("Choose the report format to share or print as PDF:", fontSize = 13.sp)
                                Button(
                                    onClick = {
                                        showExportDialog = false
                                        shareHtmlReport(context, "LANsCAN Executive HTML Audit Report", vm.exportExecutiveHtml())
                                            ?.let(vm::showToast)
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Executive HTML / Print-to-PDF Report") }
                                OutlinedButton(
                                    onClick = {
                                        showExportDialog = false
                                        shareText(context, "LANsCAN Markdown Report", vm.exportMarkdown())
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Markdown Summary Report (.md)") }
                            }
                        },
                        confirmButton = {},
                        dismissButton = { TextButton(onClick = { showExportDialog = false }) { Text("Close") } }
                    )
                }

                Box(Modifier.weight(1f).fillMaxWidth()) {
                    if (toolsMounted) {
                        val toolsVisible = activeTab == 2
                        val toolsMod = if (toolsVisible) {
                            Modifier.fillMaxSize().zIndex(1f)
                        } else {
                            Modifier.fillMaxSize().zIndex(-1f).graphicsLayer { alpha = 0f }.focusProperties { canFocus = false }.clearAndSetSemantics {}
                        }
                        ToolsScreen(
                            state = state,
                            modifier = toolsMod,
                            isVisible = toolsVisible,
                            onSelectHost = { h ->
                                preferredDetailTab = 0
                                vm.selectHost(h.ip)
                                activeTab = 0
                            },
                            onOpenTopology = { showTopology = true },
                            onClearTimeline = { vm.clearTimeline() },
                            onUndoClearTimeline = { vm.undoClearTimeline() },
                            onDiscardTimelineUndo = { vm.discardTimelineUndo() },
                            onDiscardCurrentTimeline = { vm.discardCurrentTimeline() },
                            onRefreshTimeline = { vm.refreshTimeline() },
                            onCopy = { txt, lbl -> copyToClipboard(context, txt, lbl) }
                        )
                    }
                    if (activeTab != 2) {
                        Surface(
                            modifier = Modifier.fillMaxSize().zIndex(1f),
                            color = MaterialTheme.colorScheme.background
                        ) {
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
                                3 -> SettingsAndSupportScreen(
                                    state = state,
                                    vm = vm,
                                    onOpenUrl = { openUrl(context, it) },
                                    onShareMd = { showExportDialog = true }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun HostsWorkspace(
    state: MainUiState,
    vm: MainViewModel,
    isTablet: Boolean,
    context: Context,
    preferredDetailTab: Int,
    onSelectHostFromList: (String) -> Unit
) {
    var swipeCategoryHost by remember { mutableStateOf<HostRecord?>(null) }

    swipeCategoryHost?.let { targetHost ->
        CategoryPickerDialog(
            host = targetHost,
            state = state,
            onDismiss = { swipeCategoryHost = null },
            onSelect = { ov ->
                vm.setHostCategory(targetHost, ov)
                swipeCategoryHost = null
            },
            onCreateCustomAndAssign = { name, hex ->
                val created = vm.addCustomCategory(name, hex)
                if (created != null) vm.setHostCategory(targetHost, created.id)
                swipeCategoryHost = null
            }
        )
    }

    val listState = rememberLazyListState()
    var scanControlsExpanded by remember { mutableStateOf(state.hosts.isEmpty()) }
    var searchExpanded by remember { mutableStateOf(state.searchQuery.isNotBlank()) }
    var filtersExpanded by remember { mutableStateOf(false) }

    // Auto-collapse scan controls when hosts first arrive or as soon as the user starts scrolling the host list!
    LaunchedEffect(state.scanning, state.hosts.isNotEmpty()) {
        if (!state.scanning && state.hosts.isNotEmpty()) {
            scanControlsExpanded = false
        }
    }
    LaunchedEffect(listState.firstVisibleItemIndex, listState.firstVisibleItemScrollOffset) {
        val scrolled = listState.firstVisibleItemIndex > 0 || listState.firstVisibleItemScrollOffset > 36
        if (scrolled) {
            if (scanControlsExpanded) scanControlsExpanded = false
            if (filtersExpanded) filtersExpanded = false
            if (searchExpanded && state.searchQuery.isBlank()) searchExpanded = false
        }
    }

    val activeFilterCount = listOf(
        state.categoryFilterKey != null,
        state.onlyWeb,
        state.onlySsh,
        state.onlyRisks,
        state.onlyDnsMismatch,
        state.onlyChanges,
        !state.showOffline
    ).count { it }

    val changeCount = state.hosts.count { it.diffStatus != DiffStatus.ONLINE }
    val newCount = state.hosts.count { it.diffStatus == DiffStatus.NEW }
    val changedCount = state.hosts.count { it.diffStatus == DiffStatus.CHANGED }
    val offlineCount = state.hosts.count { it.diffStatus == DiffStatus.OFFLINE }
    val palette = LocalLanScanPalette.current
    val customIds = state.validCustomIds()
    var showAllCategories by remember { mutableStateOf(false) }
    var showNewCatDialog by remember { mutableStateOf(false) }

    if (showNewCatDialog) {
        CreateCustomCategoryDialog(
            onDismiss = { showNewCatDialog = false },
            onCreate = { name, hex ->
                vm.addCustomCategory(name, hex)
                showNewCatDialog = false
            }
        )
    }

    val largeText = LocalDensity.current.fontScale >= 1.3f || LocalConfiguration.current.screenWidthDp < 360
    @Composable
    fun ScanSummary(modifier: Modifier) {
        Row(
            modifier = modifier
                .clip(RoundedCornerShape(8.dp))
                .heightIn(min = 48.dp)
                .semantics { stateDescription = if (scanControlsExpanded) "Expanded" else "Collapsed" }
                .clickable(role = Role.Button) { scanControlsExpanded = !scanControlsExpanded }
                .padding(horizontal = 6.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    state.targetRange,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp,
                    maxLines = if (largeText) 2 else 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "${state.scanMode.label} · ${state.hosts.size} hosts",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (largeText) 2 else 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                if (scanControlsExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = "Toggle Scan Options",
                modifier = Modifier.size(24.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }

    Column(Modifier.fillMaxSize()) {
        // ---- Slim Always-Available Sticky Control Bar (~46dp) ----
        Surface(tonalElevation = 2.dp, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    val scanButtonColor = if (state.scanning) MaterialTheme.colorScheme.error else Color(0xFF2563EB)
                    Button(
                        onClick = { vm.startOrStopScan() },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scanButtonColor,
                            contentColor = contrastOn(scanButtonColor)
                        ),
                        shape = RoundedCornerShape(8.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Icon(if (state.scanning) Icons.Default.Stop else Icons.Default.Radar, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(if (state.scanning) "Stop" else "Scan", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }

                    // Tapping target summary expands/collapses Target Range & Scan Mode controls on demand
                    if (largeText) Spacer(Modifier.weight(1f)) else ScanSummary(Modifier.weight(1f))

                    // Expandable Magnifier Search toggle
                    IconButton(
                        onClick = {
                            if (searchExpanded && state.searchQuery.isNotBlank()) {
                                vm.setSearchQuery("")
                            }
                            searchExpanded = !searchExpanded
                        },
                        modifier = Modifier.size(48.dp)
                    ) {
                        Icon(
                            if (searchExpanded) Icons.Default.Close else Icons.Default.Search,
                            contentDescription = "Search Hosts",
                            tint = if (searchExpanded || state.searchQuery.isNotBlank()) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                    }

                    // On-Demand Category & Quick Filters drawer toggle (with active count badge)
                    Box {
                        IconButton(
                            onClick = { filtersExpanded = !filtersExpanded },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(
                                Icons.Default.FilterList,
                                contentDescription = "Toggle Filters",
                                tint = if (filtersExpanded || activeFilterCount > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        if (activeFilterCount > 0) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.TopEnd)
                                    .padding(2.dp)
                                    .heightIn(min = 20.dp)
                                    .clip(CircleShape)
                                    .background(MaterialTheme.colorScheme.primary)
                                    .padding(horizontal = 4.dp, vertical = 2.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text("$activeFilterCount", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onPrimary)
                            }
                        }
                    }
                }
                if (largeText) ScanSummary(Modifier.fillMaxWidth())

                if (!state.scanning && state.hubResultsTarget != null) {
                    Text(
                        "${if (state.hubConnectedLabel.isNotBlank()) "Hub results" else "Disconnected Hub snapshot"}: ${state.resultsTarget()}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                // Live progress bar (visible only while scanning or deep-scanning)
                if (state.scanning || state.deepScanningIp != null) {
                    LinearProgressIndicator(
                        progress = { state.progressPct / 100f },
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp))
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            state.progressMessage,
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (state.deepScanningIp != null) {
                            OutlinedButton(onClick = vm::cancelDeepScan, contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp)) {
                                Text("Stop Deep Scan")
                            }
                        }
                    }
                }

                // ---- Collapsible Scan Target & Mode Controls (auto-hides on scroll; tap header to reopen) ----
                AnimatedVisibility(
                    visible = scanControlsExpanded,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut()
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedTextField(
                            value = state.targetRange,
                            onValueChange = { vm.setTargetRange(it) },
                            label = { Text("Target Range / CIDR", fontSize = 12.sp) },
                            singleLine = true,
                            enabled = !state.scanning,
                            modifier = Modifier.fillMaxWidth(),
                            trailingIcon = {
                                IconButton(onClick = { vm.refreshNetworkEnv(forceTargetUpdate = true) }, enabled = !state.scanning) {
                                    Icon(Icons.Default.Refresh, contentDescription = "Detect Wi-Fi Subnet")
                                }
                            }
                        )
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.horizontalScroll(rememberScrollState())
                        ) {
                            ScanMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = state.scanMode == mode,
                                    onClick = { vm.setScanMode(mode) },
                                    enabled = !state.scanning,
                                    label = { Text(mode.label, fontSize = 11.5.sp) }
                                )
                            }
                        }
                        if (state.activeNetworkBaseline != null && changeCount == 0 && state.hosts.isNotEmpty() && !state.scanning) {
                            val base = state.activeNetworkBaseline
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.padding(top = 2.dp)
                            ) {
                                Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF22C55E)))
                                Text(
                                    "Remembered Network · No changes (baseline ${base.lastUpdated})",
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }

                // ---- Expandable Search Field (opens on Magnifier tap) ----
                AnimatedVisibility(
                    visible = searchExpanded || state.searchQuery.isNotBlank(),
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut()
                ) {
                    OutlinedTextField(
                        value = state.searchQuery,
                        onValueChange = { vm.setSearchQuery(it) },
                        placeholder = { Text("Search IP, name, MAC, port, service, risk...", fontSize = 12.5.sp) },
                        leadingIcon = { Icon(Icons.Default.Search, null, modifier = Modifier.size(18.dp)) },
                        trailingIcon = {
                            if (state.searchQuery.isNotBlank()) {
                                IconButton(onClick = { vm.setSearchQuery("") }) {
                                    Icon(Icons.Default.Close, contentDescription = "Clear Search", modifier = Modifier.size(18.dp))
                                }
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                // Large Subnet Helper Banner (only shown for >1,024 hosts like /16)
                val targetHostCount = remember(state.targetRange) { NetworkEnv.countTargetIps(state.targetRange) }
                if (targetHostCount > NetworkEnv.LARGE_SUBNET_THRESHOLD) {
                    val local24 = remember(state.env?.localIp) {
                        state.env?.localIp?.let { NetworkEnv.localSlash24Range(it) }.orEmpty()
                    }
                    Surface(
                        color = Color(0xFFF59E0B).copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, Color(0xFFF59E0B).copy(alpha = 0.65f)),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                if (targetHostCount > NetworkEnv.MAX_TARGET_HOSTS) "Range exceeds max /16 ($targetHostCount hosts)"
                                else "Large subnet ($targetHostCount hosts) · Turbo sweep",
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 11.5.sp,
                                modifier = Modifier.weight(1f)
                            )
                            if (local24.isNotBlank()) {
                                OutlinedButton(
                                    onClick = { vm.setTargetRange(local24) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text("Local /24", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---- Collapsible Categories & Quick Filters Drawer (opens on Filter icon tap; auto-collapses on scroll) ----
        val allKeys = state.allCategoryKeys()
        val countsByKey = remember(state.hosts, state.customCategories) {
            state.hosts.groupingBy { it.effectiveCategoryKey(customIds) }.eachCount()
        }
        val visibleCats = allKeys.filter { (k, _) ->
            showAllCategories || (countsByKey[k] ?: 0) > 0 || k in customIds || state.categoryFilterKey == k
        }
        val hiddenCount = allKeys.size - visibleCats.size

        AnimatedVisibility(
            visible = filtersExpanded,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut()
        ) {
            Column(Modifier.fillMaxWidth().padding(bottom = 2.dp)) {
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    item {
                        FilterChip(
                            selected = state.categoryFilterKey == null,
                            onClick = { vm.setCategoryFilter(null) },
                            label = { Text("All (${state.hosts.size})", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) }
                        )
                    }
                    items(visibleCats, key = { it.first }) { (key, _) ->
                        val count = countsByKey[key] ?: 0
                        val c = palette.categoryColorForKey(key, state.customCategories)
                        val selected = state.categoryFilterKey == key
                        FilterChip(
                            selected = selected,
                            onClick = { vm.setCategoryFilter(if (selected) null else key) },
                            leadingIcon = {
                                Icon(
                                    categoryIconForKey(key),
                                    contentDescription = null,
                                    tint = if (selected) contrastOn(c) else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.size(14.dp)
                                )
                            },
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
                            label = { Text("${state.categoryShortLabel(key)} ($count)", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) }
                        )
                    }
                    if (hiddenCount > 0 || showAllCategories) {
                        item {
                            AssistChip(
                                onClick = { showAllCategories = !showAllCategories },
                                label = { Text(if (showAllCategories) "Hide Empty" else "+$hiddenCount More", fontSize = 11.sp) }
                            )
                        }
                    }
                    item {
                        AssistChip(
                            onClick = { showNewCatDialog = true },
                            leadingIcon = { Icon(Icons.Default.Add, null, modifier = Modifier.size(14.dp)) },
                            label = { Text("Category", fontSize = 11.sp) }
                        )
                    }
                }
                Row(
                    Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 10.dp, vertical = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (changeCount > 0) {
                        FilterChip(
                            selected = state.onlyChanges,
                            onClick = { vm.toggleChanges() },
                            label = { Text("Changes ($changeCount)", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) }
                        )
                    }
                    FilterChip(selected = state.onlyWeb, onClick = { vm.toggleWeb() }, label = { Text("Web UI", fontSize = 11.5.sp) })
                    FilterChip(selected = state.onlySsh, onClick = { vm.toggleSsh() }, label = { Text("SSH", fontSize = 11.5.sp) })
                    FilterChip(selected = state.onlyRisks, onClick = { vm.toggleRisks() }, label = { Text("Risks", fontSize = 11.5.sp) })
                    FilterChip(selected = state.onlyDnsMismatch, onClick = { vm.toggleDnsMismatch() }, label = { Text("DNS!", fontSize = 11.5.sp) })
                    if (offlineCount > 0) {
                        FilterChip(selected = state.showOffline, onClick = { vm.toggleShowOffline() }, label = { Text("Offline ($offlineCount)", fontSize = 11.5.sp) })
                    }
                }
            }
        }

        // Compact single-line Network Changes callout (only when changes actually exist!)
        if (changeCount > 0) {
            val bannerAccent = if (changedCount > 0 || offlineCount > 0) Color(0xFFF59E0B) else Color(0xFF22C55E)
            val summaryParts = buildList {
                if (newCount > 0) add("$newCount NEW")
                if (changedCount > 0) add("$changedCount CHG")
                if (offlineCount > 0) add("$offlineCount OFF")
            }.joinToString(" · ")
            Surface(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 3.dp),
                color = bannerAccent.copy(alpha = 0.13f),
                border = BorderStroke(1.dp, bannerAccent.copy(alpha = 0.65f)),
                shape = RoundedCornerShape(8.dp)
            ) {
                Column(Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(bannerAccent))
                        Text(summaryParts, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { vm.toggleChanges() }) {
                            Text(if (state.onlyChanges) "Show all" else "Show changes")
                        }
                        if (!state.showsHubResults()) {
                            Button(onClick = { vm.acceptCurrentAsBaseline() }) { Text("Accept baseline") }
                        }
                    }
                }
            }
        }

        HorizontalDivider()

        val filtered = state.filteredHosts()

        // ---- Main Content: Adaptive Split-Pane on Tablets, Single List on Phones ----
        Row(Modifier.weight(1f).fillMaxWidth()) {
            PullToRefreshBox(
                isRefreshing = state.scanning,
                onRefresh = { if (!state.scanning) vm.startOrStopScan() },
                modifier = Modifier.weight(if (isTablet) 1.25f else 1f).fillMaxHeight()
            ) {
                if (filtered.isEmpty()) {
                    Box(Modifier.fillMaxSize().verticalScroll(rememberScrollState()), contentAlignment = Alignment.Center) {
                        Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                if (state.hosts.isEmpty()) "Pull down or tap 'Scan' to discover devices on your network." else "No hosts match the current filters.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (state.hosts.isNotEmpty()) {
                                TextButton(onClick = vm::resetHostFilters) { Text("Reset filters") }
                            }
                        }
                    }
                } else {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(filtered, key = { it.ip }) { host ->
                            SwipeableHostRowCard(
                                host = host,
                                state = state,
                                selected = host.ip == state.selectedIp,
                                subtleTint = state.subtleRowTint,
                                onClick = { onSelectHostFromList(host.ip) },
                                onSwipePingOrWol = {
                                    if (host.diffStatus == DiffStatus.OFFLINE && host.mac.isNotBlank()) {
                                        vm.sendWakeOnLan(host)
                                    } else {
                                        vm.runPingDiagnostics(host)
                                        onSelectHostFromList(host.ip)
                                    }
                                },
                                onSwipeCategory = { swipeCategoryHost = host }
                            )
                        }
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
                            onCreateCustomCategory = { name, col -> vm.addCustomCategory(name, col) },
                            onToggleSuppressFinding = { h, title, sup -> vm.toggleSuppressFinding(h, title, sup) }
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SwipeableHostRowCard(
    host: HostRecord,
    state: MainUiState,
    selected: Boolean,
    subtleTint: Boolean,
    onClick: () -> Unit,
    onSwipePingOrWol: () -> Unit,
    onSwipeCategory: () -> Unit
) {
    val isOfflineWol = host.diffStatus == DiffStatus.OFFLINE && host.mac.isNotBlank()
    val dismissState = rememberSwipeToDismissBoxState(
        confirmValueChange = { value ->
            when (value) {
                SwipeToDismissBoxValue.StartToEnd -> {
                    onSwipePingOrWol()
                    false // snap cleanly back
                }
                SwipeToDismissBoxValue.EndToStart -> {
                    onSwipeCategory()
                    false // snap cleanly back
                }
                SwipeToDismissBoxValue.Settled -> false
            }
        }
    )

    SwipeToDismissBox(
        state = dismissState,
        backgroundContent = {
            val dir = dismissState.dismissDirection
            val bgColor = when (dir) {
                SwipeToDismissBoxValue.StartToEnd -> if (isOfflineWol) Color(0xFF10B981) else MaterialTheme.colorScheme.primary
                SwipeToDismissBoxValue.EndToStart -> Color(0xFF8B5CF6)
                SwipeToDismissBoxValue.Settled -> Color.Transparent
            }
            val foreground = when (dir) {
                SwipeToDismissBoxValue.StartToEnd -> if (isOfflineWol) LocalLanScanSemantics.current.ok else LocalLanScanSemantics.current.info
                SwipeToDismissBoxValue.EndToStart -> LocalLanScanSemantics.current.wireWifi
                SwipeToDismissBoxValue.Settled -> MaterialTheme.colorScheme.onSurface
            }
            val align = when (dir) {
                SwipeToDismissBoxValue.StartToEnd -> Alignment.CenterStart
                SwipeToDismissBoxValue.EndToStart -> Alignment.CenterEnd
                SwipeToDismissBoxValue.Settled -> Alignment.Center
            }
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(10.dp))
                    .background(bgColor.copy(alpha = 0.22f))
                    .padding(horizontal = 16.dp),
                contentAlignment = align
            ) {
                when (dir) {
                    SwipeToDismissBoxValue.StartToEnd -> {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(
                                if (isOfflineWol) Icons.Default.PowerSettingsNew else Icons.Default.NetworkPing,
                                contentDescription = null,
                                tint = foreground
                            )
                            Text(
                                if (isOfflineWol) "Wake-on-LAN" else "Ping (5x)",
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.5.sp,
                                color = foreground
                            )
                        }
                    }
                    SwipeToDismissBoxValue.EndToStart -> {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Category", fontWeight = FontWeight.Bold, fontSize = 12.5.sp, color = foreground)
                            Icon(Icons.Default.Category, contentDescription = null, tint = foreground)
                        }
                    }
                    SwipeToDismissBoxValue.Settled -> {}
                }
            }
        }
    ) {
        HostRowCard(
            host = host,
            state = state,
            selected = selected,
            subtleTint = subtleTint,
            onClick = onClick
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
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
    val largeText = LocalDensity.current.fontScale >= 1.3f || LocalConfiguration.current.screenWidthDp < 360
    val ports = host.openPorts()
    val portSummary = buildString {
        if (ports.isNotEmpty()) {
            append("[${ports.take(4).joinToString(",")}${if (ports.size > 4) " +${ports.size - 4}" else ""}] ")
        }
        append(host.summary.ifBlank { host.vendor })
    }.trim().ifBlank { "—" }
    val diffColor = palette.statusColor(host.diffStatus)
    val accent = if (hasDiff) diffColor else palette.categoryColorForKey(effCatKey, state.customCategories)
    val bgColor = when {
        selected -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        hasDiff -> diffColor.copy(alpha = if (host.diffStatus == DiffStatus.OFFLINE) 0.08f else 0.14f)
        subtleTint -> accent.copy(alpha = 0.11f)
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val borderStroke = when {
        selected -> BorderStroke(1.6.dp, MaterialTheme.colorScheme.primary)
        hasDiff -> BorderStroke(1.4.dp, diffColor.copy(alpha = 0.85f))
        else -> BorderStroke(0.9.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f))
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
                    if (largeText) {
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                host.ip,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                modifier = Modifier.weight(1f)
                            )
                            host.rttMs?.let {
                                Text("%.1fms".format(it), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, fontFamily = FontFamily.Monospace)
                            }
                        }
                        Text(host.displayName(), fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            CategoryPill(
                                label = state.categoryShortLabel(effCatKey),
                                color = palette.categoryColorForKey(effCatKey, state.customCategories),
                                categoryKey = effCatKey
                            )
                            if (host.riskLevel != RiskLevel.CLEAN) RiskPill(host.riskLevel)
                            if (hasDiff) BadgePill(host.diffStatus.label, diffColor)
                        }
                        Text(portSummary, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    } else {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (hasDiff) {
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
                            color = palette.categoryColorForKey(effCatKey, state.customCategories),
                            categoryKey = effCatKey
                        )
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
                    }

                    if (hasDiff && host.diffDetails.isNotBlank()) {
                        Text(
                            host.diffDetails,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Medium,
                            color = when (host.diffStatus) {
                                DiffStatus.NEW, DiffStatus.ONLINE -> LocalLanScanSemantics.current.ok
                                DiffStatus.CHANGED -> LocalLanScanSemantics.current.warning
                                DiffStatus.OFFLINE -> LocalLanScanSemantics.current.danger
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

internal fun categoryIconForKey(key: String): ImageVector = when (key) {
    "router_gw" -> Icons.Default.Router
    "switch_ap" -> Icons.Default.Hub
    "dns_server" -> Icons.Default.Dns
    "web_server" -> Icons.Default.Language
    "server" -> Icons.Default.Storage
    "game_server" -> Icons.Default.SportsEsports
    "storage" -> Icons.Default.SdStorage
    "workstation" -> Icons.Default.Computer
    "mobile" -> Icons.Default.Smartphone
    "tv_streaming" -> Icons.Default.Tv
    "audio_av" -> Icons.Default.Speaker
    "gaming" -> Icons.Default.VideogameAsset
    "camera_sec" -> Icons.Default.Videocam
    "smarthome" -> Icons.Default.Home
    "printer" -> Icons.Default.Print
    "printer_3d" -> Icons.Default.ViewInAr
    "voip_comm" -> Icons.Default.Call
    "power_iot" -> Icons.Default.Bolt
    else -> Icons.Default.DevicesOther
}

@Composable
internal fun CategoryPill(label: String, color: Color, categoryKey: String = "", onClick: (() -> Unit)? = null) {
    val background = color.copy(alpha = 0.20f).compositeOver(MaterialTheme.colorScheme.surface)
    val foreground = contrastOn(background)
    Surface(
        modifier = if (onClick != null) Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp).clickable(role = Role.Button, onClick = onClick) else Modifier,
        color = background,
        border = BorderStroke(1.dp, color.copy(alpha = 0.75f)),
        shape = RoundedCornerShape(50)
    ) {
        Row(
            Modifier.padding(horizontal = 8.dp, vertical = 2.5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (categoryKey.isNotBlank()) {
                Icon(
                    categoryIconForKey(categoryKey),
                    contentDescription = null,
                    tint = foreground,
                    modifier = Modifier.size(12.dp)
                )
            } else {
                Box(Modifier.size(6.dp).clip(CircleShape).background(foreground))
            }
            Text(label, color = foreground, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
internal fun RiskPill(risk: RiskLevel) {
    val c = LocalLanScanPalette.current.riskColor(risk)
    val symbol = when (risk) {
        RiskLevel.CLEAN -> "✓"
        RiskLevel.LOW -> "•"
        RiskLevel.MEDIUM, RiskLevel.HIGH -> "▲"
        RiskLevel.CRITICAL -> "✖"
    }
    BadgePill("$symbol ${risk.label.uppercase()}", c)
}

@Composable
internal fun BadgePill(text: String, bg: Color) {
    Surface(color = bg, shape = RoundedCornerShape(6.dp)) {
        Text(
            text,
            color = contrastOn(bg),
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

private fun openUrl(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()))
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
