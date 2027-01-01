package io.github.mrlundaa.lanscan.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material.icons.automirrored.filled.MenuBook
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.mrlundaa.lanscan.BuildConfig
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.ThemeMode
import io.github.mrlundaa.lanscan.ui.theme.parseHexColor
import io.github.mrlundaa.lanscan.ui.theme.LocalLanScanSemantics
import io.github.mrlundaa.lanscan.ui.theme.contrastOn
import kotlinx.coroutines.launch

private const val REPO_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN"
private const val PRIVACY_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN/blob/main/PRIVACY.md"
private const val SPONSOR_URL = "https://github.com/sponsors/MrLundaa"
private const val AUTHOR_URL = "https://github.com/MrLundaa"

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
internal fun SettingsAndSupportScreen(
    state: MainUiState,
    vm: MainViewModel,
    onOpenUrl: (String) -> Unit,
    onShareMd: () -> Unit
) {
    val sectionRequesters = remember { List(5) { BringIntoViewRequester() } }
    val scope = rememberCoroutineScope()
    var selectedSection by remember { mutableIntStateOf(0) }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        ToolSelector("Jump to", listOf("Appearance", "Remembered networks", "Hub", "Watchdog", "About"), selectedSection) {
            selectedSection = it
            scope.launch { sectionRequesters[it].bringIntoView() }
        }
        // Offline In-App User Manual & Setup Guides
        var showManual by remember { mutableStateOf(false) }
        Card(
            Modifier.fillMaxWidth().clickable { showManual = !showManual },
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f))
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.AutoMirrored.Filled.MenuBook, null, tint = MaterialTheme.colorScheme.primary)
                    Text(
                        if (showManual) "User Manual & Setup Guides (Tap to collapse)" else "User Manual & Setup Guides (Tap to open)",
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                if (showManual) {
                    HorizontalDivider()
                    val guideItems = listOf(
                        "1. Scanning, OT-Safe Mode & Unnamed Devices" to "Full Smart Scan checks ~206 ports (strictly excluding raw printer ports 515 & 9100–9107) and automatically retries sleeping Wi-Fi devices. Use OT-Safe (Low-Impact) mode when scanning fragile PLCs, medical gear, or legacy IoT. For unnamed phones/IoT devices that block mDNS/NetBIOS/rDNS, tap any host to save a permanent Custom Label & Category.",
                        "2. 24/7 LANsCAN Hub Companion Guide" to "Want 24/7 monitoring & Desktop-grade SNMP/Proxmox visibility on your phone with ZERO cloud or subscription? Run LANsCAN headless on any Linux PC, Raspberry Pi, Proxmox LXC, or Docker container:\n• Linux/Pi: lanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MYSECRET\n• Docker (build locally): git clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git && cd LundaaDK-LANsCAN && docker build -t lanscan . && docker run -d --network host -e LANSCAN_TOKEN=MYSECRET lanscan\nThen scroll down to '24/7 LANsCAN Hub Companion Sync' below, enter http://<hub-ip>:8765 (works on LAN, WireGuard, or Tailscale) + your token (or paste a lanscan://hub?... pairing URI), and tap Sync from Hub. You can also tap Remote Scan to trigger a fresh scan from anywhere over VPN!",
                        "3. Visual Switch Front-Panel (SNMPv2c & v3)" to "Enable read-only SNMP (UDP 161) on your managed switch first: UniFi (Settings → System → Advanced → SNMP), TP-Link Omada (Settings → Services → SNMP), Netgear (System → SNMP), Cisco ('snmp-server community public RO'), MikroTik (IP → SNMP → Enabled). Supports SNMPv2c and pure-Kotlin SNMPv3 SHA-256 + AES-128.",
                        "4. 2D Wi-Fi Floorplan Heatmap" to "Open Tools → Net Tools → Wi-Fi & Heatmap. Stand beside your router first and tap its spot on the grid. Walk room-to-room, wait 3 seconds for dBm to settle, select a room tag, and tap 5–8 pins. Green = Strong, Yellow = Fair, Red = Dead Zone.",
                        "5. Internet (WAN) vs Local LAN Speed Test" to "Internet (WAN) Speed & Bufferbloat works with 1 tap and zero setup. Local LAN Speed Test measures pure Wi-Fi speed to a PC: start the SpeedTest Server (:5209) on your LANsCAN Desktop PC first, then enter that PC's IP (not your router IP) on Android.",
                        "6. Security, Offline CISA KEV, EOL & Hidden Camera Check" to "Every security finding explains What is going on, Why it matters, and What to do, including offline [CISA KEV] actively-exploited badges and OS End-of-Life (EOL) alerts. Suppress intentional lab findings inside Host Details. Use Tools → Spy Check in hotels/rentals to audit the Wi-Fi LAN for covert RTSP/ONVIF/DVR IP cameras and IoT camera chipsets, plus follow the built-in physical inspection checklist (nearby BLE tracker scanning is also available on LANsCAN Desktop Linux).",
                        "7. Editable Topology & IPAM Grid" to "IPAM adapts its grid to the screen and text size. Tap a responding or offline host to inspect it, or a no-response address to copy a candidate; always verify DHCP leases and reservations before assigning it. Coverage is unknown for Hub results, interrupted scans and scans in progress. In Topology, long-press a device or use Device list to inspect it and edit its upstream connection.",
                        "8. Timeline and Undo" to "Local and Hub events are shown separately. Clearing local events retains an Undo copy until you restore it or choose Delete Undo permanently. Undo keeps newly recorded events and restores up to the 400-event timeline limit; older overflow remains in Undo. To avoid silently deleting history, clearing is unavailable when current events plus Undo exceed 400; restore or explicitly delete events to make room. Unreadable data is retained until you explicitly delete it.",
                        "8. Wi-Fi Watchdog & 100% Independence" to "Enable Wi-Fi Watchdog below for automatic background scans & webhook alerts (Discord, Slack, Teams, Telegram, Pushover, ntfy, Gotify, or JSON). LANsCAN Android is 100% self-contained clean-room Kotlin — zero location permission, zero cloud, zero ads, and zero third-party scanner dependencies."
                    )
                    guideItems.forEach { (heading, body) ->
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(heading, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                            Text(body, fontSize = 13.sp, lineHeight = 18.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                } else {
                    Text(
                        "Complete offline guides for Scanning & OT-Safe Mode, 24/7 LANsCAN Hub Setup, Managed Switches (SNMP), Wi-Fi Heatmap, Speed Tests, Security/BLE Check, and Editable Topology.",
                        fontSize = 12.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Text("Appearance & Colors", modifier = Modifier.bringIntoViewRequester(sectionRequesters[0]), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)

        // Material 3 Light / Dark / System Theme Toggle
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Theme Mode", style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = state.themeMode == mode,
                            onClick = { vm.setThemeMode(mode) },
                            label = { Text(mode.label) }
                        )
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
                            "Create your own categories in addition to the 19 built-in types.",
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
        Card(Modifier.fillMaxWidth().bringIntoViewRequester(sectionRequesters[1])) {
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
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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

        // Zero-Cloud 24/7 LANsCAN Hub Live Companion Sync
        Card(
            Modifier.fillMaxWidth().bringIntoViewRequester(sectionRequesters[2]),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.45f))
        ) {
            var hubUrlIn by remember(state.hubUrl) { mutableStateOf(state.hubUrl) }
            var hubTokIn by remember(state.hubToken) { mutableStateOf(state.hubToken) }
            var showHubGuide by remember { mutableStateOf(false) }
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("24/7 LANsCAN Hub Companion Sync", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text(
                    "Connect directly to your self-hosted LANsCAN --web server (LAN, WireGuard, or Tailscale) to view Desktop/Docker SNMP, Proxmox VM nesting & Event Timeline remotely — zero third-party cloud.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = { showHubGuide = !showHubGuide },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.AutoMirrored.Filled.MenuBook, null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (showHubGuide) "Hide 24/7 Hub Setup Guide" else "How to Set Up & Use the 24/7 Hub")
                }
                if (showHubGuide) {
                    HorizontalDivider()
                    val hubSteps = listOf(
                        "What is the 24/7 Hub?" to "An always-on LANsCAN instance running on your own Linux PC, Raspberry Pi, Proxmox LXC, or Docker container. It scans on a schedule, watches passive traffic, tracks 30s service uptime, and stores your history locally — zero third-party cloud or monthly fee.",
                        "Step 1 — Start the Hub on your server" to "Run on Linux / Raspberry Pi:\nlanscan --web --host 0.0.0.0 --port 8765 --interval 300 --token MYSECRET\n\nOr build locally with Docker (host networking so ARP/mDNS sees your real LAN):\ngit clone https://github.com/MrLundaa/LundaaDK-LANsCAN.git\ncd LundaaDK-LANsCAN\ndocker build -t lanscan .\ndocker run -d --name lanscan-hub --restart unless-stopped --network host -e LANSCAN_TOKEN=MYSECRET lanscan",
                        "Step 2 — Connect from Android" to "Enter your Hub's address below (e.g. http://10.10.0.5:8765 on LAN, or your WireGuard/Tailscale IP like http://100.x.y.z:8765 when away from home) and enter the matching Bearer Token. You can also paste a single pairing URI: lanscan://hub?url=http%3A%2F%2F10.10.0.5%3A8765&token=MYSECRET.",
                        "Step 3 — Sync & Trigger Remote Scans" to "• Tap 'Sync from Hub' to pull the Hub's latest hosts, Desktop/Server SNMP Switch Port mappings, Proxmox VM/LXC nesting, and Security/CISA KEV alerts directly into your phone. The Hub target is shown in its sync label; the phone's local scan target stays separate. Hub results remain visible after disconnecting; run a local scan before saving a local baseline.\n• Tap 'Remote Scan' to instruct your Hub to run a live scan right now — even while you are miles away over VPN. Clear disconnects the phone and cancels the follow-up sync, but cannot stop a scan already started on the Hub.",
                        "Firewall & Security Tips" to "Allow TCP port 8765 on the Hub's local firewall (e.g. 'ufw allow 8765/tcp'). Never expose port 8765 directly to the public internet — always use WireGuard, Tailscale, or an HTTPS reverse proxy plus a strong --token."
                    )
                    hubSteps.forEach { (stepTitle, stepBody) ->
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(stepTitle, fontWeight = FontWeight.Bold, fontSize = 13.sp, color = MaterialTheme.colorScheme.primary)
                            Text(stepBody, fontSize = 12.5.sp, lineHeight = 17.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    HorizontalDivider()
                }
                if (state.hubConnectedLabel.isNotBlank()) {
                    Text(
                        state.hubConnectedLabel,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                OutlinedTextField(
                    value = hubUrlIn,
                    onValueChange = { hubUrlIn = it },
                    label = { Text("Hub URL or lanscan://hub?... URI") },
                    placeholder = { Text("http://10.10.0.5:8765") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = hubTokIn,
                    onValueChange = { hubTokIn = it },
                    label = { Text("Optional Bearer Token") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { vm.syncFromHub(hubUrlIn, hubTokIn) },
                        enabled = !state.hubSyncing
                    ) {
                        Text(if (state.hubSyncing) "Syncing..." else "Sync from Hub")
                    }
                    OutlinedButton(
                        onClick = { vm.triggerRemoteHubScan() },
                        enabled = state.hubUrl.isNotBlank() && !state.hubSyncing
                    ) {
                        Text("Remote Scan")
                    }
                    if (state.hubUrl.isNotBlank()) {
                        OutlinedButton(onClick = {
                            hubUrlIn = ""
                            hubTokIn = ""
                            vm.disconnectHub()
                        }) {
                            Text("Clear")
                        }
                    }
                }
            }
        }

        // Continuous Wi-Fi Watchdog & Push Webhook Alerts
        Card(Modifier.fillMaxWidth().bringIntoViewRequester(sectionRequesters[3])) {
            val context = LocalContext.current
            var whInput by remember(state.watchdogWebhookUrl) { mutableStateOf(state.watchdogWebhookUrl) }
            val notifPermLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.RequestPermission()
            ) { _ -> }
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Default.NotificationsActive, null, tint = MaterialTheme.colorScheme.primary)
                    Text("Wi-Fi Watchdog & Alerts", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
                Text(
                    "Periodically scans your Wi-Fi network in the background. Android may delay scheduled runs due to battery and connectivity policies.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Off", 15 to "15m", 30 to "30m", 60 to "1h", 180 to "3h").forEach { (mins, lbl) ->
                        FilterChip(
                            selected = state.watchdogIntervalMin == mins,
                            onClick = {
                                if (mins > 0 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                    ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                                ) {
                                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                                vm.setWatchdogConfig(mins, whInput)
                            },
                            label = { Text(lbl, fontSize = 11.5.sp) }
                        )
                    }
                }
                OutlinedTextField(
                    value = whInput,
                    onValueChange = { whInput = it },
                    label = { Text("Webhook URL (Discord / Slack / Teams / Telegram / Pushover / ntfy / Gotify / JSON)") },
                    supportingText = {
                        Text(
                            "Telegram: …/bot<token>/sendMessage?chat_id=<id> · Pushover: …/1/messages.json?token=<app>&user=<key> · Gotify: …/message?token=<app-token>",
                            fontSize = 11.sp
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.setWatchdogConfig(state.watchdogIntervalMin, whInput) }) {
                        Text("Save Webhook")
                    }
                    OutlinedButton(onClick = { vm.testWatchdogWebhook(whInput) }) {
                        Text("Send Test")
                    }
                }
                var quietStart by remember(state.quietHoursStart) { mutableStateOf(state.quietHoursStart) }
                var quietEnd by remember(state.quietHoursEnd) { mutableStateOf(state.quietHoursEnd) }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Switch(
                        checked = state.quietHoursEnabled,
                        onCheckedChange = { vm.setQuietHours(it, quietStart, quietEnd) }
                    )
                    Text("Quiet hours (24-hour HH:mm)")
                }
                if (state.quietHoursEnabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = quietStart,
                            onValueChange = { quietStart = it },
                            label = { Text("Start") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = quietEnd,
                            onValueChange = { quietEnd = it },
                            label = { Text("End") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    OutlinedButton(onClick = { vm.setQuietHours(true, quietStart, quietEnd) }) {
                        Text("Save Quiet Hours")
                    }
                }
            }
        }

        // Support LANsCAN (GitHub Sponsors — shown in FOSS flavor; compliant with Play Policy in Play flavor)
        if (BuildConfig.ALLOW_EXTERNAL_DONATION) {
            Card(
                Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, LocalLanScanSemantics.current.support)
            ) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Default.Favorite, null, tint = LocalLanScanSemantics.current.support)
                        Text("Support LANsCAN", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    }
                    Text(
                        "LANsCAN is 100% free, open-source (GPLv3), ad-free, and telemetry-free — with every feature unlocked forever. " +
                            "If it helped you map or secure your network, you can support ongoing development directly on GitHub:",
                        style = MaterialTheme.typography.bodySmall
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onOpenUrl(SPONSOR_URL) },
                            colors = ButtonDefaults.buttonColors(containerColor = LocalLanScanSemantics.current.support, contentColor = contrastOn(LocalLanScanSemantics.current.support))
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
        Card(Modifier.fillMaxWidth().bringIntoViewRequester(sectionRequesters[4])) {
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
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onOpenUrl(PRIVACY_URL) }) { Text("Privacy Policy") }
                    OutlinedButton(onClick = { onOpenUrl(REPO_URL) }) { Text("Source Code") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onOpenUrl(AUTHOR_URL) }) { Text("Developer Profile") }
                }
            }
        }
    }
}
