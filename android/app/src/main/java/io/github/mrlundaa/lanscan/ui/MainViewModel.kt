package io.github.mrlundaa.lanscan.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.mrlundaa.lanscan.BuildConfig
import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.data.TIMELINE_LIMIT
import io.github.mrlundaa.lanscan.demo.DemoHooks
import io.github.mrlundaa.lanscan.engine.HostClassifier
import io.github.mrlundaa.lanscan.engine.HubSyncClient
import io.github.mrlundaa.lanscan.engine.LanScanner
import io.github.mrlundaa.lanscan.engine.NetworkEnv
import io.github.mrlundaa.lanscan.engine.ProtocolProbes
import io.github.mrlundaa.lanscan.engine.ReportExporter
import io.github.mrlundaa.lanscan.engine.ScanDataSource
import io.github.mrlundaa.lanscan.engine.UpdateChecker
import io.github.mrlundaa.lanscan.engine.UpdateInfo
import io.github.mrlundaa.lanscan.engine.WatchdogJobService
import io.github.mrlundaa.lanscan.model.BaselineHost
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.PingResult
import io.github.mrlundaa.lanscan.model.RememberedNetwork
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.ThemeMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun sameDetectedNetwork(previous: NetworkEnvInfo, detected: NetworkEnvInfo): Boolean =
    previous.interfaceName == detected.interfaceName &&
        previous.rangeStr == detected.rangeStr &&
        (previous.gatewayIp.isBlank() || detected.gatewayIp.isBlank() || previous.gatewayIp == detected.gatewayIp)

internal fun refreshedScanTarget(
    current: String,
    previous: NetworkEnvInfo?,
    detected: NetworkEnvInfo?,
    forceDetection: Boolean = false,
    scanning: Boolean = false,
    userEdited: Boolean = false
): String {
    if (detected == null || scanning) return current
    val sameNetwork = previous != null && sameDetectedNetwork(previous, detected)
    return if (forceDetection || (!sameNetwork && !(previous == null && userEdited))) detected.rangeStr else current
}

data class MainUiState(
    /** True only in debug builds showing the store-screenshot demo network; disables live probes. */
    val demoData: Boolean = false,
    val env: NetworkEnvInfo? = null,
    val targetRange: String = "192.168.1.1-192.168.1.254",
    val targetRangeUserEdited: Boolean = false,
    val lastScanTargetRange: String = "",
    val scanMode: ScanMode = ScanMode.FULL,
    val scanning: Boolean = false,
    val deepScanningIp: String? = null,
    val pingingIp: String? = null,
    val pingResults: Map<String, PingResult> = emptyMap(),
    val progressPct: Int = 0,
    val progressMessage: String = "Ready to scan your LAN.",
    val hosts: List<HostRecord> = emptyList(),
    val selectedIp: String? = null,
    val categoryFilterKey: String? = null, // null = All, built-in key, or custom_<slug>
    val customCategories: List<CustomCategory> = emptyList(),
    val activeNetworkBaseline: RememberedNetwork? = null,
    val rememberedNetworks: List<RememberedNetwork> = emptyList(),
    val searchQuery: String = "",
    val onlyWeb: Boolean = false,
    val onlySsh: Boolean = false,
    val onlyRisks: Boolean = false,
    val onlyDnsMismatch: Boolean = false,
    val onlyChanges: Boolean = false,
    val showOffline: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val palettePreset: ColorPalettePreset = ColorPalettePreset.VIBRANT,
    val subtleRowTint: Boolean = true,
    val autoCheckUpdates: Boolean = true,
    val checkingUpdates: Boolean = false,
    val availableUpdate: UpdateInfo? = null,
    val updateBannerDismissed: Boolean = false,
    val disclaimerAccepted: Boolean = true,
    val watchdogIntervalMin: Int = 0,
    val watchdogWebhookUrl: String = "",
    val quietHoursEnabled: Boolean = false,
    val quietHoursStart: String = "02:00",
    val quietHoursEnd: String = "04:00",
    val timelineEvents: List<AppPreferences.TimelineEvent> = emptyList(),
    val hubTimelineEvents: List<AppPreferences.TimelineEvent>? = null,
    val timelineUndoCount: Int = 0,
    val timelineBusy: Boolean = false,
    val timelineReadError: String? = null,
    val timelineUndoError: String? = null,
    val hostUptimes: Map<String, Double> = emptyMap(),
    val hubUrl: String = "",
    val hubToken: String = "",
    val hubConnectedLabel: String = "",
    val hubSyncing: Boolean = false,
    val hubResultsTarget: String? = null,
    val hubResultsGateway: String? = null,
    val errorMessage: String? = null,
    val toastMessage: String? = null
) {
    fun resultsTarget(): String = hubResultsTarget?.ifBlank { "Unknown Hub target" } ?: targetRange

    fun showsHubResults(): Boolean = hubResultsTarget != null

    /** Gateway for the network the displayed hosts came from; never the phone's gateway for Hub results. */
    fun resultsGateway(): String = if (showsHubResults()) hubResultsGateway.orEmpty() else env?.gatewayIp.orEmpty()

    /** The Hub does not report its DHCP DNS servers, so Hub results are never compared with the phone's. */
    fun resultsDnsServers(): Set<String> = if (showsHubResults()) emptySet() else env?.dnsServers.orEmpty().toSet()

    fun resultsLocalIp(): String = if (showsHubResults()) "" else env?.localIp.orEmpty()

    fun validCustomIds(): Set<String> = customCategories.map { it.id }.toSet()

    fun categoryLabel(key: String): String {
        if (key.startsWith("custom_")) {
            customCategories.firstOrNull { it.id == key }?.let { return it.label }
        }
        return DeviceCategory.fromKey(key).label
    }

    fun categoryShortLabel(key: String): String {
        if (key.startsWith("custom_")) {
            customCategories.firstOrNull { it.id == key }?.let { return it.shortLabel }
        }
        return DeviceCategory.fromKey(key).shortLabel
    }

    fun allCategoryKeys(): List<Pair<String, String>> {
        val builtIn = DeviceCategory.entries.filter { it != DeviceCategory.UNKNOWN }.map { it.key to it.label }
        val custom = customCategories.map { it.id to it.label }
        return builtIn + custom + (DeviceCategory.UNKNOWN.key to DeviceCategory.UNKNOWN.label)
    }

    fun filteredHosts(): List<HostRecord> {
        val customIds = validCustomIds()
        return hosts.filter { h ->
            if (!showOffline && h.diffStatus == DiffStatus.OFFLINE) return@filter false
            val effKey = h.effectiveCategoryKey(customIds)
            if (categoryFilterKey != null && effKey != categoryFilterKey) return@filter false
            if (onlyWeb && h.webUrls().isEmpty()) return@filter false
            if (onlySsh && !h.hasSsh()) return@filter false
            if (onlyRisks && h.riskLevel == RiskLevel.CLEAN) return@filter false
            if (onlyDnsMismatch && !h.dnsMismatch) return@filter false
            if (onlyChanges && h.diffStatus == DiffStatus.ONLINE) return@filter false
            if (searchQuery.isNotBlank()) {
                val q = searchQuery.lowercase()
                val blob = listOf(
                    h.ip, h.displayName(), h.bestName, h.customLabel, h.mac, h.vendor,
                    h.osGuess, h.summary, h.notes, h.openPorts().joinToString(" "),
                    h.services.flatMap { listOf(it.serviceName, it.banner, it.http?.server.orEmpty(), it.http?.title.orEmpty(), it.tls?.cn.orEmpty()) }.joinToString(" "),
                    h.ptr.values.flatten().joinToString(" "), h.riskLevel.label,
                    categoryLabel(effKey), effKey
                ).joinToString(" ").lowercase()
                if (q !in blob) return@filter false
            }
            true
        }
    }

    fun selectedHost(): HostRecord? = hosts.firstOrNull { it.ip == selectedIp }
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = AppPreferences(application)
    private val scanner = LanScanner(application)
    private var scanJob: Job? = null
    private var hubSyncJob: Job? = null
    private var remoteHubScanJob: Job? = null
    private var deepScanJob: Job? = null
    private var lastDetectedEnv: NetworkEnvInfo? = null
    private var timelineRefreshRequested = false
    private var lastUpdateCheckSuccessMs: Long = 0L
    private var lastUpdateCheckAttemptMs: Long = 0L

    /** Non-null only in debug builds with the store-screenshot demo network switched on. */
    private val demoSource: ScanDataSource? get() = DemoHooks.dataSource(getApplication())

    private fun detectEnv(): NetworkEnvInfo? = demoSource?.detectEnv() ?: NetworkEnv.detectActiveNetwork(getApplication())

    /** Keeps demo mode from sending real packets to invented addresses. */
    private fun blockedInDemo(): Boolean {
        if (demoSource == null) return false
        _state.update { it.copy(toastMessage = "Not available with demo data.") }
        return true
    }

    private val _state = MutableStateFlow(
        MainUiState(
            demoData = demoSource != null,
            themeMode = prefs.themeMode,
            palettePreset = prefs.palettePreset,
            subtleRowTint = prefs.subtleRowTint,
            autoCheckUpdates = prefs.autoCheckUpdates,
            disclaimerAccepted = prefs.disclaimerAcceptedVersion >= 1,
            watchdogIntervalMin = prefs.watchdogIntervalMin,
            watchdogWebhookUrl = prefs.watchdogWebhookUrl,
            quietHoursEnabled = prefs.quietHoursEnabled,
            quietHoursStart = prefs.quietHoursStart,
            quietHoursEnd = prefs.quietHoursEnd,
            hubUrl = prefs.hubUrl,
            hubToken = prefs.hubToken,
            customCategories = prefs.getCustomCategories(),
            rememberedNetworks = prefs.getRememberedNetworks()
        )
    )
    val state: StateFlow<MainUiState> = _state.asStateFlow()

    init {
        if (prefs.consumeSecretRecoveryReset()) {
            _state.update {
                it.copy(toastMessage = "Saved Hub token or webhook could not be decrypted and was cleared. Re-enter it in Settings.")
            }
        }
        refreshNetworkEnv()
        refreshTimeline()
        if (BuildConfig.ALLOW_SELF_UPDATE && prefs.autoCheckUpdates) {
            checkForUpdatesIfStale(initialDelayMs = 800L)
        }
    }

    /** Called when the Activity returns to foreground (handles warm resumes where ViewModel.init does not re-run). */
    fun onAppResumed() {
        refreshNetworkEnv()
        if (BuildConfig.ALLOW_SELF_UPDATE && prefs.autoCheckUpdates) {
            checkForUpdatesIfStale(initialDelayMs = 400L)
        }
    }

    fun checkForUpdatesIfStale(
        minSuccessIntervalMs: Long = 15L * 60L * 1000L,
        initialDelayMs: Long = 0L
    ) {
        if (!BuildConfig.ALLOW_SELF_UPDATE || demoSource != null) return
        val now = System.currentTimeMillis()
        // Debounce rapid lifecycle events within 15 seconds
        if (now - lastUpdateCheckAttemptMs < 15_000L) return
        // Re-check if previous check never succeeded or is older than minSuccessIntervalMs
        if (lastUpdateCheckSuccessMs > 0L && (now - lastUpdateCheckSuccessMs) < minSuccessIntervalMs) return
        checkForUpdates(manual = false, initialDelayMs = initialDelayMs)
    }

    fun refreshNetworkEnv(forceTargetUpdate: Boolean = false) {
        val env = detectEnv()
        val previous = lastDetectedEnv
        _state.update {
            val target = refreshedScanTarget(it.targetRange, previous, env, forceTargetUpdate, it.scanning, it.targetRangeUserEdited)
            val matched = prefs.findRememberedNetwork(target, env?.gatewayIp.orEmpty())
            it.copy(
                env = env,
                targetRange = target,
                targetRangeUserEdited = if (!it.scanning && env != null &&
                    (forceTargetUpdate || (previous != null && !sameDetectedNetwork(previous, env)))
                ) false else it.targetRangeUserEdited,
                activeNetworkBaseline = if (it.scanning) it.activeNetworkBaseline else if (it.hubResultsTarget != null) null else matched,
                rememberedNetworks = prefs.getRememberedNetworks(),
                progressMessage = if (it.scanning || it.hubResultsTarget != null) it.progressMessage else if (env != null) {
                    val wifiPart = env.wifiLinkSpeedMbps?.let { spd -> " · ${spd} Mbps" }.orEmpty()
                    val memPart = if (matched != null) " · Remembered (${matched.hosts.size} known)" else ""
                    "Connected: ${env.interfaceName} (${env.localIp}/${env.prefixLen}$wifiPart)$memPart"
                } else {
                    "No active Wi-Fi/LAN detected — enter range manually."
                }
            )
        }
        if (env != null && !_state.value.scanning) lastDetectedEnv = env
    }

    fun setTargetRange(v: String) = _state.update {
        val matched = prefs.findRememberedNetwork(v, it.env?.gatewayIp.orEmpty())
        it.copy(targetRange = v, targetRangeUserEdited = true, activeNetworkBaseline = if (it.hubResultsTarget != null) null else matched)
    }
    fun setScanMode(m: ScanMode) = _state.update { it.copy(scanMode = m) }
    fun setCategoryFilter(key: String?) = _state.update { it.copy(categoryFilterKey = key) }
    fun setSearchQuery(q: String) = _state.update { it.copy(searchQuery = q) }
    fun resetHostFilters() = _state.update {
        it.copy(
            searchQuery = "", categoryFilterKey = null, onlyWeb = false, onlySsh = false,
            onlyRisks = false, onlyDnsMismatch = false, onlyChanges = false, showOffline = true
        )
    }
    fun toggleWeb() = _state.update { it.copy(onlyWeb = !it.onlyWeb) }
    fun toggleSsh() = _state.update { it.copy(onlySsh = !it.onlySsh) }
    fun toggleRisks() = _state.update { it.copy(onlyRisks = !it.onlyRisks) }
    fun toggleDnsMismatch() = _state.update { it.copy(onlyDnsMismatch = !it.onlyDnsMismatch) }
    fun toggleChanges() = _state.update { it.copy(onlyChanges = !it.onlyChanges) }
    fun toggleShowOffline() = _state.update { it.copy(showOffline = !it.showOffline) }
    fun selectHost(ip: String?) = _state.update { it.copy(selectedIp = ip) }
    fun clearMessages() = _state.update { it.copy(errorMessage = null, toastMessage = null) }
    fun showToast(message: String) = _state.update { it.copy(toastMessage = message) }

    fun acceptDisclaimer() {
        prefs.disclaimerAcceptedVersion = 1
        _state.update { it.copy(disclaimerAccepted = true) }
    }

    fun setWatchdogConfig(intervalMin: Int, webhookUrl: String) {
        val cleanInterval = intervalMin.coerceAtLeast(0)
        val cleanUrl = webhookUrl.trim()
        HubSyncClient.validateHubTransport(cleanUrl)?.let { error ->
            _state.update { it.copy(toastMessage = error) }
            return
        }
        try {
            prefs.watchdogWebhookUrl = cleanUrl
        } catch (e: Exception) {
            _state.update { it.copy(toastMessage = e.message ?: "Unable to store webhook securely.") }
            return
        }
        prefs.watchdogIntervalMin = cleanInterval
        WatchdogJobService.schedule(getApplication(), cleanInterval)
        _state.update {
            it.copy(
                watchdogIntervalMin = cleanInterval,
                watchdogWebhookUrl = cleanUrl,
                toastMessage = if (cleanInterval > 0) "Wi-Fi Watchdog active (every ${cleanInterval}m)" else "Wi-Fi Watchdog disabled"
            )
        }
    }

    fun setQuietHours(enabled: Boolean, start: String, end: String) {
        val validTime = Regex("^(?:[01]\\d|2[0-3]):[0-5]\\d$")
        if (enabled && (!validTime.matches(start) || !validTime.matches(end))) {
            _state.update { it.copy(toastMessage = "Quiet hours must use 24-hour HH:mm values.") }
            return
        }
        prefs.quietHoursEnabled = enabled
        prefs.quietHoursStart = start
        prefs.quietHoursEnd = end
        _state.update {
            it.copy(
                quietHoursEnabled = enabled,
                quietHoursStart = start,
                quietHoursEnd = end,
                toastMessage = if (enabled) "Watchdog quiet hours saved" else "Watchdog quiet hours disabled"
            )
        }
    }

    fun testWatchdogWebhook(url: String) {
        val clean = url.trim()
        if (clean.isBlank()) {
            _state.update { it.copy(toastMessage = "Enter a webhook URL first") }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val (ok, msg) = WatchdogJobService.sendWebhookAlert(
                clean,
                "LANsCAN Android Watchdog — Test Alert",
                listOf("Webhook alerts are configured and working cleanly!"),
                severity = "medium"
            )
            _state.update {
                it.copy(toastMessage = if (ok) "Test alert delivered ($msg)" else "Webhook failed: $msg")
            }
        }
    }

    fun toggleSuppressFinding(host: HostRecord, title: String, suppress: Boolean) {
        val hostId = (host.mac.ifBlank { host.ip }).trim().lowercase()
        if (suppress) prefs.suppressFinding(hostId, title) else prefs.unsuppressFinding(hostId, title)
        val supKeys = prefs.getSuppressedFindingKeys()
        _state.update { st ->
            val gw = st.resultsGateway()
            val dnsSet = st.resultsDnsServers()
            val updated = st.hosts.map { h ->
                if (h.ip == host.ip) {
                    HostClassifier.enrich(
                        h,
                        extraFindings = h.securityFindings + h.suppressedFindings,
                        gatewayIp = gw,
                        knownDnsServers = dnsSet,
                        suppressedKeys = supKeys
                    )
                } else h
            }
            st.copy(
                hosts = updated,
                toastMessage = if (suppress) "Authorized & suppressed finding on ${host.ip}" else "Restored finding on ${host.ip}"
            )
        }
    }

    fun acceptCurrentAsBaseline() {
        val st = _state.value
        if (st.hubResultsTarget != null) {
            _state.update { it.copy(toastMessage = "Run a local scan before saving a local baseline.") }
            return
        }
        val active = st.hosts.filter { it.diffStatus != DiffStatus.OFFLINE }
            .map { it.copy(diffStatus = DiffStatus.ONLINE, diffDetails = "") }
        if (active.isEmpty()) return
        val saved = prefs.saveNetworkBaseline(
            targetRange = st.targetRange,
            gatewayIp = st.env?.gatewayIp.orEmpty(),
            hosts = active,
            customIds = st.validCustomIds(),
            scanMode = st.scanMode.name
        )
        _state.update {
            it.copy(
                hosts = active,
                activeNetworkBaseline = saved,
                rememberedNetworks = prefs.getRememberedNetworks(),
                onlyChanges = false,
                toastMessage = "Saved trusted baseline (${active.size} hosts) for ${saved.name}"
            )
        }
    }

    fun forgetRememberedNetwork(id: String) {
        prefs.deleteRememberedNetwork(id)
        _state.update { st ->
            st.copy(
                rememberedNetworks = prefs.getRememberedNetworks(),
                activeNetworkBaseline = if (st.activeNetworkBaseline?.id == id) null else st.activeNetworkBaseline,
                toastMessage = "Forgot remembered network"
            )
        }
    }

    fun setThemeMode(m: ThemeMode) {
        prefs.themeMode = m
        _state.update { it.copy(themeMode = m) }
    }

    fun setPalettePreset(p: ColorPalettePreset) {
        prefs.palettePreset = p
        _state.update { it.copy(palettePreset = p) }
    }

    fun setSubtleRowTint(enabled: Boolean) {
        prefs.subtleRowTint = enabled
        _state.update { it.copy(subtleRowTint = enabled) }
    }

    fun setAutoCheckUpdates(enabled: Boolean) {
        prefs.autoCheckUpdates = enabled
        _state.update { it.copy(autoCheckUpdates = enabled) }
    }

    fun checkForUpdates(manual: Boolean = true, initialDelayMs: Long = 0L) {
        if (!BuildConfig.ALLOW_SELF_UPDATE) return
        if (_state.value.checkingUpdates) return
        if (manual && blockedInDemo()) return
        lastUpdateCheckAttemptMs = System.currentTimeMillis()
        _state.update { it.copy(checkingUpdates = true) }
        viewModelScope.launch(Dispatchers.IO) {
            if (initialDelayMs > 0L) delay(initialDelayMs)
            var info = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            // Retry once automatically on transient startup/resume network hiccups
            if (info == null && !manual) {
                delay(4000L)
                info = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            }
            if (info != null) {
                lastUpdateCheckSuccessMs = System.currentTimeMillis()
            }
            _state.update { st ->
                if (info == null) {
                    st.copy(
                        checkingUpdates = false,
                        toastMessage = if (manual) "Could not reach GitHub Releases — check your internet connection." else st.toastMessage
                    )
                } else if (info.hasUpdate) {
                    val skipped = prefs.skippedUpdateVersion
                    val isNewerThanShown = st.availableUpdate?.latestVersion != info.latestVersion
                    val shouldDismiss = !manual && (skipped == info.latestVersion || (!isNewerThanShown && st.updateBannerDismissed))
                    st.copy(
                        checkingUpdates = false,
                        availableUpdate = info,
                        updateBannerDismissed = shouldDismiss,
                        toastMessage = if (manual) "Update available: LANsCAN v${info.latestVersion}" else st.toastMessage
                    )
                } else {
                    st.copy(
                        checkingUpdates = false,
                        availableUpdate = null,
                        updateBannerDismissed = false,
                        toastMessage = if (manual) "You're up to date (v${BuildConfig.VERSION_NAME})" else st.toastMessage
                    )
                }
            }
        }
    }

    fun dismissUpdateBanner(skipVersion: Boolean = false) {
        val latest = _state.value.availableUpdate?.latestVersion.orEmpty()
        if (skipVersion && latest.isNotBlank()) {
            prefs.skippedUpdateVersion = latest
        }
        _state.update { it.copy(updateBannerDismissed = true) }
    }

    fun addCustomCategory(label: String, colorHex: String): CustomCategory? {
        if (label.isBlank()) return null
        val created = prefs.addCustomCategory(label, colorHex)
        val updated = prefs.getCustomCategories()
        _state.update {
            it.copy(
                customCategories = updated,
                toastMessage = "Created category '${created.label}'"
            )
        }
        return created
    }

    fun deleteCustomCategory(id: String) {
        prefs.deleteCustomCategory(id)
        val updated = prefs.getCustomCategories()
        _state.update { st ->
            st.copy(
                customCategories = updated,
                categoryFilterKey = if (st.categoryFilterKey == id) null else st.categoryFilterKey,
                hosts = st.hosts.map { if (it.categoryOverride == id) it.copy(categoryOverride = "") else it },
                toastMessage = "Deleted custom category"
            )
        }
    }

    fun setHostCategory(host: HostRecord, categoryOverride: String) {
        val key = if (host.mac.isNotBlank()) "mac:${host.mac.lowercase()}" else "ip:${host.ip}"
        prefs.saveAnnotation(key, host.customLabel, host.notes, categoryOverride)
        _state.update { st ->
            val lbl = if (categoryOverride.isBlank()) {
                "Auto-detect (${host.category.label})"
            } else {
                st.categoryLabel(categoryOverride)
            }
            st.copy(
                hosts = st.hosts.map { if (it.ip == host.ip) it.copy(categoryOverride = categoryOverride) else it },
                toastMessage = "Category for ${host.ip} set to $lbl"
            )
        }
    }

    fun startOrStopScan() {
        if (_state.value.scanning) {
            scanJob?.cancel()
            _state.update { it.copy(scanning = false, progressMessage = "Scan stopped.") }
            return
        }
        if (_state.value.hubSyncing || _state.value.deepScanningIp != null) {
            _state.update { it.copy(toastMessage = "Wait for the Hub sync or deep scan to finish before scanning.") }
            return
        }
        remoteHubScanJob?.cancel()
        val envNow = detectEnv()
        val cur = _state.value
        val source = demoSource
        val gw = envNow?.gatewayIp.orEmpty()
        val remembered = prefs.findRememberedNetwork(cur.targetRange, gw)
        _state.update {
            it.copy(
                env = envNow ?: it.env,
                activeNetworkBaseline = remembered,
                scanning = true,
                lastScanTargetRange = "",
                // Hub hosts must not outlive their provenance if this local scan fails or is stopped early.
                hosts = if (it.showsHubResults()) emptyList() else it.hosts,
                selectedIp = if (it.showsHubResults()) null else it.selectedIp,
                pingResults = if (it.showsHubResults()) emptyMap() else it.pingResults,
                hubConnectedLabel = "",
                hubTimelineEvents = null,
                hubResultsTarget = null,
                hubResultsGateway = null,
                progressPct = 2,
                progressMessage = if (remembered != null) "Scanning remembered network (${remembered.hosts.size} known hosts)..." else "Starting scan...",
                errorMessage = null
            )
        }

        val annotations = prefs.getAnnotations()
        val supKeys = prefs.getSuppressedFindingKeys()
        scanJob = viewModelScope.launch {
            try {
                val onProgress: (Int, String) -> Unit = { pct, msg ->
                    _state.update { it.copy(progressPct = pct, progressMessage = msg) }
                }
                val onHostsUpdate: (List<HostRecord>) -> Unit = { partial ->
                    val annotated = partial.map { applySingleAnnotation(it, annotations, supKeys) }
                    val diffed = if (remembered != null) {
                        computeDiff(
                            annotated,
                            remembered.hosts,
                            includeOffline = false,
                            currentMode = cur.scanMode.name,
                            baselineMode = remembered.scanMode,
                            comparePorts = false
                        )
                    } else annotated
                    _state.update { it.copy(hosts = diffed) }
                }
                val results = source?.runScan(cur.targetRange, envNow ?: cur.env, cur.scanMode, onProgress, onHostsUpdate)
                    ?: scanner.runScan(cur.targetRange, envNow ?: cur.env, cur.scanMode, onProgress, onHostsUpdate)
                val annotated = results.map { applySingleAnnotation(it, annotations, supKeys) }
                val finalHosts: List<HostRecord>
                val activeBaseline: RememberedNetwork?
                val statusMsg: String
                var timelineWarning: String? = null

                if (remembered != null) {
                    finalHosts = computeDiff(
                        annotated,
                        remembered.hosts,
                        includeOffline = true,
                        currentMode = cur.scanMode.name,
                        baselineMode = remembered.scanMode
                    )
                    try {
                        withContext(Dispatchers.IO) { prefs.recordTimelineEvents(cur.targetRange, finalHosts, gw) }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        timelineWarning = "Scan completed, but timeline events could not be saved: ${e.message}"
                    }
                    val newCnt = finalHosts.count { it.diffStatus == DiffStatus.NEW }
                    val chgCnt = finalHosts.count { it.diffStatus == DiffStatus.CHANGED }
                    val offCnt = finalHosts.count { it.diffStatus == DiffStatus.OFFLINE }
                    if (newCnt == 0 && chgCnt == 0 && offCnt == 0) {
                        prefs.touchNetworkScan(cur.targetRange, gw)
                        activeBaseline = prefs.findRememberedNetwork(cur.targetRange, gw) ?: remembered
                        statusMsg = "Found ${annotated.size} active hosts — no changes since baseline."
                    } else {
                        activeBaseline = remembered
                        statusMsg = "Found ${annotated.size} hosts · $newCnt NEW, $chgCnt CHANGED, $offCnt OFFLINE."
                    }
                } else {
                    finalHosts = annotated
                    activeBaseline = if (annotated.isNotEmpty()) {
                        prefs.saveNetworkBaseline(
                            cur.targetRange,
                            gw,
                            annotated,
                            _state.value.validCustomIds(),
                            scanMode = cur.scanMode.name
                        )
                    } else null
                    statusMsg = "Found ${annotated.size} active hosts — network remembered for future change monitoring."
                }
                prefs.recordUptimeSample(cur.targetRange, finalHosts, gw)
                prefs.recordIpHistory(cur.targetRange, finalHosts, gw)

                _state.update {
                    it.copy(
                        scanning = false,
                        progressPct = 100,
                        lastScanTargetRange = cur.targetRange,
                        hosts = finalHosts,
                        activeNetworkBaseline = activeBaseline,
                        rememberedNetworks = prefs.getRememberedNetworks(),
                        hostUptimes = prefs.getHostUptimeMap(cur.targetRange, gw),
                        progressMessage = statusMsg,
                        errorMessage = timelineWarning
                    )
                }
                refreshTimeline()
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) return@launch
                val msg = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
                _state.update { it.copy(scanning = false, progressMessage = "Scan interrupted: $msg", errorMessage = "Scan error: $msg") }
            }
        }
    }

    fun deepScanHost(host: HostRecord) {
        if (_state.value.deepScanningIp != null || _state.value.scanning || _state.value.hubSyncing) return
        if (blockedInDemo()) return
        _state.update { it.copy(deepScanningIp = host.ip, progressPct = 10, progressMessage = "Deep scanning ${host.ip}...") }
        deepScanJob = viewModelScope.launch {
            try {
                val updated = scanner.deepScanHost(host, _state.value.resultsGateway()) { pct, msg ->
                    _state.update { it.copy(progressPct = pct, progressMessage = msg) }
                }
                val withAnn = applySingleAnnotation(updated)
                _state.update { st ->
                    st.copy(
                        deepScanningIp = null,
                        hosts = st.hosts.map { if (it.ip == withAnn.ip) withAnn else it },
                        toastMessage = "Deep scan complete: ${withAnn.services.size} open port(s)"
                    )
                }
            } catch (ce: CancellationException) {
                _state.update { it.copy(deepScanningIp = null) }
                throw ce
            } catch (e: Exception) {
                _state.update { it.copy(deepScanningIp = null, errorMessage = e.message) }
            }
        }
    }

    fun cancelDeepScan() {
        deepScanJob?.cancel()
    }

    fun runPingDiagnostics(host: HostRecord) {
        if (_state.value.pingingIp != null) return
        if (blockedInDemo()) return
        _state.update { it.copy(pingingIp = host.ip) }
        viewModelScope.launch(Dispatchers.IO) {
            val res = ProtocolProbes.runPingTest(host.ip, count = 5)
            _state.update { st ->
                st.copy(
                    pingingIp = null,
                    pingResults = st.pingResults + (host.ip to res)
                )
            }
        }
    }

    fun saveHostNotes(host: HostRecord, label: String, notes: String, categoryOverride: String = host.categoryOverride) {
        val key = if (host.mac.isNotBlank()) "mac:${host.mac.lowercase()}" else "ip:${host.ip}"
        prefs.saveAnnotation(key, label, notes, categoryOverride)
        _state.update { st ->
            st.copy(
                hosts = st.hosts.map {
                    if (it.ip == host.ip) {
                        it.copy(customLabel = label.trim(), notes = notes.trim(), categoryOverride = categoryOverride)
                    } else it
                },
                toastMessage = "Saved label, notes & category for ${host.ip}"
            )
        }
    }

    fun sendWakeOnLan(host: HostRecord) {
        if (blockedInDemo()) return
        viewModelScope.launch(Dispatchers.IO) {
            val ok = ProtocolProbes.sendWakeOnLan(host.mac)
            _state.update {
                it.copy(toastMessage = if (ok) "Sent Wake-on-LAN packet to ${host.mac}" else "Valid MAC address required for Wake-on-LAN")
            }
        }
    }

    fun exportMarkdown(): String {
        val st = _state.value
        val customIds = st.validCustomIds()
        val sb = StringBuilder()
        sb.appendLine("# LANsCAN Report")
        sb.appendLine()
        sb.appendLine("- **Target:** `${st.resultsTarget()}`")
        sb.appendLine(
            if (st.showsHubResults()) "- **Source:** LANsCAN Hub snapshot (gateway `${st.hubResultsGateway.orEmpty().ifBlank { "unknown" }}`)"
            else "- **Source:** Local phone scan"
        )
        sb.appendLine("- **Active Hosts:** ${st.hosts.size}")
        sb.appendLine()
        for ((catKey, catLabel) in st.allCategoryKeys()) {
            val items = st.hosts.filter { it.effectiveCategoryKey(customIds) == catKey }
            if (items.isEmpty()) continue
            sb.appendLine("## $catLabel (${items.size})")
            sb.appendLine("| IP | Name | Vendor | RTT | Open Ports | Risk | Summary |")
            sb.appendLine("|---|---|---|---|---|---|---|")
            for (h in items) {
                val rtt = h.rttMs?.let { "%.1fms".format(it) } ?: "—"
                val ports = h.openPorts().joinToString(", ").ifBlank { "—" }
                sb.appendLine("| `${h.ip}` | ${h.displayName()} | ${h.vendor.ifBlank { "—" }} | $rtt | $ports | ${h.riskLevel.label} | ${h.summary.ifBlank { "—" }} |")
            }
            sb.appendLine()
        }
        val hostsWithFindings = st.hosts.filter { it.securityFindings.isNotEmpty() }
        if (hostsWithFindings.isNotEmpty()) {
            sb.appendLine("## Security Findings & Explanations")
            sb.appendLine()
            for (h in hostsWithFindings) {
                for (f in h.securityFindings) {
                    val portStr = f.port?.let { " (port $it)" }.orEmpty()
                    sb.appendLine("- **[${f.severity.label.uppercase()}] `${h.ip}` (${h.displayName()}) — ${f.title}$portStr**")
                    if (f.explanation.isNotBlank()) sb.appendLine("  - *What is going on:* ${f.explanation}")
                    else if (f.detail.isNotBlank()) sb.appendLine("  - *Observed:* ${f.detail}")
                    if (f.impact.isNotBlank()) sb.appendLine("  - *Why it matters:* ${f.impact}")
                    if (f.recommendation.isNotBlank()) sb.appendLine("  - *What to do:* ${f.recommendation}")
                }
            }
            sb.appendLine()
        }
        return sb.toString()
    }

    fun generateDnsFixes(format: String): String {
        val st = _state.value
        val domain = if (st.showsHubResults()) "lan" else st.env?.dnsDomain?.ifBlank { "lan" } ?: "lan"
        val missing = st.hosts.filter { it.ptr.isEmpty() }
        val lines = mutableListOf<String>()
        for (h in missing) {
            val slug = (h.customLabel.ifBlank { h.bestName }).lowercase()
                .replace(Regex("[^a-z0-9-]+"), "-").trim('-')
            if (slug.isBlank() || slug == "unnamed" || slug == "this-device") continue
            val fqdn = "$slug.$domain"
            when (format) {
                "adguard" -> lines.add("  - domain: $fqdn\n    answer: ${h.ip}")
                "dnsmasq" -> lines.add("host-record=$fqdn,${h.ip}")
                else -> lines.add("${h.ip.padEnd(15)} $fqdn $slug")
            }
        }
        if (lines.isEmpty()) return "# All named hosts already have PTR records (or run a scan first)."
        val body = if (format == "adguard") "rewrites:\n" + lines.joinToString("\n") else lines.joinToString("\n")
        return if (st.showsHubResults()) "# Hub snapshot: the Hub's DNS domain is unknown; replace .lan if needed.\n$body" else body
    }

    private fun computeDiff(
        current: List<HostRecord>,
        baseline: List<BaselineHost>,
        includeOffline: Boolean,
        currentMode: String = "",
        baselineMode: String = "",
        comparePorts: Boolean = true
    ): List<HostRecord> = BaselineDiff.computeDiff(
        current = current,
        baseline = baseline,
        includeOffline = includeOffline,
        currentMode = currentMode,
        baselineMode = baselineMode,
        comparePorts = comparePorts,
        transformOffline = ::applySingleAnnotation
    )

    private fun updateTimeline(action: (() -> String)? = null) {
        if (_state.value.timelineBusy) {
            if (action == null) timelineRefreshRequested = true
            else _state.update { it.copy(toastMessage = "Wait for the timeline operation to finish.") }
            return
        }
        _state.update { it.copy(timelineBusy = true) }
        viewModelScope.launch {
            val (message, failure, snapshot) = withContext(Dispatchers.IO) {
                var message: String? = null
                var failure: String? = null
                if (action != null) {
                    try {
                        message = action()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        failure = "Timeline operation failed: ${e.message ?: e.javaClass.simpleName}"
                    }
                }
                Triple(message, failure, prefs.readTimeline())
            }
            val (events, undo) = snapshot
            _state.update {
                it.copy(
                    timelineBusy = false,
                    timelineEvents = events.getOrNull() ?: emptyList(),
                    timelineUndoCount = undo.getOrNull() ?: 0,
                    timelineReadError = events.exceptionOrNull()?.let { e -> e.message ?: e.javaClass.simpleName },
                    timelineUndoError = undo.exceptionOrNull()?.let { e -> e.message ?: e.javaClass.simpleName },
                    errorMessage = failure ?: it.errorMessage,
                    toastMessage = message ?: it.toastMessage
                )
            }
            if (timelineRefreshRequested) {
                timelineRefreshRequested = false
                refreshTimeline()
            }
        }
    }

    fun refreshTimeline() = updateTimeline()
    fun clearTimeline() = updateTimeline {
        prefs.clearTimelineForUndo()
        "Local events cleared. Undo is available in Timeline."
    }
    fun undoClearTimeline() = updateTimeline {
        val remaining = prefs.restoreTimelineFromUndo()
        if (remaining == 0) "Local events restored."
        else "$remaining older events remain in Undo because the $TIMELINE_LIMIT-event limit was reached."
    }
    fun discardTimelineUndo() = updateTimeline {
        prefs.discardTimelineUndo()
        "Cleared events permanently deleted."
    }
    fun discardCurrentTimeline() = updateTimeline {
        prefs.discardCurrentTimeline()
        "Current local events permanently deleted. Undo history was kept."
    }

    // ---- Zero-Cloud Android <-> LANsCAN --web Hub Live Companion Sync ----
    fun saveHubConfig(rawInput: String, tokenInput: String) {
        val (cleanUrl, cleanToken) = HubSyncClient.parsePairingInput(rawInput, tokenInput)
        HubSyncClient.validateHubTransport(cleanUrl)?.let { error ->
            _state.update { it.copy(toastMessage = error) }
            return
        }
        try {
            prefs.hubToken = cleanToken
        } catch (e: Exception) {
            _state.update { it.copy(toastMessage = e.message ?: "Unable to store Hub token securely.") }
            return
        }
        prefs.hubUrl = cleanUrl
        _state.update {
            it.copy(
                hubUrl = cleanUrl,
                hubToken = cleanToken,
                toastMessage = if (cleanUrl.isNotBlank()) "Saved LANsCAN Hub: $cleanUrl" else "Cleared Hub configuration"
            )
        }
    }

    fun syncFromHub(rawInput: String = _state.value.hubUrl, tokenInput: String = _state.value.hubToken) =
        startHubSync(rawInput, tokenInput, fromRemoteScan = false)

    private fun startHubSync(rawInput: String, tokenInput: String, fromRemoteScan: Boolean) {
        if (_state.value.scanning || _state.value.hubSyncing || _state.value.deepScanningIp != null) {
            _state.update { it.copy(toastMessage = "Wait for the current scan, deep scan or Hub sync to finish.") }
            return
        }
        if (!fromRemoteScan) remoteHubScanJob?.cancel()
        val (cleanUrl, cleanToken) = HubSyncClient.parsePairingInput(rawInput, tokenInput)
        if (cleanUrl.isBlank()) {
            _state.update { it.copy(toastMessage = "Enter your LANsCAN --web Hub URL first") }
            return
        }
        HubSyncClient.validateHubTransport(cleanUrl)?.let { error ->
            _state.update { it.copy(toastMessage = error) }
            return
        }
        try {
            prefs.hubToken = cleanToken
        } catch (e: Exception) {
            _state.update { it.copy(toastMessage = e.message ?: "Unable to store Hub token securely.") }
            return
        }
        prefs.hubUrl = cleanUrl
        _state.update { it.copy(hubUrl = cleanUrl, hubToken = cleanToken, hubSyncing = true, errorMessage = null) }
        hubSyncJob = viewModelScope.launch {
            val (snap, annotated) = withContext(Dispatchers.IO) {
                val snapshot = HubSyncClient.fetchHubSnapshot(cleanUrl, cleanToken)
                val hubGateway = snapshot.status?.gateway.orEmpty()
                snapshot to if (snapshot.ok) {
                    snapshot.hosts.map { applySingleAnnotation(it, gatewayIp = hubGateway, dnsServers = emptySet()) }
                } else emptyList()
            }
            if (snap.ok) {
                val st = snap.status
                val lbl = "Synced from Hub v${st?.version.orEmpty()} (${st?.target.orEmpty()})"
                _state.update { cur ->
                    cur.copy(
                        hubSyncing = false,
                        hubConnectedLabel = lbl,
                        activeNetworkBaseline = null,
                        hosts = annotated,
                        // Ping, uptime and selection were measured on the phone's network and must not attach to Hub hosts sharing an IP.
                        selectedIp = null,
                        pingResults = emptyMap(),
                        hostUptimes = emptyMap(),
                        lastScanTargetRange = "",
                        hubResultsTarget = st?.target.orEmpty(),
                        hubResultsGateway = st?.gateway.orEmpty(),
                        hubTimelineEvents = snap.events.takeIf { it.isNotEmpty() },
                        progressPct = 100,
                        progressMessage = "$lbl — ${annotated.count { it.diffStatus != DiffStatus.OFFLINE }} online host(s)",
                        toastMessage = "Synced ${annotated.size} host(s) from LANsCAN Hub!"
                    )
                }
            } else {
                _state.update {
                    it.copy(
                        hubSyncing = false,
                        toastMessage = "Hub sync failed: ${snap.error}"
                    )
                }
            }
        }
    }

    fun triggerRemoteHubScan() {
        if (remoteHubScanJob?.isActive == true) {
            _state.update { it.copy(toastMessage = "A Hub scan request is already in progress.") }
            return
        }
        val u = _state.value.hubUrl
        val t = _state.value.hubToken
        if (u.isBlank()) {
            _state.update { it.copy(toastMessage = "Configure a LANsCAN Hub URL first") }
            return
        }
        remoteHubScanJob = viewModelScope.launch {
            val (ok, msg) = withContext(Dispatchers.IO) { HubSyncClient.triggerRemoteScan(u, t) }
            _state.update { it.copy(toastMessage = msg) }
            if (ok) {
                delay(2500L)
                if (_state.value.hubUrl == u && _state.value.hubToken == t) startHubSync(u, t, fromRemoteScan = true)
            }
        }
    }

    fun disconnectHub() {
        hubSyncJob?.cancel()
        remoteHubScanJob?.cancel()
        prefs.hubUrl = ""
        prefs.hubToken = ""
        _state.update {
            it.copy(
                hubUrl = "",
                hubToken = "",
                hubConnectedLabel = "",
                hubSyncing = false,
                hubTimelineEvents = null,
                progressMessage = if (!it.scanning && it.hubResultsTarget != null) {
                    "Hub disconnected. Showing last Hub results (${it.resultsTarget()}); run a local scan to replace them."
                } else it.progressMessage,
                toastMessage = "Switched back to local phone scanning"
            )
        }
    }

    fun exportExecutiveHtml(): String {
        val st = _state.value
        return ReportExporter.buildExecutiveHtml(
            hosts = st.hosts,
            targetRange = st.resultsTarget(),
            gatewayIp = if (st.hubResultsTarget != null) st.hubResultsGateway.orEmpty().ifBlank { "Unknown (Hub)" } else st.env?.gatewayIp.orEmpty(),
            dnsServers = if (st.hubResultsTarget != null) listOf("Unknown (Hub)") else st.env?.dnsServers.orEmpty(),
            customCategoryIds = st.validCustomIds(),
            customCategoryLabels = st.customCategories.associate { it.id to it.label }
        )
    }

    private fun applySingleAnnotation(
        h: HostRecord,
        annotations: Map<String, io.github.mrlundaa.lanscan.data.HostAnnotation> = prefs.getAnnotations(),
        suppressedKeys: Set<Pair<String, String>> = prefs.getSuppressedFindingKeys(),
        gatewayIp: String = _state.value.resultsGateway(),
        dnsServers: Set<String> = _state.value.resultsDnsServers()
    ): HostRecord {
        val ann = if (h.mac.isNotBlank()) {
            val byMac = annotations["mac:${h.mac.lowercase()}"] ?: io.github.mrlundaa.lanscan.data.HostAnnotation()
            if (byMac.label.isNotBlank() || byMac.notes.isNotBlank() || byMac.categoryOverride.isNotBlank()) byMac
            else annotations["ip:${h.ip}"] ?: io.github.mrlundaa.lanscan.data.HostAnnotation()
        } else {
            annotations["ip:${h.ip}"] ?: io.github.mrlundaa.lanscan.data.HostAnnotation()
        }
        val base = h.copy(
            customLabel = ann.label,
            notes = ann.notes,
            categoryOverride = ann.categoryOverride
        )
        return if (suppressedKeys.isNotEmpty() && (base.securityFindings.isNotEmpty() || base.suppressedFindings.isNotEmpty())) {
            HostClassifier.enrich(
                base,
                extraFindings = base.securityFindings + base.suppressedFindings,
                gatewayIp = gatewayIp,
                knownDnsServers = dnsServers,
                suppressedKeys = suppressedKeys
            )
        } else {
            base
        }
    }
}

internal object BaselineDiff {

    private fun comparablePortsForModes(baselineMode: String, currentMode: String): Set<Int>? {
        val bm = baselineMode.trim().uppercase()
        val cm = currentMode.trim().uppercase()
        if (bm.isBlank() && cm.isBlank()) return null
        if (bm == ScanMode.QUICK.name || cm == ScanMode.QUICK.name) return emptySet()
        if (bm == ScanMode.OT_SAFE.name || cm == ScanMode.OT_SAFE.name) return LanScanner.OT_SAFE_PORTS.toSet()
        if (bm.isNotBlank() && cm.isNotBlank() && ((bm == ScanMode.DEEP.name) != (cm == ScanMode.DEEP.name))) {
            return LanScanner.CURATED_PORTS.toSet()
        }
        return null
    }

    private fun hasNarrowerDiscovery(baselineMode: String, currentMode: String): Boolean {
        val bm = baselineMode.trim().uppercase()
        val cm = currentMode.trim().uppercase()
        if (bm.isBlank() || cm.isBlank() || bm == cm) return false
        return cm == ScanMode.OT_SAFE.name && bm != ScanMode.OT_SAFE.name
    }

    fun computeDiff(
        current: List<HostRecord>,
        baseline: List<BaselineHost>,
        includeOffline: Boolean,
        currentMode: String = "",
        baselineMode: String = "",
        comparePorts: Boolean = true,
        transformOffline: (HostRecord) -> HostRecord = { it }
    ): List<HostRecord> {
        if (baseline.isEmpty()) return current
        val cm = currentMode.trim().uppercase()
        // Treat legacy pre-v2.0.11 baselines (blank scanMode) as FULL when currentMode is known.
        val bm = baselineMode.trim().uppercase().ifBlank { if (cm.isNotBlank()) ScanMode.FULL.name else "" }
        val comparablePorts = if (comparePorts) comparablePortsForModes(bm, cm) else emptySet()
        val skipRiskEscalation = bm == ScanMode.QUICK.name ||
            bm == ScanMode.OT_SAFE.name ||
            ((cm == ScanMode.QUICK.name || cm == ScanMode.OT_SAFE.name) && bm.isNotBlank() && bm != cm)
        val skipNameDiff = bm.isNotBlank() && cm.isNotBlank() && bm != cm &&
            (bm == ScanMode.OT_SAFE.name || cm == ScanMode.OT_SAFE.name)
        val allowOffline = includeOffline && !hasNarrowerDiscovery(bm, cm)

        val baseByMac = baseline.filter { it.mac.isNotBlank() }.associateBy { it.mac.lowercase() }
        val baseByIp = baseline.associateBy { it.ip }
        val matchedBaseIps = mutableSetOf<String>()
        val result = mutableListOf<HostRecord>()

        for (h in current) {
            val prev = if (h.mac.isNotBlank()) {
                baseByMac[h.mac.lowercase()] ?: baseByIp[h.ip]
            } else {
                baseByIp[h.ip]
            }
            if (prev == null) {
                result.add(
                    h.copy(
                        diffStatus = DiffStatus.NEW,
                        diffDetails = "Newly joined this network since baseline"
                    )
                )
            } else {
                matchedBaseIps.add(prev.ip)
                val changes = mutableListOf<String>()
                if (prev.ip != h.ip) changes.add("IP changed (${prev.ip} → ${h.ip})")
                if (prev.mac.isNotBlank() && h.mac.isNotBlank() && !prev.mac.equals(h.mac, ignoreCase = true)) {
                    changes.add("MAC changed (${prev.mac} → ${h.mac})")
                }
                if (!skipNameDiff && prev.bestName.isNotBlank() && h.bestName.isNotBlank() && !prev.bestName.equals(h.bestName, ignoreCase = true)) {
                    changes.add("Name changed (${prev.bestName} → ${h.bestName})")
                }
                if (comparablePorts == null || comparablePorts.isNotEmpty()) {
                    val prevPorts = prev.openPorts.toSet().let { if (comparablePorts != null) it.intersect(comparablePorts) else it }
                    val currPorts = h.openPorts().toSet().let { if (comparablePorts != null) it.intersect(comparablePorts) else it }
                    if ((prevPorts.isNotEmpty() || currPorts.isNotEmpty()) && prevPorts != currPorts) {
                        val added = (currPorts - prevPorts).sorted()
                        val removed = (prevPorts - currPorts).sorted()
                        if (added.isNotEmpty()) changes.add("+ports ${added.take(6).joinToString(",")}")
                        if (removed.isNotEmpty()) changes.add("-ports ${removed.take(6).joinToString(",")}")
                    }
                }
                val prevRiskOrder = RiskLevel.entries.firstOrNull { it.key == prev.riskLevelKey }?.order ?: 0
                if (!skipRiskEscalation && h.riskLevel.order > prevRiskOrder) {
                    changes.add("Risk escalated (${prev.riskLevelKey.uppercase()} → ${h.riskLevel.label.uppercase()})")
                }
                if (changes.isNotEmpty()) {
                    result.add(h.copy(diffStatus = DiffStatus.CHANGED, diffDetails = changes.joinToString("; ")))
                } else {
                    result.add(h.copy(diffStatus = DiffStatus.ONLINE, diffDetails = ""))
                }
            }
        }

        if (allowOffline) {
            val currIps = current.map { it.ip }.toSet()
            for (bh in baseline) {
                if (bh.ip !in matchedBaseIps && bh.ip !in currIps) {
                    val ghost = transformOffline(
                        HostRecord(
                            ip = bh.ip,
                            aliveProbe = false,
                            mac = bh.mac,
                            vendor = bh.vendor,
                            bestName = bh.bestName,
                            category = DeviceCategory.fromKey(bh.categoryKey),
                            categoryOverride = if (bh.categoryKey.startsWith("custom_")) bh.categoryKey else "",
                            diffStatus = DiffStatus.OFFLINE,
                            diffDetails = "Known host on this network did not respond"
                        )
                    )
                    result.add(ghost.copy(diffStatus = DiffStatus.OFFLINE, diffDetails = "Known host on this network did not respond"))
                }
            }
        }
        return result.sortedBy { it.ipNumeric() }
    }
}
