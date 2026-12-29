package io.github.mrlundaa.lanscan.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.mrlundaa.lanscan.data.AppPreferences
import io.github.mrlundaa.lanscan.engine.LanScanner
import io.github.mrlundaa.lanscan.engine.NetworkEnv
import io.github.mrlundaa.lanscan.engine.ProtocolProbes
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.ThemeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class MainUiState(
    val env: NetworkEnvInfo? = null,
    val targetRange: String = "192.168.1.1-192.168.1.254",
    val scanMode: ScanMode = ScanMode.FULL,
    val scanning: Boolean = false,
    val deepScanningIp: String? = null,
    val progressPct: Int = 0,
    val progressMessage: String = "Ready to scan your LAN.",
    val hosts: List<HostRecord> = emptyList(),
    val selectedIp: String? = null,
    val categoryFilter: DeviceCategory? = null, // null = All
    val searchQuery: String = "",
    val onlyWeb: Boolean = false,
    val onlySsh: Boolean = false,
    val onlyRisks: Boolean = false,
    val onlyDnsMismatch: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val palettePreset: ColorPalettePreset = ColorPalettePreset.VIBRANT,
    val subtleRowTint: Boolean = true,
    val errorMessage: String? = null,
    val toastMessage: String? = null
) {
    fun filteredHosts(): List<HostRecord> = hosts.filter { h ->
        if (categoryFilter != null && h.category != categoryFilter) return@filter false
        if (onlyWeb && h.webUrls().isEmpty()) return@filter false
        if (onlySsh && !h.hasSsh()) return@filter false
        if (onlyRisks && h.riskLevel == RiskLevel.CLEAN) return@filter false
        if (onlyDnsMismatch && !h.dnsMismatch) return@filter false
        if (searchQuery.isNotBlank()) {
            val q = searchQuery.lowercase()
            val blob = listOf(
                h.ip, h.displayName(), h.bestName, h.customLabel, h.mac, h.vendor,
                h.osGuess, h.summary, h.notes, h.openPorts().joinToString(" "),
                h.ptr.values.flatten().joinToString(" "), h.riskLevel.label
            ).joinToString(" ").lowercase()
            if (q !in blob) return@filter false
        }
        true
    }

    fun selectedHost(): HostRecord? = hosts.firstOrNull { it.ip == selectedIp }
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = AppPreferences(application)
    private val scanner = LanScanner(application)
    private var scanJob: Job? = null
    private var previousIps: Set<String> = emptySet()

    private val _state = MutableStateFlow(
        MainUiState(
            themeMode = prefs.themeMode,
            palettePreset = prefs.palettePreset,
            subtleRowTint = prefs.subtleRowTint
        )
    )
    val state: StateFlow<MainUiState> = _state.asStateFlow()

    init {
        refreshNetworkEnv()
    }

    fun refreshNetworkEnv() {
        val env = NetworkEnv.detectActiveNetwork(getApplication())
        _state.update {
            it.copy(
                env = env,
                targetRange = env?.rangeStr ?: it.targetRange,
                progressMessage = if (env != null) "Connected: ${env.interfaceName} (${env.localIp}/${env.prefixLen})" else "No active Wi-Fi/LAN detected — enter range manually."
            )
        }
    }

    fun setTargetRange(v: String) = _state.update { it.copy(targetRange = v) }
    fun setScanMode(m: ScanMode) = _state.update { it.copy(scanMode = m) }
    fun setCategoryFilter(c: DeviceCategory?) = _state.update { it.copy(categoryFilter = c) }
    fun setSearchQuery(q: String) = _state.update { it.copy(searchQuery = q) }
    fun toggleWeb() = _state.update { it.copy(onlyWeb = !it.onlyWeb) }
    fun toggleSsh() = _state.update { it.copy(onlySsh = !it.onlySsh) }
    fun toggleRisks() = _state.update { it.copy(onlyRisks = !it.onlyRisks) }
    fun toggleDnsMismatch() = _state.update { it.copy(onlyDnsMismatch = !it.onlyDnsMismatch) }
    fun selectHost(ip: String?) = _state.update { it.copy(selectedIp = ip) }
    fun clearMessages() = _state.update { it.copy(errorMessage = null, toastMessage = null) }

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

    fun startOrStopScan() {
        if (_state.value.scanning) {
            scanJob?.cancel()
            _state.update { it.copy(scanning = false, progressMessage = "Scan stopped.") }
            return
        }
        val cur = _state.value
        if (cur.hosts.isNotEmpty() && previousIps.isEmpty()) {
            previousIps = cur.hosts.map { it.ip }.toSet()
        }
        _state.update { it.copy(scanning = true, progressPct = 2, progressMessage = "Starting scan...", errorMessage = null) }

        scanJob = viewModelScope.launch {
            try {
                val results = scanner.runScan(
                    targetRange = cur.targetRange,
                    env = cur.env,
                    mode = cur.scanMode,
                    onProgress = { pct, msg ->
                        _state.update { it.copy(progressPct = pct, progressMessage = msg) }
                    },
                    onHostsUpdate = { partial ->
                        val annotated = applyAnnotationsAndDiff(partial)
                        _state.update { it.copy(hosts = annotated) }
                    }
                )
                val annotated = applyAnnotationsAndDiff(results)
                if (previousIps.isEmpty()) previousIps = annotated.map { it.ip }.toSet()
                _state.update {
                    it.copy(
                        scanning = false,
                        progressPct = 100,
                        hosts = annotated,
                        progressMessage = "Found ${annotated.size} active hosts."
                    )
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) return@launch
                _state.update { it.copy(scanning = false, errorMessage = e.message ?: "Scan error") }
            }
        }
    }

    fun deepScanHost(host: HostRecord) {
        if (_state.value.deepScanningIp != null || _state.value.scanning) return
        _state.update { it.copy(deepScanningIp = host.ip, progressPct = 10, progressMessage = "Deep scanning ${host.ip}...") }
        viewModelScope.launch {
            try {
                val updated = scanner.deepScanHost(host) { pct, msg ->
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
            } catch (e: Exception) {
                _state.update { it.copy(deepScanningIp = null, errorMessage = e.message) }
            }
        }
    }

    fun saveHostNotes(host: HostRecord, label: String, notes: String) {
        val key = if (host.mac.isNotBlank()) "mac:${host.mac.lowercase()}" else "ip:${host.ip}"
        prefs.saveAnnotation(key, label, notes)
        _state.update { st ->
            st.copy(
                hosts = st.hosts.map { if (it.ip == host.ip) it.copy(customLabel = label.trim(), notes = notes.trim()) else it },
                toastMessage = "Saved label & notes for ${host.ip}"
            )
        }
    }

    fun sendWakeOnLan(host: HostRecord) {
        viewModelScope.launch(Dispatchers.IO) {
            val ok = ProtocolProbes.sendWakeOnLan(host.mac)
            _state.update {
                it.copy(toastMessage = if (ok) "Sent Wake-on-LAN packet to ${host.mac}" else "Valid MAC address required for Wake-on-LAN")
            }
        }
    }

    fun exportMarkdown(): String {
        val st = _state.value
        val sb = StringBuilder()
        sb.appendLine("# LANsCAN Report")
        sb.appendLine()
        sb.appendLine("- **Target:** `${st.targetRange}`")
        sb.appendLine("- **Active Hosts:** ${st.hosts.size}")
        sb.appendLine()
        for (cat in DeviceCategory.entries) {
            val items = st.hosts.filter { it.category == cat }
            if (items.isEmpty()) continue
            sb.appendLine("## ${cat.label} (${items.size})")
            sb.appendLine("| IP | Name | RTT | Open Ports | Risk | Summary |")
            sb.appendLine("|---|---|---|---|---|---|")
            for (h in items) {
                val rtt = h.rttMs?.let { "%.1fms".format(it) } ?: "—"
                val ports = h.openPorts().joinToString(", ").ifBlank { "—" }
                sb.appendLine("| `${h.ip}` | ${h.displayName()} | $rtt | $ports | ${h.riskLevel.label} | ${h.summary.ifBlank { "—" }} |")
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
        val domain = _state.value.env?.dnsDomain?.ifBlank { "lan" } ?: "lan"
        val missing = _state.value.hosts.filter { it.ptr.isEmpty() }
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
        return if (format == "adguard") "rewrites:\n" + lines.joinToString("\n") else lines.joinToString("\n")
    }

    private fun applySingleAnnotation(h: HostRecord): HostRecord {
        val (lbl, notes) = if (h.mac.isNotBlank()) {
            prefs.getAnnotation("mac:${h.mac.lowercase()}").takeIf { it.first.isNotBlank() || it.second.isNotBlank() }
                ?: prefs.getAnnotation("ip:${h.ip}")
        } else {
            prefs.getAnnotation("ip:${h.ip}")
        }
        val diff = if (previousIps.isNotEmpty() && h.ip !in previousIps) DiffStatus.NEW else DiffStatus.ONLINE
        return h.copy(customLabel = lbl, notes = notes, diffStatus = diff)
    }

    private fun applyAnnotationsAndDiff(list: List<HostRecord>): List<HostRecord> = list.map { applySingleAnnotation(it) }
}
