package io.github.mrlundaa.lanscan.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import io.github.mrlundaa.lanscan.model.ColorPalettePreset
import io.github.mrlundaa.lanscan.model.CustomCategory
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.DiscoveryTag
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ThemeMode

private val LightColors = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF0369A1),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE0F2FE),
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = Color(0xFF10B981),
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    surfaceContainer = Color(0xFFF1F5F9),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFDC2626)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF082F49),
    primaryContainer = Color(0xFF1E3A5F),
    onPrimaryContainer = Color(0xFFE0F2FE),
    secondary = Color(0xFF2563EB),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFF111C32),
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = Color(0xFF34D399),
    background = Color(0xFF0B1120),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF0F172A),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF111C32),
    surfaceContainer = Color(0xFF111C32),
    surfaceContainerLow = Color(0xFF0F172A),
    surfaceContainerHigh = Color(0xFF162238),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF243249),
    outlineVariant = Color(0xFF1E293B),
    error = Color(0xFFF87171)
)

val CUSTOM_CATEGORY_SWATCHES = listOf(
    "#2563EB", "#0EA5E9", "#14B8A6", "#10B981",
    "#84CC16", "#EAB308", "#F97316", "#EF4444",
    "#EC4899", "#A855F7", "#6366F1", "#64748B"
)

fun parseHexColor(hex: String, fallback: Color = Color(0xFF6366F1)): Color {
    return try {
        val clean = hex.trim().removePrefix("#")
        val value = clean.toLong(16)
        when (clean.length) {
            6 -> Color((0xFF000000L or value).toInt())
            8 -> Color(value.toInt())
            else -> fallback
        }
    } catch (_: Exception) {
        fallback
    }
}

data class LanScanPalette(
    val categories: Map<DeviceCategory, Color>,
    val discoveries: Map<DiscoveryTag, Color>,
    val risks: Map<RiskLevel, Color>,
    val statuses: Map<DiffStatus, Color>
) {
    fun categoryColor(c: DeviceCategory): Color = categories[c] ?: Color(0xFF6B7280)
    fun categoryColorForKey(key: String, customCategories: List<CustomCategory> = emptyList()): Color {
        if (key.startsWith("custom_")) {
            val cc = customCategories.firstOrNull { it.id == key }
            if (cc != null) return parseHexColor(cc.colorHex)
        }
        return categoryColor(DeviceCategory.fromKey(key))
    }
    fun discoveryColor(t: DiscoveryTag): Color = discoveries[t] ?: Color(0xFF6B7280)
    fun riskColor(r: RiskLevel): Color = risks[r] ?: Color(0xFF22C55E)
    fun statusColor(s: DiffStatus): Color = statuses[s] ?: Color(0xFF6B7280)
}

fun contrastOn(bg: Color): Color {
    val luminance = bg.luminance()
    val whiteContrast = 1.05f / (luminance + 0.05f)
    val blackContrast = (luminance + 0.05f) / 0.05f
    return if (blackContrast >= whiteContrast) Color.Black else Color.White
}

fun paletteFor(preset: ColorPalettePreset): LanScanPalette = when (preset) {
    ColorPalettePreset.VIBRANT -> LanScanPalette(
        categories = mapOf(
            DeviceCategory.ROUTER_GW to Color(0xFF2563EB),
            DeviceCategory.SWITCH_AP to Color(0xFF0EA5E9),
            DeviceCategory.DNS_SERVER to Color(0xFF0284C7),
            DeviceCategory.WEB_SERVER to Color(0xFF22C55E),
            DeviceCategory.SERVER to Color(0xFF8B5CF6),
            DeviceCategory.GAME_SERVER to Color(0xFFD946EF),
            DeviceCategory.STORAGE to Color(0xFFF59E0B),
            DeviceCategory.WORKSTATION to Color(0xFFEC4899),
            DeviceCategory.MOBILE to Color(0xFFF43F5E),
            DeviceCategory.TV_STREAMING to Color(0xFFA855F7),
            DeviceCategory.AUDIO_AV to Color(0xFF14B8A6),
            DeviceCategory.GAMING to Color(0xFF6366F1),
            DeviceCategory.CAMERA_SEC to Color(0xFFEF4444),
            DeviceCategory.SMARTHOME to Color(0xFF10B981),
            DeviceCategory.PRINTER to Color(0xFF06B6D4),
            DeviceCategory.PRINTER_3D to Color(0xFFF97316),
            DeviceCategory.VOIP_COMM to Color(0xFF84CC16),
            DeviceCategory.POWER_IOT to Color(0xFFEAB308),
            DeviceCategory.UNKNOWN to Color(0xFF6B7280)
        ),
        discoveries = mapOf(
            DiscoveryTag.DNS to Color(0xFF22C55E),
            DiscoveryTag.MDNS to Color(0xFF14B8A6),
            DiscoveryTag.WSDD to Color(0xFF0284C7),
            DiscoveryTag.CAST to Color(0xFFF97316),
            DiscoveryTag.UBNT to Color(0xFF0EA5E9),
            DiscoveryTag.MNDP to Color(0xFF0369A1),
            DiscoveryTag.SSDP to Color(0xFFA855F7),
            DiscoveryTag.NETBIOS to Color(0xFFEAB308),
            DiscoveryTag.SNMP to Color(0xFF84CC16),
            DiscoveryTag.IPP to Color(0xFF06B6D4),
            DiscoveryTag.COCKPIT to Color(0xFFEF4444),
            DiscoveryTag.TLS to Color(0xFF6366F1),
            DiscoveryTag.HTTP to Color(0xFF38BDF8),
            DiscoveryTag.MAIL to Color(0xFFEC4899),
            DiscoveryTag.DB to Color(0xFF7C3AED),
            DiscoveryTag.GAME to Color(0xFF10B981),
            DiscoveryTag.DNS_MISMATCH to Color(0xFFFB923C)
        ),
        risks = mapOf(
            RiskLevel.CLEAN to Color(0xFF22C55E),
            RiskLevel.LOW to Color(0xFF38BDF8),
            RiskLevel.MEDIUM to Color(0xFFF59E0B),
            RiskLevel.HIGH to Color(0xFFF97316),
            RiskLevel.CRITICAL to Color(0xFFEF4444)
        ),
        statuses = mapOf(
            DiffStatus.ONLINE to Color(0xFF22C55E),
            DiffStatus.NEW to Color(0xFF22C55E),
            DiffStatus.CHANGED to Color(0xFFF59E0B),
            DiffStatus.OFFLINE to Color(0xFFEF4444)
        )
    )
    ColorPalettePreset.PASTEL -> LanScanPalette(
        categories = mapOf(
            DeviceCategory.ROUTER_GW to Color(0xFF60A5FA),
            DeviceCategory.SWITCH_AP to Color(0xFF38BDF8),
            DeviceCategory.DNS_SERVER to Color(0xFF0EA5E9),
            DeviceCategory.WEB_SERVER to Color(0xFF4ADE80),
            DeviceCategory.SERVER to Color(0xFFA78BFA),
            DeviceCategory.GAME_SERVER to Color(0xFFE879F9),
            DeviceCategory.STORAGE to Color(0xFFFBBF24),
            DeviceCategory.WORKSTATION to Color(0xFFF472B6),
            DeviceCategory.MOBILE to Color(0xFFFB7185),
            DeviceCategory.TV_STREAMING to Color(0xFFC084FC),
            DeviceCategory.AUDIO_AV to Color(0xFF2DD4BF),
            DeviceCategory.GAMING to Color(0xFF818CF8),
            DeviceCategory.CAMERA_SEC to Color(0xFFF87171),
            DeviceCategory.SMARTHOME to Color(0xFF34D399),
            DeviceCategory.PRINTER to Color(0xFF22D3EE),
            DeviceCategory.PRINTER_3D to Color(0xFFFB923C),
            DeviceCategory.VOIP_COMM to Color(0xFFA3E635),
            DeviceCategory.POWER_IOT to Color(0xFFFACC15),
            DeviceCategory.UNKNOWN to Color(0xFF94A3B8)
        ),
        discoveries = DiscoveryTag.entries.associateWith { Color(0xFF60A5FA) } + mapOf(
            DiscoveryTag.DNS to Color(0xFF4ADE80),
            DiscoveryTag.MDNS to Color(0xFF2DD4BF),
            DiscoveryTag.CAST to Color(0xFFFB923C),
            DiscoveryTag.COCKPIT to Color(0xFFF87171),
            DiscoveryTag.TLS to Color(0xFF818CF8),
            DiscoveryTag.MAIL to Color(0xFFF472B6),
            DiscoveryTag.DNS_MISMATCH to Color(0xFFFDBA74)
        ),
        risks = mapOf(
            RiskLevel.CLEAN to Color(0xFF4ADE80),
            RiskLevel.LOW to Color(0xFF7DD3FC),
            RiskLevel.MEDIUM to Color(0xFFFBBF24),
            RiskLevel.HIGH to Color(0xFFFB923C),
            RiskLevel.CRITICAL to Color(0xFFF87171)
        ),
        statuses = mapOf(
            DiffStatus.ONLINE to Color(0xFF4ADE80),
            DiffStatus.NEW to Color(0xFF4ADE80),
            DiffStatus.CHANGED to Color(0xFFFBBF24),
            DiffStatus.OFFLINE to Color(0xFFF87171)
        )
    )
    ColorPalettePreset.NORD -> LanScanPalette(
        categories = mapOf(
            DeviceCategory.ROUTER_GW to Color(0xFF5E81AC),
            DeviceCategory.SWITCH_AP to Color(0xFF81A1C1),
            DeviceCategory.DNS_SERVER to Color(0xFF6C98B5),
            DeviceCategory.WEB_SERVER to Color(0xFF88C0D0),
            DeviceCategory.SERVER to Color(0xFFB48EAD),
            DeviceCategory.GAME_SERVER to Color(0xFFC574DD),
            DeviceCategory.STORAGE to Color(0xFFEBCB8B),
            DeviceCategory.WORKSTATION to Color(0xFFD08770),
            DeviceCategory.MOBILE to Color(0xFFBF616A),
            DeviceCategory.TV_STREAMING to Color(0xFFA38DB0),
            DeviceCategory.AUDIO_AV to Color(0xFF8FBCBB),
            DeviceCategory.GAMING to Color(0xFF6C8EBF),
            DeviceCategory.CAMERA_SEC to Color(0xFFC1666B),
            DeviceCategory.SMARTHOME to Color(0xFFA3BE8C),
            DeviceCategory.PRINTER to Color(0xFF88C0D0),
            DeviceCategory.PRINTER_3D to Color(0xFFD08770),
            DeviceCategory.VOIP_COMM to Color(0xFF9FB886),
            DeviceCategory.POWER_IOT to Color(0xFFE5C07B),
            DeviceCategory.UNKNOWN to Color(0xFF4C566A)
        ),
        discoveries = DiscoveryTag.entries.associateWith { Color(0xFF81A1C1) } + mapOf(
            DiscoveryTag.DNS to Color(0xFFA3BE8C),
            DiscoveryTag.MDNS to Color(0xFF8FBCBB),
            DiscoveryTag.COCKPIT to Color(0xFFBF616A),
            DiscoveryTag.TLS to Color(0xFF5E81AC),
            DiscoveryTag.MAIL to Color(0xFFB48EAD),
            DiscoveryTag.DNS_MISMATCH to Color(0xFFD08770)
        ),
        risks = mapOf(
            RiskLevel.CLEAN to Color(0xFFA3BE8C),
            RiskLevel.LOW to Color(0xFF88C0D0),
            RiskLevel.MEDIUM to Color(0xFFEBCB8B),
            RiskLevel.HIGH to Color(0xFFD08770),
            RiskLevel.CRITICAL to Color(0xFFBF616A)
        ),
        statuses = mapOf(
            DiffStatus.ONLINE to Color(0xFFA3BE8C),
            DiffStatus.NEW to Color(0xFFA3BE8C),
            DiffStatus.CHANGED to Color(0xFFEBCB8B),
            DiffStatus.OFFLINE to Color(0xFFBF616A)
        )
    )
    ColorPalettePreset.HIGH_CONTRAST -> LanScanPalette(
        categories = mapOf(
            DeviceCategory.ROUTER_GW to Color(0xFF1D4ED8),
            DeviceCategory.SWITCH_AP to Color(0xFF0284C7),
            DeviceCategory.DNS_SERVER to Color(0xFF0369A1),
            DeviceCategory.WEB_SERVER to Color(0xFF16A34A),
            DeviceCategory.SERVER to Color(0xFF7C3AED),
            DeviceCategory.GAME_SERVER to Color(0xFFC026D3),
            DeviceCategory.STORAGE to Color(0xFFD97706),
            DeviceCategory.WORKSTATION to Color(0xFFDB2777),
            DeviceCategory.MOBILE to Color(0xFFE11D48),
            DeviceCategory.TV_STREAMING to Color(0xFF9333EA),
            DeviceCategory.AUDIO_AV to Color(0xFF0D9488),
            DeviceCategory.GAMING to Color(0xFF4F46E5),
            DeviceCategory.CAMERA_SEC to Color(0xFFDC2626),
            DeviceCategory.SMARTHOME to Color(0xFF059669),
            DeviceCategory.PRINTER to Color(0xFF0891B2),
            DeviceCategory.PRINTER_3D to Color(0xFFEA580C),
            DeviceCategory.VOIP_COMM to Color(0xFF65A30D),
            DeviceCategory.POWER_IOT to Color(0xFFCA8A04),
            DeviceCategory.UNKNOWN to Color(0xFF4B5563)
        ),
        discoveries = DiscoveryTag.entries.associateWith { Color(0xFF0284C7) } + mapOf(
            DiscoveryTag.DNS to Color(0xFF16A34A),
            DiscoveryTag.MDNS to Color(0xFF0D9488),
            DiscoveryTag.COCKPIT to Color(0xFFDC2626),
            DiscoveryTag.TLS to Color(0xFF4F46E5),
            DiscoveryTag.MAIL to Color(0xFFDB2777),
            DiscoveryTag.DNS_MISMATCH to Color(0xFFF97316)
        ),
        risks = mapOf(
            RiskLevel.CLEAN to Color(0xFF16A34A),
            RiskLevel.LOW to Color(0xFF0284C7),
            RiskLevel.MEDIUM to Color(0xFFD97706),
            RiskLevel.HIGH to Color(0xFFEA580C),
            RiskLevel.CRITICAL to Color(0xFFDC2626)
        ),
        statuses = mapOf(
            DiffStatus.ONLINE to Color(0xFF16A34A),
            DiffStatus.NEW to Color(0xFF16A34A),
            DiffStatus.CHANGED to Color(0xFFD97706),
            DiffStatus.OFFLINE to Color(0xFFDC2626)
        )
    )
}

val LocalLanScanPalette = staticCompositionLocalOf { paletteFor(ColorPalettePreset.VIBRANT) }

data class LanScanSemanticColors(
    val ok: Color,
    val info: Color,
    val warning: Color,
    val danger: Color,
    val support: Color,
    val wireLan: Color,
    val wireWifi: Color,
    val wireWan: Color
)

internal val DarkSemanticColors = LanScanSemanticColors(
    ok = Color(0xFF4ADE80), info = Color(0xFF38BDF8),
    warning = Color(0xFFFBBF24), danger = Color(0xFFFCA5A5),
    support = Color(0xFFF472B6), wireLan = Color(0xFF22C55E),
    wireWifi = Color(0xFFC084FC), wireWan = Color(0xFFF97316)
)
internal val LightSemanticColors = LanScanSemanticColors(
    ok = Color(0xFF166534), info = Color(0xFF075985),
    warning = Color(0xFF92400E), danger = Color(0xFF991B1B),
    support = Color(0xFFBE185D), wireLan = Color(0xFF15803D),
    wireWifi = Color(0xFF7E22CE), wireWan = Color(0xFFC2410C)
)
val LocalLanScanSemantics = staticCompositionLocalOf { DarkSemanticColors }

@Composable
fun LanScanTheme(
    themeMode: ThemeMode,
    palettePreset: ColorPalettePreset,
    content: @Composable () -> Unit
) {
    val dark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val scheme = if (dark) DarkColors else LightColors
    val palette = paletteFor(palettePreset)

    CompositionLocalProvider(
        LocalLanScanPalette provides palette,
        LocalLanScanSemantics provides if (dark) DarkSemanticColors else LightSemanticColors
    ) {
        MaterialTheme(
            colorScheme = scheme,
            content = content
        )
    }
}
