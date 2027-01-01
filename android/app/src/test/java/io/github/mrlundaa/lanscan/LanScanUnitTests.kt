package io.github.mrlundaa.lanscan

import io.github.mrlundaa.lanscan.engine.CveEngine
import io.github.mrlundaa.lanscan.data.mergeTimelineUndo
import io.github.mrlundaa.lanscan.data.canArchiveTimeline
import io.github.mrlundaa.lanscan.engine.EolEngine
import io.github.mrlundaa.lanscan.engine.HostClassifier
import io.github.mrlundaa.lanscan.engine.HubSyncClient
import io.github.mrlundaa.lanscan.engine.LanScanner
import io.github.mrlundaa.lanscan.engine.LanTlsHelper
import io.github.mrlundaa.lanscan.engine.NetTools
import io.github.mrlundaa.lanscan.engine.NetworkEnv
import io.github.mrlundaa.lanscan.engine.OuiLookup
import io.github.mrlundaa.lanscan.engine.PluginEngine
import io.github.mrlundaa.lanscan.engine.ProtocolProbes
import io.github.mrlundaa.lanscan.engine.ReportExporter
import io.github.mrlundaa.lanscan.engine.SnmpPortMapper
import io.github.mrlundaa.lanscan.engine.SnmpTelemetry
import io.github.mrlundaa.lanscan.engine.SpeedTest
import io.github.mrlundaa.lanscan.engine.SpyCheck
import io.github.mrlundaa.lanscan.engine.UpdateChecker
import io.github.mrlundaa.lanscan.engine.WatchdogAlertEvaluator
import io.github.mrlundaa.lanscan.engine.WatchdogJobService
import io.github.mrlundaa.lanscan.engine.WebhookFormatter
import io.github.mrlundaa.lanscan.engine.Wave2Probes
import io.github.mrlundaa.lanscan.engine.WifiHeatmap
import io.github.mrlundaa.lanscan.model.BaselineHost
import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.HttpProbeInfo
import io.github.mrlundaa.lanscan.model.RiskLevel
import io.github.mrlundaa.lanscan.model.ScanMode
import io.github.mrlundaa.lanscan.model.SecurityFinding
import io.github.mrlundaa.lanscan.model.ServiceInfo
import io.github.mrlundaa.lanscan.model.TlsCertInfo
import io.github.mrlundaa.lanscan.ui.BaselineDiff
import io.github.mrlundaa.lanscan.ui.timelineEventLabel
import io.github.mrlundaa.lanscan.ui.ipamColumnCount
import io.github.mrlundaa.lanscan.ui.nextIpamCandidate
import io.github.mrlundaa.lanscan.ui.refreshedScanTarget
import io.github.mrlundaa.lanscan.ui.zoomPanAroundCenter
import io.github.mrlundaa.lanscan.ui.zoomPanAroundPoint
import io.github.mrlundaa.lanscan.ui.heatmapSummaryText
import io.github.mrlundaa.lanscan.ui.MainUiState
import io.github.mrlundaa.lanscan.ui.theme.DarkSemanticColors
import io.github.mrlundaa.lanscan.ui.theme.LightSemanticColors
import io.github.mrlundaa.lanscan.ui.theme.contrastOn
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.geometry.Offset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LanScanUnitTests {

    @Test
    fun resultTarget_distinguishesHubSnapshotFromLocalScanTarget() {
        val local = MainUiState(targetRange = "192.0.2.1-192.0.2.10")
        val hub = local.copy(hubResultsTarget = "198.51.100.1-198.51.100.10")
        assertEquals("192.0.2.1-192.0.2.10", hub.targetRange)
        assertEquals("198.51.100.1-198.51.100.10", hub.resultsTarget())
        assertEquals("Unknown Hub target", hub.copy(hubResultsTarget = "").resultsTarget())
        assertEquals(local.targetRange, hub.copy(hubResultsTarget = null).resultsTarget())
        val phoneEnv = io.github.mrlundaa.lanscan.model.NetworkEnvInfo(
            interfaceName = "wlan0", localIp = "192.0.2.5", prefixLen = 24,
            gatewayIp = "192.0.2.1", dnsServers = listOf("192.0.2.53"), rangeStr = "192.0.2.1-192.0.2.254"
        )
        val localWithEnv = local.copy(env = phoneEnv)
        val hubWithEnv = localWithEnv.copy(hubResultsTarget = "198.51.100.0/24", hubResultsGateway = "198.51.100.1")
        assertEquals("192.0.2.1", localWithEnv.resultsGateway())
        assertEquals(setOf("192.0.2.53"), localWithEnv.resultsDnsServers())
        assertEquals("198.51.100.1", hubWithEnv.resultsGateway())
        assertTrue(hubWithEnv.resultsDnsServers().isEmpty())
        assertEquals("", hubWithEnv.resultsLocalIp())
    }

    @Test
    fun badgeForeground_meetsNormalTextContrastAcrossColors() {
        val channels = listOf(0, 51, 102, 153, 204, 255)
        for (r in channels) for (g in channels) for (b in channels) {
            val background = Color(r, g, b)
            val foreground = contrastOn(background)
            val a = foreground.luminance()
            val z = background.luminance()
            val ratio = (maxOf(a, z) + 0.05f) / (minOf(a, z) + 0.05f)
            assertTrue("Contrast $ratio for RGB $r,$g,$b", ratio >= 4.5f)
        }
        assertEquals(Color.Black, contrastOn(Color(0xFF22C55E)))
    }

    @Test
    fun scanStopAndSwipeActions_meetTextContrastOnActualBackgrounds() {
        fun ratio(a: Color, b: Color): Float {
            val x = a.luminance()
            val y = b.luminance()
            return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
        }
        listOf(Color(0xFFDC2626), Color(0xFFF87171)).forEach {
            assertTrue(ratio(contrastOn(it), it) >= 4.5f)
        }
        listOf(
            Triple(Color(0xFFF8FAFC), LightSemanticColors, Color(0xFF2563EB)),
            Triple(Color(0xFF0B1120), DarkSemanticColors, Color(0xFF38BDF8))
        ).forEach { (canvas, semantic, primary) ->
            listOf(
                Color(0xFF10B981) to semantic.ok,
                primary to semantic.info,
                Color(0xFF8B5CF6) to semantic.wireWifi
            ).forEach { (background, foreground) ->
                val composited = background.copy(alpha = 0.22f).compositeOver(canvas)
                assertTrue("Swipe contrast ${ratio(foreground, composited)}", ratio(foreground, composited) >= 4.5f)
            }
        }
    }

    @Test
    fun timelineEventLabels_areReadableAndPreserveUnknownCodes() {
        assertEquals("Device Joined", timelineEventLabel("HOST_JOINED"))
        assertEquals("Service Recovered", timelineEventLabel("SERVICE_UP"))
        assertEquals("NEW EVENT", timelineEventLabel("NEW_EVENT"))
    }

    @Test
    fun ipamColumns_adaptToWidthAndLargeText() {
        assertEquals(6, ipamColumnCount(400f, 1f))
        assertEquals(3, ipamColumnCount(400f, 2f))
        assertEquals(2, ipamColumnCount(320f, 2f))
        assertEquals(6, ipamColumnCount(1200f, 1f))
    }

    @Test
    fun ipamCandidates_onlyIncludeScannedUnobservedAddressesIncludingValidSubnetEndpoints() {
        assertNull(nextIpamCandidate("10.0.1", 10, emptySet(), emptyList()))
        val ranges = NetworkEnv.parseTargetRanges("10.0.0.0/22")
        assertEquals("10.0.1.255", nextIpamCandidate("10.0.1", 255, emptySet(), ranges))
        assertEquals("10.0.1.0", nextIpamCandidate("10.0.1", 255, setOf("10.0.1.255"), ranges))
        val smallRange = NetworkEnv.parseTargetRanges("10.0.1.10-10.0.1.12")
        assertEquals("10.0.1.12", nextIpamCandidate("10.0.1", 10, setOf("10.0.1.10", "10.0.1.11"), smallRange))
        assertNull(nextIpamCandidate("10.0.1", 10, setOf("10.0.1.10", "10.0.1.11", "10.0.1.12"), smallRange))
    }

    @Test
    fun networkRefresh_preservesCustomTargetUntilNetworkChangesOrDetectionIsRequested() {
        val env = NetworkEnvInfo("wlan0", "10.0.0.10", 24, "10.0.0.1-10.0.0.254", "10.0.0.1", emptyList())
        val custom = "10.0.0.20"
        assertEquals(custom, refreshedScanTarget(custom, env, env.copy(wifiRssiDbm = -60)))
        assertEquals(custom, refreshedScanTarget(custom, env, env.copy(gatewayIp = "")))
        assertEquals(custom, refreshedScanTarget(custom, env, null))
        assertEquals(env.rangeStr, refreshedScanTarget(custom, env, env, forceDetection = true))
        val next = env.copy(rangeStr = "10.0.1.1-10.0.1.254", gatewayIp = "10.0.1.1")
        assertEquals(next.rangeStr, refreshedScanTarget(custom, env, next))
        assertEquals(custom, refreshedScanTarget(custom, env, next, scanning = true))
        assertEquals(custom, refreshedScanTarget(custom, null, env, userEdited = true))
        assertEquals(env.rangeStr, refreshedScanTarget(custom, null, env, userEdited = false))
        assertEquals(env.rangeStr, refreshedScanTarget(custom, null, env, forceDetection = true, userEdited = true))
        assertEquals(custom, refreshedScanTarget(custom, null, env, forceDetection = true, scanning = true, userEdited = true))
        assertEquals(next.rangeStr, refreshedScanTarget(custom, env, next, userEdited = true))
    }

    @Test
    fun timelineUndo_preservesNewEventsAndDuplicateEventsWithinRetentionLimit() {
        val saved = listOf("earlier-clear", "identical", "identical")
        val (restored, remaining) = mergeTimelineUndo(listOf("newest", "newer-clear"), saved, limit = 4)
        assertEquals(listOf("newest", "newer-clear", "earlier-clear", "identical"), restored)
        assertEquals(listOf("identical"), remaining)
        assertEquals(listOf("newest", "identical", "identical"), mergeTimelineUndo(listOf("newest"), listOf("identical", "identical")).first)
        assertTrue(canArchiveTimeline(250, 150))
        assertFalse(canArchiveTimeline(251, 150))
        assertFalse(canArchiveTimeline(Int.MAX_VALUE, Int.MAX_VALUE))
    }

    @Test
    fun topologyZoom_keepsViewportCenterFixed() {
        val original = Offset(40f, 20f)
        val zoomed = zoomPanAroundCenter(original, 1f, 2f, 1000f)
        assertEquals(80f, zoomed.x, 0.001f)
        assertEquals(-380f, zoomed.y, 0.001f)
        val back = zoomPanAroundCenter(zoomed, 2f, 1f, 1000f)
        assertEquals(original.x, back.x, 0.001f)
        assertEquals(original.y, back.y, 0.001f)
        val centroid = Offset(180f, 260f)
        val moved = zoomPanAroundPoint(original, 1f, 1.5f, centroid, 800f)
        val worldBefore = (centroid - Offset(400f, 80f) - original)
        val worldAfter = (centroid - Offset(400f, 80f) - moved) / 1.5f
        assertEquals(worldBefore.x, worldAfter.x, 0.001f)
        assertEquals(worldBefore.y, worldAfter.y, 0.001f)
    }

    @Test
    fun semanticTextColors_meetContrastOnThemeSurfaces() {
        val themes = listOf(
            LightSemanticColors to listOf(Color.White, Color(0xFFF1F5F9)),
            DarkSemanticColors to listOf(Color(0xFF0F172A), Color(0xFF111C32))
        )
        themes.forEach { (colors, backgrounds) ->
            listOf(colors.ok, colors.info, colors.warning, colors.danger, colors.support).forEach { foreground ->
                backgrounds.forEach { background ->
                    val a = foreground.luminance()
                    val b = background.luminance()
                    val ratio = (maxOf(a, b) + 0.05f) / (minOf(a, b) + 0.05f)
                    assertTrue("Contrast $ratio for $foreground on $background", ratio >= 4.5f)
                }
            }
        }
    }

    @Test
    fun parseTargetIps_supportsCidrDashShortDashAndSingleIp() {
        assertEquals(listOf("10.10.0.1", "10.10.0.2"), NetworkEnv.parseTargetIps("10.10.0.0/30"))
        assertEquals(listOf("10.10.0.5", "10.10.0.6", "10.10.0.7"), NetworkEnv.parseTargetIps("10.10.0.5-10.10.0.7"))
        assertEquals(listOf("10.10.0.5", "10.10.0.6", "10.10.0.7"), NetworkEnv.parseTargetIps("10.10.0.5-7"))
        assertEquals(listOf("10.10.0.42"), NetworkEnv.parseTargetIps("10.10.0.42"))
        assertEquals(2, NetworkEnv.countTargetIps("10.10.0.0/31"))
        assertEquals(listOf("10.10.0.0", "10.10.0.1"), NetworkEnv.parseTargetIps("10.10.0.0/31"))
        assertEquals(1, NetworkEnv.countTargetIps("10.10.0.1/32"))
        assertEquals(listOf("10.10.0.1"), NetworkEnv.parseTargetIps("10.10.0.1/32"))
        assertTrue(NetworkEnv.parseTargetIps("   ").isEmpty())
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseTargetIps_rejectsInvertedRange() {
        NetworkEnv.parseTargetIps("10.10.0.20-10.10.0.10")
    }

    @Test
    fun parseTargetIps_supportsSlash16LargeSubnetAndCountsFast() {
        assertEquals(65534, NetworkEnv.countTargetIps("10.10.0.0/16"))
        assertEquals("10.10.42.1-10.10.42.254", NetworkEnv.localSlash24Range("10.10.42.19"))
        val ranges = NetworkEnv.parseTargetRanges("10.10.0.0/16")
        assertEquals(1, ranges.size)
        assertEquals(65534L, ranges.first().last - ranges.first().first + 1L)
        assertTrue(NetworkEnv.ipInRanges("10.10.200.5", ranges))
        assertFalse(NetworkEnv.ipInRanges("10.11.0.1", ranges))
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseTargetIps_rejectsOversizedRangeBeyondSlash16() {
        NetworkEnv.parseTargetIps("10.10.0.0/15")
    }

    @Test
    fun ouiLookup_normalizesMacDetectsVendorAndExtractsFromText() {
        assertEquals("b8:27:eb:a8:75:32", OuiLookup.normalizeMac("B8-27-EB-A8-75-32"))
        assertEquals("", OuiLookup.normalizeMac("00:00:00:00:00:00"))
        assertEquals("", OuiLookup.normalizeMac("ff:ff:ff:ff:ff:ff"))
        assertEquals("", OuiLookup.normalizeMac("not-a-mac"))

        assertTrue(OuiLookup.lookupVendor("bc:24:11:aa:bb:cc").contains("Proxmox", ignoreCase = true))
        assertTrue(OuiLookup.lookupVendor("7a:51:22:11:33:44").contains("Randomized", ignoreCase = true))

        assertEquals("b8:27:eb:a8:75:32", OuiLookup.extractMacFromText("agh2 [b8:27:eb:a8:75:32]._workstation._tcp"))
        assertEquals("68:ec:8a:11:22:33", OuiLookup.extractMacFromText("type=DIRIGERA ethmac=68:EC:8A:11:22:33"))
    }

    @Test
    fun updateChecker_comparesSemVerAccurately() {
        assertEquals(Triple(0, 4, 3), UpdateChecker.parseSemVer("v0.4.3"))
        assertEquals(Triple(1, 10, 2), UpdateChecker.parseSemVer("1.10.2"))
        assertEquals(Triple(0, 0, 0), UpdateChecker.parseSemVer("invalid"))

        assertTrue(UpdateChecker.isNewer("v0.4.4", "0.4.3"))
        assertTrue(UpdateChecker.isNewer("0.5.0", "0.4.9"))
        assertFalse(UpdateChecker.isNewer("0.4.3", "0.4.3"))
        assertFalse(UpdateChecker.isNewer("0.4.2", "0.4.3"))
    }

    @Test
    fun deviceCategory_countLegacyMigrationAndEffectiveKey() {
        assertEquals(19, DeviceCategory.entries.size)
        assertEquals(DeviceCategory.ROUTER_GW, DeviceCategory.fromKey("network"))
        assertEquals(DeviceCategory.PRINTER, DeviceCategory.fromKey("iot_printer"))
        assertEquals(DeviceCategory.DNS_SERVER, DeviceCategory.fromKey("dns_server"))
        assertEquals(DeviceCategory.UNKNOWN, DeviceCategory.fromKey("does_not_exist"))

        val host = HostRecord(ip = "10.10.0.50", category = DeviceCategory.SERVER, categoryOverride = "custom_lab")
        assertEquals("custom_lab", host.effectiveCategoryKey(setOf("custom_lab")))
        assertEquals("server", host.effectiveCategoryKey(emptySet()))
    }

    @Test
    fun rawPrinterSpoolerPorts_areExplicitlyGuarded() {
        assertTrue(515 in ProtocolProbes.RAW_PRINTER_PORTS)
        assertTrue(9100 in ProtocolProbes.RAW_PRINTER_PORTS)
        assertTrue(9107 in ProtocolProbes.RAW_PRINTER_PORTS)
        assertTrue(LanScanner.CURATED_PORTS.none { it in ProtocolProbes.RAW_PRINTER_PORTS })
    }

    @Test
    fun enrich_denonAvrPort23AndExpiredSelfSignedCertAreLowWithExplanations() {
        val raw = HostRecord(
            ip = "10.10.0.52",
            vendor = "D&M Holdings Inc.",
            smartDevice = "Denon AVR-X3800H (Denon/Marantz AVR)",
            services = listOf(
                ServiceInfo(port = 23),
                ServiceInfo(
                    port = 10443,
                    tls = TlsCertInfo(
                        cn = "Denon AVR",
                        issuer = "Denon AVR",
                        notAfter = "2025-01-01",
                        daysLeft = -100,
                        selfSigned = true,
                        tlsVersion = "TLSv1.2"
                    )
                )
            )
        )
        val enriched = HostClassifier.enrich(raw, gatewayIp = "10.10.0.1")
        assertEquals(DeviceCategory.AUDIO_AV, enriched.category)
        assertEquals(RiskLevel.LOW, enriched.riskLevel)
        assertEquals(2, enriched.securityFindings.size)
        for (f in enriched.securityFindings) {
            assertEquals(RiskLevel.LOW, f.severity)
            assertTrue(f.explanation.isNotBlank())
            assertTrue(f.impact.isNotBlank())
            assertTrue(f.recommendation.isNotBlank())
        }
    }

    @Test
    fun enrich_powerVendorsClassifyAsPowerIot_matchingDesktop() {
        // Expected categories come from desktop netscan.classifier.enrich_host_classification().
        val demoUps = HostRecord(
            ip = "192.168.1.90", mac = "00:20:85:78:90:90", vendor = "Eaton Corporation", ttl = 64,
            snmpSysName = "rack-ups", snmpSysDescr = "Eaton 5P 1550 Network-M2",
            services = listOf(
                ServiceInfo(port = 161, proto = "udp", serviceName = "snmp"),
                ServiceInfo(port = 443, serviceName = "https", http = HttpProbeInfo(scheme = "https", title = "Eaton Network-M2"))
            )
        )
        assertEquals(DeviceCategory.POWER_IOT, HostClassifier.enrich(demoUps, gatewayIp = "192.168.1.1").category)

        val cases = listOf(
            "CyberPower Systems, Inc." to DeviceCategory.POWER_IOT,
            "American Power Conversion Corp." to DeviceCategory.POWER_IOT,
            "Fronius International GmbH" to DeviceCategory.POWER_IOT,
            "Easee AS" to DeviceCategory.POWER_IOT,
            "SolarEdge Technologies" to DeviceCategory.POWER_IOT
        )
        for ((vendor, expected) in cases) {
            val h = HostRecord(ip = "10.0.0.9", mac = "00:11:22:33:44:55", vendor = vendor)
            assertEquals(vendor, expected, HostClassifier.enrich(h, gatewayIp = "10.0.0.1").category)
        }
        val tesla = HostRecord(ip = "10.0.0.9", mac = "00:11:22:33:44:55", vendor = "Tesla, Inc.")
        assertTrue(HostClassifier.enrich(tesla, gatewayIp = "10.0.0.1").category != DeviceCategory.POWER_IOT)
        val powerwall = HostRecord(
            ip = "10.0.0.10", mac = "00:11:22:33:44:56", vendor = "Tesla, Inc.",
            ptr = mapOf("sys" to listOf("powerwall-gateway.lan"))
        )
        assertEquals(DeviceCategory.POWER_IOT, HostClassifier.enrich(powerwall, gatewayIp = "10.0.0.1").category)
    }

    @Test
    fun enrich_genericTelnetIsHighRisk() {
        val enriched = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.15", vendor = "Super Micro Computer", services = listOf(ServiceInfo(port = 23))),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.HIGH, enriched.riskLevel)
        assertEquals(23, enriched.securityFindings.first().port)
    }

    @Test
    fun enrich_realWorldLanFixturesClassifyAccurately() {
        // 1) AdGuard Home DNS Server (agh1 on Proxmox)
        val agh1 = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.5",
                vendor = "Proxmox Server Solutions GmbH",
                ptr = mapOf("10.10.0.5" to listOf("agh1.lan")),
                cockpitHostname = "agh1",
                services = listOf(
                    ServiceInfo(port = 53),
                    ServiceInfo(port = 80, http = HttpProbeInfo(location = "/login.html", title = "Login")),
                    ServiceInfo(port = 9090)
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.DNS_SERVER, agh1.category)
        assertEquals("agh1.lan", agh1.bestName)
        assertTrue(agh1.summary.contains("AdGuard Home", ignoreCase = true))

        // 2) KDE Connect Desktop & Fedora Laptop (must NOT false-positive on "deco")
        val pc = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.10",
                vendor = "GIGA-BYTE TECHNOLOGY",
                mdnsServices = listOf("abc._kdeconnect._udp"),
                mdnsTxt = mapOf("kde_type" to "desktop", "kde_name" to "LundaaDK-PC")
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.WORKSTATION, pc.category)

        val laptop = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.127",
                vendor = "Randomized MAC (Private)",
                ptr = mapOf("10.10.0.5" to listOf("JukeBox")),
                mdnsServices = listOf("xyz._kdeconnect._udp"),
                mdnsTxt = mapOf("kde_type" to "laptop", "kde_name" to "fedora")
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.WORKSTATION, laptop.category)
        assertEquals("JukeBox", laptop.bestName)

        // 3) LG Innotek Air Conditioner / Heat Pump -> Smart Home
        val lgAc = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.30",
                vendor = "LG Innotek",
                ptr = mapOf("10.10.0.5" to listOf("LGE_AC2_open"))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, lgAc.category)

        // 4) Google Nest Hub & Lenovo Smart Clock -> Smart Home
        val nestHub = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.50", castName = "Hub Stue", castModel = "Google Nest Hub"),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, nestHub.category)

        val smartClock = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.57", castName = "Hub Køkken", castModel = "Lenovo Smart Clock"),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, smartClock.category)

        // 5) Multi-app dashboard -> Server
        val dashboard = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.248",
                services = listOf(
                    ServiceInfo(
                        port = 80,
                        http = HttpProbeInfo(
                            title = "LundaaNET - Netværksoversigt",
                            hints = listOf("Pi-hole", "UniFi", "QNAP", "Proxmox VE", "Home Assistant")
                        )
                    )
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SERVER, dashboard.category)
        assertEquals("LundaaNET - Netværksoversigt", dashboard.bestName)

        // 6) IKEA Dirigera -> Smart Home
        val dirigera = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.45",
                vendor = "IKEA of Sweden AB",
                mdnsTxt = mapOf("type" to "DIRIGERA")
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, dirigera.category)

        // 7) Google Home Mini, Nest Mini & Nest Audio -> Smart Home (NOT Audio & AV!)
        val homeMini = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.51",
                vendor = "Google, Inc.",
                castName = "Spisestue Home",
                castModel = "Google Home Mini",
                services = listOf(ServiceInfo(port = 8008), ServiceInfo(port = 8009))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, homeMini.category)
        assertTrue(homeMini.summary.contains("Google Home Mini"))

        val nestMini = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.52",
                vendor = "Google, Inc.",
                castName = "Saras Værelse",
                castModel = "Google Nest Mini"
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, nestMini.category)

        // Chromecast stays in TV & Streaming
        val chromecast = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.158",
                vendor = "Google, Inc.",
                castName = "TV Soveværelse",
                castModel = "Chromecast"
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.TV_STREAMING, chromecast.category)

        // 8) UniFi / Managed Switch running Dropbear SSH on port 22 with NO MAC on Android 11+ -> Switch/AP (NOT Server!)
        val dropbearSwitch = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.2",
                services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-dropbear"))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SWITCH_AP, dropbearSwitch.category)
        assertEquals("Managed Switch / AP", dropbearSwitch.bestName)
        assertTrue(dropbearSwitch.summary.contains("Dropbear SSH"))

        // 9) Linux Debian LXC with OpenSSH on port 22 only -> still Server!
        val debianVm = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.91",
                services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SERVER, debianVm.category)

        // 10) Dedicated Game Servers (Arma 3 / Valheim / Icarus / Zomboid) -> GAME_SERVER + LOW Policy advisory
        val gameHost = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.210",
                gameServer = "Valheim (:2457) · Project Zomboid (Muldraugh, KY, :16261) · Icarus (:27018)",
                services = listOf(ServiceInfo(port = 22), ServiceInfo(port = 3389))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.GAME_SERVER, gameHost.category)
        assertEquals(RiskLevel.LOW, gameHost.riskLevel)
        assertTrue(gameHost.securityFindings.any { "game server" in it.title.lowercase() })

        // 11) Web Servers & Reverse Proxies -> WEB_SERVER
        val webHost = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.241",
                services = listOf(
                    ServiceInfo(port = 22),
                    ServiceInfo(port = 80, http = HttpProbeInfo(scheme = "http", server = "Apache/2.4.62 (Debian)", title = "lundaa.org")),
                    ServiceInfo(port = 443, tls = TlsCertInfo(cn = "lundaa.org", selfSigned = false)),
                    ServiceInfo(port = 3306)
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.WEB_SERVER, webHost.category)
        assertTrue(webHost.summary.contains("Apache Web Server"))

        // 12) iRobot SKU decoding
        assertEquals("Roomba 600 Series (R694040)", ProtocolProbes.describeIrobotSku("R694040"))
        assertEquals("Roomba Combo Essential (Y011040)", ProtocolProbes.describeIrobotSku("Y011040"))
    }

    @Test
    fun protocolProbes_parsesUbntTlvsAndSnmpEnterpriseOids() {
        assertEquals("Ubiquiti Inc.", ProtocolProbes.enterpriseVendorFromOid("1.3.6.1.4.1.41112.1.6"))
        assertEquals("Cisco Systems", ProtocolProbes.enterpriseVendorFromOid("1.3.6.1.4.1.9.1.222"))
        assertEquals("Synology", ProtocolProbes.enterpriseVendorFromOid("1.3.6.1.4.1.6574.1"))

        // Build synthetic UBNT v1 packet with TLV 0x01 (MAC), 0x0b (hostname), 0x15 (model_id)
        val macBytes = byteArrayOf(0x68, 0xD7.toByte(), 0x9A.toByte(), 0x4D, 0xF1.toByte(), 0x7E)
        val hostBytes = "USW-Lite-8".toByteArray()
        val modelBytes = "USL8P".toByteArray()
        val pkt = byteArrayOf(0x01, 0x00, 0x00, 0x00) +
            byteArrayOf(0x01, 0x00, 0x06) + macBytes +
            byteArrayOf(0x0b, 0x00, hostBytes.size.toByte()) + hostBytes +
            byteArrayOf(0x15, 0x00, modelBytes.size.toByte()) + modelBytes
        val parsed = ProtocolProbes.parseUbntPacket(pkt, pkt.size)
        assertEquals("USW-Lite-8", parsed?.hostname)
        assertEquals("USL8P", parsed?.model)
        assertEquals("68:d7:9a:4d:f1:7e", parsed?.mac)

        // Universal Quake/idTech & GameSpy1 packet parsers
        val qPkt = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) +
            "statusResponse\n\\gamename\\Quake3Arena\\sv_hostname\\^2LAN Arena\\mapname\\q3dm17\\sv_maxclients\\16\n10 42 \"Player1\"\n".toByteArray()
        val qRes = ProtocolProbes.parseQuakeStatus(qPkt, qPkt.size, 27960)
        assertTrue(qRes.contains("Quake3Arena"))
        assertTrue(qRes.contains("q3dm17"))

        val gsPkt = "\\gamename\\ut2004\\hostname\\UT Server\\mapname\\DM-Rankin\\numplayers\\4\\maxplayers\\16\\final\\".toByteArray()
        val gsRes = ProtocolProbes.parseGameSpy1Status(gsPkt, gsPkt.size, 7778)
        assertTrue(gsRes.contains("ut2004"))
        assertTrue(gsRes.contains("4/16"))
    }

    @Test
    fun hostClassifier_detectsRogueDevicesBackdoorsMitmAndStealthGuests() {
        // 1) Hardware implant / pentest signatures vs Kalico false positive
        val pineapple = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.211",
                bestName = "Pineapple-Mark7",
                services = listOf(ServiceInfo(port = 1471, http = HttpProbeInfo(title = "WiFi Pineapple Enterprise")))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.HIGH, pineapple.riskLevel)
        assertTrue(pineapple.securityFindings.any { "pentest tool" in it.title.lowercase() })

        val kaliHost = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.212", bestName = "kali.lan"),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.HIGH, kaliHost.riskLevel)
        assertTrue(kaliHost.securityFindings.any { "pentest tool" in it.title.lowercase() })

        val kalicoPrinter = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.90",
                bestName = "flashforge-ad5m",
                services = listOf(ServiceInfo(port = 80, http = HttpProbeInfo(title = "Mainsail (Kalico)")))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertFalse(kalicoPrinter.securityFindings.any { "pentest tool" in it.title.lowercase() })

        // A port alone is an unverified hint; a matching certificate remains a distinct finding.
        val c2Host = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.213",
                services = listOf(
                    ServiceInfo(port = 50050),
                    ServiceInfo(
                        port = 443,
                        tls = TlsCertInfo(
                            cn = "Major Cobalt Strike",
                            issuer = "Major Cobalt Strike",
                            daysLeft = 100,
                            selfSigned = true,
                            tlsVersion = "TLSv1.3"
                        )
                    )
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.CRITICAL, c2Host.riskLevel)
        assertTrue(c2Host.securityFindings.any { "50050" in it.title && it.severity == RiskLevel.MEDIUM })
        assertTrue(c2Host.securityFindings.any { "Cobalt Strike" in it.detail })
        assertTrue(c2Host.securityFindings.any { "offensive/C2 TLS" in it.title })

        // 3) MITM proxy cert + alt-telnet 2323 + TR-069 7547 + generic 4444 -> HIGH
        val mitmHost = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.214",
                services = listOf(
                    ServiceInfo(port = 2323),
                    ServiceInfo(port = 4444),
                    ServiceInfo(port = 7547),
                    ServiceInfo(
                        port = 8080,
                        tls = TlsCertInfo(
                            cn = "PortSwigger CA",
                            issuer = "PortSwigger CA",
                            daysLeft = 180,
                            selfSigned = true,
                            tlsVersion = "TLSv1.3"
                        )
                    )
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.HIGH, mitmHost.riskLevel)
        assertTrue(mitmHost.securityFindings.any { "MITM proxy" in it.title })
        assertTrue(mitmHost.securityFindings.any { "2323" in it.title })
        assertTrue(mitmHost.securityFindings.any { "4444" in it.title })
        assertTrue(mitmHost.securityFindings.any { "TR-069" in it.title })

        // Selenium on :4444 must not false-positive
        val seleniumHost = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.215",
                services = listOf(ServiceInfo(port = 4444, http = HttpProbeInfo(title = "Selenium Grid")))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertFalse(seleniumHost.securityFindings.any { "4444" in it.title })

        // 4) Rogue / unconfigured DNS server -> MEDIUM; known DNS server -> clean
        val rogueDns = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.220", services = listOf(ServiceInfo(port = 53))),
            gatewayIp = "10.10.0.1",
            knownDnsServers = setOf("10.10.0.5", "10.10.0.6")
        )
        assertEquals(RiskLevel.MEDIUM, rogueDns.riskLevel)
        assertTrue(rogueDns.securityFindings.any { "Unconfigured DNS" in it.title })

        val authDns = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.5", services = listOf(ServiceInfo(port = 53))),
            gatewayIp = "10.10.0.1",
            knownDnsServers = setOf("10.10.0.5", "10.10.0.6")
        )
        assertFalse(authDns.securityFindings.any { "Unconfigured DNS" in it.title })

        // 5) Stealth / unidentified guest with randomized MAC -> LOW
        val stealth = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.221", mac = "02:aa:bb:cc:dd:ee", vendor = "Randomized / Private MAC"),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.LOW, stealth.riskLevel)
        assertTrue(stealth.securityFindings.any { "Stealth" in it.title })
    }

    @Test
    fun hostClassifier_identifiesThreadBorderRoutersMatterHubsAndTlsOrgVendors() {
        // 1) IKEA DIRIGERA with no MAC (Android 11+) -> TLS O= vendor + Thread 1.4.0 + Matter + fw/hw
        val dirigera = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.40",
                ptr = mapOf("sys" to listOf("gw2-d0325979731f.lundaa.org")),
                mdnsHosts = listOf("gw2-d0325979731f.local"),
                mdnsServices = listOf("gw2-d0325979731f._ihsp._tcp", "DIRIGERA #E970._meshcop._udp", "67FF34._matter._tcp"),
                mdnsTxt = mapOf(
                    "ihsp_type" to "DIRIGERA",
                    "ihsp_sv" to "2.975.4",
                    "ihsh_hwrev" to "P2.5",
                    "meshcop_vn" to "IKEA",
                    "meshcop_mn" to "DIRIGERA",
                    "meshcop_tv" to "1.4.0"
                ),
                services = listOf(
                    ServiceInfo(
                        port = 8443,
                        http = HttpProbeInfo(scheme = "https", status = 404, title = "Error"),
                        tls = TlsCertInfo(
                            cn = "DIRIGERA HUB FOR SMART PRODUCTS0209D0000251E413490139",
                            organization = "IKEA of Sweden AB",
                            issuer = "IKEA HOME SMART DEVICE TRUST"
                        )
                    )
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, dirigera.category)
        assertEquals("IKEA of Sweden AB", dirigera.vendor)
        assertTrue(dirigera.summary.contains("IKEA DIRIGERA Smart Hub (fw 2.975.4 · hw P2.5)"))
        assertTrue(dirigera.summary.contains("Thread 1.4.0 Border Router"))
        assertTrue(dirigera.summary.contains("Matter Hub / Bridge"))
        assertFalse(dirigera.summary.contains("Error"))

        // 2) Generic Thread Border Router + HomeKit accessory with NO MAC
        val genericTbr = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.45",
                mdnsServices = listOf("Aqara M3._meshcop._udp", "Aqara._hap._tcp"),
                mdnsTxt = mapOf(
                    "meshcop_vn" to "Aqara",
                    "meshcop_mn" to "Hub M3",
                    "meshcop_tv" to "1.3.0",
                    "hap_md" to "HM-G01E"
                )
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SMARTHOME, genericTbr.category)
        assertEquals("Aqara", genericTbr.vendor)
        assertTrue(genericTbr.summary.contains("Aqara Hub M3"))
        assertTrue(genericTbr.summary.contains("Thread 1.3.0 Border Router"))
        assertTrue(genericTbr.summary.contains("HomeKit: HM-G01E"))
    }

    @Test
    fun hostClassifier_detectsSecondaryWanRouterAndStealthDropAllHosts() {
        // 1) Secondary WAN-side EdgeRouter (Ubiquiti MAC + stealth drop-all) -> ROUTER_GW + MEDIUM Shadow Network / NAT
        val er6 = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.9",
                mac = "74:ac:b9:ed:9d:e5",
                vendor = "Ubiquiti Networks Inc.",
                aliveProbe = false,
                probeMethod = "stealth_firewall",
                filteredCount = 197
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.ROUTER_GW, er6.category)
        assertEquals("Ubiquiti Router / Firewall (WAN)", er6.bestName)
        assertTrue(er6.summary.contains("Downstream NAT Router"))
        assertEquals(RiskLevel.MEDIUM, er6.riskLevel)
        assertTrue(er6.securityFindings.any { "WAN-facing firewall" in it.title })

        // 2) Android 11+ stealth_firewall host with NO MAC/vendor -> Stealth-Firewalled Host + LOW advisory
        val stealthNoMac = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.9",
                aliveProbe = false,
                probeMethod = "stealth_firewall",
                filteredCount = 197
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals("Stealth-Firewalled Host", stealthNoMac.bestName)
        assertEquals(RiskLevel.LOW, stealthNoMac.riskLevel)
        assertTrue(stealthNoMac.securityFindings.any { "Stealth drop-all" in it.title })

        // 3) Primary gateway itself must NOT trigger secondary-router warning
        val primaryGw = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.1", vendor = "Ubiquiti Networks Inc.", aliveProbe = true),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.ROUTER_GW, primaryGw.category)
        assertFalse(primaryGw.securityFindings.any { "Secondary" in it.title })
    }

    @Test
    fun gamingConsoles_parsesXboxSmartGlassPlayStationDdpAndNintendoSwitch() {
        // 1) Xbox SmartGlass 0xDD01 binary parser
        val nameBytes = "LUNDAADK-XBOX".toByteArray(Charsets.UTF_8)
        val xboxPkt = byteArrayOf(
            0xDD.toByte(), 0x01, 0x00, 0x20, 0x00, 0x02,
            0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
            0x00, nameBytes.size.toByte()
        ) + nameBytes + byteArrayOf(0x00)
        val xb = ProtocolProbes.parseXboxSmartGlass(xboxPkt, xboxPkt.size)
        assertTrue(xb != null)
        assertEquals("LUNDAADK-XBOX", xb?.name)
        assertEquals("Xbox One / Series S|X", xb?.model)
        assertEquals("Microsoft Corporation", xb?.vendor)

        // 2) PlayStation 5 DDP parser
        val ps5Pkt = (
            "HTTP/1.1 620 Server Standby\r\n" +
                "host-type:PS5\r\n" +
                "host-name:PS5-LivingRoom\r\n" +
                "system-version:09600001\r\n\r\n"
            ).toByteArray(Charsets.UTF_8)
        val ps5 = ProtocolProbes.parsePlayStationDdp(ps5Pkt, ps5Pkt.size, "PS5")
        assertTrue(ps5 != null)
        assertEquals("PS5-LivingRoom", ps5?.name)
        assertTrue(ps5?.model.orEmpty().contains("Sony PS5"))
        assertTrue(ps5?.model.orEmpty().contains("fw 9.60"))
        assertTrue(ps5?.model.orEmpty().contains("Rest Mode"))

        // 3) Nintendo Switch stealth drop-all -> GAMING, clean risk, friendly summary
        val nintendo = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.61",
                mac = "1c:45:86:15:5f:39",
                vendor = "Nintendo Co.,Ltd",
                aliveProbe = false,
                probeMethod = "stealth_firewall",
                filteredCount = 197
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.GAMING, nintendo.category)
        assertTrue(nintendo.summary.contains("Nintendo Switch"))
        assertEquals(RiskLevel.CLEAN, nintendo.riskLevel)

        // 4) Handhelds / VR / Retro -> GAMING
        for (hostName in listOf("rog-ally.lan", "Meta-Quest-3.lan", "batocera.lan")) {
            val g = HostClassifier.enrich(
                HostRecord(ip = "10.10.0.65", ptr = mapOf("sys" to listOf(hostName))),
                gatewayIp = "10.10.0.1"
            )
            assertEquals(DeviceCategory.GAMING, g.category)
        }
    }

    @Test
    fun managedSwitches_parsesNsdpAndIdentifiesControllerManagedUnifi() {
        // 1) Adopted UniFi switch exposing only Dropbear SSH :22
        val usw = HostClassifier.enrich(
            HostRecord(
                ip = "10.10.0.2",
                mac = "68:d7:9a:4d:f1:7e",
                vendor = "Ubiquiti Networks Inc.",
                services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-dropbear_2025.89"))
            ),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(DeviceCategory.SWITCH_AP, usw.category)
        assertEquals("UniFi Managed Switch / AP", usw.bestName)
        assertTrue(usw.summary.contains("Managed Switch / AP (Controller-managed)"))
        assertTrue(usw.summary.contains("Dropbear SSH 2025.89"))

        // 2) Netgear NSDP binary response parser
        val modelB = "GS308EP".toByteArray(Charsets.UTF_8)
        val nameB = "Lab-Switch".toByteArray(Charsets.UTF_8)
        val fwB = "1.0.3.9".toByteArray(Charsets.UTF_8)
        val macB = byteArrayOf(0xA0.toByte(), 0x40, 0xA0.toByte(), 0x11, 0x22, 0x33)
        val nsdpPkt = byteArrayOf(0x01, 0x02) + ByteArray(22) + "NSDP".toByteArray(Charsets.US_ASCII) + ByteArray(4) +
            byteArrayOf(0x00, 0x01, 0x00, modelB.size.toByte()) + modelB +
            byteArrayOf(0x00, 0x03, 0x00, nameB.size.toByte()) + nameB +
            byteArrayOf(0x00, 0x04, 0x00, 0x06) + macB +
            byteArrayOf(0x00, 0x0D, 0x00, fwB.size.toByte()) + fwB +
            byteArrayOf(0x00, 0x0F, 0x00, 0x01, 0x08) +
            byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0x00, 0x00)
        val nsdp = ProtocolProbes.parseNetgearNsdp(nsdpPkt, nsdpPkt.size)
        assertTrue(nsdp != null)
        assertEquals("Lab-Switch", nsdp?.name)
        assertTrue(nsdp?.model.orEmpty().contains("GS308EP"))
        assertTrue(nsdp?.model.orEmpty().contains("8 ports"))
        assertTrue(nsdp?.model.orEmpty().contains("fw 1.0.3.9"))
        assertEquals("a0:40:a0:11:22:33", nsdp?.mac)
    }

    @Test
    fun wave2_appleModelKasaXorUpnpForwardsAndFindingSuppression() {
        // 1) Apple model decoder
        assertTrue(Wave2Probes.decodeAppleModel("Mac15,6").contains("MacBook Pro"))
        assertTrue(Wave2Probes.decodeAppleModel("AppleTV14,1").contains("Apple TV 4K"))
        assertTrue(Wave2Probes.decodeAppleModel("AudioAccessory5,1").contains("HomePod mini"))

        // 2) TP-Link Kasa XOR roundtrip
        val json = """{"system":{"get_sysinfo":{"alias":"Desk Lamp","model":"HS105(US)","sw_ver":"1.5.6","mac":"50:C7:BF:11:22:33"}}}"""
        val enc = Wave2Probes.kasaXorEncrypt(json.toByteArray(Charsets.UTF_8))
        val kasa = Wave2Probes.parseKasaSysinfo(enc, enc.size)
        assertTrue(kasa != null)
        assertEquals("Desk Lamp", kasa?.name)
        assertTrue(kasa?.model.orEmpty().contains("HS105"))
        assertEquals("50:c7:bf:11:22:33", kasa?.mac)

        // 3) UPnP IGD port-forward XML + HIGH risk + suppression
        val xml = "<NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>3389</NewInternalPort><NewInternalClient>10.10.0.50</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>RDP</NewPortMappingDescription>"
        val fwd = Wave2Probes.parseUpnpPortMappingXml(xml)
        assertTrue(fwd != null)
        val exposed = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.50", mac = "aa:bb:cc:dd:ee:50", upnpForwards = listOf(fwd!!)),
            gatewayIp = "10.10.0.1"
        )
        assertEquals(RiskLevel.HIGH, exposed.riskLevel)
        assertTrue(exposed.securityFindings.any { "UPnP" in it.title })

        val title = exposed.securityFindings.first().title
        val suppressed = HostClassifier.enrich(
            HostRecord(ip = "10.10.0.50", mac = "aa:bb:cc:dd:ee:50", upnpForwards = listOf(fwd)),
            gatewayIp = "10.10.0.1",
            suppressedKeys = setOf("aa:bb:cc:dd:ee:50" to title.lowercase())
        )
        assertEquals(RiskLevel.CLEAN, suppressed.riskLevel)
        assertTrue(suppressed.securityFindings.isEmpty())
        assertEquals(1, suppressed.suppressedFindings.size)

        // 4) Cisco Smart Install :4786 -> CRITICAL
        val smi = Wave2Probes.checkWave2SecurityProbes("10.10.0.12", setOf(4786))
        assertTrue(smi.any { it.severity == RiskLevel.CRITICAL && "Smart Install" in it.title })
    }

    @Test
    fun flagshipSuite_snmpPortMapCveSpyCheckNetToolsAndExecutiveHtml() {
        // 1) SNMP Bridge MIB & Q-BRIDGE-MIB OID MAC decoders
        val bRes = SnmpPortMapper.extractMacFromFdbOid(
            "1.3.6.1.2.1.17.4.3.1.2.116.172.185.237.157.229",
            "1.3.6.1.2.1.17.4.3.1.2",
            vlanPrefixed = false
        )
        assertEquals("74:ac:b9:ed:9d:e5", bRes?.first)
        assertEquals(null, bRes?.second)

        val qRes = SnmpPortMapper.extractMacFromFdbOid(
            "1.3.6.1.2.1.17.7.1.2.2.1.2.20.0.17.50.170.187.204",
            "1.3.6.1.2.1.17.7.1.2.2.1.2",
            vlanPrefixed = true
        )
        assertEquals("00:11:32:aa:bb:cc", qRes?.first)
        assertEquals(20, qRes?.second)

        // 2) Offline CVE Engine
        val legacyHost = HostRecord(
            ip = "10.10.0.50",
            bestName = "legacy-web",
            services = listOf(
                ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
                ServiceInfo(port = 80, http = HttpProbeInfo(scheme = "http", server = "Apache/2.4.49 (Unix)")),
                ServiceInfo(port = 21, banner = "220 (vsFTPd 2.3.4)"),
                ServiceInfo(port = 3389)
            )
        )
        assertTrue(legacyHost.hasRdp())
        val cves = CveEngine.evaluateOfflineCves(legacyHost)
        val titles = cves.joinToString(" | ") { it.title }
        assertTrue("CVE-2024-6387" in titles)
        assertTrue("CVE-2021-41773" in titles)
        assertTrue("CVE-2011-2523" in titles)

        val enriched = HostClassifier.enrich(legacyHost, gatewayIp = "10.10.0.1")
        assertEquals(RiskLevel.CRITICAL, enriched.riskLevel)

        // 3) Hidden Camera / Spy-Device Check (printer spooler ports strictly excluded)
        for (pp in listOf(515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107)) {
            assertFalse(pp in SpyCheck.SPYCAM_PORTS)
        }
        val cam = HostRecord(
            ip = "192.168.1.44",
            mac = "aa:bb:cc:11:22:33",
            vendor = "Hangzhou Hikvision Digital Technology",
            category = DeviceCategory.CAMERA_SEC,
            services = listOf(ServiceInfo(port = 554), ServiceInfo(port = 34567))
        )
        val spyRep = SpyCheck.analyzeHiddenCameras(listOf(cam), localIp = "192.168.1.10", gatewayIp = "192.168.1.1")
        assertEquals("CAMERA DETECTED", spyRep.verdict)
        assertEquals(1, spyRep.high.size)

        val unverifiedRtsp = SpyCheck.analyzeHiddenCameras(
            listOf(HostRecord(ip = "192.168.1.45", services = listOf(ServiceInfo(port = 8554))))
        )
        assertEquals("REVIEW RECOMMENDED", unverifiedRtsp.verdict)
        assertTrue(unverifiedRtsp.high.isEmpty())
        assertEquals(1, unverifiedRtsp.medium.size)

        // 4) CIDR / VLAN Subnet Calculator
        val sub = NetTools.calculateSubnet("10.10.0.42/24")
        assertEquals("", sub.error)
        assertEquals("10.10.0.0/24", sub.cidr)
        assertEquals("10.10.0.255", sub.broadcast)
        assertEquals(254L, sub.usableHosts)
        assertTrue(sub.splits.size >= 3)

        // 5) Executive HTML / Print-to-PDF Report
        val html = ReportExporter.buildExecutiveHtml(
            hosts = listOf(
                enriched.copy(
                    switchPort = "Core-SW1 · Gi1/0/14",
                    categoryOverride = "custom_lab",
                    services = enriched.services + ServiceInfo(
                        port = 443,
                        tls = TlsCertInfo(cn = "legacy.example", notAfter = "2024-01-01", daysLeft = -2)
                    )
                )
            ),
            targetRange = "10.10.0.0/24",
            gatewayIp = "10.10.0.1",
            customCategoryIds = setOf("custom_lab"),
            customCategoryLabels = mapOf("custom_lab" to "Lab Devices")
        )
        assertTrue("CVE-2021-41773" in html)
        assertTrue("Core-SW1 · Gi1/0/14" in html)
        assertTrue("role=\"img\" aria-label=\"Logical LAN topology\"" in html)
        assertTrue("Lab Devices" in html)
        assertTrue("Expired" in html)
        assertTrue("@media print" in html)
    }

    @Test
    fun lanScanner_classifiesAndroidConnectExceptionWithoutGhostHosts() {
        // Android's IoBridge wraps EHOSTUNREACH/ENETUNREACH inside java.net.ConnectException!
        assertEquals(
            "unreachable",
            LanScanner.classifyConnectException(
                "failed to connect to /10.10.0.150 (port 443) from /10.10.0.20 (port 51234): connect failed: EHOSTUNREACH (No route to host)"
            )
        )
        assertEquals(
            "unreachable",
            LanScanner.classifyConnectException("connect failed: ENETUNREACH (Network is unreachable)")
        )
        assertEquals(
            "refused",
            LanScanner.classifyConnectException(
                "failed to connect to /10.10.0.60 (port 443) from /10.10.0.20 (port 51235): connect failed: ECONNREFUSED (Connection refused)"
            )
        )
        assertEquals("other", LanScanner.classifyConnectException("failed to connect: ETIMEDOUT"))
        assertEquals("other", LanScanner.classifyConnectException(null))
    }

    @Test
    fun snmpv3UsmKeyLocalization_producesRfc3414KeyLengths() {
        val eid = byteArrayOf(0x80.toByte(), 0x00, 0x1F, 0x88.toByte(), 0x80.toByte(), 0x01, 0x02, 0x03)
        val k256 = SnmpTelemetry.localizeUsmKey("MySwitchSecret", eid, "SHA256")
        val k1 = SnmpTelemetry.localizeUsmKey("MySwitchSecret", eid, "SHA1")
        assertEquals(32, k256.size)
        assertEquals(20, k1.size)
        assertEquals(5209, SpeedTest.DEFAULT_PORT)
    }

    @Test
    fun snmpv3UsmAuthDigest_acceptsValidDigestAndRejectsTamperedMessage() {
        val engineId = byteArrayOf(0x80.toByte(), 0x00, 0x1F, 0x88.toByte(), 0x01, 0x02, 0x03, 0x04)
        val authOffset = 4
        val message = byteArrayOf(0x30, 0x12, 0x04, 0x0C) + ByteArray(12) + byteArrayOf(0x05, 0x06, 0x07, 0x08)
        val digest = SnmpTelemetry.computeUsmAuthDigest(
            message, authOffset, 12, engineId, "MySwitchSecret", "SHA1"
        )
        val signedMessage = message.copyOf().also { digest.copyInto(it, authOffset) }

        assertTrue(SnmpTelemetry.verifyUsmAuthDigest(
            signedMessage, authOffset, digest, engineId, "MySwitchSecret", "SHA1"
        ))
        signedMessage[signedMessage.lastIndex] = (signedMessage.last().toInt() xor 0x01).toByte()
        assertFalse(SnmpTelemetry.verifyUsmAuthDigest(
            signedMessage, authOffset, digest, engineId, "MySwitchSecret", "SHA1"
        ))
    }

    @Test
    fun hubTransportPolicy_allowsPrivateHttpAndPublicHttpsOnly() {
        assertEquals(null, HubSyncClient.validateHubTransport("http://192.168.1.20:8765"))
        assertEquals(null, HubSyncClient.validateHubTransport("https://hub.example.com"))
        assertTrue(HubSyncClient.validateHubTransport("http://hub.example.com") != null)
        assertTrue(HubSyncClient.validateHubTransport("http://user:pass@192.168.1.20") != null)
    }

    @Test
    fun watchdogAlertEvaluator_deduplicatesFindingsAndSuppressesUnbaselinedNewHostAlerts() {
        val finding = SecurityFinding(
            severity = RiskLevel.HIGH,
            category = "Exposure",
            title = "Unexpected service",
            detail = "A service needs review."
        )
        val host = HostRecord(ip = "192.168.1.50", mac = "aa:bb:cc:dd:ee:ff", securityFindings = listOf(finding))

        val firstRun = WatchdogAlertEvaluator.evaluateAlerts(
            hosts = listOf(host),
            baselinePairs = emptyList(),
            reportNewHosts = false
        )
        assertEquals(1, firstRun.size)
        assertTrue(firstRun.single().contains("Unexpected service"))

        val saved = WatchdogAlertEvaluator.currentSnapshot(listOf(host))
        assertTrue(
            WatchdogAlertEvaluator.evaluateAlerts(
                hosts = listOf(host),
                baselinePairs = listOf(host.ip to host.mac),
                previous = saved
            ).isEmpty()
        )
    }

    @Test
    fun wave5_snmpv3Aes128Cfb_wifiHeatmap_andBufferbloatGrade() {
        val key = ByteArray(16) { (it + 1).toByte() }
        val iv = ByteArray(16) { (0xA0 + it).toByte() }
        val plain = "SNMPv3 authPriv AES-128-CFB ScopedPDU test".toByteArray()
        val enc = SnmpTelemetry.aes128Cfb(key, iv, plain, encrypt = true)
        assertFalse(enc.contentEquals(plain))
        val dec = SnmpTelemetry.aes128Cfb(key, iv, enc, encrypt = false)
        assertTrue(dec.contentEquals(plain))

        val pins = listOf(
            WifiHeatmap.HeatmapSample(0.1f, 0.2f, -42, "AP"),
            WifiHeatmap.HeatmapSample(0.9f, 0.85f, -86, "Garage")
        )
        val grid = WifiHeatmap.interpolateGrid(pins, cols = 16, rows = 12)
        assertEquals(12, grid.size)
        assertTrue(grid[1][1] > grid[10][14])
        val sum = WifiHeatmap.summarize(pins)
        assertEquals(2, sum.sampleCount)
        assertEquals(-86, sum.minDbm)
        val onePin = WifiHeatmap.summarize(pins.take(1))
        assertNull(onePin.strongPct)
        assertFalse(heatmapSummaryText(onePin).contains("Estimated grid:"))
        assertTrue(onePin.advice.contains("Unsampled areas are not measured"))
        val threePins = WifiHeatmap.summarize(pins + WifiHeatmap.HeatmapSample(0.5f, 0.5f, -70, "Hall"))
        assertNotNull(threePins.strongPct)
        assertTrue(heatmapSummaryText(threePins).contains("Estimated grid:"))
        assertFalse(onePin.advice.contains("whole-floor"))

        assertEquals("A+", NetTools.gradeBufferbloat(12.0, 14.0).first)
        assertEquals("F", NetTools.gradeBufferbloat(12.0, 450.0).first)

        // Printer safety invariant after adding Shadow-AI ports (1234, 7860)
        assertTrue(1234 in LanScanner.CURATED_PORTS)
        assertTrue(7860 in LanScanner.CURATED_PORTS)
        assertFalse(515 in LanScanner.CURATED_PORTS)
        for (p in 9100..9107) assertFalse(p in LanScanner.CURATED_PORTS)
    }

    @Test
    fun wave6_watchdogQuietHours_handlesSameDayAndOvernightWrap() {
        assertTrue(WatchdogJobService.isInQuietHours("02:00", "04:00", 3, 15))
        assertFalse(WatchdogJobService.isInQuietHours("02:00", "04:00", 14, 0))
        assertTrue(WatchdogJobService.isInQuietHours("23:00", "06:00", 23, 45))
        assertTrue(WatchdogJobService.isInQuietHours("23:00", "06:00", 5, 30))
        assertFalse(WatchdogJobService.isInQuietHours("23:00", "06:00", 12, 0))
    }

    @Test
    fun wave8_hubSyncClient_parsesPairingUriAndHostsJson() {
        val (u1, t1) = HubSyncClient.parsePairingInput("lanscan://hub?url=http%3A%2F%2F10.10.0.5%3A8765&token=mysecret")
        assertEquals("http://10.10.0.5:8765", u1)
        assertEquals("mysecret", t1)

        val (u2, t2) = HubSyncClient.parsePairingInput("10.10.0.5:8765", "tok2")
        assertEquals("http://10.10.0.5:8765", u2)
        assertEquals("tok2", t2)

        val parsed = HubSyncClient.buildHostFromMap(
            mapOf(
                "ip" to "10.10.0.210",
                "best_name" to "LUNDAADK-W1-SER",
                "mac" to "bc:24:11:fe:f8:ec",
                "vendor" to "Proxmox Server Solutions GmbH",
                "category" to "server",
                "risk_level" to "low",
                "diff_status" to "online",
                "hypervisor" to mapOf(
                    "role" to "guest",
                    "guest_type" to "qemu",
                    "vmid" to 210,
                    "parent_ip" to "10.10.0.200"
                ),
                "services" to listOf(
                    mapOf("port" to 3389, "proto" to "tcp", "nmap_svc" to "ms-wbt-server")
                )
            )
        )
        assertTrue(parsed != null)
        assertEquals("10.10.0.210", parsed!!.ip)
        assertEquals("10.10.0.200", parsed.upstreamSwitchIp)
        assertEquals("VM 210", parsed.upstreamPortName)
        assertEquals(listOf(3389), parsed.openPorts())
    }

    @Test
    fun wave9_cisaKevBadges_andBleTrackerSpyCheck() {
        val apacheHost = HostRecord(
            ip = "10.10.0.99",
            services = listOf(ServiceInfo(port = 80, http = HttpProbeInfo(server = "Apache/2.4.49 (Unix)")))
        )
        val cves = CveEngine.evaluateOfflineCves(apacheHost)
        assertTrue(cves.any { "[CISA KEV]" in it.title && it.severity == RiskLevel.CRITICAL })

        val airtag = SpyCheck.classifyBleAdvertisement("11:22:33:44:55:66", "Apple AirTag", -50)
        assertEquals("high", airtag.level)
        assertEquals("BLE Tracker", airtag.category)
        assertTrue("Very Close" in airtag.proximity)

        val v380 = SpyCheck.classifyBleAdvertisement("AA:BB:CC:11:22:33", "V380-MiniCam", -66)
        assertEquals("high", v380.level)
        assertEquals("BLE Camera / IoT", v380.category)

        val headphones = SpyCheck.classifyBleAdvertisement("DE:AD:BE:EF:00:01", "Sony WH-1000XM5", -78)
        assertEquals("clean", headphones.level)
    }

    @Test
    fun wave10_otSafeMode_andPrinterSafetyInvariant() {
        assertTrue(ScanMode.entries.contains(ScanMode.OT_SAFE))
        assertTrue("OT-Safe" in ScanMode.OT_SAFE.label)
        assertTrue(502 in LanScanner.OT_SAFE_PORTS)
        assertTrue(4840 in LanScanner.OT_SAFE_PORTS)
        assertFalse(515 in LanScanner.OT_SAFE_PORTS)
        for (p in 9100..9107) assertFalse(p in LanScanner.OT_SAFE_PORTS)
    }

    @Test
    fun wave11_pluginEngine_andSnmpArpPrinterParsers() {
        val rule = PluginEngine.DeclarativeRule(
            id = "lab_scope",
            name = "Lab Gear Pack",
            portsAny = listOf(80),
            httpTitleRegex = "Rigol|Keysight",
            applyCategory = DeviceCategory.SMARTHOME,
            applySummaryTag = "LXI Instrument",
            findingSeverity = RiskLevel.MEDIUM,
            findingTitle = "Lab instrument exposed"
        )
        val host = HostRecord(
            ip = "10.10.0.88",
            services = listOf(ServiceInfo(port = 80, http = HttpProbeInfo(title = "Rigol DS1054Z")))
        )
        val enriched = PluginEngine.applyRules(host, listOf(rule))
        assertEquals(DeviceCategory.SMARTHOME, enriched.category)
        assertTrue("LXI Instrument" in enriched.summary)
        assertEquals(RiskLevel.MEDIUM, enriched.riskLevel)
        assertTrue(enriched.securityFindings.any { it.title == "Lab instrument exposed" })

        val arpMap = SnmpTelemetry.parseIpNetToMediaMacs(
            listOf("1.3.6.1.2.1.4.22.1.2.4.10.20.0.55" to "aa:bb:cc:11:22:33")
        )
        assertEquals("aa:bb:cc:11:22:33", arpMap["10.20.0.55"])

        val supplies = SnmpTelemetry.parsePrinterSupplies(
            descrs = mapOf("1.1" to "Black Toner", "1.2" to "Cyan Toner"),
            maxCap = mapOf("1.1" to 1000, "1.2" to 1000),
            levels = mapOf("1.1" to 40, "1.2" to 750)
        )
        assertEquals(2, supplies.size)
        assertEquals(4, supplies[0].percent)
        assertEquals("critical", supplies[0].status)
        assertEquals(75, supplies[1].percent)
        assertEquals("ok", supplies[1].status)
    }

    @Test
    fun wave12_offlineEolEngine_flagsEndOfLifeHosts() {
        val legacy = HostRecord(ip = "10.10.0.10", bestName = "old-win10", osGuess = "Windows 10 Build 19045")
        val res = EolEngine.evaluateHost(legacy, todayIso = "2026-12-31")
        assertEquals("B", res.grade)
        assertTrue(res.findings.any { "Windows 10" in it.title && it.severity == RiskLevel.HIGH })

        // Verify HostClassifier.enrich() wires EolEngine live during real Android scans!
        val enrichedLegacy = HostClassifier.enrich(legacy, gatewayIp = "10.10.0.1")
        assertTrue(enrichedLegacy.securityFindings.any { "End-of-Life software detected" in it.title })
        assertEquals(RiskLevel.HIGH, enrichedLegacy.riskLevel)

        val modern = HostRecord(ip = "10.10.0.11", bestName = "pve8", osGuess = "Debian 12 Bookworm")
        val okRes = EolEngine.evaluateHost(modern, todayIso = "2026-12-31")
        assertEquals("A", okRes.grade)
        assertTrue(okRes.findings.isEmpty())
    }

    @Test
    fun sshBanner_debianRevisionAndDistroBackports_matchSharedDesktopRules() {
        // Banner -> (expected EOL product or null, expected regreSSHion severity or null). Shared with desktop.
        val cases = listOf(
            "SSH-2.0-OpenSSH_10.0p2 Debian-7" to (null to null),
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3" to (null to null),
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2" to (null to RiskLevel.MEDIUM),
            "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2" to ("Debian 10" to null),
            "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3" to ("Debian 11" to null),
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" to (null to null),
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" to (null to RiskLevel.MEDIUM),
            "SSH-2.0-OpenSSH_9.6p1" to (null to RiskLevel.HIGH),
            // Real-world banners without the "Debian"/"Ubuntu" word (seen on a Debian 12 LAN host).
            "SSH-2.0-OpenSSH_9.2p1 -2+deb12u10" to (null to null),
            "SSH-2.0-OpenSSH_9.2p1 -2+deb12u2" to (null to RiskLevel.MEDIUM),
            "SSH-2.0-OpenSSH_8.9p1 -3ubuntu0.10" to (null to null),
            "SSH-2.0-OpenSSH_8.9p1 -3ubuntu0.6" to (null to RiskLevel.MEDIUM),
            "SSH-2.0-OpenSSH_9.6p1 vendor-build-1" to (null to RiskLevel.HIGH)
        )
        for ((banner, expected) in cases) {
            val (eolProduct, regreSSHion) = expected
            val host = HostRecord(ip = "10.10.0.30", services = listOf(ServiceInfo(port = 22, banner = banner)))
            val eol = EolEngine.evaluateHost(host, todayIso = "2026-12-31").findings.map { it.title }
            if (eolProduct == null) assertTrue("$banner EOL: $eol", eol.isEmpty())
            else assertEquals("$banner EOL: $eol", 1, eol.count { eolProduct in it })

            val cves = CveEngine.evaluateOfflineCves(host, todayIso = "2026-12-31")
            assertEquals(banner, regreSSHion, cves.firstOrNull { "CVE-2024-6387" in it.title }?.severity)
            val legacyEol = cves.any { it.title == "End-of-Life Linux distribution banner detected via SSH" }
            assertEquals(banner, eolProduct != null, legacyEol)
        }
        // Debian 11 is still supported before its 2026-08-31 EOL.
        val bullseye = HostRecord(ip = "10.10.0.31", services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3")))
        assertTrue(EolEngine.evaluateHost(bullseye, todayIso = "2026-08-30").findings.isEmpty())
        assertTrue(CveEngine.evaluateOfflineCves(bullseye, todayIso = "2026-08-30").none { "End-of-Life Linux" in it.title })

        // Desktop parity: Debian <= 8 and Ubuntu 20.04 are EOL; a bare "OpenSSH_8.5" predates 8.5p1.
        val jessie = HostRecord(ip = "10.10.0.32", services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_6.7p1 Debian-5+deb8u8")))
        assertEquals(1, EolEngine.evaluateHost(jessie, todayIso = "2026-12-31").findings.count { "Debian 8 or earlier" in it.title })
        val focal = HostRecord(ip = "10.10.0.33", services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13 Ubuntu-20.04")))
        assertTrue(CveEngine.evaluateOfflineCves(focal, todayIso = "2026-12-31").any { "End-of-Life Linux" in it.title })
        val bare85 = HostRecord(ip = "10.10.0.34", services = listOf(ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_8.5")))
        assertTrue(CveEngine.evaluateOfflineCves(bare85).none { "CVE-2024-6387" in it.title })
    }

    @Test
    fun hardening_eolFalsePositiveImmunity_andCveEolTlsDeduplication() {
        // 1) Friendly hostnames containing distro codenames must NEVER trigger false-positive EOL alerts
        for (friendly in listOf("buster-iphone", "focal-speaker", "stretch-band")) {
            val res = EolEngine.evaluateHost(HostRecord(ip = "10.10.0.20", bestName = friendly), todayIso = "2026-12-31")
            assertEquals("A", res.grade)
            assertTrue(res.findings.isEmpty())
        }

        val ltsc = EolEngine.evaluateHost(
            HostRecord(ip = "10.10.0.21", osGuess = "Windows 10 Enterprise LTSC 2021"),
            todayIso = "2026-12-31"
        )
        assertEquals("A", ltsc.grade)
        assertTrue(ltsc.findings.isEmpty())

        val multipleEol = EolEngine.evaluateHost(
            HostRecord(ip = "10.10.0.22", osGuess = "Windows 7 Ubuntu 18.04"),
            todayIso = "2026-12-31"
        )
        assertEquals("C", multipleEol.grade)
        assertEquals(2, multipleEol.findings.size)

        // 2) Real Debian 10 SSH banner + TLSv1.0 produces specific EOL and deduplicates overlapping CveEngine findings
        val legacyHost = HostRecord(
            ip = "10.10.0.22",
            bestName = "old-debian",
            services = listOf(
                ServiceInfo(port = 22, banner = "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2"),
                ServiceInfo(port = 443, tls = TlsCertInfo(tlsVersion = "TLSv1.0", daysLeft = 90, selfSigned = false))
            )
        )
        val enriched = HostClassifier.enrich(legacyHost, gatewayIp = "10.10.0.1")
        assertTrue(enriched.securityFindings.any { "Debian 10 (Buster)" in it.title })
        assertFalse(enriched.securityFindings.any { it.title == "End-of-Life Linux distribution banner detected via SSH" })
        val tlsWeakFindings = enriched.securityFindings.filter {
            "deprecated" in it.title.lowercase() && "tls" in it.title.lowercase()
        }
        assertEquals(1, tlsWeakFindings.size)
    }

    @Test
    fun playCompliance_lanTlsHelperRestrictsInspectionToPrivateLanIpsOnly() {
        // Private LAN / local / Tailscale CGNAT numeric IPs are allowed for local TLS auditing
        assertTrue(LanTlsHelper.isPrivateLanIp("192.168.1.1"))
        assertTrue(LanTlsHelper.isPrivateLanIp("10.10.0.1"))
        assertTrue(LanTlsHelper.isPrivateLanIp("172.16.4.20"))
        assertTrue(LanTlsHelper.isPrivateLanIp("169.254.1.5"))
        assertTrue(LanTlsHelper.isPrivateLanIp("100.64.0.12"))
        assertTrue(LanTlsHelper.isPrivateLanIp("127.0.0.1"))
        assertTrue(LanTlsHelper.isPrivateLanIp("fe80::1"))
        assertTrue(LanTlsHelper.isPrivateLanIp("fd12:3456:789a::1"))

        // Public IPs and arbitrary hostnames MUST NEVER bypass standard Android CA validation
        assertFalse(LanTlsHelper.isPrivateLanIp("8.8.8.8"))
        assertFalse(LanTlsHelper.isPrivateLanIp("1.1.1.1"))
        assertFalse(LanTlsHelper.isPrivateLanIp("example.com"))
        assertFalse(LanTlsHelper.isPrivateLanIp("api.github.com"))
        assertFalse(LanTlsHelper.isPrivateLanIp(""))

        // Verify SSLContext & HostnameVerifier build cleanly for both private and public hosts
        assertNotNull(LanTlsHelper.createLanProbeSslContext("192.168.1.1"))
        assertNotNull(LanTlsHelper.createLanProbeSslContext("example.com"))
        assertNotNull(LanTlsHelper.createLanHostnameVerifier("192.168.1.1"))
    }

    @Test
    fun modeAwareBaselineDiff_avoidsFalseAlertsAcrossScanModeSwitches() {
        val fullBaseline = listOf(
            BaselineHost(
                ip = "10.10.0.10",
                mac = "aa:bb:cc:11:22:33",
                bestName = "nas",
                openPorts = listOf(22, 445, 8006),
                riskLevelKey = "high"
            ),
            BaselineHost(
                ip = "10.10.0.20",
                mac = "aa:bb:cc:11:22:44",
                bestName = "phone",
                openPorts = listOf(62078),
                riskLevelKey = "clean"
            )
        )

        // 1) FULL baseline -> QUICK scan: no false -ports diffs
        val quickCurrent = listOf(
            HostRecord(ip = "10.10.0.10", mac = "aa:bb:cc:11:22:33", bestName = "nas"),
            HostRecord(ip = "10.10.0.20", mac = "aa:bb:cc:11:22:44", bestName = "phone")
        )
        val diffQuick = BaselineDiff.computeDiff(
            current = quickCurrent,
            baseline = fullBaseline,
            includeOffline = true,
            currentMode = ScanMode.QUICK.name,
            baselineMode = ScanMode.FULL.name
        )
        assertTrue(diffQuick.all { it.diffStatus == DiffStatus.ONLINE })

        // 2) FULL baseline -> OT-Safe scan: non-OT ports, fallback vendor name, and unseen stealth host NOT flagged
        val otCurrent = listOf(
            HostRecord(
                ip = "10.10.0.10",
                mac = "aa:bb:cc:11:22:33",
                bestName = "Proxmox VM / LXC",
                services = listOf(ServiceInfo(port = 22))
            )
        )
        val diffOt = BaselineDiff.computeDiff(
            current = otCurrent,
            baseline = fullBaseline,
            includeOffline = true,
            currentMode = ScanMode.OT_SAFE.name,
            baselineMode = ScanMode.FULL.name
        )
        assertEquals(1, diffOt.size)
        assertEquals(DiffStatus.ONLINE, diffOt.single().diffStatus)

        // 3) Watchdog QUICK baseline -> foreground FULL scan: no false +ports or Risk escalated
        val quickBaseline = listOf(
            BaselineHost(ip = "10.10.0.10", mac = "aa:bb:cc:11:22:33", bestName = "nas", openPorts = emptyList(), riskLevelKey = "clean")
        )
        val fullCurrent = listOf(
            HostRecord(
                ip = "10.10.0.10",
                mac = "aa:bb:cc:11:22:33",
                bestName = "nas",
                services = listOf(ServiceInfo(port = 22), ServiceInfo(port = 445)),
                riskLevel = RiskLevel.HIGH
            )
        )
        val diffQuickToFull = BaselineDiff.computeDiff(
            current = fullCurrent,
            baseline = quickBaseline,
            includeOffline = true,
            currentMode = ScanMode.FULL.name,
            baselineMode = ScanMode.QUICK.name
        )
        assertEquals(DiffStatus.ONLINE, diffQuickToFull.single().diffStatus)

        // 4) DEEP baseline with non-curated port 53317 -> FULL scan: no false -ports 53317
        val deepBaseline = listOf(
            BaselineHost(ip = "10.10.0.10", mac = "aa:bb:cc:11:22:33", bestName = "nas", openPorts = listOf(22, 53317))
        )
        val diffDeepToFull = BaselineDiff.computeDiff(
            current = listOf(HostRecord(ip = "10.10.0.10", mac = "aa:bb:cc:11:22:33", bestName = "nas", services = listOf(ServiceInfo(port = 22)))),
            baseline = deepBaseline,
            includeOffline = true,
            currentMode = ScanMode.FULL.name,
            baselineMode = ScanMode.DEEP.name
        )
        assertEquals(DiffStatus.ONLINE, diffDeepToFull.single().diffStatus)

        // 5) Genuine change inside OT-Safe port set (:502 added) IS still detected
        val otNewPort = BaselineDiff.computeDiff(
            current = listOf(
                HostRecord(
                    ip = "10.10.0.10",
                    mac = "aa:bb:cc:11:22:33",
                    bestName = "nas",
                    services = listOf(ServiceInfo(port = 22), ServiceInfo(port = 502))
                )
            ),
            baseline = fullBaseline,
            includeOffline = true,
            currentMode = ScanMode.OT_SAFE.name,
            baselineMode = ScanMode.FULL.name
        )
        assertEquals(DiffStatus.CHANGED, otNewPort.single().diffStatus)
        assertTrue("+ports 502" in otNewPort.single().diffDetails)

        // 6) Legacy pre-v2.0.11 baseline (blank scanMode) -> OT-Safe scan still suppresses false offline/name/port diffs
        val diffLegacyOt = BaselineDiff.computeDiff(
            current = otCurrent,
            baseline = fullBaseline,
            includeOffline = true,
            currentMode = ScanMode.OT_SAFE.name,
            baselineMode = ""
        )
        assertEquals(1, diffLegacyOt.size)
        assertEquals(DiffStatus.ONLINE, diffLegacyOt.single().diffStatus)
    }

    @Test
    fun speedTestDownloadCommand_usesUsDecimalUnderCommaLocale() {
        val prevLocale = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("da-DK"))
            assertEquals("DN 3.0\n", SpeedTest.formatDownloadCommand(3.0))
        } finally {
            java.util.Locale.setDefault(prevLocale)
        }
    }

    @Test
    fun snmpV3AuthDigest_rejectsTruncatedDigests() {
        val engineId = byteArrayOf(0x80.toByte(), 0x00, 0x1F, 0x88.toByte(), 0x11, 0x22, 0x33, 0x44)
        val sha256Msg = ByteArray(64) { it.toByte() }
        val validSha256 = SnmpTelemetry.computeUsmAuthDigest(sha256Msg, 10, 24, engineId, "AuthPass123", "SHA256")
        val signedSha256 = sha256Msg.copyOf().also { validSha256.copyInto(it, 10) }
        assertTrue(SnmpTelemetry.verifyUsmAuthDigest(signedSha256, 10, validSha256, engineId, "AuthPass123", "SHA256"))
        assertFalse(
            "Truncated 1-byte SHA-256 auth digest must be rejected",
            SnmpTelemetry.verifyUsmAuthDigest(signedSha256, 10, validSha256.copyOf(1), engineId, "AuthPass123", "SHA256")
        )
        assertFalse(
            "Truncated 12-byte SHA-256 auth digest must be rejected",
            SnmpTelemetry.verifyUsmAuthDigest(signedSha256, 10, validSha256.copyOf(12), engineId, "AuthPass123", "SHA256")
        )

        val validSha1 = SnmpTelemetry.computeUsmAuthDigest(sha256Msg, 10, 12, engineId, "AuthPass123", "SHA1")
        val signedSha1 = sha256Msg.copyOf().also { validSha1.copyInto(it, 10) }
        assertTrue(SnmpTelemetry.verifyUsmAuthDigest(signedSha1, 10, validSha1, engineId, "AuthPass123", "SHA1"))
        assertFalse(
            "Truncated 11-byte SHA-1 auth digest must be rejected",
            SnmpTelemetry.verifyUsmAuthDigest(signedSha1, 10, validSha1.copyOf(11), engineId, "AuthPass123", "SHA1")
        )
    }

    @Test
    fun googlePlayComplianceGuardrails_mustNeverRegress() {
        // Permanent Play Store flavor guardrails: Play builds must NEVER enable external donations or self-updates
        if (BuildConfig.FLAVOR == "play") {
            assertFalse("Play flavor must disable external donation links", BuildConfig.ALLOW_EXTERNAL_DONATION)
            assertFalse("Play flavor must disable in-app APK self-updates", BuildConfig.ALLOW_SELF_UPDATE)
        } else if (BuildConfig.FLAVOR == "foss") {
            assertTrue("FOSS flavor should allow external donation links", BuildConfig.ALLOW_EXTERNAL_DONATION)
            assertTrue("FOSS flavor should allow FOSS GitHub update checks", BuildConfig.ALLOW_SELF_UPDATE)
        }
        // Raw printer spooler ports must stay excluded across all flavors
        for (pp in listOf(515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107)) {
            assertFalse("Raw printer port $pp must never be scanned", pp in LanScanner.CURATED_PORTS)
            assertFalse("Raw printer port $pp must never be in OT-Safe ports", pp in LanScanner.OT_SAFE_PORTS)
            assertFalse("Raw printer port $pp must never be in SpyCheck ports", pp in SpyCheck.SPYCAM_PORTS)
        }
    }

    @Test
    fun watchdogWebhooks_matchDesktopPayloadsForEveryService() {
        // Expected values captured from desktop netscan/watchdog.py:send_webhook_alert() with the same input.
        val lines = listOf("a", "b")
        fun req(url: String) = WebhookFormatter.build(url, "T", lines, "medium")
        fun same(a: Any?, b: Any?): Boolean = when {
            a is org.json.JSONObject && b is org.json.JSONObject ->
                a.length() == b.length() && a.keys().asSequence().all { b.has(it) && same(a.get(it), b.get(it)) }
            a is org.json.JSONArray && b is org.json.JSONArray ->
                a.length() == b.length() && (0 until a.length()).all { same(a.get(it), b.get(it)) }
            a is Number && b is Number -> a.toLong() == b.toLong()
            else -> a == b
        }
        fun assertJson(expected: String, actual: String) =
            assertTrue("expected $expected but was $actual", same(org.json.JSONObject(expected), org.json.JSONObject(actual)))

        val discord = req("https://discord.com/api/webhooks/1/x")
        assertJson("""{"username":"LANsCAN Watchdog","embeds":[{"title":"T","description":"a\nb","color":16096779}]}""", discord.body)

        assertJson("""{"text":"*T*\na\nb"}""", req("https://hooks.slack.com/services/T/B/C").body)

        for ((url, chatId) in listOf(
            "https://api.telegram.org/bot123:ABC/sendMessage?chat_id=-100200" to "-100200",
            "https://api.telegram.org/bot123:ABC?chat_id=42" to "42"
        )) {
            val tg = req(url)
            assertEquals("https://api.telegram.org/bot123:ABC/sendMessage", tg.url)
            assertJson("""{"chat_id":"$chatId","text":"T\na\nb"}""", tg.body)
        }

        val pushover = req("https://api.pushover.net/1/messages.json?token=app%26x&user=u1")
        assertEquals("https://api.pushover.net/1/messages.json", pushover.url)
        assertEquals("application/x-www-form-urlencoded", pushover.contentType)
        assertEquals("token=app%26x&user=u1&title=T&message=a%0Ab&priority=0", pushover.body)

        assertJson(
            """{"@type":"MessageCard","summary":"T","themeColor":"F97316","title":"T","text":"a<br>b"}""",
            req("https://prod.webhook.office.com/webhookb2/abc").body
        )

        val ntfy = req("https://ntfy.sh/lanscan")
        assertEquals(null, ntfy.contentType)
        assertEquals(mapOf("Title" to "T", "Priority" to "default", "Tags" to "shield,warning"), ntfy.headers)
        assertEquals("a\nb", ntfy.body)

        val gotify = req("https://gotify.example.net/message?token=Axyz")
        assertEquals("https://gotify.example.net/message?token=Axyz", gotify.url)
        assertJson("""{"title":"T","message":"a\nb","priority":5}""", gotify.body)
        assertEquals(8, org.json.JSONObject(WebhookFormatter.build(gotify.url, "T", lines, "high").body).getInt("priority"))

        // Generic JSON keeps Android's source tag but now also carries "message" like desktop.
        assertJson(
            """{"source":"LANsCAN-Android","severity":"medium","title":"T","message":"a\nb","alerts":["a","b"]}""",
            req("https://hooks.example.net/lanscan").body
        )
    }

    @Test
    fun watchdogWebhook_postsOverHttpAndNeverFollowsRedirects() {
        val received = java.util.Collections.synchronizedList(mutableListOf<String>())
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            received.add("${ex.requestMethod} ${ex.requestURI.path} ${ex.requestBody.readBytes().toString(Charsets.UTF_8)}")
            if (ex.requestURI.path == "/redirect") ex.responseHeaders.add("Location", "/leaked")
            ex.sendResponseHeaders(if (ex.requestURI.path == "/redirect") 302 else 200, -1)
            ex.close()
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.address.port}"
            val gotify = WatchdogJobService.sendWebhookAlert("$base/message?token=t", "T", listOf("a"), "medium")
            assertEquals(true to "HTTP 200", gotify)
            assertTrue(received.single().startsWith("POST /message {"))
            assertEquals("a", org.json.JSONObject(received.single().substringAfter(' ').substringAfter(' ')).getString("message"))

            received.clear()
            val redirected = WatchdogJobService.sendWebhookAlert("$base/redirect", "T", listOf("a"), "medium")
            assertEquals(false to "HTTP 302", redirected)
            assertEquals(listOf("/redirect"), received.map { it.split(' ')[1] })
        } finally {
            server.stop(0)
        }
    }
}
