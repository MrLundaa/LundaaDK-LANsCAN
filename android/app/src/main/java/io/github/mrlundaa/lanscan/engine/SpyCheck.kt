package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.DeviceCategory
import io.github.mrlundaa.lanscan.model.DiffStatus
import io.github.mrlundaa.lanscan.model.HostRecord
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 1-Click Travel / Hotel / Airbnb Hidden Camera & Spy-Device Audit Engine.
 * 100% local & free; raw printer ports (515, 9100-9107) are strictly excluded.
 */
object SpyCheck {
    val SPYCAM_PORTS = listOf(554, 8554, 1935, 5000, 6668, 8899, 10554, 34567, 37777)

    private val CAMERA_VENDORS_HIGH = listOf(
        "hikvision", "dahua", "reolink", "amcrest", "axis communications", "foscam",
        "xiongmai", "hanwha", "vivotek", "uniview", "wyze", "eufy", "anker", "arlo",
        "ring ", "blink", "ezviz", "imou", "lorex", "swann", "yi technology",
        "shenzhen bilian", "ipcam", "netcam"
    )

    private val CAMERA_CHIP_VENDORS_MED = listOf(
        "espressif", "tuya", "beken", "shenzhen", "realtek semiconductor", "hi-flying",
        "hangzhou", "guangzhou", "quectel", "bouffalo", "ingenic", "anyka", "hisilicon"
    )

    data class FlaggedDevice(
        val ip: String,
        val name: String,
        val mac: String,
        val vendor: String,
        val ports: List<Int>,
        val reasons: List<String>,
        val level: String // "high" | "medium"
    )

    data class SpyAuditReport(
        val verdict: String,
        val verdictHex: String,
        val summary: String,
        val totalChecked: Int,
        val high: List<FlaggedDevice>,
        val medium: List<FlaggedDevice>,
        val cleanCount: Int,
        val tips: List<String>
    )

    suspend fun probeSpycamPorts(ips: List<String>, timeoutMs: Int = 420): Map<String, List<Int>> =
        withContext(Dispatchers.IO) {
            val sem = Semaphore(36)
            val hits = coroutineScope {
                ips.take(128).flatMap { ip ->
                    SPYCAM_PORTS.map { port ->
                        async {
                            sem.withPermit {
                                try {
                                    Socket().use { s ->
                                        s.connect(InetSocketAddress(ip, port), timeoutMs)
                                        ip to port
                                    }
                                } catch (_: Exception) {
                                    null
                                }
                            }
                        }
                    }
                }.awaitAll().filterNotNull()
            }
            hits.groupBy({ it.first }, { it.second }).mapValues { it.value.distinct().sorted() }
        }

    fun analyzeHiddenCameras(
        hosts: List<HostRecord>,
        extraPorts: Map<String, List<Int>> = emptyMap(),
        localIp: String = "",
        gatewayIp: String = ""
    ): SpyAuditReport {
        val online = hosts.filter { it.diffStatus != DiffStatus.OFFLINE }
        val high = mutableListOf<FlaggedDevice>()
        val medium = mutableListOf<FlaggedDevice>()
        var clean = 0

        for (h in online) {
            val isSelf = localIp.isNotBlank() && h.ip == localIp
            val isGw = gatewayIp.isNotBlank() && h.ip == gatewayIp
            val ports = (h.openPorts() + extraPorts[h.ip].orEmpty()).toSet()
            val blob = listOf(
                h.displayName(), h.bestName, h.vendor, h.summary,
                h.ssdpFriendly.joinToString(" "),
                h.services.joinToString(" ") { "${it.http?.title.orEmpty()} ${it.http?.server.orEmpty()}" }
            ).joinToString(" ").lowercase()

            val reasons = mutableListOf<String>()
            var level = "clean"

            if (h.category == DeviceCategory.CAMERA_SEC) {
                reasons.add("Classified as IP Camera / NVR")
                level = "high"
            }
            if (h.rtspInfo.isNotBlank()) {
                reasons.add("Active RTSP video stream responded")
                level = "high"
            }
            if ("nvt" in h.wsddInfo.lowercase() || "onvif" in h.wsddInfo.lowercase()) {
                reasons.add("Advertises ONVIF Network Video Transmitter (camera)")
                level = "high"
            }
            val rtspMatched = ports.intersect(setOf(554, 8554, 10554)).sorted()
            if (rtspMatched.isNotEmpty()) {
                reasons.add("RTSP video streaming port open (${rtspMatched.joinToString(", ")})")
                if (level == "clean") level = "medium"
            }
            if (34567 in ports) {
                reasons.add("Xiongmai / DVR / hidden-cam protocol port :34567 open")
                if (level == "clean") level = "medium"
            }
            if (37777 in ports) {
                reasons.add("Dahua / OEM IP camera control port :37777 open")
                if (level == "clean") level = "medium"
            }
            if (8899 in ports && !isGw) {
                reasons.add("ONVIF / IP camera management port :8899 open")
                if (level == "clean") level = "medium"
            }
            if (1935 in ports && !isSelf) {
                reasons.add("RTMP live video streaming port :1935 open")
                if (level == "clean") level = "medium"
            }
            if (CAMERA_VENDORS_HIGH.any { it in blob } && !isSelf) {
                reasons.add("Known camera vendor/signature (${h.vendor.ifBlank { h.displayName() }})")
                level = "high"
            }

            if (level == "clean" && !isSelf && !isGw) {
                if (6668 in ports) {
                    reasons.add("Tuya smart-camera / IoT local port :6668 open")
                    level = "medium"
                }
                if (CAMERA_CHIP_VENDORS_MED.any { it in blob }) {
                    reasons.add("Common Wi-Fi spy-cam / IoT module chipset (${h.vendor.ifBlank { "IoT chip" }})")
                    level = "medium"
                } else if (h.category == DeviceCategory.UNKNOWN && h.openPorts().isEmpty() && h.mac.isNotBlank()) {
                    val vl = h.vendor.lowercase()
                    if ("randomized" !in vl && "apple" !in vl) {
                        reasons.add("Unidentified silent/cloud-only device — verify physically")
                        level = "medium"
                    }
                }
            }

            if (isSelf) level = "clean"

            when (level) {
                "high" -> high.add(FlaggedDevice(h.ip, h.displayName(), h.mac.ifBlank { "—" }, h.vendor.ifBlank { "Unknown" }, ports.sorted(), reasons, "high"))
                "medium" -> medium.add(FlaggedDevice(h.ip, h.displayName(), h.mac.ifBlank { "—" }, h.vendor.ifBlank { "Unknown" }, ports.sorted(), reasons, "medium"))
                else -> clean++
            }
        }

        val (verdict, hex, summary) = when {
            high.isNotEmpty() -> Triple(
                "CAMERA DETECTED",
                "#EF4444",
                "${high.size} high-confidence camera / video streaming device(s) detected" +
                    if (medium.isNotEmpty()) ", plus ${medium.size} IoT/unknown device(s) to review." else "."
            )
            medium.isNotEmpty() -> Triple(
                "REVIEW RECOMMENDED",
                "#F59E0B",
                "No confirmed RTSP/ONVIF cameras found, but ${medium.size} unconfirmed service or IoT device(s) should be checked physically."
            )
            else -> Triple(
                "ALL CLEAR",
                "#22C55E",
                "No hidden cameras or suspicious spy-device signatures found across ${online.size} active host(s)."
            )
        }

        return SpyAuditReport(
            verdict = verdict,
            verdictHex = hex,
            summary = summary,
            totalChecked = online.size,
            high = high,
            medium = medium,
            cleanCount = clean,
            tips = listOf(
                "Inspect smoke detectors, USB wall chargers, bedside alarm clocks, air purifiers, photo frames, and mirrors.",
                "Dim the lights and shine a flashlight slowly — camera lenses produce a small bright pinpoint reflection.",
                "Check nearby Bluetooth/BLE devices for unknown AirTags, SmartTags, Tile trackers, or V380/ESP32-CAM setup beacons.",
                "Note: Some covert cameras use a separate Wi-Fi SSID, cellular SIM, or local SD card without joining your Wi-Fi."
            )
        )
    }

    data class BleDeviceAlert(
        val mac: String,
        val name: String,
        val rssi: Int?,
        val proximity: String,
        val category: String,
        val level: String, // "high" | "medium" | "clean"
        val reason: String
    )

    private val BLE_TRACKERS = listOf(
        Triple("airtag", "Apple AirTag / Find My Tracker", "high"),
        Triple("find my", "Apple Find My Accessory / Tracker", "high"),
        Triple("smarttag", "Samsung Galaxy SmartTag", "high"),
        Triple("tile", "Tile Bluetooth Tracker", "high"),
        Triple("chipolo", "Chipolo Bluetooth Tracker", "high"),
        Triple("pebblebee", "Pebblebee Tracker", "high"),
        Triple("smarttrack", "Eufy SmartTrack Tracker", "high"),
        Triple("itag", "Generic iTag BLE Tracker", "medium")
    )

    private val BLE_CAMERAS = listOf(
        Triple("v380", "V380 Hidden/Mini Wi-Fi Camera (BLE Setup)", "high"),
        Triple("ipcam", "Covert IP Camera (BLE Pairing)", "high"),
        Triple("minicam", "Mini Spy Camera (BLE Advertising)", "high"),
        Triple("esp32-cam", "ESP32-CAM Camera Module", "high"),
        Triple("tuya", "Tuya Smart-Cam / IoT BLE Device", "medium"),
        Triple("espressif", "Espressif ESP32 BLE Module", "medium")
    )

    fun classifyBleAdvertisement(mac: String, name: String, rssi: Int? = null): BleDeviceAlert {
        val nm = name.trim()
        val low = nm.lowercase()
        var level = "clean"
        var cat = "BLE Device"
        var reason = ""
        for ((kw, lbl, sev) in BLE_TRACKERS) {
            if (kw in low) {
                level = sev
                cat = "BLE Tracker"
                reason = "Matches personal tracker signature ($lbl)"
                break
            }
        }
        if (level == "clean") {
            for ((kw, lbl, sev) in BLE_CAMERAS) {
                if (kw in low) {
                    level = sev
                    cat = "BLE Camera / IoT"
                    reason = "Matches covert camera / IoT BLE signature ($lbl)"
                    break
                }
            }
        }
        val prox = when {
            rssi == null -> ""
            rssi >= -55 -> "Very Close ($rssi dBm)"
            rssi >= -72 -> "Same Room ($rssi dBm)"
            else -> "Nearby ($rssi dBm)"
        }
        return BleDeviceAlert(
            mac = mac.uppercase(),
            name = nm.ifBlank { "(Unnamed BLE)" },
            rssi = rssi,
            proximity = prox,
            category = cat,
            level = level,
            reason = reason
        )
    }
}
