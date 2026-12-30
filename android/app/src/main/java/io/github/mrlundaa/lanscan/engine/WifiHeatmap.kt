package io.github.mrlundaa.lanscan.engine

import kotlin.math.pow

/**
 * Vendor-Neutral 2D Wi-Fi Floorplan Signal Heatmap Interpolator (Pure Kotlin).
 * Uses Inverse Distance Weighting (IDW) over normalized [0..1] x [0..1] floorplan
 * coordinates so users can tap room locations while walking with live WifiManager RSSI
 * (zero location permissions required) and paint a smooth Green -> Yellow -> Red signal map.
 */
object WifiHeatmap {

    data class HeatmapSample(
        val x: Float,      // 0f..1f
        val y: Float,      // 0f..1f
        val rssiDbm: Int,  // -30..-95 dBm
        val label: String = ""
    )

    data class HeatmapSummary(
        val sampleCount: Int,
        val avgDbm: Double,
        val minDbm: Int,
        val maxDbm: Int,
        val strongPct: Double,
        val fairPct: Double,
        val weakPct: Double,
        val advice: String
    )

    /** Map RSSI (-35..-90 dBm) to ARGB color integer (Green -> Yellow -> Orange -> Red). */
    fun rssiToArgb(dbm: Double, alpha: Int = 160): Int {
        val clamped = dbm.coerceIn(-90.0, -35.0)
        val t = (clamped + 90.0) / 55.0
        val r: Int
        val g: Int
        val b: Int
        when {
            t >= 0.65 -> {
                val u = (t - 0.65) / 0.35
                r = (234 + (34 - 234) * u).toInt()
                g = (179 + (197 - 179) * u).toInt()
                b = (8 + (94 - 8) * u).toInt()
            }
            t >= 0.35 -> {
                val u = (t - 0.35) / 0.30
                r = (249 + (234 - 249) * u).toInt()
                g = (115 + (179 - 115) * u).toInt()
                b = (22 + (8 - 22) * u).toInt()
            }
            else -> {
                val u = t / 0.35
                r = (239 + (249 - 239) * u).toInt()
                g = (68 + (115 - 68) * u).toInt()
                b = (68 + (22 - 68) * u).toInt()
            }
        }
        val a = alpha.coerceIn(0, 255)
        return (a shl 24) or (r.coerceIn(0, 255) shl 16) or (g.coerceIn(0, 255) shl 8) or b.coerceIn(0, 255)
    }

    /** IDW 2D grid interpolation returning rows x cols of estimated dBm values. */
    fun interpolateGrid(
        samples: List<HeatmapSample>,
        cols: Int = 36,
        rows: Int = 24,
        power: Double = 2.2
    ): List<DoubleArray> {
        if (samples.isEmpty() || cols <= 0 || rows <= 0) return emptyList()
        val eps = 1e-6
        return List(rows) { r ->
            val ny = (r + 0.5) / rows
            DoubleArray(cols) { c ->
                val nx = (c + 0.5) / cols
                var num = 0.0
                var den = 0.0
                var exact: Double? = null
                for (s in samples) {
                    val dx = nx - s.x
                    val dy = ny - s.y
                    val d2 = dx * dx + dy * dy
                    if (d2 < eps) {
                        exact = s.rssiDbm.toDouble()
                        break
                    }
                    val w = 1.0 / d2.pow(power * 0.5)
                    num += w * s.rssiDbm
                    den += w
                }
                exact ?: if (den > 0.0) num / den else -75.0
            }
        }
    }

    fun summarize(samples: List<HeatmapSample>): HeatmapSummary {
        if (samples.isEmpty()) {
            return HeatmapSummary(0, 0.0, 0, 0, 0.0, 0.0, 0.0, "Tap spots on the floorplan canvas as you walk room-to-room to map Wi-Fi coverage.")
        }
        val grid = interpolateGrid(samples, cols = 28, rows = 20)
        var total = 0
        var strong = 0
        var fair = 0
        for (row in grid) {
            for (v in row) {
                total++
                when {
                    v >= -65.0 -> strong++
                    v >= -75.0 -> fair++
                }
            }
        }
        val denom = total.coerceAtLeast(1).toDouble()
        val weak = total - strong - fair
        val strongPct = (strong * 100.0) / denom
        val fairPct = (fair * 100.0) / denom
        val weakPct = (weak * 100.0) / denom
        val avg = samples.map { it.rssiDbm }.average()
        val minV = samples.minOf { it.rssiDbm }
        val maxV = samples.maxOf { it.rssiDbm }
        val worst = samples.minBy { it.rssiDbm }
        val advice = when {
            weakPct >= 25.0 -> "Dead zone detected (${"%.0f".format(weakPct)}% weak, worst $minV dBm near ${worst.label.ifBlank { "pin" }}) — add a wired AP or mesh node nearby."
            weakPct >= 10.0 -> "Good coverage (${"%.0f".format(strongPct)}% strong) with minor corner fade (${"%.0f".format(weakPct)}% weak)."
            else -> "Excellent whole-floor Wi-Fi coverage (${"%.0f".format(strongPct)}% strong, avg ${"%.1f".format(avg)} dBm)."
        }
        return HeatmapSummary(samples.size, avg, minV, maxV, strongPct, fairPct, weakPct, advice)
    }
}
