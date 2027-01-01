package io.github.mrlundaa.lanscan.engine

import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale

/**
 * Zero-Cloud Local LAN-to-LAN Throughput Benchmark Client (compatible with LANsCAN Desktop/Docker SpeedTest Server on TCP :5209).
 */
object SpeedTest {
    const val DEFAULT_PORT = 5209
    private val CHUNK = ByteArray(65536) { 0x5A }

    data class SpeedTestResult(
        val server: String,
        val rttMs: Double? = null,
        val uploadMbps: Double = 0.0,
        val downloadMbps: Double = 0.0,
        val error: String = ""
    )

    internal fun formatDownloadCommand(durationSec: Double): String =
        "DN ${String.format(Locale.US, "%.1f", durationSec.coerceIn(1.0, 10.0))}\n"

    fun runLanSpeedTest(serverIp: String, port: Int = DEFAULT_PORT, durationSec: Double = 3.0): SpeedTestResult {
        val durMs = (durationSec.coerceIn(1.0, 10.0) * 1000.0).toLong()
        var rttMs: Double? = null
        var upMbps = 0.0

        // 1) Upload stream
        try {
            val t0 = System.nanoTime()
            Socket().use { s ->
                s.connect(InetSocketAddress(serverIp.trim(), port), 3000)
                rttMs = (System.nanoTime() - t0) / 1_000_000.0
                s.soTimeout = (durMs + 3000L).toInt()
                val os = s.getOutputStream()
                os.write("UP\n".toByteArray(Charsets.US_ASCII))
                var sent = 0L
                val uStart = System.nanoTime()
                val uDeadline = System.currentTimeMillis() + durMs
                while (System.currentTimeMillis() < uDeadline) {
                    os.write(CHUNK)
                    sent += CHUNK.size
                }
                os.flush()
                s.shutdownOutput()
                val elapsedSec = ((System.nanoTime() - uStart) / 1_000_000_000.0).coerceAtLeast(0.01)
                upMbps = (sent * 8.0) / (elapsedSec * 1_000_000.0)
            }
        } catch (e: Exception) {
            return SpeedTestResult("$serverIp:$port", error = "Connect/Upload failed: ${e.message}")
        }

        // 2) Download stream
        val dnMbps = try {
            Socket().use { s ->
                s.connect(InetSocketAddress(serverIp.trim(), port), 3000)
                s.soTimeout = (durMs + 3000L).toInt()
                val os = s.getOutputStream()
                os.write(formatDownloadCommand(durationSec).toByteArray(Charsets.US_ASCII))
                os.flush()
                val ins = s.getInputStream()
                val buf = ByteArray(65536)
                var recvd = 0L
                val dStart = System.nanoTime()
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    recvd += n
                }
                val elapsedSec = ((System.nanoTime() - dStart) / 1_000_000_000.0).coerceAtLeast(0.01)
                (recvd * 8.0) / (elapsedSec * 1_000_000.0)
            }
        } catch (e: Exception) {
            return SpeedTestResult("$serverIp:$port", rttMs = rttMs, uploadMbps = upMbps, error = "Download failed: ${e.message}")
        }

        return SpeedTestResult(
            server = "$serverIp:$port",
            rttMs = rttMs,
            uploadMbps = upMbps,
            downloadMbps = dnMbps
        )
    }
}
