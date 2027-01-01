package io.github.mrlundaa.lanscan.engine

import io.github.mrlundaa.lanscan.model.HostRecord
import io.github.mrlundaa.lanscan.model.NetworkEnvInfo
import io.github.mrlundaa.lanscan.model.ScanMode

/**
 * Offline replacement for live network detection and scanning.
 * Only debug builds provide one (the store-screenshot demo network); release builds always scan the real LAN.
 */
interface ScanDataSource {
    fun detectEnv(): NetworkEnvInfo

    suspend fun runScan(
        targetRange: String,
        env: NetworkEnvInfo?,
        mode: ScanMode,
        onProgress: (Int, String) -> Unit,
        onHostsUpdate: (List<HostRecord>) -> Unit
    ): List<HostRecord>
}
