package io.github.immaghzbad.aetherst.platform

import io.github.immaghzbad.aetherst.shared.net.NetworkActivityEntry
import io.github.immaghzbad.aetherst.shared.net.NetworkActivitySnapshot
import io.github.immaghzbad.aetherst.shared.net.NetworkControlResult
import kotlinx.coroutines.flow.StateFlow

interface NetworkMonitorController {
    val snapshot: StateFlow<NetworkActivitySnapshot>

    fun startMonitoring()
    fun stopMonitoring()
    fun refreshNow()
    fun resetSessionCounters()

    suspend fun endProcess(entry: NetworkActivityEntry): NetworkControlResult
    suspend fun forceStopConnections(entry: NetworkActivityEntry): NetworkControlResult
    suspend fun setAppNetworkBlocked(entry: NetworkActivityEntry, block: Boolean): NetworkControlResult
    suspend fun restoreAllBlocks(): NetworkControlResult
    suspend fun setDeliveryOptimizationLimited(limited: Boolean): NetworkControlResult

    fun openPermissionOrElevationSettings()
    fun openApplicationSettings(entry: NetworkActivityEntry)
}

expect fun getNetworkMonitorController(context: PlatformContext): NetworkMonitorController
