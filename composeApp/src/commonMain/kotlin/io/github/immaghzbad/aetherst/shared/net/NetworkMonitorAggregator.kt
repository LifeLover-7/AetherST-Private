package io.github.immaghzbad.aetherst.shared.net

/**
 * Raw monotonic observation sampled from Windows or Android network telemetry for one consumer.
 */
data class NetworkSampleInput(
    val id: String,
    val displayName: String,
    val secondaryLabel: String? = null,
    val executablePath: String? = null,
    val packageName: String? = null,
    val pid: Long? = null,
    val uid: Int? = null,
    val processStartEpochMs: Long? = null,
    val category: NetworkConsumerCategory = NetworkConsumerCategory.USER_APP,
    val cumulativeRxBytes: Long = 0L,
    val cumulativeTxBytes: Long = 0L,
    val historicalRxBytes: Long? = null,
    val historicalTxBytes: Long? = null,
    val isCumulativeSessionScoped: Boolean = false,
    val trafficSource: String = "",
    val accuracy: NetworkMeasurementAccuracy = NetworkMeasurementAccuracy.UNATTRIBUTED,
    val accuracyDetail: String? = null,
    val activeConnections: Int = 0,
    val remoteEndpointsPreview: List<String> = emptyList(),
    val isRunning: Boolean = true,
    val isSharedServiceHost: Boolean = false,
    val isDeliveryOptimization: Boolean = false,
    val isProtectedFromKill: Boolean = false,
    val isNetworkBlocked: Boolean = false,
    val blockStateLabel: String? = null
)

/**
 * Stateful, bounded session aggregator that converts monotonic byte counters into live rates and
 * session totals while safely handling PID reuse, exited processes, and VPN double-count avoidance.
 */
class NetworkMonitorAggregator(
    private val maxRetainedExitedEntries: Int = 200
) {
    private data class TrackedState(
        var entry: NetworkActivityEntry,
        var processStartEpochMs: Long?,
        var lastRawRxBytes: Long,
        var lastRawTxBytes: Long,
        var smoothedRxBps: Double = 0.0,
        var smoothedTxBps: Double = 0.0,
        var lastSampleMs: Long
    )

    private val tracked = LinkedHashMap<String, TrackedState>()

    @Synchronized
    fun reset() {
        tracked.clear()
    }

    @Synchronized
    fun ingest(
        samples: List<NetworkSampleInput>,
        nowMs: Long,
        physicalInterfaceRxBps: Long? = null,
        physicalInterfaceTxBps: Long? = null,
        capabilities: NetworkMonitorCapabilities = NetworkMonitorCapabilities(),
        doLimitState: DeliveryOptimizationLimitState = DeliveryOptimizationLimitState.UNKNOWN,
        isMonitoring: Boolean = true,
        statusBannerMessage: String? = null
    ): NetworkActivitySnapshot {
        val seenIds = HashSet<String>(samples.size * 2 + 4)

        for (sample in samples) {
            seenIds.add(sample.id)
            val safeRx = sample.cumulativeRxBytes.coerceAtLeast(0L)
            val safeTx = sample.cumulativeTxBytes.coerceAtLeast(0L)
            val existing = tracked[sample.id]

            if (existing == null) {
                val initialSessionRx = if (sample.isCumulativeSessionScoped) safeRx else 0L
                val initialSessionTx = if (sample.isCumulativeSessionScoped) safeTx else 0L
                val initialEntry = NetworkActivityEntry(
                    id = sample.id,
                    displayName = sample.displayName,
                    secondaryLabel = sample.secondaryLabel,
                    executablePath = sample.executablePath,
                    packageName = sample.packageName,
                    pid = sample.pid,
                    uid = sample.uid,
                    category = sample.category,
                    downloadRateBps = 0L,
                    uploadRateBps = 0L,
                    sessionDownloadBytes = initialSessionRx,
                    sessionUploadBytes = initialSessionTx,
                    historicalDownloadBytes = sample.historicalRxBytes,
                    historicalUploadBytes = sample.historicalTxBytes,
                    trafficSource = sample.trafficSource,
                    accuracy = sample.accuracy,
                    accuracyDetail = sample.accuracyDetail,
                    activeConnections = sample.activeConnections,
                    remoteEndpointsPreview = sample.remoteEndpointsPreview,
                    isRunning = sample.isRunning,
                    isSharedServiceHost = sample.isSharedServiceHost,
                    isDeliveryOptimization = sample.isDeliveryOptimization,
                    isProtectedFromKill = sample.isProtectedFromKill,
                    isNetworkBlocked = sample.isNetworkBlocked,
                    blockStateLabel = sample.blockStateLabel,
                    lastUpdatedMs = nowMs
                )
                tracked[sample.id] = TrackedState(
                    entry = initialEntry,
                    processStartEpochMs = sample.processStartEpochMs,
                    lastRawRxBytes = safeRx,
                    lastRawTxBytes = safeTx,
                    lastSampleMs = nowMs
                )
            } else {
                val pidReused = sample.processStartEpochMs != null &&
                    existing.processStartEpochMs != null &&
                    sample.processStartEpochMs != existing.processStartEpochMs
                val counterReset = safeRx < existing.lastRawRxBytes || safeTx < existing.lastRawTxBytes
                val elapsedMs = (nowMs - existing.lastSampleMs).coerceAtLeast(1L)

                val deltaRx = if (pidReused || counterReset) {
                    if (sample.isCumulativeSessionScoped) safeRx else 0L
                } else {
                    safeRx - existing.lastRawRxBytes
                }
                val deltaTx = if (pidReused || counterReset) {
                    if (sample.isCumulativeSessionScoped) safeTx else 0L
                } else {
                    safeTx - existing.lastRawTxBytes
                }

                val instantRxBps = (deltaRx.toDouble() * 1000.0) / elapsedMs.toDouble()
                val instantTxBps = (deltaTx.toDouble() * 1000.0) / elapsedMs.toDouble()

                // Exponential smoothing with instant snap-down when zero for responsive UI without jitter.
                existing.smoothedRxBps = when {
                    !sample.isRunning -> 0.0
                    instantRxBps <= 0.0 -> existing.smoothedRxBps * 0.25
                    existing.smoothedRxBps <= 1.0 -> instantRxBps
                    else -> existing.smoothedRxBps * 0.35 + instantRxBps * 0.65
                }
                existing.smoothedTxBps = when {
                    !sample.isRunning -> 0.0
                    instantTxBps <= 0.0 -> existing.smoothedTxBps * 0.25
                    existing.smoothedTxBps <= 1.0 -> instantTxBps
                    else -> existing.smoothedTxBps * 0.35 + instantTxBps * 0.65
                }

                val newSessionRx = if (sample.isCumulativeSessionScoped) {
                    safeRx
                } else {
                    existing.entry.sessionDownloadBytes + deltaRx
                }
                val newSessionTx = if (sample.isCumulativeSessionScoped) {
                    safeTx
                } else {
                    existing.entry.sessionUploadBytes + deltaTx
                }

                existing.processStartEpochMs = sample.processStartEpochMs ?: existing.processStartEpochMs
                existing.lastRawRxBytes = safeRx
                existing.lastRawTxBytes = safeTx
                existing.lastSampleMs = nowMs

                existing.entry = existing.entry.copy(
                    displayName = sample.displayName,
                    secondaryLabel = sample.secondaryLabel,
                    executablePath = sample.executablePath ?: existing.entry.executablePath,
                    packageName = sample.packageName ?: existing.entry.packageName,
                    pid = sample.pid,
                    uid = sample.uid,
                    category = sample.category,
                    downloadRateBps = existing.smoothedRxBps.toLong().coerceAtLeast(0L).let { if (it < 8L && deltaRx == 0L) 0L else it },
                    uploadRateBps = existing.smoothedTxBps.toLong().coerceAtLeast(0L).let { if (it < 8L && deltaTx == 0L) 0L else it },
                    sessionDownloadBytes = newSessionRx,
                    sessionUploadBytes = newSessionTx,
                    historicalDownloadBytes = sample.historicalRxBytes ?: existing.entry.historicalDownloadBytes,
                    historicalUploadBytes = sample.historicalTxBytes ?: existing.entry.historicalUploadBytes,
                    trafficSource = sample.trafficSource,
                    accuracy = sample.accuracy,
                    accuracyDetail = sample.accuracyDetail,
                    activeConnections = sample.activeConnections,
                    remoteEndpointsPreview = sample.remoteEndpointsPreview,
                    isRunning = sample.isRunning,
                    isSharedServiceHost = sample.isSharedServiceHost,
                    isDeliveryOptimization = sample.isDeliveryOptimization,
                    isProtectedFromKill = sample.isProtectedFromKill,
                    isNetworkBlocked = sample.isNetworkBlocked,
                    blockStateLabel = sample.blockStateLabel,
                    lastUpdatedMs = nowMs
                )
            }
        }

        // Mark missing running processes as exited and zero out live rates so historical session usage stays visible.
        for ((id, state) in tracked) {
            if (id !in seenIds && (state.entry.isRunning || state.entry.downloadRateBps > 0L || state.entry.uploadRateBps > 0L)) {
                state.smoothedRxBps = 0.0
                state.smoothedTxBps = 0.0
                state.entry = state.entry.copy(
                    isRunning = false,
                    downloadRateBps = 0L,
                    uploadRateBps = 0L,
                    activeConnections = 0,
                    remoteEndpointsPreview = emptyList()
                )
            }
        }

        trimExitedEntriesIfNeeded()

        val allEntries = tracked.values.map { it.entry }
        val logicalEntries = allEntries.filter { it.category != NetworkConsumerCategory.VPN_ENGINE }
        val vpnEntries = allEntries.filter { it.category == NetworkConsumerCategory.VPN_ENGINE }

        return NetworkActivitySnapshot(
            isMonitoring = isMonitoring,
            isLoading = false,
            capabilities = capabilities,
            entries = allEntries,
            logicalAppDownloadBps = logicalEntries.sumOf { it.downloadRateBps },
            logicalAppUploadBps = logicalEntries.sumOf { it.uploadRateBps },
            logicalAppSessionDownloadBytes = logicalEntries.sumOf { it.sessionDownloadBytes },
            logicalAppSessionUploadBytes = logicalEntries.sumOf { it.sessionUploadBytes },
            vpnEngineDownloadBps = vpnEntries.sumOf { it.downloadRateBps },
            vpnEngineUploadBps = vpnEntries.sumOf { it.uploadRateBps },
            vpnEngineSessionDownloadBytes = vpnEntries.sumOf { it.sessionDownloadBytes },
            vpnEngineSessionUploadBytes = vpnEntries.sumOf { it.sessionUploadBytes },
            physicalInterfaceDownloadBps = physicalInterfaceRxBps,
            physicalInterfaceUploadBps = physicalInterfaceTxBps,
            doLimitState = doLimitState,
            lastUpdatedMs = nowMs,
            statusBannerMessage = statusBannerMessage
        )
    }

    private fun trimExitedEntriesIfNeeded() {
        val exited = tracked.entries.filter { !it.value.entry.isRunning }
        val excess = exited.size - maxRetainedExitedEntries
        if (excess <= 0) return
        val toRemove = exited
            .sortedWith(
                compareBy<Map.Entry<String, TrackedState>> { it.value.entry.sessionTotalBytes > 0L }
                    .thenBy { it.value.lastSampleMs }
                    .thenBy { it.value.entry.sessionTotalBytes }
            )
            .take(excess)
            .map { it.key }
        for (key in toRemove) {
            tracked.remove(key)
        }
    }

    companion object {
        fun filterAndSort(
            entries: List<NetworkActivityEntry>,
            query: String,
            categoryFilter: NetworkCategoryFilter,
            sortBy: NetworkMonitorSortBy
        ): List<NetworkActivityEntry> {
            val cleanQuery = query.trim().lowercase()
            val filtered = entries.asSequence()
                .filter { entry ->
                    when (categoryFilter) {
                        NetworkCategoryFilter.ALL -> true
                        NetworkCategoryFilter.USER_APP -> entry.category == NetworkConsumerCategory.USER_APP
                        NetworkCategoryFilter.SYSTEM_SERVICE -> entry.category == NetworkConsumerCategory.SYSTEM_SERVICE
                        NetworkCategoryFilter.VPN_ENGINE -> entry.category == NetworkConsumerCategory.VPN_ENGINE
                        NetworkCategoryFilter.UNATTRIBUTED -> entry.category == NetworkConsumerCategory.UNATTRIBUTED
                        NetworkCategoryFilter.BLOCKED_ONLY -> entry.isNetworkBlocked
                    }
                }
                .filter { entry ->
                    if (cleanQuery.isEmpty()) return@filter true
                    entry.displayName.lowercase().contains(cleanQuery) ||
                        (entry.secondaryLabel?.lowercase()?.contains(cleanQuery) == true) ||
                        (entry.executablePath?.lowercase()?.contains(cleanQuery) == true) ||
                        (entry.packageName?.lowercase()?.contains(cleanQuery) == true) ||
                        (entry.pid?.toString()?.contains(cleanQuery) == true) ||
                        (entry.uid?.toString()?.contains(cleanQuery) == true) ||
                        entry.remoteEndpointsPreview.any { it.lowercase().contains(cleanQuery) }
                }

            val comparator = when (sortBy) {
                NetworkMonitorSortBy.TOTAL_RATE -> compareByDescending<NetworkActivityEntry> { it.totalRateBps }
                    .thenByDescending { it.sessionTotalBytes }
                    .thenByDescending { it.isRunning }
                    .thenBy { it.displayName.lowercase() }
                NetworkMonitorSortBy.DOWNLOAD_RATE -> compareByDescending<NetworkActivityEntry> { it.downloadRateBps }
                    .thenByDescending { it.sessionDownloadBytes }
                    .thenBy { it.displayName.lowercase() }
                NetworkMonitorSortBy.UPLOAD_RATE -> compareByDescending<NetworkActivityEntry> { it.uploadRateBps }
                    .thenByDescending { it.sessionUploadBytes }
                    .thenBy { it.displayName.lowercase() }
                NetworkMonitorSortBy.SESSION_TOTAL -> compareByDescending<NetworkActivityEntry> { it.sessionTotalBytes }
                    .thenByDescending { it.totalRateBps }
                    .thenBy { it.displayName.lowercase() }
            }

            return filtered.sortedWith(comparator).toList()
        }
    }
}
