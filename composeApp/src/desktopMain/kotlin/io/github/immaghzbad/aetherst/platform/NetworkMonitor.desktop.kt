package io.github.immaghzbad.aetherst.platform

import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.Elevation
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.net.DeliveryOptimizationLimitState
import io.github.immaghzbad.aetherst.shared.net.NetworkActivityEntry
import io.github.immaghzbad.aetherst.shared.net.NetworkActivitySnapshot
import io.github.immaghzbad.aetherst.shared.net.NetworkConsumerCategory
import io.github.immaghzbad.aetherst.shared.net.NetworkControlResult
import io.github.immaghzbad.aetherst.shared.net.NetworkMeasurementAccuracy
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorAggregator
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorCapabilities
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorPolicies
import io.github.immaghzbad.aetherst.shared.net.NetworkSampleInput
import io.github.immaghzbad.aetherst.shared.net.WinInterfaceCounters
import io.github.immaghzbad.aetherst.shared.net.WindowsEtwTrafficTracker
import io.github.immaghzbad.aetherst.shared.net.WindowsNetworkControl
import io.github.immaghzbad.aetherst.shared.net.WindowsWin32Net
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.atomic.AtomicBoolean

class WindowsNetworkMonitor(private val context: PlatformContext) : NetworkMonitorController {
    private val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
    private val dataDir: File by lazy { File(getSystemUtils(context).getFilesDir()) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val aggregator = NetworkMonitorAggregator()
    private val etwTracker = WindowsEtwTrafficTracker()
    private val json = Json { ignoreUnknownKeys = true }

    private val _snapshot = MutableStateFlow(
        NetworkActivitySnapshot(
            isMonitoring = false,
            capabilities = buildCapabilities(etwActive = false, elevated = false)
        )
    )
    override val snapshot: StateFlow<NetworkActivitySnapshot> = _snapshot.asStateFlow()

    private val monitoringFlag = AtomicBoolean(false)
    private var collectorJob: Job? = null
    private var prevIfCounters: WinInterfaceCounters? = null
    private var prevIfSampleMs: Long = 0L
    private var lastServiceQueryMs: Long = 0L
    private var cachedServicesByPid: Map<Long, List<io.github.immaghzbad.aetherst.shared.net.WinServiceInfo>> = emptyMap()
    private var lastDoStateMs: Long = 0L
    private var cachedDoState: DeliveryOptimizationLimitState = DeliveryOptimizationLimitState.UNKNOWN

    override fun startMonitoring() {
        if (!monitoringFlag.compareAndSet(false, true)) return
        collectorJob?.cancel()
        _snapshot.value = _snapshot.value.copy(isMonitoring = true, isLoading = true)
        collectorJob = scope.launch {
            if (isWindows && WindowsWin32Net.isProcessElevated()) {
                etwTracker.start()
            }
            while (isActive && monitoringFlag.get()) {
                runCatching { collectSample() }.onFailure { t ->
                    LogRepository.w("[NetMon] Collection cycle error: ${t.message}", "NetMon")
                }
                delay(POLL_INTERVAL_MS)
            }
        }
    }

    override fun stopMonitoring() {
        monitoringFlag.set(false)
        collectorJob?.cancel()
        collectorJob = null
        etwTracker.stop()
        _snapshot.value = _snapshot.value.copy(isMonitoring = false, isLoading = false)
    }

    override fun refreshNow() {
        scope.launch {
            collectSample()
        }
    }

    override fun resetSessionCounters() {
        aggregator.reset()
        etwTracker.resetCounters()
        prevIfCounters = null
        prevIfSampleMs = 0L
        _snapshot.value = _snapshot.value.copy(
            entries = emptyList(),
            logicalAppDownloadBps = 0L,
            logicalAppUploadBps = 0L,
            logicalAppSessionDownloadBytes = 0L,
            logicalAppSessionUploadBytes = 0L,
            vpnEngineDownloadBps = 0L,
            vpnEngineUploadBps = 0L,
            vpnEngineSessionDownloadBytes = 0L,
            vpnEngineSessionUploadBytes = 0L
        )
        if (monitoringFlag.get()) refreshNow()
    }

    override suspend fun endProcess(entry: NetworkActivityEntry): NetworkControlResult =
        withContext(Dispatchers.IO) {
            if (!isWindows) return@withContext NetworkControlResult.Unsupported("Windows process control unavailable on this OS.")
            val res = WindowsNetworkControl.endUserProcess(entry)
            if (res is NetworkControlResult.Success) collectSample()
            res
        }

    override suspend fun forceStopConnections(entry: NetworkActivityEntry): NetworkControlResult =
        withContext(Dispatchers.IO) {
            if (!isWindows) return@withContext NetworkControlResult.Unsupported("Windows TCP connection control unavailable on this OS.")
            val res = WindowsNetworkControl.terminateProcessConnections(entry)
            if (res is NetworkControlResult.Success) collectSample()
            res
        }

    override suspend fun setAppNetworkBlocked(entry: NetworkActivityEntry, block: Boolean): NetworkControlResult =
        withContext(Dispatchers.IO) {
            if (!isWindows) return@withContext NetworkControlResult.Unsupported("Windows Firewall control unavailable on this OS.")
            val res = WindowsNetworkControl.setAppNetworkBlocked(dataDir, entry, block)
            if (res is NetworkControlResult.Success) collectSample()
            res
        }

    override suspend fun restoreAllBlocks(): NetworkControlResult =
        withContext(Dispatchers.IO) {
            if (!isWindows) return@withContext NetworkControlResult.Unsupported("Windows Firewall control unavailable on this OS.")
            val res = WindowsNetworkControl.restoreAllFirewallBlocks(dataDir)
            if (res is NetworkControlResult.Success) collectSample()
            res
        }

    override suspend fun setDeliveryOptimizationLimited(limited: Boolean): NetworkControlResult =
        withContext(Dispatchers.IO) {
            if (!isWindows) return@withContext NetworkControlResult.Unsupported("Windows policy unavailable on this OS.")
            val res = WindowsNetworkControl.setDeliveryOptimizationLimited(dataDir, limited)
            lastDoStateMs = 0L
            if (res is NetworkControlResult.Success) collectSample()
            res
        }

    override fun openPermissionOrElevationSettings() {
        if (isWindows && !WindowsWin32Net.isProcessElevated()) {
            Elevation.relaunchElevatedAndExit()
        }
    }

    override fun openApplicationSettings(entry: NetworkActivityEntry) {
        val exe = entry.executablePath ?: return
        val parent = File(exe).parentFile ?: return
        if (isWindows && parent.isDirectory) {
            runCatching {
                ProcessBuilder("explorer.exe", parent.absolutePath).start()
            }
        }
    }

    private fun collectSample() {
        val nowMs = System.currentTimeMillis()
        if (!isWindows) {
            val caps = buildCapabilities(etwActive = false, elevated = false)
            _snapshot.value = aggregator.ingest(emptyList(), nowMs, capabilities = caps, isMonitoring = monitoringFlag.get())
            return
        }

        val elevated = WindowsWin32Net.isProcessElevated()
        val etwActive = etwTracker.isEtwActive
        val etwSnapshot = if (etwActive) etwTracker.snapshot() else emptyMap()
        val sockets = WindowsWin32Net.queryActiveSockets()
        val socketsByPid = sockets.groupBy { it.pid }

        // Refresh SCM active services every 6 seconds to minimize OS handles while catching DoSvc / svchost changes
        if (nowMs - lastServiceQueryMs >= 6_000L || cachedServicesByPid.isEmpty()) {
            cachedServicesByPid = WindowsWin32Net.queryActiveServicesByPid()
            lastServiceQueryMs = nowMs
        }
        if (nowMs - lastDoStateMs >= 10_000L || cachedDoState == DeliveryOptimizationLimitState.UNKNOWN) {
            cachedDoState = WindowsNetworkControl.getDeliveryOptimizationLimitState(dataDir)
            lastDoStateMs = nowMs
        }

        val clashData = queryClashConnections()
        val blockedPaths = WindowsNetworkControl.getBlockedExecutables(dataDir)
        val livePids = WindowsWin32Net.enumerateRunningPids()
        if (etwActive) etwTracker.pruneExitedPids(livePids)

        val currentAppPid = runCatching { ProcessHandle.current().pid() }.getOrDefault(-1L)
        val pidsToInspect = HashSet<Long>(socketsByPid.keys.size + etwSnapshot.keys.size + 16)
        pidsToInspect.addAll(socketsByPid.keys)
        pidsToInspect.addAll(etwSnapshot.keys)
        for ((svcPid, svcs) in cachedServicesByPid) {
            if (svcs.any { it.serviceName.equals("DoSvc", ignoreCase = true) }) {
                pidsToInspect.add(svcPid)
            }
        }

        val samples = ArrayList<NetworkSampleInput>(pidsToInspect.size + 4)
        val seenExePathsInPids = HashSet<String>()

        for (pid in pidsToInspect) {
            val pidSockets = socketsByPid[pid].orEmpty()
            val etwPair = etwSnapshot[pid]
            val services = cachedServicesByPid[pid].orEmpty()
            val hasDoSvc = services.any { it.serviceName.equals("DoSvc", ignoreCase = true) }

            // Skip processes with zero ETW bytes, zero active sockets, and not DoSvc / VPN engine
            val meta = WindowsWin32Net.queryProcessMetadata(pid) ?: continue
            val exeLeaf = meta.imageName.lowercase()
            val normalizedExe = meta.imagePath?.lowercase()?.replace('/', '\\')
            if (normalizedExe != null) seenExePathsInPids.add(normalizedExe)

            val isVpnEngine = pid == currentAppPid ||
                NetworkMonitorPolicies.isVpnEngineImage(meta.imagePath ?: meta.imageName)
            val isSharedSvchost = exeLeaf == "svchost.exe" && services.size > 1
            val isServiceProcess = services.isNotEmpty() || pid <= 4L || exeLeaf == "svchost.exe"
            val category = when {
                isVpnEngine -> NetworkConsumerCategory.VPN_ENGINE
                isServiceProcess -> NetworkConsumerCategory.SYSTEM_SERVICE
                else -> NetworkConsumerCategory.USER_APP
            }

            // Find matching Clash API traffic for this executable when Sing-box router is active
            val clashByExe = normalizedExe?.let { clashData.byExePath[it] }
                ?: clashData.byProcessName[exeLeaf]

            val hasActiveSockets = pidSockets.any { it.isEstablishedOrActive }
            val hasExternalSockets = pidSockets.any { !it.isLoopback && it.remoteEndpoint.isNotBlank() }

            // Avoid double-counting: prioritize ETW -> Clash API -> Process I/O fallback
            val cumulativeRx: Long
            val cumulativeTx: Long
            val isSessionScoped: Boolean
            val trafficSource: String
            val accuracy: NetworkMeasurementAccuracy
            val accuracyDetail: String

            when {
                etwActive && etwPair != null -> {
                    cumulativeRx = etwPair.first
                    cumulativeTx = etwPair.second
                    isSessionScoped = true
                    trafficSource = if (clashByExe != null) "ETW Kernel + Clash Router" else "ETW Kernel-Network"
                    accuracy = NetworkMeasurementAccuracy.EXACT_ETW
                    accuracyDetail = "Kernel TCP/UDP packet metadata attribution for PID $pid."
                }
                clashByExe != null -> {
                    cumulativeRx = clashByExe.downloadBytes
                    cumulativeTx = clashByExe.uploadBytes
                    isSessionScoped = true
                    trafficSource = "Sing-box Router (Clash API)"
                    accuracy = NetworkMeasurementAccuracy.ROUTER_SOCKET_ATTRIBUTED
                    accuracyDetail = "Attributed per-application connections inside local Sing-box router."
                }
                hasActiveSockets && (meta.ioReadBytes > 0L || meta.ioWriteBytes > 0L) -> {
                    cumulativeRx = meta.ioReadBytes
                    cumulativeTx = meta.ioWriteBytes
                    isSessionScoped = false
                    trafficSource = "Socket Owner + Process I/O"
                    accuracy = NetworkMeasurementAccuracy.PROCESS_IO_ESTIMATE
                    accuracyDetail = "Non-admin Process I/O counter (includes disk/pipe + network I/O; elevate to Admin for exact ETW)."
                }
                else -> {
                    cumulativeRx = 0L
                    cumulativeTx = 0L
                    isSessionScoped = false
                    trafficSource = if (hasActiveSockets) "Active Sockets (Idle/Burst)" else "Idle Service"
                    accuracy = if (elevated && etwActive) NetworkMeasurementAccuracy.EXACT_ETW else NetworkMeasurementAccuracy.RESTRICTED
                    accuracyDetail = "Socket ownership tracked; byte counter unavailable or zero in current window."
                }
            }

            val remotePreviews = LinkedHashSet<String>()
            clashByExe?.hosts?.forEach { if (remotePreviews.size < 3) remotePreviews.add(it) }
            for (s in pidSockets) {
                if (remotePreviews.size >= 3) break
                if (s.remoteEndpoint.isNotBlank() && !s.isLoopback) {
                    remotePreviews.add(s.remoteEndpoint)
                }
            }

            val (displayName, secondaryLabel) = formatNames(
                meta = meta,
                services = services,
                isSharedSvchost = isSharedSvchost,
                hasDoSvc = hasDoSvc,
                isVpnEngine = isVpnEngine
            )

            val isBlocked = normalizedExe != null && normalizedExe in blockedPaths
            val isProtected = NetworkMonitorPolicies.isProtectedFromProcessKill(
                pid = pid,
                currentAppPid = currentAppPid,
                imageNameOrPath = meta.imagePath ?: meta.imageName,
                category = category,
                isSharedServiceHost = isSharedSvchost
            )

            // Skip completely dormant PIDs with zero connections, zero traffic, and not blocked/DoSvc
            if (pidSockets.isEmpty() && cumulativeRx == 0L && cumulativeTx == 0L && !hasDoSvc && !isBlocked && !isVpnEngine) {
                continue
            }

            samples.add(
                NetworkSampleInput(
                    id = "win:$pid:${meta.startEpochMs ?: 0L}",
                    displayName = displayName,
                    secondaryLabel = secondaryLabel,
                    executablePath = meta.imagePath,
                    pid = pid,
                    processStartEpochMs = meta.startEpochMs,
                    category = category,
                    cumulativeRxBytes = cumulativeRx,
                    cumulativeTxBytes = cumulativeTx,
                    historicalRxBytes = if (!isSessionScoped && meta.ioReadBytes > 0L) meta.ioReadBytes else null,
                    historicalTxBytes = if (!isSessionScoped && meta.ioWriteBytes > 0L) meta.ioWriteBytes else null,
                    isCumulativeSessionScoped = isSessionScoped,
                    trafficSource = trafficSource,
                    accuracy = accuracy,
                    accuracyDetail = accuracyDetail,
                    activeConnections = if (hasExternalSockets) pidSockets.count { !it.isLoopback } else pidSockets.size,
                    remoteEndpointsPreview = remotePreviews.toList(),
                    isRunning = pid in livePids || pid <= 4L,
                    isSharedServiceHost = isSharedSvchost,
                    isDeliveryOptimization = hasDoSvc,
                    isProtectedFromKill = isProtected,
                    isNetworkBlocked = isBlocked,
                    blockStateLabel = if (isBlocked) "Windows Firewall Block" else null
                )
            )
        }

        // Compute Physical NIC speeds & unattributed delta when NIC counters are available
        val ifCounters = WindowsWin32Net.queryInterfaceOctets()
        var physRxBps: Long? = null
        var physTxBps: Long? = null
        val prevIf = prevIfCounters
        if (ifCounters != null && prevIf != null && nowMs > prevIfSampleMs && ifCounters.hasActivePhysical) {
            val dtMs = (nowMs - prevIfSampleMs).coerceAtLeast(1L)
            val dRx = (ifCounters.nonLoopbackPhysicalRxBytes - prevIf.nonLoopbackPhysicalRxBytes).coerceAtLeast(0L)
            val dTx = (ifCounters.nonLoopbackPhysicalTxBytes - prevIf.nonLoopbackPhysicalTxBytes).coerceAtLeast(0L)
            physRxBps = (dRx * 1000L) / dtMs
            physTxBps = (dTx * 1000L) / dtMs
        }
        if (ifCounters != null) {
            prevIfCounters = ifCounters
            prevIfSampleMs = nowMs
        }

        // Surface blocked apps that aren't currently running so the user can always find and unblock them
        for (blockedExe in blockedPaths) {
            if (blockedExe !in seenExePathsInPids) {
                val leaf = blockedExe.substringAfterLast('\\')
                samples.add(
                    NetworkSampleInput(
                        id = "blocked:$blockedExe",
                        displayName = leaf,
                        secondaryLabel = "Not running (Firewall Block active)",
                        executablePath = blockedExe,
                        category = NetworkConsumerCategory.USER_APP,
                        trafficSource = "Windows Firewall Policy",
                        accuracy = NetworkMeasurementAccuracy.RESTRICTED,
                        isRunning = false,
                        isProtectedFromKill = true,
                        isNetworkBlocked = true,
                        blockStateLabel = "Windows Firewall Block"
                    )
                )
            }
        }

        val caps = buildCapabilities(etwActive = etwActive, elevated = elevated)
        val firstPass = aggregator.ingest(
            samples = samples,
            nowMs = nowMs,
            physicalInterfaceRxBps = physRxBps,
            physicalInterfaceTxBps = physTxBps,
            capabilities = caps,
            doLimitState = cachedDoState,
            isMonitoring = monitoringFlag.get()
        )
        _snapshot.value = firstPass
    }

    private fun formatNames(
        meta: io.github.immaghzbad.aetherst.shared.net.WinProcessMeta,
        services: List<io.github.immaghzbad.aetherst.shared.net.WinServiceInfo>,
        isSharedSvchost: Boolean,
        hasDoSvc: Boolean,
        isVpnEngine: Boolean
    ): Pair<String, String?> {
        if (isVpnEngine) {
            val friendly = when {
                meta.imageName.equals("aether.exe", true) -> "Aether Core Tunnel Engine"
                meta.imageName.equals("sing-box.exe", true) -> "Sing-box Routing & WG Core"
                meta.imageName.equals("hev-socks5-tunnel.exe", true) -> "HEV SOCKS5-TUN Adapter Engine"
                meta.imageName.equals("psiphon-tunnel-core.exe", true) -> "Psiphon Tunnel Engine"
                meta.imageName.equals("cloak.exe", true) -> "Cloak Pluggable Transport"
                meta.imageName.contains("aetherst", true) || meta.imageName.startsWith("java", true) -> "AetherST Client UI/Relay"
                else -> meta.imageName
            }
            return friendly to "AetherST Tunnel Transport (${meta.imageName})"
        }
        if (hasDoSvc) {
            return if (isSharedSvchost) {
                val others = services.joinToString(", ") { it.serviceName }
                "Delivery Optimization Host (Shared svchost)" to "Hosts DoSvc + ${services.size - 1} service(s): $others"
            } else {
                "Delivery Optimization (DoSvc)" to "Windows Update / Store P2P Delivery Service"
            }
        }
        if (isSharedSvchost) {
            val preview = services.take(3).joinToString(", ") { it.serviceName } +
                if (services.size > 3) " +${services.size - 3} more" else ""
            return "Service Host (svchost.exe)" to "Shared host (${services.size} services): $preview"
        }
        if (services.size == 1) {
            val svc = services.first()
            return svc.displayName to "Service ${svc.serviceName} (${meta.imageName})"
        }
        val cleanName = meta.imageName.removeSuffix(".exe").removeSuffix(".EXE")
            .replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
        return cleanName to meta.imagePath
    }

    private data class ClashAppStats(
        val uploadBytes: Long,
        val downloadBytes: Long,
        val hosts: Set<String>
    )

    private data class ClashQueryResult(
        val byExePath: Map<String, ClashAppStats>,
        val byProcessName: Map<String, ClashAppStats>
    )

    private fun queryClashConnections(): ClashQueryResult {
        val port = DesktopRoutingManager.getActiveClashApiPort()
        if (port <= 0) return ClashQueryResult(emptyMap(), emptyMap())
        return try {
            val url = URI("http://127.0.0.1:$port/connections").toURL()
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 400
                readTimeout = 600
                requestMethod = "GET"
            }
            try {
                if (conn.responseCode !in 200..299) return ClashQueryResult(emptyMap(), emptyMap())
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val root = json.parseToJsonElement(body).jsonObject
                val conns = root["connections"]?.jsonArray ?: return ClashQueryResult(emptyMap(), emptyMap())

                val byPath = HashMap<String, Triple<Long, Long, MutableSet<String>>>()
                val byName = HashMap<String, Triple<Long, Long, MutableSet<String>>>()

                for (item in conns) {
                    val obj = item.jsonObject
                    val up = obj["upload"]?.jsonPrimitive?.longOrNull ?: 0L
                    val down = obj["download"]?.jsonPrimitive?.longOrNull ?: 0L
                    val meta = obj["metadata"]?.jsonObject ?: continue
                    val procPath = meta["processPath"]?.jsonPrimitive?.content?.trim().orEmpty()
                    val procName = procPath.replace('/', '\\').substringAfterLast('\\').ifBlank {
                        meta["process"]?.jsonPrimitive?.content?.trim().orEmpty()
                    }
                    val host = meta["host"]?.jsonPrimitive?.content?.trim()
                        ?.takeIf { it.isNotEmpty() }
                        ?: meta["destinationIP"]?.jsonPrimitive?.content?.trim().orEmpty()

                    if (procPath.isNotEmpty()) {
                        val key = procPath.lowercase().replace('/', '\\')
                        val prev = byPath[key]
                        if (prev == null) {
                            val set = LinkedHashSet<String>().apply { if (host.isNotEmpty()) add(host) }
                            byPath[key] = Triple(up, down, set)
                        } else {
                            if (host.isNotEmpty() && prev.third.size < 3) prev.third.add(host)
                            byPath[key] = Triple(prev.first + up, prev.second + down, prev.third)
                        }
                    }
                    if (procName.isNotEmpty()) {
                        val key = procName.lowercase()
                        val prev = byName[key]
                        if (prev == null) {
                            val set = LinkedHashSet<String>().apply { if (host.isNotEmpty()) add(host) }
                            byName[key] = Triple(up, down, set)
                        } else {
                            if (host.isNotEmpty() && prev.third.size < 3) prev.third.add(host)
                            byName[key] = Triple(prev.first + up, prev.second + down, prev.third)
                        }
                    }
                }
                ClashQueryResult(
                    byExePath = byPath.mapValues { ClashAppStats(it.value.first, it.value.second, it.value.third) },
                    byProcessName = byName.mapValues { ClashAppStats(it.value.first, it.value.second, it.value.third) }
                )
            } finally {
                conn.disconnect()
            }
        } catch (_: Throwable) {
            ClashQueryResult(emptyMap(), emptyMap())
        }
    }

    private fun buildCapabilities(etwActive: Boolean, elevated: Boolean): NetworkMonitorCapabilities {
        val summary = when {
            etwActive -> "Kernel ETW (Microsoft-Windows-Kernel-Network) + IP Helper + Services active"
            elevated -> "Admin IP Helper + Sing-box Clash Router + Process I/O (ETW fallback)"
            else -> "Standard user mode: IP Helper Sockets + Sing-box Router + Process I/O estimate"
        }
        return NetworkMonitorCapabilities(
            isMonitoringSupported = isWindows,
            isElevatedOrGranted = elevated,
            permissionTitle = if (elevated) "Administrator ETW & Firewall Controls Ready" else "Standard User Mode (Non-Admin)",
            permissionExplanation = if (elevated) {
                "Kernel ETW network byte accounting and reversible Windows Firewall / Delivery Optimization controls are enabled."
            } else {
                "Exact kernel ETW accounting, Windows Firewall app blocking, and Delivery Optimization policy controls require Administrator privileges. Current view uses Sing-box Clash connections and Process I/O estimates where sockets are active."
            },
            canRequestPermissionOrElevation = !elevated,
            canEndProcess = true,
            canBlockAppFirewall = elevated,
            canOpenAppSettings = true,
            canControlDeliveryOptimization = true,
            attributionSummary = summary,
            defaultPollIntervalMs = POLL_INTERVAL_MS
        )
    }

    private companion object {
        const val POLL_INTERVAL_MS = 2_000L
    }
}

actual fun getNetworkMonitorController(context: PlatformContext): NetworkMonitorController =
    WindowsNetworkMonitor(context)
