package io.github.immaghzbad.aetherst.platform

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.net.Uri
import android.os.Build
import android.os.Process
import android.provider.Settings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.net.NetworkActivityEntry
import io.github.immaghzbad.aetherst.shared.net.NetworkActivitySnapshot
import io.github.immaghzbad.aetherst.shared.net.NetworkConsumerCategory
import io.github.immaghzbad.aetherst.shared.net.NetworkControlResult
import io.github.immaghzbad.aetherst.shared.net.NetworkMeasurementAccuracy
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorAggregator
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorCapabilities
import io.github.immaghzbad.aetherst.shared.net.NetworkSampleInput
import io.github.immaghzbad.aetherst.shared.platform.Bridge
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
import java.util.concurrent.atomic.AtomicBoolean

class AndroidNetworkMonitor(private val platformContext: PlatformContext) : NetworkMonitorController {
    private val appContext: Context? get() = platformContext.context?.applicationContext ?: platformContext.context
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val aggregator = NetworkMonitorAggregator()

    private val _snapshot = MutableStateFlow(
        NetworkActivitySnapshot(
            isMonitoring = false,
            capabilities = buildCapabilities(hasUsageAccess = false, hasLiveTunPerUid = false)
        )
    )
    override val snapshot: StateFlow<NetworkActivitySnapshot> = _snapshot.asStateFlow()

    private val monitoringFlag = AtomicBoolean(false)
    private var collectorJob: Job? = null
    private var cachedUidInfo: Map<Int, AppUidMeta> = emptyMap()
    private var lastAppMetaRefreshMs: Long = 0L

    private data class AppUidMeta(
        val uid: Int,
        val label: String,
        val packageName: String?,
        val packageNames: Set<String>,
        val isSystemApp: Boolean
    )

    override fun startMonitoring() {
        if (!monitoringFlag.compareAndSet(false, true)) return
        collectorJob?.cancel()
        _snapshot.value = _snapshot.value.copy(isMonitoring = true, isLoading = true)
        collectorJob = scope.launch {
            while (isActive && monitoringFlag.get()) {
                runCatching { collectSample() }.onFailure { t ->
                    LogRepository.w("[NetMon-Android] Collection cycle error: ${t.message}", "NetMon")
                }
                // Adaptive interval: faster when SOCKS-TUN per-UID live counters are active, slower when using delayed UsageStats buckets
                val intervalMs = if (Bridge.getTunPerUidTraffic != null) LIVE_TUN_POLL_MS else USAGE_STATS_POLL_MS
                delay(intervalMs)
            }
        }
    }

    override fun stopMonitoring() {
        monitoringFlag.set(false)
        collectorJob?.cancel()
        collectorJob = null
        _snapshot.value = _snapshot.value.copy(isMonitoring = false, isLoading = false)
    }

    override fun refreshNow() {
        scope.launch {
            collectSample()
        }
    }

    override fun resetSessionCounters() {
        aggregator.reset()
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
        NetworkControlResult.Unsupported(
            "Android does not permit third-party apps to terminate other apps cleanly without root; use Open App Settings to manage or Force Stop."
        )

    override suspend fun forceStopConnections(entry: NetworkActivityEntry): NetworkControlResult =
        withContext(Dispatchers.IO) {
            val ctx = appContext ?: return@withContext NetworkControlResult.Failure("Android context unavailable.")
            val uid = entry.uid
                ?: return@withContext NetworkControlResult.Unsupported("No Android UID available for '${entry.displayName}'.")
            if (uid == Process.myUid() || uid < Process.FIRST_APPLICATION_UID || entry.category == NetworkConsumerCategory.VPN_ENGINE) {
                return@withContext NetworkControlResult.DeniedOrProtected(
                    "Protected system service or AetherST VPN transport connections cannot be dropped."
                )
            }
            val cfg = AetherConfigRepository.getInstance(getSettings(platformContext)).config.value
            val status = io.github.immaghzbad.aetherst.shared.core.ConnectionController.status.value
            val isVpnActive = status == ConnectionStatus.RUNNING || status == ConnectionStatus.TUN_ACTIVE
            val dropHook = Bridge.dropTunUidConnections
            if (cfg.tunnelEngine.name == "SOCKS_TUN_BRIDGE" && isVpnActive && dropHook != null) {
                val dropped = runCatching { dropHook(uid) }.getOrDefault(0)
                collectSample()
                if (dropped > 0) {
                    NetworkControlResult.Success("Force-closed $dropped active tunnel flow(s) for '${entry.displayName}'.")
                } else {
                    NetworkControlResult.Success("No active flows open in SOCKS-TUN Bridge for '${entry.displayName}'.")
                }
            } else {
                NetworkControlResult.RequiresSettings(
                    "Live per-flow disconnect requires SOCKS-TUN Bridge mode while VPN is connected, or use Open App Settings -> Force Stop."
                )
            }
        }

    override suspend fun setAppNetworkBlocked(entry: NetworkActivityEntry, block: Boolean): NetworkControlResult {
        val ctx = appContext ?: return NetworkControlResult.Failure("Android context unavailable.")
        val pkg = entry.packageName?.takeIf { it.isNotBlank() && it != ctx.packageName }
            ?: return NetworkControlResult.DeniedOrProtected("Cannot block AetherST's own package or system pseudo-UID.")

        val cfg = AetherConfigRepository.getInstance(getSettings(platformContext)).config.value
        val status = io.github.immaghzbad.aetherst.shared.core.ConnectionController.status.value
        val isVpnActive = status == ConnectionStatus.RUNNING || status == ConnectionStatus.TUN_ACTIVE

        // Strictly never present VpnService split-tunneling exclusion as internet blocking.
        if (cfg.tunnelEngine.name == "SOCKS_TUN_BRIDGE") {
            val updatedBlocked = if (block) cfg.blockedPackages + pkg else cfg.blockedPackages - pkg
            AetherConfigRepository.getInstance(getSettings(platformContext)).updateConfig(
                cfg.copy(blockedPackages = updatedBlocked)
            )
            return if (isVpnActive) {
                NetworkControlResult.Success(
                    if (block) "Dropped in active SOCKS-TUN Bridge while AetherST VPN stays connected."
                    else "Removed SOCKS-TUN packet drop for $pkg."
                )
            } else {
                NetworkControlResult.Success(
                    if (block) "Saved to SOCKS-TUN block list (applies only when AetherST VPN is active in SOCKS-TUN Bridge mode)."
                    else "Removed from SOCKS-TUN block list."
                )
            }
        }
        return NetworkControlResult.Unsupported(
            "Android VpnService split-tunneling cannot block an app's direct internet access cleanly. Switch TUN engine to SOCKS-TUN Bridge (applies while VPN is active) or use OS Data Usage in App Settings."
        )
    }

    override suspend fun restoreAllBlocks(): NetworkControlResult {
        val repo = AetherConfigRepository.getInstance(getSettings(platformContext))
        val cfg = repo.config.value
        if (cfg.blockedPackages.isEmpty()) return NetworkControlResult.Success("No active app drops in SOCKS-TUN Bridge.")
        repo.updateConfig(cfg.copy(blockedPackages = emptySet()))
        return NetworkControlResult.Success("Cleared all SOCKS-TUN Bridge blocked packages.")
    }

    override suspend fun setDeliveryOptimizationLimited(limited: Boolean): NetworkControlResult =
        NetworkControlResult.Unsupported("Delivery Optimization is Windows-only.")

    override fun openPermissionOrElevationSettings() {
        val ctx = appContext ?: return
        runCatching {
            val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                data = Uri.parse("package:${ctx.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            ctx.startActivity(intent)
        }.onFailure {
            runCatching {
                val fallback = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                ctx.startActivity(fallback)
            }
        }
    }

    override fun openApplicationSettings(entry: NetworkActivityEntry) {
        val ctx = appContext ?: return
        val pkg = entry.packageName?.takeIf { it.isNotBlank() } ?: ctx.packageName
        runCatching {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$pkg")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            ctx.startActivity(intent)
        }
    }

    private fun hasUsageStatsPermission(ctx: Context): Boolean {
        return try {
            val appOps = ctx.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Throwable) {
            false
        }
    }

    private fun refreshInstalledUidMap(ctx: Context) {
        val now = System.currentTimeMillis()
        if (now - lastAppMetaRefreshMs < 30_000L && cachedUidInfo.isNotEmpty()) return
        lastAppMetaRefreshMs = now
        val pm = ctx.packageManager
        val apps = runCatching {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }.getOrDefault(emptyList())
        val map = HashMap<Int, AppUidMeta>(apps.size + 16)
        val byUid = apps.groupBy { it.uid }
        for ((uid, group) in byUid) {
            val primary = group.firstOrNull { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 } ?: group.first()
            val label = runCatching { pm.getApplicationLabel(primary).toString() }.getOrDefault(primary.packageName)
            val finalLabel = if (group.size > 1) "$label (+${group.size - 1} shared UID)" else label
            val isSys = (primary.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && primary.packageName != ctx.packageName
            map[uid] = AppUidMeta(
                uid = uid,
                label = finalLabel,
                packageName = primary.packageName,
                packageNames = group.map { it.packageName }.toSet(),
                isSystemApp = isSys
            )
        }
        map.putIfAbsent(1000, AppUidMeta(1000, "Android System (UID 1000)", "android", setOf("android"), true))
        map.putIfAbsent(0, AppUidMeta(0, "Root / Kernel (UID 0)", null, emptySet(), true))
        cachedUidInfo = map
    }

    private fun collectSample() {
        val ctx = appContext ?: return
        val nowMs = System.currentTimeMillis()
        val usageGranted = hasUsageStatsPermission(ctx)
        val tunPerUid = Bridge.getTunPerUidTraffic?.invoke().orEmpty()
        refreshInstalledUidMap(ctx)

        val ownUid = Process.myUid()
        val cfg = AetherConfigRepository.getInstance(getSettings(platformContext)).config.value
        val blockedPkgs = cfg.blockedPackages
        val canDropInBridge = cfg.tunnelEngine.name == "SOCKS_TUN_BRIDGE"

        val periodStatsByUid = if (usageGranted) queryNetworkStatsManagerSummary(ctx, nowMs) else emptyMap()

        val allUids = HashSet<Int>(periodStatsByUid.size + tunPerUid.size + 4)
        allUids.addAll(periodStatsByUid.keys)
        allUids.addAll(tunPerUid.keys)
        allUids.add(ownUid)

        val samples = ArrayList<NetworkSampleInput>(allUids.size + 2)
        for (uid in allUids) {
            val meta = cachedUidInfo[uid]
            val tunPair = tunPerUid[uid]
            val nsPair = periodStatsByUid[uid]
            val isOwnVpn = uid == ownUid
            val packagesForUid = meta?.packageNames.orEmpty()
            val expectedToUseTunnel = when {
                isOwnVpn -> true
                packagesForUid.isEmpty() -> false
                cfg.tunnelAllApps -> packagesForUid.any { it !in cfg.excludedPackages }
                else -> packagesForUid.any { it in cfg.tunneledPackages }
            }

            // OS-wide UID buckets include direct/bypassed apps too. Keep them out of the
            // tunnel view unless the app is configured to traverse this VPN; live bridge
            // counters always win because they prove the flow actually crossed the TUN.
            if (tunPair == null && !expectedToUseTunnel) continue

            val category = when {
                isOwnVpn -> NetworkConsumerCategory.VPN_ENGINE
                uid < 0 -> NetworkConsumerCategory.UNATTRIBUTED
                uid < Process.FIRST_APPLICATION_UID || meta?.isSystemApp == true -> NetworkConsumerCategory.SYSTEM_SERVICE
                else -> NetworkConsumerCategory.USER_APP
            }

            // Own VPN transport UID uses TrafficStats live monotonically when available, separate from app traffic
            val ownRx = if (isOwnVpn) TrafficStats.getUidRxBytes(ownUid).let { if (it >= 0L) it else 0L } else 0L
            val ownTx = if (isOwnVpn) TrafficStats.getUidTxBytes(ownUid).let { if (it >= 0L) it else 0L } else 0L

            val rxVal: Long
            val txVal: Long
            val isSessionScoped: Boolean
            val accuracy: NetworkMeasurementAccuracy
            val source: String
            val detail: String

            when {
                isOwnVpn -> {
                    rxVal = ownRx
                    txVal = ownTx
                    isSessionScoped = false
                    accuracy = if (ownRx > 0L || ownTx > 0L) NetworkMeasurementAccuracy.TUN_PER_UID else NetworkMeasurementAccuracy.RESTRICTED
                    source = "AetherST Encrypted Transport (UID $ownUid)"
                    detail = "Encrypted upstream traffic; kept strictly separate from application usage."
                }
                tunPair != null && (tunPair.first > 0L || tunPair.second > 0L) -> {
                    // TUN RX = incoming to device = download; TUN TX = outgoing from device = upload
                    rxVal = tunPair.first
                    txVal = tunPair.second
                    isSessionScoped = true
                    accuracy = NetworkMeasurementAccuracy.TUN_PER_UID
                    source = "SOCKS-TUN Bridge (Live Per-UID)"
                    detail = "Measured directly inside AetherST TUN bridge before encryption."
                }
                nsPair != null -> {
                    rxVal = nsPair.first
                    txVal = nsPair.second
                    isSessionScoped = false
                    accuracy = NetworkMeasurementAccuracy.SYSTEM_BUCKET_DELAYED
                    source = "Android NetworkStatsManager (24h Bucket)"
                    detail = if (packagesForUid.size > 1) {
                        "OS aggregated 24h UID bucket, delayed by Android. Shared UID includes multiple packages; exact app-by-app separation is unavailable."
                    } else {
                        "OS aggregated 24h UID bucket for an app configured to use this VPN; Android updates it with reporting delay, not live 1-second precision."
                    }
                }
                else -> continue
            }

            val pkg = meta?.packageName
            val isBlocked = canDropInBridge && pkg != null && pkg in blockedPkgs
            val displayName = when {
                isOwnVpn -> "AetherST VPN Transport"
                meta != null -> meta.label
                uid == NetworkStats.Bucket.UID_REMOVED -> "Uninstalled Apps (Removed UID)"
                uid == NetworkStats.Bucket.UID_TETHERING -> "Hotspot / Tethering"
                else -> "Android UID $uid"
            }

            samples.add(
                NetworkSampleInput(
                    id = "uid:$uid",
                    displayName = displayName,
                    secondaryLabel = pkg ?: "UID $uid",
                    packageName = pkg,
                    uid = uid,
                    category = if (uid == NetworkStats.Bucket.UID_REMOVED) NetworkConsumerCategory.UNATTRIBUTED else category,
                    cumulativeRxBytes = rxVal,
                    cumulativeTxBytes = txVal,
                    historicalRxBytes = nsPair?.first,
                    historicalTxBytes = nsPair?.second,
                    isCumulativeSessionScoped = isSessionScoped,
                    trafficSource = source,
                    accuracy = accuracy,
                    accuracyDetail = detail,
                    isRunning = true,
                    isProtectedFromKill = true,
                    isNetworkBlocked = isBlocked,
                    blockStateLabel = if (isBlocked) "SOCKS-TUN Drop Only (While Connected)" else null
                )
            )
        }

        val caps = buildCapabilities(
            hasUsageAccess = usageGranted,
            hasLiveTunPerUid = tunPerUid.isNotEmpty()
        )
        _snapshot.value = aggregator.ingest(
            samples = samples,
            nowMs = nowMs,
            capabilities = caps,
            isMonitoring = monitoringFlag.get()
        )
    }

    @Suppress("DEPRECATION")
    private fun queryNetworkStatsManagerSummary(ctx: Context, nowMs: Long): Map<Int, Pair<Long, Long>> {
        val nsm = ctx.getSystemService(Context.NETWORK_STATS_SERVICE) as? NetworkStatsManager ?: return emptyMap()
        val windowStart = nowMs - 24L * 60L * 60L * 1000L
        val totals = HashMap<Int, Pair<Long, Long>>()
        val bucket = NetworkStats.Bucket()

        fun accumulate(networkType: Int) {
            var stats: NetworkStats? = null
            try {
                stats = nsm.querySummary(networkType, null, windowStart, nowMs)
                while (stats != null && stats.hasNextBucket()) {
                    if (stats.getNextBucket(bucket)) {
                        val uid = bucket.uid
                        val rx = bucket.rxBytes.coerceAtLeast(0L)
                        val tx = bucket.txBytes.coerceAtLeast(0L)
                        if (rx > 0L || tx > 0L) {
                            val prev = totals[uid]
                            totals[uid] = if (prev == null) rx to tx else (prev.first + rx) to (prev.second + tx)
                        }
                    }
                }
            } catch (_: SecurityException) {
            } catch (_: Throwable) {
            } finally {
                runCatching { stats?.close() }
            }
        }

        accumulate(ConnectivityManager.TYPE_WIFI)
        accumulate(ConnectivityManager.TYPE_MOBILE)
        return totals
    }

    private fun buildCapabilities(hasUsageAccess: Boolean, hasLiveTunPerUid: Boolean): NetworkMonitorCapabilities {
        val explanation = when {
            hasUsageAccess && hasLiveTunPerUid ->
                "SOCKS-TUN live per-UID counters active plus OS 24h NetworkStatsManager summary (system buckets update with OS latency)."
            hasUsageAccess ->
                "OS NetworkStatsManager Usage Access granted. Android updates usage buckets in delayed system intervals rather than exact 1-second speed; switch to SOCKS-TUN Bridge for live per-UID VPN tracking."
            hasLiveTunPerUid ->
                "Showing live per-UID traffic inside SOCKS-TUN Bridge. Grant Usage Access in Settings to view Wi-Fi/Mobile 24h OS totals across all apps."
            else ->
                "Grant Usage Access permission so AetherST can query per-app traffic from Android NetworkStatsManager on Android 7+."
        }
        return NetworkMonitorCapabilities(
            isMonitoringSupported = true,
            isElevatedOrGranted = hasUsageAccess,
            permissionTitle = if (hasUsageAccess) "Usage Access Granted" else "Usage Access Permission Required",
            permissionExplanation = explanation,
            canRequestPermissionOrElevation = !hasUsageAccess,
            canEndProcess = false,
            canBlockAppFirewall = false,
            canOpenAppSettings = true,
            canControlDeliveryOptimization = false,
            attributionSummary = if (hasLiveTunPerUid) "SOCKS-TUN Live + UsageStats" else "Android NetworkStatsManager",
            defaultPollIntervalMs = if (hasLiveTunPerUid) LIVE_TUN_POLL_MS else USAGE_STATS_POLL_MS
        )
    }

    private companion object {
        const val LIVE_TUN_POLL_MS = 5_000L
        const val USAGE_STATS_POLL_MS = 15_000L
    }
}

actual fun getNetworkMonitorController(context: PlatformContext): NetworkMonitorController =
    AndroidNetworkMonitor(context)
