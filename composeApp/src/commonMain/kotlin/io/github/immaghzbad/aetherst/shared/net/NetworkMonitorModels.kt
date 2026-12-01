package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.model.AetherConfig

/**
 * Classification of an observed network consumer so AetherST's own encrypted transport
 * processes and shared Windows service hosts are never confused with user applications.
 */
enum class NetworkConsumerCategory {
    USER_APP,
    SYSTEM_SERVICE,
    VPN_ENGINE,
    UNATTRIBUTED
}

/**
 * Honest measurement provenance for a consumer's traffic metrics.
 */
enum class NetworkMeasurementAccuracy {
    EXACT_ETW,
    ROUTER_SOCKET_ATTRIBUTED,
    TUN_PER_UID,
    SYSTEM_BUCKET_DELAYED,
    PROCESS_IO_ESTIMATE,
    RESTRICTED,
    UNATTRIBUTED
}

enum class NetworkMonitorSortBy {
    TOTAL_RATE,
    DOWNLOAD_RATE,
    UPLOAD_RATE,
    SESSION_TOTAL
}

enum class NetworkCategoryFilter {
    ALL,
    USER_APP,
    SYSTEM_SERVICE,
    VPN_ENGINE,
    UNATTRIBUTED,
    BLOCKED_ONLY
}

enum class DeliveryOptimizationLimitState {
    UNKNOWN,
    UNLIMITED_OR_DEFAULT,
    LIMITED_BY_AETHER,
    UNAVAILABLE
}

data class NetworkMonitorCapabilities(
    val isMonitoringSupported: Boolean = true,
    val isElevatedOrGranted: Boolean = false,
    val permissionTitle: String = "",
    val permissionExplanation: String = "",
    val canRequestPermissionOrElevation: Boolean = false,
    val canEndProcess: Boolean = false,
    val canBlockAppFirewall: Boolean = false,
    val canOpenAppSettings: Boolean = false,
    val canControlDeliveryOptimization: Boolean = false,
    val attributionSummary: String = "",
    val defaultPollIntervalMs: Long = 2000L
)

data class NetworkActivityEntry(
    val id: String,
    val displayName: String,
    val secondaryLabel: String? = null,
    val executablePath: String? = null,
    val packageName: String? = null,
    val pid: Long? = null,
    val uid: Int? = null,
    val category: NetworkConsumerCategory = NetworkConsumerCategory.USER_APP,
    val downloadRateBps: Long = 0L,
    val uploadRateBps: Long = 0L,
    val sessionDownloadBytes: Long = 0L,
    val sessionUploadBytes: Long = 0L,
    val historicalDownloadBytes: Long? = null,
    val historicalUploadBytes: Long? = null,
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
    val blockStateLabel: String? = null,
    val lastUpdatedMs: Long = 0L
) {
    val totalRateBps: Long get() = downloadRateBps + uploadRateBps
    val sessionTotalBytes: Long get() = sessionDownloadBytes + sessionUploadBytes
}

data class NetworkActivitySnapshot(
    val isMonitoring: Boolean = false,
    val isLoading: Boolean = false,
    val capabilities: NetworkMonitorCapabilities = NetworkMonitorCapabilities(),
    val entries: List<NetworkActivityEntry> = emptyList(),
    val logicalAppDownloadBps: Long = 0L,
    val logicalAppUploadBps: Long = 0L,
    val logicalAppSessionDownloadBytes: Long = 0L,
    val logicalAppSessionUploadBytes: Long = 0L,
    val vpnEngineDownloadBps: Long = 0L,
    val vpnEngineUploadBps: Long = 0L,
    val vpnEngineSessionDownloadBytes: Long = 0L,
    val vpnEngineSessionUploadBytes: Long = 0L,
    val physicalInterfaceDownloadBps: Long? = null,
    val physicalInterfaceUploadBps: Long? = null,
    val doLimitState: DeliveryOptimizationLimitState = DeliveryOptimizationLimitState.UNKNOWN,
    val lastUpdatedMs: Long = 0L,
    val statusBannerMessage: String? = null
)

sealed interface NetworkControlResult {
    data class Success(val message: String) : NetworkControlResult
    data class RequiresElevation(val message: String) : NetworkControlResult
    data class RequiresSettings(val message: String) : NetworkControlResult
    data class DeniedOrProtected(val message: String) : NetworkControlResult
    data class Unsupported(val message: String) : NetworkControlResult
    data class Failure(val message: String) : NetworkControlResult
}

object NetworkMonitorPolicies {
    private val PROTECTED_IMAGE_NAMES = setOf(
        "system",
        "system idle process",
        "idle",
        "registry",
        "memory compression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "lsm.exe",
        "winlogon.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "audiodg.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskmgr.exe",
        "ctfmon.exe",
        "wudfhost.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "dashost.exe",
        "dllhost.exe",
        "conhost.exe",
        "cmd.exe"
    )

    private val VPN_ENGINE_IMAGE_NAMES = setOf(
        "aether.exe",
        "sing-box.exe",
        "hev-socks5-tunnel.exe",
        "psiphon-tunnel-core.exe",
        "cloak.exe",
        "lyrebird.exe",
        "aetherst-tunnel.exe"
    )

    fun isVpnEngineImage(imageNameOrPath: String?): Boolean {
        if (imageNameOrPath.isNullOrBlank()) return false
        val leaf = imageNameOrPath.replace('\\', '/').substringAfterLast('/').lowercase()
        return leaf in VPN_ENGINE_IMAGE_NAMES || leaf.startsWith("aetherst-tunnel")
    }

    fun isProtectedFromProcessKill(
        pid: Long?,
        currentAppPid: Long,
        imageNameOrPath: String?,
        category: NetworkConsumerCategory,
        isSharedServiceHost: Boolean
    ): Boolean {
        if (pid == null || pid <= 4L || pid == currentAppPid) return true
        if (category == NetworkConsumerCategory.VPN_ENGINE || category == NetworkConsumerCategory.UNATTRIBUTED) return true
        if (category == NetworkConsumerCategory.SYSTEM_SERVICE || isSharedServiceHost) return true
        val leaf = imageNameOrPath.orEmpty().replace('\\', '/').substringAfterLast('/').lowercase()
        if (leaf in PROTECTED_IMAGE_NAMES || leaf in VPN_ENGINE_IMAGE_NAMES) return true
        return false
    }

    /**
     * Checks whether the current Android session can block a specific package via SOCKS-TUN Bridge.
     * Note: VPN split-tunneling (`addAllowedApplication` / `addDisallowedApplication`) changes VPN
     * routing only and does not block internet access; only SOCKS-TUN Bridge's packet drop table
     * actually drops packets for blocked packages while the VPN is active.
     */
    fun canDropViaAndroidSocksBridge(config: AetherConfig, isVpnConnected: Boolean): Boolean {
        if (!isVpnConnected) return false
        return config.tunnelEngine.name == "SOCKS_TUN_BRIDGE"
    }
}
