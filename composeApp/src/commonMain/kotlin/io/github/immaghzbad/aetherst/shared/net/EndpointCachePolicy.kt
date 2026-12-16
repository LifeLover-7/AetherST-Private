package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.model.AetherPerfProfile
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Adaptive mobile performance/concurrency budget calculator so Android `AUTO` never unlocks
 * server-tier unlimited scan concurrency/huge buffers while preserving explicit user overrides.
 */
object MobileResourceBudget {
    data class Budget(
        val perfProfile: AetherPerfProfile,
        val defaultMaxClients: Int,
        val isAutoAdjusted: Boolean,
        val reason: String
    )

    fun computeForAndroid(
        requested: AetherPerfProfile,
        cpuCores: Int,
        totalRamMb: Long,
        isLowRamDevice: Boolean = false,
        isPowerSaveOrDoze: Boolean = false,
        configuredMaxClients: Int = 0
    ): Budget {
        if (requested != AetherPerfProfile.AUTO) {
            return Budget(
                perfProfile = requested,
                defaultMaxClients = configuredMaxClients.coerceAtLeast(0),
                isAutoAdjusted = false,
                reason = "explicit_${requested.rawValue}"
            )
        }
        val constrainedDevice = isLowRamDevice ||
            isPowerSaveOrDoze ||
            cpuCores <= 4 ||
            (totalRamMb in 1L..3584L)
        val mapped = if (constrainedDevice) AetherPerfProfile.LOW else AetherPerfProfile.MEDIUM
        val maxClients = if (configuredMaxClients > 0) {
            configuredMaxClients
        } else if (mapped == AetherPerfProfile.LOW) {
            256
        } else {
            512
        }
        return Budget(
            perfProfile = mapped,
            defaultMaxClients = maxClients,
            isAutoAdjusted = true,
            reason = if (constrainedDevice) "mobile_auto_constrained" else "mobile_auto_balanced"
        )
    }
}

/**
 * Tracks cached Layer-1 WireGuard/MASQUE endpoint validation outcomes so:
 * - An endpoint is marked reusable only after real handshake + data-plane validation (never RTT alone).
 * - Failing endpoints enter a bounded cooldown and are evicted from `.lastconn` before rescans.
 */
class EndpointCachePolicy(
    private val nowMs: () -> Long = { System.currentTimeMillis() }
) {
    private val validatedAtMs = ConcurrentHashMap<String, Long>()
    private val cooldownUntilMs = ConcurrentHashMap<String, Long>()

    fun markHandshakeAndDataPlaneValidated(endpoint: String) {
        val clean = normalizeEndpoint(endpoint) ?: return
        cooldownUntilMs.remove(clean)
        validatedAtMs[clean] = nowMs()
    }

    fun markValidationFailed(endpoint: String, cooldownMs: Long = 180_000L) {
        val clean = normalizeEndpoint(endpoint) ?: return
        validatedAtMs.remove(clean)
        cooldownUntilMs[clean] = nowMs() + cooldownMs.coerceIn(30_000L, 1_800_000L)
    }

    fun isInCooldown(endpoint: String): Boolean {
        val clean = normalizeEndpoint(endpoint) ?: return false
        val until = cooldownUntilMs[clean] ?: return false
        val now = nowMs()
        if (now >= until) {
            cooldownUntilMs.remove(clean, until)
            return false
        }
        return true
    }

    fun isReusableCachedEndpoint(
        endpoint: String,
        rttProbeOk: Boolean,
        dataPlaneValidated: Boolean
    ): Boolean {
        val clean = normalizeEndpoint(endpoint) ?: return false
        if (!dataPlaneValidated || !rttProbeOk) return false
        return !isInCooldown(clean)
    }

    fun quarantinePoisonedLastconnFiles(files: Iterable<File>): List<String> {
        val quarantinedEndpoints = mutableListOf<String>()
        for (file in files) {
            if (!file.isFile) continue
            val content = runCatching { file.readText() }.getOrDefault("")
            val ep = parseEndpointFromLastconn(content) ?: continue
            if (isInCooldown(ep)) {
                if (runCatching { file.delete() }.getOrDefault(false)) {
                    quarantinedEndpoints.add(ep)
                }
            }
        }
        return quarantinedEndpoints
    }

    companion object {
        private val ipv4EpRegex = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})\b""")
        private val ipv6EpRegex = Regex("""(\[[0-9a-fA-F:]+]:\d{2,5})""")

        fun normalizeEndpoint(raw: String?): String? {
            val clean = raw?.trim()?.takeIf { it.isNotEmpty() && !it.startsWith("127.") && !it.startsWith("0.") }
                ?: return null
            return clean
        }

        fun parseEndpointFromLastconn(content: String): String? {
            if (content.isBlank()) return null
            ipv4EpRegex.find(content)?.groupValues?.getOrNull(1)?.let { return normalizeEndpoint(it) }
            ipv6EpRegex.find(content)?.groupValues?.getOrNull(1)?.let { return normalizeEndpoint(it) }
            return null
        }
    }
}

/**
 * Classifies direct physical-network probes separately from tunnel exit verification so direct
 * fallback lookups (e.g. while tunnel exit metadata hasn't resolved or session is stopped) are
 * never misreported as `ROUTE_MISMATCH`.
 */
object DirectProbeClassifier {
    enum class ResultCode {
        SKIPPED_SESSION_INACTIVE,
        DIRECT_PHYSICAL_PENDING_TUNNEL_EXIT,
        DIRECT_CONFIRMED,
        ROUTE_MISMATCH
    }

    fun classify(
        directIp: String,
        tunnelExitIp: String?,
        tunnelExitVerified: Boolean,
        isTunnelSessionActive: Boolean
    ): ResultCode {
        if (!isTunnelSessionActive) return ResultCode.SKIPPED_SESSION_INACTIVE
        val cleanTunnelIp = tunnelExitIp?.trim().orEmpty()
        if (!tunnelExitVerified || cleanTunnelIp.isEmpty()) {
            return ResultCode.DIRECT_PHYSICAL_PENDING_TUNNEL_EXIT
        }
        return if (directIp.trim() == cleanTunnelIp) {
            ResultCode.ROUTE_MISMATCH
        } else {
            ResultCode.DIRECT_CONFIRMED
        }
    }
}

/**
 * Bounded wall-clock startup deadlines and wedged-SOCKS fast-fail policy for Desktop Layer-1
 * so stale `.lastconn` caches or unvalidated `--no-data-check` sockets never leave the UI hung
 * in `Connecting...`.
 */
object Layer1StartupPolicy {
    fun startupBudgetMs(hasCachedLastconn: Boolean, isNestedHop: Boolean): Long {
        return when {
            hasCachedLastconn && isNestedHop -> 28_000L
            hasCachedLastconn -> 20_000L
            isNestedHop -> 65_000L
            else -> 45_000L
        }
    }

    fun noProgressBudgetMs(isNestedHop: Boolean): Long =
        if (isNestedHop) 25_000L else 16_000L

    fun shouldAbortOpenSocksWithoutEgress(
        socksPortOpenElapsedMs: Long,
        consecutiveEgressFailures: Int,
        isNestedHop: Boolean,
        coreValidatedDataPlane: Boolean = false
    ): Boolean {
        val minElapsedMs = when {
            coreValidatedDataPlane -> if (isNestedHop) 6_000L else 2_500L
            isNestedHop -> 12_000L
            else -> 8_000L
        }
        // When the core itself already reported an end-to-end validated tunnel
        // ("wireguard tunnel validated"), a failing probe is far more likely to be a
        // probe-side false negative (blocked port 80, DNS interception) than a dead
        // tunnel. Give it more chances before tearing the attempt down.
        val requiredFailures = if (coreValidatedDataPlane) 3 else 4
        return consecutiveEgressFailures >= requiredFailures && socksPortOpenElapsedMs >= minElapsedMs
    }
}
