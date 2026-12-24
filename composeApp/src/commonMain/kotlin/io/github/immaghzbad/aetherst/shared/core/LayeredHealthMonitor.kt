package io.github.immaghzbad.aetherst.shared.core

import kotlin.math.min

/**
 * Shared multi-layer tunnel health classifier and bounded backoff planner used across
 * Desktop and Android watchdogs so idle sessions remain stable and localized faults recover
 * at the lowest disrupted layer without tearing down healthy lower layers.
 */
object LayeredHealthMonitor {

    enum class RecoveryAction {
        NONE,
        REPROBE_SOFT,
        RECOVER_ROUTER_ONLY,
        RECOVER_LAYER2_ONLY,
        RECOVER_FULL_STACK
    }

    data class LayerHealthSnapshot(
        val layer1Alive: Boolean,
        val layer2Required: Boolean,
        val layer2Alive: Boolean,
        val routerAlive: Boolean,
        val tunAlive: Boolean,
        val trafficAdvanced: Boolean,
        val physicalOnline: Boolean,
        val e2eOk: Boolean
    )

    /**
     * Classifies the minimum recovery scope required for the observed layer snapshot.
     *
     * Rules:
     * - Idle sessions (`!trafficAdvanced` with all structural layers alive and `e2eOk == true`) stay healthy (`NONE`).
     * - If all structural layers are alive (`layer1`, `layer2`, `router`, `tun`) and a single E2E probe missed,
     *   prefer `REPROBE_SOFT` before tearing down any layer.
     * - If Layer-1, Layer-2, and TUN are alive while only the local router died, recover router alone.
     * - If Layer-1 is alive while only Layer-2 exit died (and TUN is still intact or only exit failed), recover Layer-2 first.
     * - If Layer-1 is dead, TUN is dead, or repeated E2E probes fail across healthy listeners, escalate to `RECOVER_FULL_STACK`.
     */
    fun classifyRecoveryAction(
        snapshot: LayerHealthSnapshot,
        consecutiveProbeMisses: Int
    ): RecoveryAction {
        if (!snapshot.layer1Alive || !snapshot.tunAlive) {
            return RecoveryAction.RECOVER_FULL_STACK
        }
        if (snapshot.layer2Required && !snapshot.layer2Alive) {
            return if (consecutiveProbeMisses >= 2) {
                RecoveryAction.RECOVER_FULL_STACK
            } else {
                RecoveryAction.RECOVER_LAYER2_ONLY
            }
        }
        if (!snapshot.routerAlive) {
            return if (consecutiveProbeMisses >= 2) {
                RecoveryAction.RECOVER_FULL_STACK
            } else {
                RecoveryAction.RECOVER_ROUTER_ONLY
            }
        }
        if (!snapshot.e2eOk) {
            return if (consecutiveProbeMisses < 2) {
                RecoveryAction.REPROBE_SOFT
            } else {
                RecoveryAction.RECOVER_FULL_STACK
            }
        }
        return RecoveryAction.NONE
    }

    /**
     * Computes Layer-1/Layer-2 WireGuard `AETHER_WG_STALE_SECS` headroom so keepalive intervals
     * (commonly 5s–25s), mobile Doze jitter, and nested Proton-over-WARP sessions never trigger
     * premature stale tunnel kills that drop the Layer-1 SOCKS5 UDP ASSOCIATE socket.
     */
    fun computeWgStaleSecs(keepaliveEnabled: Boolean, keepaliveSecs: Int): Int {
        if (!keepaliveEnabled || keepaliveSecs <= 0) return 90
        return maxOf(keepaliveSecs.coerceIn(5, 60) * 6, 90)
    }

    /**
     * Avoid re-publishing unchanged Android traffic counters to Compose. After activity
     * becomes idle, allow exactly one unchanged sample so instantaneous throughput is
     * reset to zero, then suppress identical snapshots until counters advance again.
     */
    fun shouldPublishTrafficSnapshot(
        previousCounters: Pair<Long, Long>?,
        currentCounters: Pair<Long, Long>,
        idleZeroSnapshotPublished: Boolean
    ): Boolean = previousCounters != currentCounters || !idleZeroSnapshotPublished

    /**
     * Adaptive Android traffic-stat polling: retain a responsive interval under traffic,
     * back off when counters stay unchanged, and never sleep beyond the next health check.
     */
    fun computeStatsPollIntervalMs(
        consecutiveIdleSamples: Int,
        healthCheckRemainingMs: Long? = null
    ): Long {
        val normalIntervalMs = if (consecutiveIdleSamples >= 3) 12_000L else 3_000L
        val healthBudget = healthCheckRemainingMs?.coerceAtLeast(1L) ?: normalIntervalMs
        return minOf(normalIntervalMs, healthBudget)
    }

    /**
     * Suspends periodic stats/health timer polling (`null`) whenever the device screen is
     * off or Android enters Doze idle mode so the active VPN tunnel incurs zero periodic wakeups.
     */
    fun computeDozeAwareStatsIntervalMs(
        isInteractive: Boolean,
        isDeviceIdleMode: Boolean,
        consecutiveIdleSamples: Int,
        healthCheckRemainingMs: Long? = null
    ): Long? {
        if (!isInteractive || isDeviceIdleMode) return null
        return computeStatsPollIntervalMs(consecutiveIdleSamples, healthCheckRemainingMs)
    }

    /**
     * Keep desktop's expensive Layer-2 WireGuard data-plane checks separate from the
     * lightweight 4-second process/listener checks. Eight watchdog ticks are about 32s.
     */
    fun shouldRunDesktopWireGuardDataPlaneProbe(tick: Int, intervalTicks: Int = 8): Boolean =
        tick > 0 && intervalTicks > 0 && tick % intervalTicks == 0

    /**
     * Run the additional end-to-end router probe only after a sustained idle period.
     * A failed probe can be retried sooner by passing a shorter minimum interval.
     * Callers supply elapsed (monotonic) milliseconds, never wall-clock time.
     */
    fun shouldRunDesktopIdleE2eProbe(
        nowElapsedMs: Long,
        lastTrafficElapsedMs: Long,
        lastProbeElapsedMs: Long,
        minIdleMs: Long = 60_000L,
        minProbeIntervalMs: Long = 60_000L
    ): Boolean {
        if (nowElapsedMs < lastTrafficElapsedMs || lastProbeElapsedMs > nowElapsedMs) return false
        if (nowElapsedMs - lastTrafficElapsedMs < minIdleMs.coerceAtLeast(1L)) return false
        return lastProbeElapsedMs <= 0L ||
            nowElapsedMs - lastProbeElapsedMs >= minProbeIntervalMs.coerceAtLeast(1L)
    }

    /**
     * Remaining time until an idle flow should be reclaimed, clamped to at least 1ms so a
     * polling loop can sleep in one shot instead of waking every few seconds. This is what
     * removes the fixed 3s/5s/10s timer ticks from every idle TCP/UDP flow of the bridge.
     */
    fun computeIdleWaitMs(
        nowElapsedMs: Long,
        lastActivityElapsedMs: Long,
        idleTimeoutMs: Long
    ): Long {
        val idleFor = (nowElapsedMs - lastActivityElapsedMs).coerceAtLeast(0L)
        return (idleTimeoutMs.coerceAtLeast(1L) - idleFor).coerceAtLeast(1L)
    }

    /**
     * Detects a stalled SOCKS5 UDP relay only while outbound packets are still recent,
     * but no reply has arrived for longer than the stale-response window. Both timestamps
     * must come from a monotonic clock (for example System.nanoTime converted to ms).
     */
    fun isUdpRelayStalled(
        nowElapsedMs: Long,
        lastTxElapsedMs: Long,
        lastRxElapsedMs: Long,
        txPackets: Long,
        rxPackets: Long,
        activeTxWindowMs: Long = 30_000L,
        staleRxAfterMs: Long = 45_000L
    ): Boolean {
        if (txPackets <= 5L || rxPackets <= 0L || lastTxElapsedMs <= 0L || lastRxElapsedMs <= 0L) return false
        if (nowElapsedMs < lastTxElapsedMs || nowElapsedMs < lastRxElapsedMs) return false
        val txAgeMs = nowElapsedMs - lastTxElapsedMs
        val rxAgeMs = nowElapsedMs - lastRxElapsedMs
        return txAgeMs <= activeTxWindowMs.coerceAtLeast(1L) && rxAgeMs > staleRxAfterMs.coerceAtLeast(1L)
    }

    /**
     * Classifies TCP/UDP upstream socket failures that happen simply because the local client flow
     * was already closed/cancelled (e.g. `Socket closed` / `EINVAL` on closed sockets), so they do not
     * count toward `consecutiveUpstreamFailures` and trigger false Layer-2 Proton recovery.
     */
    fun shouldIgnoreUpstreamConnectFailure(
        bridgeRunning: Boolean,
        flowClosed: Boolean,
        errorMessage: String?
    ): Boolean {
        if (!bridgeRunning || flowClosed) return true
        val lower = errorMessage?.lowercase().orEmpty()
        return lower.contains("socket closed") ||
            lower.contains("socket is closed") ||
            lower.contains("thread interrupted")
    }

    /**
     * Computes bounded exponential backoff in milliseconds (`1.2s .. 15s`) plus deterministic-bounded jitter.
     */
    fun computeBackoffMs(attempt: Int, jitterUnit: Double): Long {
        val safeAttempt = attempt.coerceAtLeast(1)
        val expShift = min(safeAttempt - 1, 4)
        val baseMs = min(15_000L, 1_200L shl expShift)
        val clampedJitter = jitterUnit.coerceIn(0.0, 1.0)
        val jitterMs = (baseMs * 0.25 * clampedJitter).toLong()
        return baseMs + jitterMs
    }
}
