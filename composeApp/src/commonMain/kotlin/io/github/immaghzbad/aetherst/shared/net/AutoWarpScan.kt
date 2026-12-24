package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.AetherProtocol
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicReference

/**
 * Automatic WARP endpoint scan before connecting (WG / GOOL).
 *
 * When `AetherConfig.autoWarpScan` is on, the connect flow calls [maybeScanAndApply] before it
 * reads the config snapshot. It registers/reuses the real WARP account, runs the endpoint scan
 * (bundled `warpscout` engine on desktop, in-app WireGuard handshake probe on Android) and the
 * moment an endpoint answers under `autoWarpScanMaxMs` (default 70 ms) the scan stops and that
 * endpoint is written to `wgPeer` so the connection uses it. If nothing qualifies in time the
 * previous settings are kept and connecting continues normally.
 */
object AutoWarpScan {
    const val DEFAULT_MAX_MS = 70

    /** Upper bound for the whole auto scan (account registration + probing). */
    private const val TOTAL_BUDGET_MS = 25_000L

    /** Do not rescan on every reconnect attempt; one scan per minute is enough. */
    private const val MIN_INTERVAL_BETWEEN_SCANS_MS = 60_000L

    @Volatile
    private var lastScanAtMs: Long = 0L

    fun isEligible(config: AetherConfig): Boolean =
        config.autoWarpScan &&
            (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL)

    /** Resets the reconnect throttle (used by tests and when the user changes the protocol). */
    fun resetThrottle() {
        lastScanAtMs = 0L
    }

    /**
     * Runs the auto scan if eligible and due; returns the endpoint written to `wgPeer`, or null
     * when nothing under the latency ceiling was found (or the scan was skipped/failed).
     */
    suspend fun maybeScanAndApply(
        repo: AetherConfigRepository,
        onLog: (String) -> Unit = {}
    ): String? {
        val cfg = repo.config.value
        if (!isEligible(cfg)) return null
        val now = System.currentTimeMillis()
        val previous = lastScanAtMs
        if (previous != 0L && now >= previous && now - previous < MIN_INTERVAL_BETWEEN_SCANS_MS) return null
        lastScanAtMs = now

        val maxMs = cfg.autoWarpScanMaxMs.coerceIn(15, 500)
        val native = WarpScoutService.hasNativeEngine()
        val chosen = AtomicReference<String?>(null)
        val accountRef = AtomicReference<WarpAccount?>(null)

        suspend fun scanOnce() {
            val acc = WarpScoutService.ensureAccount(WarpAccount.parse(cfg.warpAccount), onLog = onLog)
            accountRef.set(acc)
            WarpScoutService.scan(
                account = acc,
                options = WarpScoutOptions(
                    proto = "awg31",
                    // Auto mode only needs a fast answer: no tunnel ping and no speed test.
                    tunPing = false,
                    speedTest = false,
                    samplePerSubnet = if (native) 3 else 2,
                    timeoutSec = 2
                ),
                onEndpoint = { ep ->
                    val lat = ep.latencyMs
                    if (chosen.get() == null && !ep.torn && lat != null && lat > 0.0 && lat <= maxMs) {
                        if (chosen.compareAndSet(null, ep.endpoint)) {
                            onLog("[AutoWarpScan] ${ep.endpoint} answered in ${lat.toLong()} ms (<= $maxMs ms) — stopping scan")
                            WarpScoutService.cancelActive()
                        }
                    }
                },
                onLog = onLog,
                onAccount = { accountRef.set(it) }
            )
        }

        try {
            coroutineScope {
                val job = launch { scanOnce() }
                val finished = withTimeoutOrNull(TOTAL_BUDGET_MS) { job.join() } != null
                if (!finished) {
                    onLog("[AutoWarpScan] scan budget elapsed (${TOTAL_BUDGET_MS / 1000}s)")
                    WarpScoutService.cancelActive()
                    job.join()
                }
            }
        } catch (e: CancellationException) {
            WarpScoutService.cancelActive()
            throw e
        } catch (e: Throwable) {
            onLog("[AutoWarpScan] scan failed: ${e.message ?: e.javaClass.simpleName}")
        }

        val best = chosen.get() ?: return null
        val latest = repo.config.value
        val acc = accountRef.get()
        repo.updateConfig(
            latest.copy(
                wgPeer = best,
                warpAccount = acc?.toJson() ?: latest.warpAccount
            )
        )
        LogRepository.i(
            "[AutoWarpScan] using $best (<= $maxMs ms) via ${if (native) "warpscout engine" else "in-app handshake probe"}"
        )
        return best
    }
}
