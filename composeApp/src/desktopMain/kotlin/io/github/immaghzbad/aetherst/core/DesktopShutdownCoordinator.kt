package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Explicit single-flight async shutdown state machine for Desktop.
 *
 * Ensures teardown always executes off the UI/EDT in strict order:
 *   1) Mark `STOPPING` and cancel active connect jobs
 *   2) Stop Layer-2/Layer-1 engines and routing
 *   3) Wait within bounded budget for Wintun helper cleanup to restore routes and DNS
 *      (keeping Kill Switch active until route/DNS restoration finishes or times out)
 *   4) Disable Kill Switch last and transition to `STOPPED` (or `ERROR`)
 */
class DesktopShutdownCoordinator {
    enum class ShutdownPhase {
        IDLE,
        STOPPING,
        STOPPED,
        ERROR
    }

    private val _phase = MutableStateFlow(ShutdownPhase.IDLE)
    val phase: StateFlow<ShutdownPhase> = _phase.asStateFlow()

    private val inFlightLock = Any()
    private var inFlightStop: CompletableDeferred<Boolean>? = null

    fun markActiveSessionRunning() {
        synchronized(inFlightLock) {
            if (inFlightStop == null && (_phase.value == ShutdownPhase.STOPPED || _phase.value == ShutdownPhase.ERROR)) {
                _phase.value = ShutdownPhase.IDLE
            }
        }
    }

    suspend fun shutdownOrdered(
        boundedTimeoutMs: Long = 9_000L,
        cancelActiveConnection: suspend () -> Unit,
        stopEnginesAndRouting: suspend () -> Unit,
        stopTunAndRestoreNetwork: suspend (remainingBudgetMs: Long) -> Boolean,
        disableKillSwitchLast: suspend () -> Unit,
        onCompleted: suspend (allOk: Boolean) -> Unit = {}
    ): Boolean {
        val existing: CompletableDeferred<Boolean>?
        val own: CompletableDeferred<Boolean>?
        synchronized(inFlightLock) {
            val active = inFlightStop
            if (active != null) {
                existing = active
                own = null
            } else {
                existing = null
                own = CompletableDeferred<Boolean>().also { inFlightStop = it }
                _phase.value = ShutdownPhase.STOPPING
            }
        }
        if (existing != null) {
            return existing.await()
        }

        var allOk = true
        val startedMs = System.currentTimeMillis()
        try {
            withContext(Dispatchers.IO) {
                val cancelOk = withTimeoutOrNull(1_800L) {
                    runCatching { cancelActiveConnection() }.isSuccess
                } ?: false
                if (!cancelOk) {
                    allOk = false
                    LogRepository.w("[Shutdown] Active connection cancellation exceeded 1800ms budget", "Shutdown")
                }

                val enginesOk = withTimeoutOrNull(2_000L) {
                    runCatching { stopEnginesAndRouting() }.isSuccess
                } ?: false
                if (!enginesOk) {
                    allOk = false
                    LogRepository.w("[Shutdown] Engine/router stop exceeded 2000ms budget", "Shutdown")
                }

                val elapsed = System.currentTimeMillis() - startedMs
                val remainingTunMs = (boundedTimeoutMs - elapsed - 1_200L).coerceIn(1_500L, 7_000L)
                val tunOk = withTimeoutOrNull(remainingTunMs + 800L) {
                    runCatching { stopTunAndRestoreNetwork(remainingTunMs) }.getOrDefault(false)
                } ?: false
                if (!tunOk) {
                    allOk = false
                    LogRepository.w("[Shutdown] Wintun cleanup did not finish within ${remainingTunMs}ms", "Shutdown")
                }

                val ksOk = withTimeoutOrNull(2_500L) {
                    runCatching { disableKillSwitchLast() }.isSuccess
                } ?: false
                if (!ksOk) {
                    allOk = false
                    LogRepository.w("[Shutdown] Kill Switch disable exceeded 2500ms budget", "Shutdown")
                }
            }
        } catch (t: Throwable) {
            allOk = false
            LogRepository.e("[Shutdown] Ordered teardown error: ${t.message}", "Shutdown")
        } finally {
            _phase.value = if (allOk) ShutdownPhase.STOPPED else ShutdownPhase.ERROR
            runCatching { onCompleted(allOk) }
            synchronized(inFlightLock) {
                if (inFlightStop === own) {
                    inFlightStop = null
                }
            }
            own?.complete(allOk)
        }
        return allOk
    }
}
