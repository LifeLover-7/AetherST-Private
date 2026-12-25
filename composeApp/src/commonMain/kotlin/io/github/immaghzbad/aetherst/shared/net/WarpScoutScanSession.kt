package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.WarpScanKeepAlive
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Options, progress and results of the WARP endpoint scanner. */
data class WarpScoutUiState(
    val isRunning: Boolean = false,
    val progress: WarpScoutProgress = WarpScoutProgress(),
    val endpoints: List<WarpScoutEndpoint> = emptyList(),
    val logs: List<String> = emptyList(),
    val error: String? = null,
    val proto: String = "awg31",
    val tunPing: Boolean = true,
    val speedTest: Boolean = false,
    val sample: String = "5",
    val timeoutSec: String = "3",
    val excludeNodes: String = "",
    val extraFlags: String = "",
    val finishedAtMs: Long = 0L
)

/**
 * App-process-wide scanner session.
 *
 * The scan runs on its own [CoroutineScope] instead of the Compose/dialog scope, so closing the
 * dialog, an Activity recreation or sending the app to the background does not cancel it. The
 * last results, logs and options live here for the lifetime of the process, so reopening the
 * scanner shows the previous results instead of an empty dialog.
 */
object WarpScoutScanSession {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow(WarpScoutUiState())
    val state: StateFlow<WarpScoutUiState> = _state.asStateFlow()
    private var job: Job? = null

    fun updateOptions(transform: (WarpScoutUiState) -> WarpScoutUiState) {
        if (_state.value.isRunning) return
        _state.update(transform)
    }

    fun appendLog(line: String) {
        _state.update { it.copy(logs = (it.logs + line).takeLast(60)) }
    }

    fun setError(message: String?) {
        if (_state.value.isRunning) return
        _state.update { it.copy(error = message) }
    }

    fun start(
        context: PlatformContext,
        freshAccount: Boolean,
        progressMessage: String,
        emptyMessage: String
    ) {
        if (_state.value.isRunning || job?.isActive == true) return
        val snapshot = _state.value
        val options = WarpScoutOptions(
            proto = snapshot.proto,
            tunPing = snapshot.tunPing,
            speedTest = snapshot.speedTest,
            samplePerSubnet = snapshot.sample.toIntOrNull()?.coerceIn(1, 256) ?: 5,
            timeoutSec = snapshot.timeoutSec.toIntOrNull()?.coerceIn(1, 15) ?: 3,
            excludeNodes = snapshot.excludeNodes,
            extraFlags = snapshot.extraFlags
        )
        _state.update {
            it.copy(
                isRunning = true,
                progress = WarpScoutProgress(message = progressMessage),
                endpoints = emptyList(),
                logs = emptyList(),
                error = null
            )
        }
        // On Android this starts a foreground service + wake lock so the OS does not freeze
        // or kill the process while the app is minimized. It is a no-op on desktop.
        runCatching { WarpScanKeepAlive.start(context) }
        job = scope.launch {
            try {
                val repository = AetherConfigRepository.getInstance(getSettings(context))
                fun addLog(line: String) {
                    appendLog(line)
                }

                fun saveAccount(acc: WarpAccount) {
                    runCatching {
                        repository.updateConfig(repository.config.value.copy(warpAccount = acc.toJson()))
                    }
                }

                val existing = if (freshAccount) null else WarpAccount.parse(repository.config.value.warpAccount)
                if (freshAccount) {
                    addLog("Registering a new WARP account ...")
                    val acc = WarpScoutService.ensureAccount(null, fresh = true) { addLog(it) }
                    saveAccount(acc)
                }
                val summary = WarpScoutService.scan(
                    account = existing,
                    options = options,
                    onProgress = { p -> _state.update { it.copy(progress = p) } },
                    onEndpoint = { ep ->
                        _state.update { s ->
                            s.copy(
                                endpoints = WarpScoutService.orderEndpoints(
                                    s.endpoints.filterNot { it.endpoint == ep.endpoint } + ep
                                )
                            )
                        }
                    },
                    onLog = { addLog(it) },
                    onAccount = { acc -> saveAccount(acc) }
                )
                val best = summary.best ?: summary.working.firstOrNull()?.endpoint
                _state.update { s ->
                    s.copy(
                        endpoints = summary.working,
                        error = if (best == null) emptyMessage else null,
                        finishedAtMs = System.currentTimeMillis()
                    )
                }
                if (best != null) {
                    runCatching {
                        repository.updateConfig(repository.config.value.copy(wgPeer = best))
                    }
                }
            } catch (e: CancellationException) {
                _state.update { it.copy(finishedAtMs = System.currentTimeMillis()) }
                throw e
            } catch (e: Throwable) {
                LogRepository.w("[WarpScout] scan failed: ${e.javaClass.simpleName}: ${e.message}")
                _state.update {
                    it.copy(
                        error = e.message ?: e.javaClass.simpleName,
                        finishedAtMs = System.currentTimeMillis()
                    )
                }
            } finally {
                _state.update { it.copy(isRunning = false) }
                runCatching { WarpScanKeepAlive.stop(context) }
                job = null
            }
        }
    }

    /** Stops the running scan; the results collected so far stay in [state]. */
    fun stop() {
        WarpScoutService.cancelActive()
        job?.cancel()
        job = null
        _state.update { it.copy(isRunning = false) }
    }
}
