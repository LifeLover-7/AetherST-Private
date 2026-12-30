package io.github.immaghzbad.aetherst.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.TrafficStats
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import android.net.VpnService
import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitCoordinator
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitResolver
import io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge
import io.github.immaghzbad.aetherst.shared.net.MobileResourceBudget
import java.net.ServerSocket
import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.SessionTraffic
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.shared.platform.Bridge
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

object SocksGate {
    private val _readiness = MutableStateFlow(SocksReadiness.NOT_READY)
    val readiness: StateFlow<SocksReadiness> = _readiness.asStateFlow()
    fun setReady(v: SocksReadiness) { _readiness.value = v }
}

interface ConnectionControl {
    suspend fun start()
    suspend fun stop()
    fun submitLoginCode(code: String)
}

class ConnectionController private constructor(context: Context) : ConnectionControl {
    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val runner = AetherProcessRunner(appContext)
    private val mutex = Mutex()
    private val stopLock = Any()
    private var activeStopDeferred: CompletableDeferred<Unit>? = null
    @Volatile private var internalRunnerRestarting = false
    private val activeAttemptId = AtomicLong(0)
    private val loginCodeChannel = Channel<String>(Channel.CONFLATED)

    private var timerJob: Job? = null
    private var durationSeconds = 0L
    @Volatile private var sessionStartedElapsedMs = 0L
    @Volatile private var isScreenInteractive = true
    private var baseTx = 0L
    private var baseRx = 0L
    private var accumulatedTx = 0L
    private var accumulatedRx = 0L
    private var lastEngineTx = 0L
    private var lastEngineRx = 0L
    private var prevTotalTx = 0L
    private var prevTotalRx = 0L
    /** Monotonic timestamp of the previous traffic sample, used to normalise bytes -> bytes/sec. */
    private var lastTrafficSampleMs = 0L
    /** Monotonic timestamp of the previous TrafficStats fallback sample. */
    private var lastStatsSampleMs = 0L
    private var hasManualTraffic = false
    private var useTrafficStatsFallback = true
    private val proxyLock = Any()
    @Volatile private var frontendSocksServer: LocalSocksProxyServer? = null
    @Volatile private var hotspotAliasSocksServer: LocalSocksProxyServer? = null
    @Volatile private var frontendHttpBridge: LocalHttpToSocks5Bridge? = null
    @Volatile private var frontendConfigSnapshot: AetherConfig? = null
    private val proxyExitCoordinator = Layer2ExitCoordinator()
    @Volatile private var vpnServiceFirefoxStopper: (() -> Unit)? = null
    @Volatile private var userConfigForSession: AetherConfig? = null
    @Volatile private var layer1ConfigForSession: AetherConfig? = null
    @Volatile private var layer1IsolatedForSession: Boolean = false

    fun registerVpnServiceFirefoxStopper(stopper: (() -> Unit)?) {
        vpnServiceFirefoxStopper = stopper
    }

    fun stopFirefoxExitOnly() {
        runCatching { vpnServiceFirefoxStopper?.invoke() }
        if (proxyExitCoordinator.activeHandle()?.configKey?.startsWith("ff|") == true) {
            proxyExitCoordinator.invalidateAndStopNow()
        }
        ActiveProxyProvider.firefoxVpnPort = null
        LogRepository.i("[FirefoxVpn] Cleared active Firefox exit tunnel after sign-out (Layer-1 kept intact)", "FirefoxVpn")
    }

    private val neighborCountries = setOf("TR", "AZ", "AM", "GE", "AE", "OM", "IQ", "BH", "KW", "QA")

    companion object {
        const val ACTION_STATUS_CHANGED = "io.github.immaghzbad.aetherst.STATUS_CHANGED"

        @Volatile
        private var INSTANCE: ConnectionController? = null

        private val _status = MutableStateFlow(ConnectionStatus.STOPPED)
        val status: StateFlow<ConnectionStatus> = _status.asStateFlow()
        
        @Volatile
        var lastKnownStatus: ConnectionStatus = ConnectionStatus.STOPPED
            private set

        @Volatile
        var psiphonChaining: Boolean = false
            private set

        @Volatile
        var torChaining: Boolean = false
            private set

        @Volatile
        var mimGuardActive: Boolean = false
            private set

        private val _isWaitingForCode = MutableStateFlow(false)
        val isWaitingForCode: StateFlow<Boolean> = _isWaitingForCode.asStateFlow()

        private fun notifyStatusChanged(context: Context, newStatus: ConnectionStatus) {
            lastKnownStatus = newStatus
            _status.value = newStatus
            Bridge.statusOverride.value = newStatus
            val intent = Intent(ACTION_STATUS_CHANGED)
            intent.putExtra("status", newStatus.name)
            intent.setPackage(context.packageName)
            context.sendBroadcast(intent)
        }

        fun getInstance(context: Context): ConnectionController {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: ConnectionController(context.applicationContext).also { INSTANCE = it }
            }
        }

        fun updateIsWaitingForCode(waiting: Boolean) {
            _isWaitingForCode.value = waiting
            Bridge.isWaitingForCode.value = waiting
        }
    }

    init {
        Bridge.stopFirefoxVpnExitOnly = { stopFirefoxExitOnly() }
        scope.launch(Dispatchers.Main.immediate) {
            runner.connectionStatus.drop(1).collect { coreStatus ->
                handleCoreStatus(coreStatus)
            }
        }
    }

    override fun submitLoginCode(code: String) {
        updateIsWaitingForCode(false)
        loginCodeChannel.trySend(code)
    }

    fun markReconnecting() {
        if (_status.value == ConnectionStatus.RUNNING || _status.value == ConnectionStatus.TUN_ACTIVE) {
            notifyStatusChanged(appContext, ConnectionStatus.RECONNECTING)
        }
    }

    override suspend fun start() {
        val attemptId: Long
        mutex.withLock {
            if (_status.value == ConnectionStatus.RUNNING || _status.value == ConnectionStatus.VALIDATING) return
            attemptId = System.currentTimeMillis()
            activeAttemptId.set(attemptId)
            notifyStatusChanged(appContext, ConnectionStatus.STARTING)
        }
        try {
        IpInfoRepository.reset()
        if (!hasPhysicalInternet()) {
                LogRepository.e("[Controller] No physical internet connection detected. Aborting fake start.")
                notifyStatusChanged(appContext, ConnectionStatus.ERROR)
                return
            }
            // Optional: real WARP endpoint scan before connecting (WG / GOOL). The first endpoint
            // under autoWarpScanMaxMs is stored in wgPeer, so the config read below picks it up.
            val preScanRepo = AetherConfigRepository.getInstance(getSettings(PlatformContext(appContext)))
            if (io.github.immaghzbad.aetherst.shared.net.AutoWarpScan.isEligible(preScanRepo.config.value)) {
                try {
                    io.github.immaghzbad.aetherst.shared.net.AutoWarpScan.maybeScanAndApply(preScanRepo) { line ->
                        LogRepository.i(line, "AutoWarpScan")
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    LogRepository.w("[AutoWarpScan] skipped: ${e.message ?: e.javaClass.simpleName}", "AutoWarpScan")
                }
            }
            val config = preScanRepo.config.value.effectiveZeroTrustConfig()
            var effectiveConfig = computeMobileResourceConfig(config)

            if (effectiveConfig.exitNodeMode != ExitNodeMode.PSIPHON_POOL) {
                effectiveConfig = effectiveConfig.copy(psiphonEnabled = false, psiphonOnly = false)
            }

            if (effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled) {
                val nestedHttp = if (effectiveConfig.httpVersion == MasqueHttpVersion.AUTO) MasqueHttpVersion.H2 else effectiveConfig.httpVersion
                val nestedH2 = nestedHttp == MasqueHttpVersion.H2
                val nestedScan = when (effectiveConfig.scanMode) {
                    AetherScanMode.BALANCED -> if (effectiveConfig.goolNeighborEgress) AetherScanMode.VERIFIED else AetherScanMode.TURBO
                    else -> effectiveConfig.scanMode
                }
                val nestedNoise = if (effectiveConfig.noise == AetherNoise.OFF) {
                    if (effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled) AetherNoise.FIREWALL else AetherNoise.BALANCED
                } else {
                    effectiveConfig.noise
                }
                effectiveConfig = effectiveConfig.copy(
                    ipMode = if (effectiveConfig.ipMode == AetherIpMode.AUTO) AetherIpMode.IPV4 else effectiveConfig.ipMode,
                    noise = nestedNoise,
                    scanMode = nestedScan,
                    httpVersion = nestedHttp,
                    h2Mode = nestedH2,
                    h2Fragment = if (nestedH2) true else effectiveConfig.h2Fragment,
                    fragmentSize = effectiveConfig.fragmentSize.ifBlank { "30-60" },
                    fragmentDelay = effectiveConfig.fragmentDelay.ifBlank { "5-15" },
                    masqueSni = effectiveConfig.masqueSni.ifBlank { "consumer-masque.cloudflareclient.com" },
                    masqueMtu = if (effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled) 1500 else effectiveConfig.masqueMtu,
                    mtu = effectiveConfig.mtu.coerceIn(1120, 1280),
                    validateSecs = effectiveConfig.validateSecs.coerceAtLeast(15)
                )
            } else if (effectiveConfig.protocol == AetherProtocol.MASQUE) {
                if (effectiveConfig.masqueSni.isBlank()) {
                    effectiveConfig = effectiveConfig.copy(masqueSni = "consumer-masque.cloudflareclient.com")
                }
            }

            if (CloakController.isSupported(effectiveConfig)) {
                val cloakStarted = runNativeBounded(30000L, "Cloak.start") { CloakController.start(appContext, effectiveConfig) } == true
                if (cloakStarted && CloakController.isRunning()) {
                    effectiveConfig = effectiveConfig.copy(peer = CloakController.getEffectivePeer(effectiveConfig))
                    LogRepository.i("[Controller] Cloak active, routing MASQUE via ${effectiveConfig.peer}")
                }
            }
            val userConfig = effectiveConfig
            val (userSocksPort, userHttpPort) = normalizeUserPorts(userConfig)
            val psiphonSupported = effectiveConfig.exitNodeMode == ExitNodeMode.PSIPHON_POOL &&
                PsiphonController.isSupported(effectiveConfig) &&
                effectiveConfig.chainProvider == ChainProvider.PSIPHON
            val torSupported = effectiveConfig.exitNodeMode == ExitNodeMode.DIRECT &&
                effectiveConfig.torEnabled &&
                TorController.isSupported(effectiveConfig) &&
                effectiveConfig.chainProvider == ChainProvider.TOR

            val isolateLayer1 = needsUnifiedProxyFrontend(userConfig)
            if (isolateLayer1) {
                val reserved = buildSet {
                    add(userSocksPort)
                    add(userHttpPort)
                    add(10805)
                    add(10806)
                    add(10810)
                    add(userConfig.firefoxVpnPort)
                    add(userConfig.psiphonSocksPort.toIntOrNull() ?: 3080)
                    add(userConfig.torBindPort.toIntOrNull() ?: 3081)
                }
                val internalSocks = allocateFreeLoopbackPort(reserved)
                val internalHttp = allocateFreeLoopbackPort(reserved + internalSocks)
                effectiveConfig = effectiveConfig.copy(
                    socksPort = internalSocks.toString(),
                    httpPort = internalHttp.toString(),
                    httpProxyEnabled = true,
                    shareHotspot = false
                )
                ActiveProxyProvider.layer1SocksPort = internalSocks
                ActiveProxyProvider.layer1HttpPort = internalHttp
                LogRepository.i(
                    "[Controller] Isolated Layer-1 core to 127.0.0.1:$internalSocks (HTTP 127.0.0.1:$internalHttp); external frontend will expose :$userSocksPort/:$userHttpPort after Layer-2 ready"
                )
            } else {
                if (psiphonSupported && !effectiveConfig.psiphonOnly) {
                    effectiveConfig = effectiveConfig.copy(httpProxyEnabled = true, httpPort = userHttpPort.toString())
                }
                ActiveProxyProvider.layer1SocksPort = userSocksPort
                ActiveProxyProvider.layer1HttpPort = userHttpPort
            }

            userConfigForSession = userConfig
            layer1ConfigForSession = effectiveConfig
            layer1IsolatedForSession = isolateLayer1

            val bindHost = if (!isolateLayer1 && effectiveConfig.shareHotspot) "0.0.0.0" else "127.0.0.1"
            val bindAddress = "$bindHost:${effectiveConfig.socksPort}"
            if (userConfig.shareHotspot) {
                LogRepository.w("[Controller] Hotspot proxy sharing enabled (bind=0.0.0.0:$userSocksPort / HTTP :$userHttpPort) - ensure only trusted devices are on your hotspot")
            }
            hasManualTraffic = false
            accumulatedTx = 0L
            accumulatedRx = 0L
            lastEngineTx = 0L
            lastEngineRx = 0L
            prevTotalTx = 0L
            prevTotalRx = 0L
            useTrafficStatsFallback = effectiveConfig.connectionMode != ConnectionMode.TUNNEL
            val rawTx = TrafficStats.getUidTxBytes(Process.myUid())
            val rawRx = TrafficStats.getUidRxBytes(Process.myUid())
            baseTx = if (rawTx == TrafficStats.UNSUPPORTED.toLong() || rawTx < 0) 0L else rawTx
            baseRx = if (rawRx == TrafficStats.UNSUPPORTED.toLong() || rawRx < 0) 0L else rawRx
            if (torSupported) {
                torChaining = true
                startTorChain(effectiveConfig, bindAddress, attemptId)
                return
            }
            if (psiphonSupported) {
                psiphonChaining = true
                if (effectiveConfig.psiphonOnly) {
                    startPsiphonOnly(effectiveConfig, attemptId)
                    return
                }
                if (effectiveConfig.protocol == AetherProtocol.MASQUE) {
                    val masqueOrder = effectiveConfig.psiphonMasqueOrder.lowercase().trim()
                    if (masqueOrder == "psiphon_first") {
                        LogRepository.i("[Controller] Psiphon MASQUE order=psiphon-first -> starting Psiphon direct first")
                        runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) }
                        if (PsiphonController.isRunning()) {
                            if (awaitPsiphonStable()) {
                                LogRepository.i("[Controller] Psiphon settled (stable), proceeding to chain core")
                                effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                                if (status.value == ConnectionStatus.RUNNING) {
                                    notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                                }
                                psiphonChaining = false
                                if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                    throw IllegalStateException("Core failed via psiphon chain")
                                }
                                completePostCoreChain(attemptId)
                            } else {
                                LogRepository.e("[Controller] Psiphon not connected/stable over MASQUE - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                PsiphonController.stop()
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon not connected/stable over MASQUE")
                            }
                        } else {
                            LogRepository.e("[Controller] Psiphon failed to start over MASQUE - chain requires Psiphon, aborting")
                            ActiveProxyProvider.psiphonProxyUrl = null
                            psiphonChaining = false
                            runCatching { runner.stop() }
                            throw IllegalStateException("Psiphon failed to start over MASQUE")
                        }
                        return
                    }
                    if (masqueOrder == "auto") {
                        LogRepository.i("[Controller] Psiphon MASQUE order=auto -> racing MASQUE direct against Psiphon direct, winner completes the chain")
                        val raceWinner = coroutineScope {
                            val masqueLeg = async {
                                try {
                                    startAetherInternal(effectiveConfig, bindAddress, attemptId)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (_: Exception) {
                                    false
                                }
                            }
                            val psiphonLeg = async {
                                try {
                                    val started = runNativeBounded<Unit>(30000L, "Psiphon.race") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) } != null && PsiphonController.isRunning()
                                    if (!started) return@async false
                                    awaitPsiphonStable()
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (_: Exception) {
                                    false
                                }
                            }
                            var masqueOk = false
                            var psiphonOk = false
                            var masqueDone = false
                            var psiphonDone = false
                            while (!masqueOk && !psiphonOk && (!masqueDone || !psiphonDone)) {
                                if (activeAttemptId.get() != attemptId) {
                                    masqueLeg.cancel()
                                    psiphonLeg.cancel()
                                    return@coroutineScope "stale"
                                }
                                if (!masqueDone && masqueLeg.isCompleted) {
                                    masqueDone = true
                                    masqueOk = runCatching { masqueLeg.await() }.getOrDefault(false)
                                }
                                if (!psiphonDone && psiphonLeg.isCompleted) {
                                    psiphonDone = true
                                    psiphonOk = runCatching { psiphonLeg.await() }.getOrDefault(false)
                                }
                                if (!masqueOk && !psiphonOk) delay(500.milliseconds)
                            }
                            masqueLeg.cancel()
                            psiphonLeg.cancel()
                            when {
                                masqueOk -> "masque"
                                psiphonOk -> "psiphon"
                                else -> null
                            }
                        }
                        if (raceWinner == "stale") return
                        if (raceWinner == "masque") {
                            LogRepository.i("[Controller] Race won by MASQUE direct, completing masque-first chain")
                            runCatching { PsiphonController.stop() }
                            delay(500.milliseconds)
                            if (status.value == ConnectionStatus.RUNNING) {
                                notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                            }
                            val httpUpstream = "http://127.0.0.1:${effectiveConfig.httpPort}"
                            runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = httpUpstream) }
                            if (PsiphonController.isRunning()) {
                                if (awaitPsiphonStable()) {
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Psiphon over MASQUE ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                                    try { val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply { action = "io.github.immaghzbad.aetherst.SWITCH_HEV"; putExtra("host", "127.0.0.1"); putExtra("port", PsiphonController.getPort()) }; appContext.startService(intent) } catch (_: Exception) {}
                                    psiphonChaining = false
                                    completePostCoreChain(attemptId)
                                } else {
                                    LogRepository.e("[Controller] Psiphon not connected over MASQUE via http - chain requires Psiphon, aborting")
                                    ActiveProxyProvider.psiphonProxyUrl = null
                                    PsiphonController.stop()
                                    psiphonChaining = false
                                    runCatching { runner.stop() }
                                    throw IllegalStateException("Psiphon not connected over MASQUE")
                                }
                            } else {
                                LogRepository.e("[Controller] Psiphon failed to start over MASQUE - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon failed to start over MASQUE")
                            }
                            return
                        }
                        if (raceWinner == "psiphon") {
                            LogRepository.i("[Controller] Race won by Psiphon direct, completing psiphon-first chain")
                            runCatching { runner.stop() }
                            delay(500.milliseconds)
                            effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                            ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                            LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                            if (status.value == ConnectionStatus.RUNNING) {
                                notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                            }
                            psiphonChaining = false
                            if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                throw IllegalStateException("Core failed via psiphon chain")
                            }
                            completePostCoreChain(attemptId)
                            return
                        }
                        LogRepository.e("[Controller] MASQUE auto race failed on both legs - chain requires a winner, aborting")
                        ActiveProxyProvider.psiphonProxyUrl = null
                        PsiphonController.stop()
                        psiphonChaining = false
                        runCatching { runner.stop() }
                        throw IllegalStateException("MASQUE auto race failed on both legs")
                    }
                    LogRepository.i("[Controller] Psiphon MASQUE order=masque-first (chainMode=${effectiveConfig.psiphonChainMode} order=${effectiveConfig.psiphonMasqueOrder})")
                    if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                        throw IllegalStateException("Core failed direct MASQUE")
                    }
                    if (status.value == ConnectionStatus.RUNNING) {
                        notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                    }
                    val httpUpstream = "http://127.0.0.1:${effectiveConfig.httpPort}"
                    runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = httpUpstream) }
                    if (PsiphonController.isRunning()) {
                        if (awaitPsiphonStable()) {
                            ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                            LogRepository.i("[Controller] Psiphon over MASQUE ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                            try { val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply { action = "io.github.immaghzbad.aetherst.SWITCH_HEV"; putExtra("host", "127.0.0.1"); putExtra("port", PsiphonController.getPort()) }; appContext.startService(intent) } catch (_: Exception) {}
                            psiphonChaining = false
                            completePostCoreChain(attemptId)
                        } else {
                            LogRepository.e("[Controller] Psiphon not connected over MASQUE via http - chain requires Psiphon, aborting")
                            ActiveProxyProvider.psiphonProxyUrl = null
                            PsiphonController.stop()
                            psiphonChaining = false
                            runCatching { runner.stop() }
                            throw IllegalStateException("Psiphon not connected over MASQUE")
                        }
                    } else {
                        LogRepository.e("[Controller] Psiphon failed to start over MASQUE - chain requires Psiphon, aborting")
                        ActiveProxyProvider.psiphonProxyUrl = null
                        psiphonChaining = false
                        runCatching { runner.stop() }
                        throw IllegalStateException("Psiphon failed to start over MASQUE")
                    }
                    return
                }
                when (effectiveConfig.psiphonChainMode) {
                    PsiphonChainMode.ALWAYS -> {
                        val isWireGuardFamily = effectiveConfig.protocol == AetherProtocol.WG || effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM
                        val masqueOrder = effectiveConfig.psiphonMasqueOrder
                        val shouldCoreFirst = isWireGuardFamily || (effectiveConfig.protocol == AetherProtocol.MASQUE && (masqueOrder == "masque_first" || masqueOrder == "auto"))
                        if (shouldCoreFirst) {
                            val modeDesc = if (isWireGuardFamily) "Psiphon over ${effectiveConfig.protocol} via http" else "MASQUE first -> Psiphon via http ($masqueOrder)"
                            LogRepository.i("[Controller] Psiphon ALWAYS $modeDesc")
                            if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                if (effectiveConfig.protocol == AetherProtocol.MASQUE && masqueOrder == "auto") {
                                    LogRepository.w("[Controller] MASQUE direct failed, falling back to Psiphon first")
                                } else {
                                    throw IllegalStateException("Core failed direct ${effectiveConfig.protocol}")
                                }
                            }
                            if (status.value == ConnectionStatus.RUNNING) {
                                notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                            }
                            val httpUpstream = "http://127.0.0.1:${effectiveConfig.httpPort}"
                            runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = httpUpstream) }
                            if (PsiphonController.isRunning()) {
                                if (awaitPsiphonStable()) {
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Psiphon over ${effectiveConfig.protocol} ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                                    try { val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply { action = "io.github.immaghzbad.aetherst.SWITCH_HEV"; putExtra("host", "127.0.0.1"); putExtra("port", PsiphonController.getPort()) }; appContext.startService(intent) } catch (_: Exception) {}
                                    psiphonChaining = false
                                    completePostCoreChain(attemptId)
                                    return
                                } else {
                                    if (effectiveConfig.protocol == AetherProtocol.MASQUE && masqueOrder == "auto") {
                                        LogRepository.w("[Controller] Psiphon not connected over MASQUE auto, trying Psiphon first fallback")
                                        runCatching { runner.stop() }
                                        delay(800.milliseconds)
                                        runNativeBounded<Unit>(30000L, "Psiphon.start2") { PsiphonController.start(appContext, effectiveConfig, upstream = null) }
                                        var w2 = 0
                                        while (w2 < 30 && !PsiphonController.isConnected()) { delay(1000.milliseconds); w2++ }
                                        var s2 = 0
                                        while (s2 < 25 && !PsiphonController.stableFor(2500)) { delay(1000.milliseconds); s2++ }
                                        if (PsiphonController.isConnected() && PsiphonController.stableFor(2500)) {
                                            effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                            ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                            if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                                throw IllegalStateException("Core failed via psiphon chain fallback")
                                            }
                                        } else {
                                            LogRepository.e("[Controller] Psiphon not connected over ${effectiveConfig.protocol} after fallback - aborting chain")
                                            PsiphonController.stop()
                                            ActiveProxyProvider.psiphonProxyUrl = null
                                            psiphonChaining = false
                                            runCatching { runner.stop() }
                                            throw IllegalStateException("Psiphon not connected over ${effectiveConfig.protocol}")
                                        }
                                    } else {
                                        LogRepository.e("[Controller] Psiphon not connected over ${effectiveConfig.protocol} - chain requires Psiphon, aborting")
                                        PsiphonController.stop()
                                        ActiveProxyProvider.psiphonProxyUrl = null
                                        psiphonChaining = false
                                        runCatching { runner.stop() }
                                        throw IllegalStateException("Psiphon not connected over ${effectiveConfig.protocol}")
                                    }
                                }
                            } else {
                                LogRepository.e("[Controller] Psiphon failed to start over ${effectiveConfig.protocol} - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon failed to start over ${effectiveConfig.protocol}")
                            }
                        } else {
                            LogRepository.i("[Controller] Psiphon ALWAYS mode -> psiphon-first chain")
                            runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) }
                            if (PsiphonController.isRunning()) {
                                var waitPsiphon = 0
                                while (waitPsiphon < 40 && !PsiphonController.isConnected()) { delay(500.milliseconds); waitPsiphon++ }
                                if (PsiphonController.isConnected()) {
                                    delay(500.milliseconds)
                                    LogRepository.i("[Controller] Psiphon settled (connected), proceeding to chain core")
                                    effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                                } else {
                                    LogRepository.e("[Controller] Psiphon not connected - chain requires Psiphon, aborting")
                                    ActiveProxyProvider.psiphonProxyUrl = null
                                    PsiphonController.stop()
                                    psiphonChaining = false
                                    runCatching { runner.stop() }
                                    throw IllegalStateException("Psiphon not connected")
                                }
                            } else {
                                LogRepository.e("[Controller] Psiphon failed to start - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon failed to start")
                            }
                            psiphonChaining = false
                            if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                throw IllegalStateException("Core failed via psiphon chain")
                            }
                        }
                    }
                    PsiphonChainMode.FALLBACK -> {
                        val isWireGuardFamilyFallback = effectiveConfig.protocol == AetherProtocol.WG || effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM
                        var directSuccess = false
                        try {
                            LogRepository.i("[Controller] Psiphon FALLBACK mode -> trying direct first")
                            directSuccess = startAetherInternal(effectiveConfig, bindAddress, attemptId)
                        } catch (e: Exception) {
                            LogRepository.w("[Controller] Direct aether failed: ${e.localizedMessage}")
                            runCatching { cleanup(attemptId) }
                            delay(500.milliseconds)
                            if (activeAttemptId.get() != attemptId) return
                            notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                        }
                        if (directSuccess) {
                            LogRepository.i("[Controller] Direct aether ready, chaining Psiphon over it via http://127.0.0.1:${effectiveConfig.httpPort}")
                            notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                            var psiphonReady = false
                            try {
                                val httpUpstream = "http://127.0.0.1:${effectiveConfig.httpPort}"
                                val started = runNativeBounded<Unit>(30000L, "Psiphon.bg") { PsiphonController.start(appContext, effectiveConfig, upstream = httpUpstream) } != null && PsiphonController.isRunning()
                                if (started) {
                                    var waitPsiphon = 0
                                    while (waitPsiphon < 40 && !PsiphonController.isConnected()) { delay(500.milliseconds); waitPsiphon++ }
                                    if (PsiphonController.isConnected()) {
                                        delay(500.milliseconds)
                                        psiphonReady = true
                                    }
                                }
                            } catch (_: Exception) {}
                            if (psiphonReady) {
                                ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                LogRepository.i("[Controller] Psiphon over direct ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                                try {
                                    val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                                        action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                                        putExtra("host", "127.0.0.1")
                                        putExtra("port", PsiphonController.getPort())
                                    }
                                    appContext.startService(intent)
                                } catch (_: Exception) {}
                                psiphonChaining = false
                                completePostCoreChain(attemptId)
                                return
                            } else {
                                LogRepository.e("[Controller] Psiphon not ready after direct aether - chain requires Psiphon, aborting")
                                PsiphonController.stop()
                                ActiveProxyProvider.psiphonProxyUrl = null
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon not ready after direct aether")
                            }
                        }
                        if (isWireGuardFamilyFallback) {
                            LogRepository.w("[Controller] Direct ${effectiveConfig.protocol} failed, WireGuard cannot be chained over Psiphon SOCKS (code 7 UDP); failing")
                            throw IllegalStateException("WireGuard family cannot fallback via Psiphon SOCKS")
                        }
                        LogRepository.i("[Controller] Fallback to psiphon-first chain")
                        runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) }
                        if (PsiphonController.isRunning()) {
                            var waitPsiphon = 0
                            while (waitPsiphon < 40 && !PsiphonController.isConnected()) {
                                delay(500.milliseconds)
                                waitPsiphon++
                            }
                            if (PsiphonController.isConnected()) {
                                delay(500.milliseconds)
                                LogRepository.i("[Controller] Psiphon settled (connected), proceeding to chain core")
                                effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                            } else {
                                LogRepository.e("[Controller] Psiphon not connected - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                PsiphonController.stop()
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon not connected")
                            }
                        } else {
                            LogRepository.e("[Controller] Psiphon failed to start in fallback - chain requires Psiphon, aborting")
                            ActiveProxyProvider.psiphonProxyUrl = null
                            psiphonChaining = false
                            runCatching { runner.stop() }
                            throw IllegalStateException("Psiphon failed to start in fallback")
                        }
                        psiphonChaining = false
                        if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                            throw IllegalStateException("Core failed via psiphon chain")
                        }
                    }
                    else -> {
                        val isWireGuardFamily = effectiveConfig.protocol == AetherProtocol.WG || effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM
                        if (isWireGuardFamily) {
                            var directSuccess = false
                            try {
                                LogRepository.i("[Controller] Psiphon AUTO WireGuard family -> direct first for Psiphon over ${effectiveConfig.protocol}")
                                directSuccess = startAetherInternal(effectiveConfig, bindAddress, attemptId)
                            } catch (e: Exception) {
                                LogRepository.w("[Controller] Direct aether failed: ${e.localizedMessage}")
                                runCatching { cleanup(attemptId) }
                                delay(500.milliseconds)
                                if (activeAttemptId.get() != attemptId) return
                                notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                            }
                            if (directSuccess) {
                                LogRepository.i("[Controller] Direct ${effectiveConfig.protocol} ready, chaining Psiphon over it via http://127.0.0.1:${effectiveConfig.httpPort}")
                                notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                                var psiphonReady = false
                                try {
                                    val httpUpstream = "http://127.0.0.1:${effectiveConfig.httpPort}"
                                    val started = runNativeBounded<Unit>(30000L, "Psiphon.bg") { PsiphonController.start(appContext, effectiveConfig, upstream = httpUpstream) } != null && PsiphonController.isRunning()
                                    if (started) {
                                        var waitPsiphon = 0
                                        while (waitPsiphon < 40 && !PsiphonController.isConnected()) { delay(500.milliseconds); waitPsiphon++ }
                                        if (PsiphonController.isConnected()) {
                                            delay(500.milliseconds)
                                            psiphonReady = true
                                        }
                                    }
                                } catch (_: Exception) {}
                                if (psiphonReady) {
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Psiphon over ${effectiveConfig.protocol} ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                                    try {
                                        val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                                            action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                                            putExtra("host", "127.0.0.1")
                                            putExtra("port", PsiphonController.getPort())
                                        }
                                        appContext.startService(intent)
                                    } catch (_: Exception) {}
                                    psiphonChaining = false
                                    completePostCoreChain(attemptId)
                                    return
                                } else {
                                    LogRepository.w("[Controller] Psiphon over ${effectiveConfig.protocol} HTTP timed out; trying direct Psiphon transport fallback...")
                                    runCatching { PsiphonController.stop() }
                                    delay(400.milliseconds)
                                    var directPsiphonOk = false
                                    try {
                                        val startedDirect = runNativeBounded<Unit>(30000L, "Psiphon.directFallback") { PsiphonController.start(appContext, effectiveConfig, upstream = null) } != null && PsiphonController.isRunning()
                                        if (startedDirect) {
                                            var wDir = 0
                                            while (wDir < 30 && !PsiphonController.isConnected()) { delay(500.milliseconds); wDir++ }
                                            if (PsiphonController.isConnected()) {
                                                delay(400.milliseconds)
                                                directPsiphonOk = true
                                            }
                                        }
                                    } catch (_: Exception) {}
                                    if (directPsiphonOk) {
                                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                        LogRepository.i("[Controller] Direct Psiphon fallback ready via ${ActiveProxyProvider.psiphonProxyUrl}")
                                        try {
                                            val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                                                action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                                                putExtra("host", "127.0.0.1")
                                                putExtra("port", PsiphonController.getPort())
                                            }
                                            appContext.startService(intent)
                                        } catch (_: Exception) {}
                                        psiphonChaining = false
                                        completePostCoreChain(attemptId)
                                        return
                                    } else if (effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM) {
                                        LogRepository.w("[Controller] Psiphon unavailable; keeping validated 2-hop ${effectiveConfig.protocol} tunnel active")
                                        runCatching { PsiphonController.stop() }
                                        ActiveProxyProvider.psiphonProxyUrl = null
                                        psiphonChaining = false
                                        completePostCoreChain(attemptId)
                                        return
                                    } else {
                                        LogRepository.e("[Controller] Psiphon not ready over ${effectiveConfig.protocol} after direct & fallback - aborting")
                                        PsiphonController.stop()
                                        ActiveProxyProvider.psiphonProxyUrl = null
                                        psiphonChaining = false
                                        runCatching { runner.stop() }
                                        throw IllegalStateException("Psiphon not ready over ${effectiveConfig.protocol}")
                                    }
                                }
                            }
                            LogRepository.e("[Controller] Direct ${effectiveConfig.protocol} failed and Psiphon over HTTP also failed - aborting")
                            throw IllegalStateException("WireGuard family cannot fallback via Psiphon SOCKS")
                        } else {
                            val masqueOrder = effectiveConfig.psiphonMasqueOrder.lowercase().trim()
                            if (masqueOrder != "aether_first") {
                                LogRepository.i("[Controller] Psiphon AUTO MASQUE -> psiphon-first chain (order=$masqueOrder)")
                                runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) }
                                if (PsiphonController.isRunning()) {
                                    var waitPsiphon = 0
                                    while (waitPsiphon < 40 && !PsiphonController.isConnected()) { delay(500.milliseconds); waitPsiphon++ }
                                    if (PsiphonController.isConnected()) {
                                        delay(500.milliseconds)
                                        LogRepository.i("[Controller] Psiphon settled (connected), proceeding to chain core")
                                        effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                        LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                                        notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                                        psiphonChaining = false
                                        if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                            throw IllegalStateException("Core failed via psiphon chain")
                                        }
                                        return
                                    } else {
                                        LogRepository.e("[Controller] Psiphon not connected over ${effectiveConfig.protocol} - chain requires Psiphon, aborting")
                                        PsiphonController.stop()
                                        ActiveProxyProvider.psiphonProxyUrl = null
                                        psiphonChaining = false
                                        runCatching { runner.stop() }
                                        throw IllegalStateException("Psiphon not connected over ${effectiveConfig.protocol}")
                                    }
                                } else {
                                    LogRepository.e("[Controller] Psiphon failed to start over ${effectiveConfig.protocol} - chain requires Psiphon, aborting")
                                    ActiveProxyProvider.psiphonProxyUrl = null
                                    psiphonChaining = false
                                    runCatching { runner.stop() }
                                    throw IllegalStateException("Psiphon failed to start over ${effectiveConfig.protocol}")
                                }
                            }
                            var directSuccess = false
                            try {
                                LogRepository.i("[Controller] Psiphon AUTO mode -> trying direct first")
                                directSuccess = startAetherInternal(effectiveConfig, bindAddress, attemptId)
                            } catch (e: Exception) {
                                LogRepository.w("[Controller] Direct aether failed: ${e.localizedMessage}")
                                runCatching { cleanup(attemptId) }
                                delay(500.milliseconds)
                                if (activeAttemptId.get() != attemptId) return
                                notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                            }
                            if (directSuccess) {
                                LogRepository.i("[Controller] Direct aether ready, now waiting for Psiphon to chain egress")
                                notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
                                var psiphonReady = false
                                try {
                                    val started = runNativeBounded<Unit>(30000L, "Psiphon.bg") { PsiphonController.start(appContext, effectiveConfig, upstream = null) } != null && PsiphonController.isRunning()
                                    if (started) {
                                        var waitPsiphon = 0
                                        while (waitPsiphon < 40 && !PsiphonController.isConnected()) { delay(500.milliseconds); waitPsiphon++ }
                                        if (PsiphonController.isConnected()) {
                                            delay(500.milliseconds)
                                            psiphonReady = true
                                        }
                                    }
                                } catch (_: Exception) {}
                                if (psiphonReady) {
                                    LogRepository.i("[Controller] Re-chaining aether via Psiphon for Psiphon egress")
                                    runCatching { runner.stop() }
                                    delay(800.milliseconds)
                                    if (activeAttemptId.get() != attemptId) return
                                    notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                                    effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Restarting aether via Psiphon ${effectiveConfig.upstreamProxy}")
                                    psiphonChaining = false
                                    if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                        throw IllegalStateException("Core failed via psiphon chain after direct")
                                    }
                                    try {
                                        val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                                            action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                                            putExtra("host", "127.0.0.1")
                                            putExtra("port", PsiphonController.getPort())
                                        }
                                        appContext.startService(intent)
                                    } catch (_: Exception) {}
                                    completePostCoreChain(attemptId)
                                    return
                                } else {
                                    LogRepository.e("[Controller] Psiphon not ready after direct aether - chain requires Psiphon, aborting")
                                    PsiphonController.stop()
                                    ActiveProxyProvider.psiphonProxyUrl = null
                                    psiphonChaining = false
                                    runCatching { runner.stop() }
                                    throw IllegalStateException("Psiphon not ready after direct aether")
                                }
                            }
                            LogRepository.i("[Controller] Fallback to psiphon-first chain")
                            runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, effectiveConfig, upstream = config.upstreamProxy.takeIf { config.upstreamProxyEnabled && it.isNotBlank() }) }
                            if (PsiphonController.isRunning()) {
                                var waitPsiphon = 0
                                while (waitPsiphon < 40 && !PsiphonController.isConnected()) {
                                    delay(500.milliseconds)
                                    waitPsiphon++
                                }
                                if (PsiphonController.isConnected()) {
                                    delay(500.milliseconds)
                                    LogRepository.i("[Controller] Psiphon settled (connected), proceeding to chain core")
                                    effectiveConfig = effectiveConfig.copy(upstreamProxyEnabled = true, upstreamProxy = PsiphonController.getUpstreamProxy())
                                    ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                    LogRepository.i("[Controller] Psiphon active, chaining via ${effectiveConfig.upstreamProxy} outer=${effectiveConfig.protocol}")
                                } else {
                                    LogRepository.e("[Controller] Psiphon not connected in fallback - chain requires Psiphon, aborting")
                                    ActiveProxyProvider.psiphonProxyUrl = null
                                    PsiphonController.stop()
                                    psiphonChaining = false
                                    runCatching { runner.stop() }
                                    throw IllegalStateException("Psiphon not connected in fallback")
                                }
                            } else {
                                LogRepository.e("[Controller] Psiphon failed to start in fallback - chain requires Psiphon, aborting")
                                ActiveProxyProvider.psiphonProxyUrl = null
                                psiphonChaining = false
                                runCatching { runner.stop() }
                                throw IllegalStateException("Psiphon failed to start in fallback")
                            }
                            psiphonChaining = false
                            if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                                throw IllegalStateException("Core failed via psiphon chain")
                            }
                        }
                    }
                }
                completePostCoreChain(attemptId)
            } else {
                ActiveProxyProvider.psiphonProxyUrl = null
                ActiveProxyProvider.torProxyUrl = null
                if (!startAetherInternal(effectiveConfig, bindAddress, attemptId)) {
                    throw IllegalStateException("Core failed direct")
                }
                completePostCoreChain(attemptId)
            }
        } catch (e: Exception) {
            val st = _status.value
            if (st == ConnectionStatus.STOPPED || st == ConnectionStatus.STOPPING) {
                runCatching { cleanup(attemptId) }
                return
            }
            if (runner.connectionStatus.value != ConnectionStatus.RUNNING) {
                LogRepository.e("[Controller] Startup failed: ${e.localizedMessage}")
                runner.evictCooldownLastconn()
                cleanup(attemptId)
                notifyStatusChanged(appContext, ConnectionStatus.ERROR)
            } else {
                LogRepository.w("[Controller] Startup check failed but core is running: ${e.localizedMessage}")
            }
        }
    }

    private suspend fun startPsiphonOnly(config: AetherConfig, attemptId: Long) {
        runNativeBounded<Unit>(30000L, "Psiphon.start") { PsiphonController.start(appContext, config, upstream = null) }
        if (!PsiphonController.isRunning()) {
            LogRepository.e("[Controller] Psiphon failed to start in only mode - aborting")
            abortPsiphonOnly("Psiphon failed to start")
        }
        if (!awaitPsiphonStable()) {
            LogRepository.e("[Controller] Psiphon not connected/stable in only mode - aborting")
            abortPsiphonOnly("Psiphon not connected/stable")
        }
        if (activeAttemptId.get() != attemptId) {
            ActiveProxyProvider.psiphonProxyUrl = null
            PsiphonController.stop()
            psiphonChaining = false
            return
        }
        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
        val onlyPort = ActiveProxyProvider.psiphonProxyUrl?.substringAfterLast(":")?.toIntOrNull() ?: 3080
        LogRepository.i("[Controller] Psiphon-only settled (stable), switching engine to ${ActiveProxyProvider.psiphonProxyUrl}")
        try {
            val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                putExtra("host", "127.0.0.1")
                putExtra("port", onlyPort)
            }
            appContext.startService(intent)
        } catch (_: Exception) {}
        psiphonChaining = false
        completePostCoreChain(attemptId)
        LogRepository.i("[Controller] Plain Psiphon active and validated on port $onlyPort")
    }

    private suspend fun abortPsiphonOnly(reason: String): Nothing {
        ActiveProxyProvider.psiphonProxyUrl = null
        PsiphonController.stop()
        psiphonChaining = false
        runCatching { runner.stop() }
        throw IllegalStateException(reason)
    }

    private suspend fun startTorChain(config: AetherConfig, bindAddress: String, attemptId: Long) {
        if (config.torMode == TorMode.TOR_ONLY) {
            startTorOnly(config, bindAddress, attemptId)
            return
        }
        if (config.torMode == TorMode.TOR_REVERSE && (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL)) {
            LogRepository.e("[Controller] Tor reverse refuses WireGuard/Gool, use MASQUE - chain requires Tor, aborting")
            abortTorChain("Tor reverse requires MASQUE (WireGuard endpoints are UDP-only)")
        }
        runNativeBounded<Unit>(30000L, "Tor.start") {
            TorController.cleanStaleLocks(appContext)
            TorController.start(appContext, config)
        }
        if (!TorController.isPrepared()) {
            LogRepository.e("[Controller] Tor failed to start - chain requires Tor, aborting")
            abortTorChain("Tor failed to start")
        }
        if (status.value == ConnectionStatus.RUNNING) {
            notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
        }
        if (!startAetherInternal(config, bindAddress, attemptId)) {
            LogRepository.e("[Controller] Core failed with Tor chain - chain requires Tor, aborting")
            abortTorChain("Core failed with Tor chain")
        }
        if (activeAttemptId.get() != attemptId) {
            abortTorChain("Stale attempt during Tor chain")
        }
        TorController.notifyCoreReady()
        if (!TorController.isRunning()) {
            LogRepository.e("[Controller] Tor core not alive after validation - chain requires Tor, aborting")
            abortTorChain("Tor core not alive")
        }
        val torPort = TorController.activePort(config)
        if (!awaitTorStable(torPort, attemptId)) {
            LogRepository.e("[Controller] Tor not connected/stable - chain requires Tor, aborting")
            abortTorChain("Tor not connected/stable")
        }
        if (activeAttemptId.get() != attemptId) {
            abortTorChain("Stale attempt during Tor chain")
        }
        ActiveProxyProvider.torProxyUrl = TorController.getUpstreamProxy()
        LogRepository.i("[Controller] Tor proxy ready on 127.0.0.1:$torPort")
        if (config.torMode == TorMode.TOR) {
            LogRepository.i("[Controller] Tor settled (stable), switching engine to ${ActiveProxyProvider.torProxyUrl}")
            try {
                val intent = Intent().setClassName(appContext.packageName, "io.github.immaghzbad.aetherst.service.AetherVpnService").apply {
                    action = "io.github.immaghzbad.aetherst.SWITCH_HEV"
                    putExtra("host", "127.0.0.1")
                    putExtra("port", torPort)
                }
                appContext.startService(intent)
            } catch (_: Exception) {}
            delay(800.milliseconds)
            if (activeAttemptId.get() != attemptId) {
                abortTorChain("Stale attempt during Tor chain")
            }
            if (!verifyPortListening("127.0.0.1", torPort) || !probeSocksReady("127.0.0.1", torPort)) {
                LogRepository.e("[Controller] Tor engine switch verify failed on 127.0.0.1:$torPort - chain requires Tor, aborting")
                abortTorChain("Tor engine switch verify failed")
            }
        } else {
            LogRepository.i("[Controller] Tor settled (stable) in ${config.torMode.rawValue} mode via ${ActiveProxyProvider.torProxyUrl}")
            if (!verifyPortListening("127.0.0.1", torPort) || !probeSocksReady("127.0.0.1", torPort)) {
                LogRepository.e("[Controller] Tor proxy verify failed on 127.0.0.1:$torPort - chain requires Tor, aborting")
                abortTorChain("Tor proxy verify failed")
            }
        }
        if (activeAttemptId.get() != attemptId) {
            abortTorChain("Stale attempt during Tor chain")
        }
        torChaining = false
        completePostCoreChain(attemptId)
        LogRepository.i("[Controller] Tor chain active and validated via 127.0.0.1:$torPort")
    }

    private suspend fun startTorOnly(config: AetherConfig, bindAddress: String, attemptId: Long) {
        runNativeBounded<Unit>(30000L, "Tor.start") {
            TorController.cleanStaleLocks(appContext)
            TorController.start(appContext, config)
        }
        if (!TorController.isPrepared()) {
            LogRepository.e("[Controller] Tor failed to start - chain requires Tor, aborting")
            abortTorChain("Tor failed to start")
        }
        if (status.value == ConnectionStatus.RUNNING) {
            notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
        }
        LogRepository.i("[Controller] Tor-only mode, bringing up plain Tor without tunnel at $bindAddress")
        runner.start(config, bindAddress, onCodeRequired = { updateIsWaitingForCode(true) }, inputProvider = { loginCodeChannel.receive() })
        val bindPort = config.socksPort.toIntOrNull() ?: 2020
        val deadline = System.currentTimeMillis() + 180_000
        var lastStatus = runner.connectionStatus.value
        var socksReady = false
        while (currentCoroutineContext().isActive) {
            if (activeAttemptId.get() != attemptId) return
            val coreStatus = runner.connectionStatus.value
            if (coreStatus != lastStatus) {
                lastStatus = coreStatus
                LogRepository.i("[Controller] Core status -> $coreStatus")
            }
            if (coreStatus == ConnectionStatus.SOCKS_READY) {
                socksReady = true
                break
            }
            if (coreStatus == ConnectionStatus.ERROR) {
                LogRepository.e("[Controller] Core reported error in Tor-only mode - chain requires Tor, aborting")
                abortTorChain("Core reported error in Tor-only mode")
            }
            if (coreStatus == ConnectionStatus.STOPPED) {
                LogRepository.e("[Controller] Core stopped unexpectedly in Tor-only mode - chain requires Tor, aborting")
                abortTorChain("Core stopped unexpectedly in Tor-only mode")
            }
            if (probeSocksReady("127.0.0.1", bindPort)) {
                socksReady = true
                break
            }
            if (System.currentTimeMillis() > deadline) {
                LogRepository.e("[Controller] Tor-only proxy not ready after 180s - chain requires Tor, aborting")
                abortTorChain("Tor-only proxy not ready after 180s")
            }
            delay(1000.milliseconds)
        }
        if (!socksReady) {
            LogRepository.e("[Controller] Tor-only proxy not ready - chain requires Tor, aborting")
            abortTorChain("Tor-only proxy not ready")
        }
        TorController.notifyCoreReady()
        if (!verifyPortListening("127.0.0.1", bindPort)) {
            LogRepository.e("[Controller] Tor-only proxy port $bindPort is not listening - chain requires Tor, aborting")
            abortTorChain("Tor-only proxy port $bindPort is not listening")
        }
        TorController.notifyProxyReady(bindPort)
        ActiveProxyProvider.torProxyUrl = TorController.getUpstreamProxy()
        torChaining = false
        completePostCoreChain(attemptId)
        LogRepository.i("[Controller] Plain Tor active and validated on port $bindPort")
    }

    private suspend fun abortTorChain(reason: String): Nothing {
        ActiveProxyProvider.torProxyUrl = null
        TorController.notifyCoreDead()
        TorController.stop()
        torChaining = false
        runCatching { runner.stop() }
        throw IllegalStateException(reason)
    }

    private suspend fun awaitTorStable(port: Int, attemptId: Long, timeoutSec: Int = 120, stableMs: Long = 10000): Boolean {
        var wait = 0
        var ready = false
        while (wait < timeoutSec && !ready) {
            if (activeAttemptId.get() != attemptId) return false
            if (!TorController.isRunning()) {
                delay(1000.milliseconds)
                wait++
                continue
            }
            if (probeSocksReady("127.0.0.1", port) && verifyPortListening("127.0.0.1", port)) {
                TorController.notifyProxyReady(port)
                ready = true
            } else {
                delay(1000.milliseconds)
                wait++
            }
        }
        if (!ready) return false
        var stable = 0
        while (stable < 25 && !TorController.stableFor(stableMs)) {
            if (activeAttemptId.get() != attemptId) return false
            delay(1000.milliseconds)
            stable++
        }
        if (!TorController.isConnected() || !TorController.stableFor(stableMs)) return false
        if (activeAttemptId.get() != attemptId) return false
        return probeSocksReady("127.0.0.1", port) && verifyPortListening("127.0.0.1", port) && TorController.isConnected()
    }

    private suspend fun startAetherInternal(config: AetherConfig, bindAddress: String, attemptId: Long): Boolean {
        mimGuardActive = false
        Bridge.mimGuardActive = false

        var validatedOk = try {
            startAetherValidated(config, bindAddress, attemptId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            when {
                config.exitNodeMode == ExitNodeMode.CUSTOM_WG -> {
                    LogRepository.w("[WG-Chain] Native Layer-1 chain failed (${e.message}); falling back to fast Layer-1 WG + Layer-2 WireGuardExitTunnel...")
                    false
                }
                config.protocol == AetherProtocol.GOOL && !config.goolClassic -> {
                    LogRepository.w("[GOOL] MASQUE-based GOOL failed (${e.message}); falling back to Classic GOOL (WireGuard-in-WireGuard)...")
                    false
                }
                config.protocol == AetherProtocol.MIM -> {
                    LogRepository.w("[MIM] Dual-MASQUE failed (${e.message}); falling back to MASQUE-carrier GOOL...")
                    false
                }
                else -> throw e
            }
        }

        if (!validatedOk && activeAttemptId.get() == attemptId) {
            when {
                config.exitNodeMode == ExitNodeMode.CUSTOM_WG -> {
                    internalRunnerRestarting = true
                    try {
                        runner.stop(caller = "fallback_retry", reason = "custom_wg_alt_carrier_retry")
                        delay(400.milliseconds)
                    } finally {
                        internalRunnerRestarting = false
                    }
                    if (activeAttemptId.get() != attemptId) return false
                    notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                    val altProto = if (config.protocol == AetherProtocol.WG) AetherProtocol.MASQUE else AetherProtocol.WG
                    LogRepository.i("[WG-Chain] Retrying Layer-1 carrier with $altProto on $bindAddress for Layer-2 Proton WireGuard...")
                    validatedOk = startAetherValidated(config.copy(protocol = altProto, h2Mode = true, h2Fragment = true), bindAddress, attemptId)
                }
                config.protocol == AetherProtocol.GOOL && !config.goolClassic -> {
                    internalRunnerRestarting = true
                    try {
                        runner.stop(caller = "fallback_retry", reason = "gool_classic_fallback")
                        delay(400.milliseconds)
                    } finally {
                        internalRunnerRestarting = false
                    }
                    if (activeAttemptId.get() != attemptId) return false
                    notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                    validatedOk = startAetherValidated(config.copy(goolClassic = true), bindAddress, attemptId)
                }
                config.protocol == AetherProtocol.MIM || config.mimEnabled -> {
                    internalRunnerRestarting = true
                    try {
                        runner.stop(caller = "fallback_retry", reason = "mim_to_gool_fallback")
                        delay(400.milliseconds)
                    } finally {
                        internalRunnerRestarting = false
                    }
                    if (activeAttemptId.get() != attemptId) return false
                    notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                    val goolFallbackCfg = config.copy(
                        protocol = AetherProtocol.GOOL,
                        mimEnabled = false,
                        goolClassic = false,
                        noise = if (config.noise == AetherNoise.FIREWALL) AetherNoise.BALANCED else config.noise
                    )
                    validatedOk = try {
                        startAetherValidated(goolFallbackCfg, bindAddress, attemptId)
                    } catch (_: Exception) {
                        false
                    }
                    if (!validatedOk && activeAttemptId.get() == attemptId) {
                        internalRunnerRestarting = true
                        try {
                            runner.stop(caller = "fallback_retry", reason = "mim_to_gool_classic_fallback")
                            delay(400.milliseconds)
                        } finally {
                            internalRunnerRestarting = false
                        }
                        if (activeAttemptId.get() != attemptId) return false
                        notifyStatusChanged(appContext, ConnectionStatus.STARTING)
                        validatedOk = startAetherValidated(goolFallbackCfg.copy(goolClassic = true), bindAddress, attemptId)
                    }
                }
            }
        }

        if (!validatedOk || activeAttemptId.get() != attemptId) {
            return false
        }

        scope.launch {
            val exit = lookupTunnelExitCountry(config, attemptId)
            if (exit != null) {
                if (config.exitNodeMode == ExitNodeMode.DIRECT && exit.equals("IR", ignoreCase = true)) {
                    LogRepository.w("[ExitGuard] Final exit resolved to IR (Protocol: ${config.protocol}) — Cloudflare WARP routed via domestic/nearby PoP; try Gool/MIM with Verified scan or Layer-2 exit node.")
                } else {
                    LogRepository.i("[ExitGuard] Exit country confirmed: $exit (Protocol: ${config.protocol})")
                }
            }
        }

        return finishCoreStart(config, attemptId)
    }

    fun promoteToRunning() {
        notifyStatusChanged(appContext, ConnectionStatus.RUNNING)
        startTimer()
        LogRepository.i("[Controller] Full VPN tunnel (Layer-1 + Layer-2 + TUN) is now RUNNING")
    }

    suspend fun restartLayer1ForActiveSession(attemptId: Long, reason: String): Int? {
        val cfg = layer1ConfigForSession ?: return null
        if (activeAttemptId.get() != attemptId || attemptId == 0L) return null
        val bindPort = cfg.socksPort.toIntOrNull()?.takeIf { it in 1024..65535 }
            ?: ActiveProxyProvider.layer1SocksPort
            ?: return null
        val bindHost = if (!layer1IsolatedForSession && cfg.shareHotspot) "0.0.0.0" else "127.0.0.1"
        val bindAddress = "$bindHost:$bindPort"
        return mutex.withLock {
            if (activeAttemptId.get() != attemptId) return@withLock null
            LogRepository.w("[Controller] Recovering dead Layer-1 core on $bindAddress ($reason)")
            internalRunnerRestarting = true
            try {
                runner.quarantineActiveEndpoint()
                runner.stop(caller = "layer1_recovery", reason = reason)
                SocksGate.setReady(SocksReadiness.NOT_READY)
                delay(350.milliseconds)
                if (activeAttemptId.get() != attemptId) return@withLock null
                val ok = runCatching {
                    startAetherValidated(cfg.copy(quickReconnect = false), bindAddress, attemptId)
                }.getOrDefault(false)
                if (ok && verifyPortListening("127.0.0.1", bindPort)) {
                    SocksGate.setReady(SocksReadiness.PROBED_OK)
                    ActiveProxyProvider.layer1SocksPort = bindPort
                    LogRepository.i("[Controller] Layer-1 core recovered seamlessly on 127.0.0.1:$bindPort")
                    bindPort
                } else {
                    null
                }
            } finally {
                internalRunnerRestarting = false
            }
        }
    }

    private suspend fun finishCoreStart(config: AetherConfig, attemptId: Long): Boolean {
        if (torChaining) return true
        val userCfg = userConfigForSession ?: config
        val holdForLayer2OrFrontend = (userCfg.connectionMode == ConnectionMode.TUNNEL && userCfg.exitNodeMode != ExitNodeMode.DIRECT) ||
            (userCfg.connectionMode != ConnectionMode.TUNNEL && needsUnifiedProxyFrontend(userCfg))
        publishCoreActive(config.socksPort.toIntOrNull() ?: 2020, attemptId, holdForLayer2OrFrontend)
        return true
    }

    fun isUnifiedFrontendRequiredForSession(): Boolean = layer1IsolatedForSession

    internal fun needsUnifiedProxyFrontend(config: AetherConfig): Boolean {
        val torChainActive = config.torEnabled &&
            TorController.isSupported(config) &&
            config.chainProvider == ChainProvider.TOR &&
            config.torMode != TorMode.TOR_ONLY
        val hasSecondaryExit = config.exitNodeMode != ExitNodeMode.DIRECT || torChainActive
        return hasSecondaryExit || config.shareHotspot
    }

    private fun normalizeUserPorts(config: AetherConfig): Pair<Int, Int> {
        val userSocks = config.socksPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 2020
        val rawHttp = config.httpPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 2021
        val userHttp = if (rawHttp == userSocks) {
            if (userSocks < 65535) userSocks + 1 else userSocks - 1
        } else rawHttp
        return userSocks to userHttp
    }

    private fun allocateFreeLoopbackPort(excludePorts: Set<Int>): Int {
        for (attempt in 0 until 24) {
            val port = runCatching {
                ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            }.getOrNull() ?: continue
            if (port in 1024..65535 && port !in excludePorts) return port
        }
        return (2022..2100).firstOrNull { it !in excludePorts } ?: 2022
    }

    private fun computeMobileResourceConfig(config: AetherConfig): AetherConfig {
        val cpuCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val totalRamMb = runCatching {
            val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            val mi = ActivityManager.MemoryInfo()
            if (am != null) {
                am.getMemoryInfo(mi)
                mi.totalMem / (1024L * 1024L)
            } else 0L
        }.getOrDefault(0L)
        val isLowRam = runCatching {
            (appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager)?.isLowRamDevice == true
        }.getOrDefault(false)
        val isPowerSaveOrDoze = runCatching {
            val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val doze = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.M) pm?.isDeviceIdleMode == true else false
            pm?.isPowerSaveMode == true || doze
        }.getOrDefault(false)

        val budget = MobileResourceBudget.computeForAndroid(
            requested = config.perfProfile,
            cpuCores = cpuCores,
            totalRamMb = totalRamMb,
            isLowRamDevice = isLowRam,
            isPowerSaveOrDoze = isPowerSaveOrDoze,
            configuredMaxClients = config.maxClients
        )
        if (!budget.isAutoAdjusted) return config
        LogRepository.i(
            "[Battery] Android AUTO resource budget -> ${budget.perfProfile.name} (cpus=$cpuCores, ram=${totalRamMb}MB, maxClients=${budget.defaultMaxClients}, reason=${budget.reason})"
        )
        return config.copy(
            perfProfile = budget.perfProfile,
            maxClients = budget.defaultMaxClients
        )
    }

    fun reservedExitExcludePorts(config: AetherConfig): Set<Int> {
        val (userSocks, userHttp) = normalizeUserPorts(userConfigForSession ?: config)
        return buildSet {
            add(userSocks)
            add(userHttp)
            ActiveProxyProvider.layer1SocksPort?.let { add(it) }
            ActiveProxyProvider.layer1HttpPort?.let { add(it) }
        }
    }

    fun resolveNonConflictingExitPort(preferredPort: Int, config: AetherConfig): Int {
        return resolveNonConflictingExitPort(preferredPort, reservedExitExcludePorts(config))
    }

    private fun resolveNonConflictingExitPort(preferredPort: Int, excludePorts: Set<Int>): Int {
        if (preferredPort in 1..65535 && preferredPort !in excludePorts) {
            val available = runCatching {
                ServerSocket(preferredPort, 1, InetAddress.getByName("127.0.0.1")).use { true }
            }.getOrDefault(false)
            if (available) return preferredPort
        }
        return allocateFreeLoopbackPort(excludePorts)
    }

    private fun parseUrlPort(url: String?): Int? {
        val clean = url?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val portStr = clean.substringAfter("://").substringAfter(":", "").substringBefore("/").trim()
        return portStr.toIntOrNull()?.takeIf { it in 1..65535 }
    }

    fun ensureFrontendProxy(
        config: AetherConfig,
        upstreamHost: String,
        upstreamPort: Int,
        vpnService: VpnService? = null
    ) {
        val (userSocks, userHttp) = normalizeUserPorts(config)
        val listenHost = if (config.shareHotspot) "0.0.0.0" else "127.0.0.1"
        if (upstreamPort == userSocks) {
            LogRepository.w("[ProxyFrontend] Ignoring self-referential target $upstreamHost:$upstreamPort")
            return
        }
        synchronized(proxyLock) {
            val existingSocks = frontendSocksServer
            val routingChanged = frontendConfigSnapshot?.let {
                it.bypassIran != config.bypassIran || it.routingRules != config.routingRules
            } ?: true
            if (existingSocks != null && existingSocks.matchesBind(listenHost, userSocks) && !routingChanged) {
                existingSocks.updateTarget(upstreamHost, upstreamPort, vpnService)
            } else {
                runCatching { existingSocks?.stop() }
                val engine = if (config.bypassIran || config.routingRules.isNotEmpty()) {
                    RoutingEngine(
                        rules = config.routingRules,
                        bypassIran = config.bypassIran,
                        streamOpener = { asset -> runCatching { appContext.assets.open(asset) }.getOrNull() }
                    )
                } else null
                val srv = LocalSocksProxyServer(
                    vpnService = vpnService,
                    listenHost = listenHost,
                    listenPort = userSocks,
                    targetHost = upstreamHost,
                    targetPort = upstreamPort,
                    routingEngine = engine
                )
                if (!srv.start()) {
                    throw IllegalStateException("Failed to bind SOCKS5 frontend proxy on $listenHost:$userSocks")
                }
                frontendSocksServer = srv
            }

            // When shareHotspot is enabled and userSocks != 2028, also bind a companion SOCKS5
            // listener on 0.0.0.0:2028 so Windows "Proxy to Full-System Tunnel" clients connecting
            // to the default <gateway>:2028 endpoint work seamlessly out of the box.
            if (config.shareHotspot && userSocks != 2028 && upstreamPort != 2028) {
                val existingAlias = hotspotAliasSocksServer
                if (existingAlias != null && existingAlias.matchesBind("0.0.0.0", 2028) && !routingChanged) {
                    existingAlias.updateTarget(upstreamHost, upstreamPort, vpnService)
                } else {
                    runCatching { existingAlias?.stop() }
                    val aliasEngine = if (config.bypassIran || config.routingRules.isNotEmpty()) {
                        RoutingEngine(
                            rules = config.routingRules,
                            bypassIran = config.bypassIran,
                            streamOpener = { asset -> runCatching { appContext.assets.open(asset) }.getOrNull() }
                        )
                    } else null
                    val aliasSrv = LocalSocksProxyServer(
                        vpnService = vpnService,
                        listenHost = "0.0.0.0",
                        listenPort = 2028,
                        targetHost = upstreamHost,
                        targetPort = upstreamPort,
                        routingEngine = aliasEngine
                    )
                    if (aliasSrv.start()) {
                        hotspotAliasSocksServer = aliasSrv
                        LogRepository.i("[ProxyFrontend] Hotspot companion SOCKS5 listener active on 0.0.0.0:2028 -> $upstreamHost:$upstreamPort")
                    } else {
                        hotspotAliasSocksServer = null
                    }
                }
            } else {
                runCatching { hotspotAliasSocksServer?.stop() }
                hotspotAliasSocksServer = null
            }

            val wantHttp = config.httpProxyEnabled || config.shareHotspot
            if (wantHttp && userHttp != userSocks) {
                val existingHttp = frontendHttpBridge
                val needsRestart = existingHttp == null ||
                    frontendConfigSnapshot?.shareHotspot != config.shareHotspot ||
                    normalizeUserPorts(frontendConfigSnapshot ?: config).second != userHttp ||
                    (vpnService != null && frontendConfigSnapshot == null)
                if (needsRestart) {
                    runCatching { existingHttp?.close() }
                    val protector: ((java.net.Socket) -> Unit)? = vpnService?.let { svc ->
                        { sock -> runCatching { svc.protect(sock) } }
                    }
                    val bridge = LocalHttpToSocks5Bridge(
                        upstreamHost = "127.0.0.1",
                        upstreamSocksPort = userSocks,
                        listenHost = listenHost,
                        requestedListenPort = userHttp,
                        upstreamPortProvider = { userSocks },
                        socketProtector = protector
                    )
                    bridge.start()
                    frontendHttpBridge = bridge
                }
            } else {
                runCatching { frontendHttpBridge?.close() }
                frontendHttpBridge = null
            }
            frontendConfigSnapshot = config
        }
        LogRepository.i(
            "[ProxyFrontend] Active on $listenHost:$userSocks (SOCKS5)${if (frontendHttpBridge != null) " + $listenHost:$userHttp (HTTP)" else ""} -> Exit $upstreamHost:$upstreamPort (mode=${config.exitNodeMode.name}, tor=${config.isTorActive()})"
        )
    }

    private fun stopFrontendAndLayer2() {
        proxyExitCoordinator.invalidateAndStopNow()
        synchronized(proxyLock) {
            runCatching { frontendHttpBridge?.close() }
            frontendHttpBridge = null
            runCatching { frontendSocksServer?.stop() }
            frontendSocksServer = null
            runCatching { hotspotAliasSocksServer?.stop() }
            hotspotAliasSocksServer = null
            frontendConfigSnapshot = null
        }
        Layer2ExitResolver.clearProviderPort(null)
        ActiveProxyProvider.layer1SocksPort = null
        ActiveProxyProvider.layer1HttpPort = null
        userConfigForSession = null
        layer1ConfigForSession = null
        layer1IsolatedForSession = false
    }

    private suspend fun startLayer2ForProxyMode(
        attemptId: Long,
        userConfig: AetherConfig,
        layer1SocksPort: Int,
        layer1HttpPort: Int
    ): Pair<String, Int> {
        val (userSocks, userHttp) = normalizeUserPorts(userConfig)
        val excluded = setOf(userSocks, userHttp, layer1SocksPort, layer1HttpPort)
        return when (userConfig.exitNodeMode) {
            ExitNodeMode.DIRECT -> {
                val torPort = parseUrlPort(ActiveProxyProvider.torProxyUrl)
                "127.0.0.1" to (torPort ?: layer1SocksPort)
            }
            ExitNodeMode.PSIPHON_POOL -> {
                val psiphonPort = parseUrlPort(ActiveProxyProvider.psiphonProxyUrl)
                "127.0.0.1" to (psiphonPort ?: layer1SocksPort)
            }
            ExitNodeMode.CUSTOM_WG, ExitNodeMode.FIREFOX_VPN, ExitNodeMode.CUSTOM_SOCKS5, ExitNodeMode.CUSTOM_PROXY -> {
                val singBoxBin = if (userConfig.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5) {
                    null
                } else {
                    BinaryManager.prepareSingBoxBinary(appContext)?.absolutePath
                }
                Layer2ExitResolver.resolveOrStartExit(
                    coordinator = proxyExitCoordinator,
                    config = userConfig,
                    primarySocksPort = layer1SocksPort,
                    excludePorts = excluded,
                    singBoxBinaryPath = singBoxBin,
                    workingDir = appContext.filesDir.absolutePath,
                    forceRefresh = false,
                    isCancelled = { activeAttemptId.get() != attemptId },
                    logPrefix = "[Controller] Proxy-mode"
                )
            }
        }
    }

    private suspend fun completePostCoreChain(attemptId: Long) {
        if (activeAttemptId.get() != attemptId) return
        val userCfg = userConfigForSession ?: return
        val layer1Cfg = layer1ConfigForSession ?: userCfg
        val (userSocks, _) = normalizeUserPorts(userCfg)
        val layer1Socks = ActiveProxyProvider.layer1SocksPort ?: layer1Cfg.socksPort.toIntOrNull() ?: userSocks
        val layer1Http = ActiveProxyProvider.layer1HttpPort ?: layer1Cfg.httpPort.toIntOrNull() ?: 2021

        if (userCfg.connectionMode == ConnectionMode.TUNNEL) {
            when (userCfg.exitNodeMode) {
                ExitNodeMode.DIRECT -> {
                    val torPort = parseUrlPort(ActiveProxyProvider.torProxyUrl)
                    val targetPort = torPort ?: layer1Socks
                    if (needsUnifiedProxyFrontend(userCfg)) {
                        withContext(Dispatchers.IO) { ensureFrontendProxy(userCfg, "127.0.0.1", targetPort) }
                    }
                    if (_status.value != ConnectionStatus.RUNNING) {
                        notifyStatusChanged(appContext, ConnectionStatus.RUNNING)
                        startTimer()
                    }
                }
                ExitNodeMode.PSIPHON_POOL -> {
                    val psiphonPort = parseUrlPort(ActiveProxyProvider.psiphonProxyUrl)
                    val targetPort = psiphonPort ?: layer1Socks
                    if (needsUnifiedProxyFrontend(userCfg)) {
                        withContext(Dispatchers.IO) { ensureFrontendProxy(userCfg, "127.0.0.1", targetPort) }
                    }
                    if (_status.value != ConnectionStatus.RUNNING) {
                        notifyStatusChanged(appContext, ConnectionStatus.RUNNING)
                        startTimer()
                    }
                }
                ExitNodeMode.CUSTOM_WG, ExitNodeMode.FIREFOX_VPN, ExitNodeMode.CUSTOM_SOCKS5, ExitNodeMode.CUSTOM_PROXY -> {
                    // AetherVpnService launches Layer-2, establishes TUN, calls ensureFrontendProxy(..., vpnService), then promoteToRunning().
                }
            }
            return
        }

        // PROXY_ONLY / SYSTEM_PROXY mode: launch Layer-2 (if enabled) + bind unified frontend before announcing RUNNING
        val needFrontend = needsUnifiedProxyFrontend(userCfg)
        if (needFrontend) {
            val (exitHost, exitPort) = withContext(Dispatchers.IO) {
                startLayer2ForProxyMode(attemptId, userCfg, layer1Socks, layer1Http)
            }
            if (activeAttemptId.get() != attemptId) return
            withContext(Dispatchers.IO) {
                ensureFrontendProxy(userCfg, exitHost, exitPort)
            }
            if (!verifyPortListening("127.0.0.1", userSocks)) {
                throw IllegalStateException("Frontend proxy port $userSocks is not listening")
            }
        }
        if (_status.value != ConnectionStatus.RUNNING) {
            notifyStatusChanged(appContext, ConnectionStatus.RUNNING)
            startTimer()
        }
    }

    private suspend fun publishCoreActive(proxyPort: Int, attemptId: Long, holdForLayer2Tun: Boolean = false) {
        if (activeAttemptId.get() != attemptId) return
        if (!verifyPortListening("127.0.0.1", proxyPort)) throw IllegalStateException("Proxy port $proxyPort is not listening")
        delay(300.milliseconds)
        if (activeAttemptId.get() != attemptId) return
        if (holdForLayer2Tun) {
            notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
            LogRepository.i("[Controller] Layer-1 core active on port $proxyPort; holding at VALIDATING until Layer-2 exit node & TUN are established")
        } else {
            notifyStatusChanged(appContext, ConnectionStatus.RUNNING)
            startTimer()
            LogRepository.i("[Controller] Core is active and validated on port $proxyPort")
        }
    }

    private suspend fun lookupTunnelExitCountry(config: AetherConfig, attemptId: Long): String? {
        if (activeAttemptId.get() != attemptId) return null
        return try {
            val proxyPort = config.socksPort.toIntOrNull() ?: 2020
            val exit = IpInfoRepository.fetchExitCountry("127.0.0.1", proxyPort, useProxy = true)
            if (activeAttemptId.get() != attemptId) return null
            exit?.countryCode?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun lastconnFiles(): List<java.io.File> {
        return try {
            appContext.filesDir.listFiles()?.filter { it.name.startsWith("aether-") && it.name.contains("lastconn") && it.name.endsWith(".toml") } ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun backupAndClearLastconn(): Map<String, ByteArray> {
        val backup = mutableMapOf<String, ByteArray>()
        for (f in lastconnFiles()) {
            try {
                backup[f.name] = f.readBytes()
            } catch (_: Exception) {}
            try {
                f.delete()
            } catch (_: Exception) {}
        }
        LogRepository.i("[MIM] backed up ${backup.size} lastconn files for fresh rescan")
        return backup
    }

    private fun clearLastconn() {
        for (f in lastconnFiles()) {
            try {
                f.delete()
            } catch (_: Exception) {}
        }
    }

    private fun restoreLastconn(backup: Map<String, ByteArray>?) {
        if (backup == null) return
        clearLastconn()
        for ((name, bytes) in backup) {
            try {
                java.io.File(appContext.filesDir, name).writeBytes(bytes)
            } catch (_: Exception) {}
        }
        LogRepository.i("[MIM] restored ${backup.size} lastconn files")
    }

    private fun persistWorkingInner(inner: String) {
        val v = inner.trim()
        if (v.isEmpty()) return
        runCatching {
            val repo = AetherConfigRepository.getInstance(getSettings(PlatformContext(appContext)))
            val cur = repo.config.value
            if (cur.mimInner.trim() != v) {
                repo.updateConfig(cur.copy(mimInner = v))
                LogRepository.i("[MIM] persisted working inner=$v")
            }
        }
    }

    private suspend fun startAetherValidated(config: AetherConfig, bindAddress: String, attemptId: Long): Boolean {
        val chainingTor = torChaining
        LogRepository.i("[Controller] Starting core at $bindAddress (event-driven, awaiting core verdict)")
        runner.start(config, bindAddress, onCodeRequired = { updateIsWaitingForCode(true) }, inputProvider = { loginCodeChannel.receive() })
        val proxyPort = config.socksPort.toIntOrNull() ?: 2020
        var dpValidated = false
        var lastStatus = runner.connectionStatus.value
        var lastProgressAt = System.currentTimeMillis()
        var stallWarned = false
        while (currentCoroutineContext().isActive) {
            if (activeAttemptId.get() != attemptId) return false
            val coreStatus = runner.connectionStatus.value
            if (coreStatus != lastStatus) {
                lastStatus = coreStatus
                lastProgressAt = System.currentTimeMillis()
                stallWarned = false
                LogRepository.i("[Controller] Core status -> $coreStatus")
            }
            if (coreStatus == ConnectionStatus.DATAPLANE_VALIDATED || coreStatus == ConnectionStatus.SOCKS_READY) {
                dpValidated = true
                break
            }
            if (coreStatus == ConnectionStatus.ERROR) throw IllegalStateException("Core reported error during startup")
            if (coreStatus == ConnectionStatus.STOPPED) throw IllegalStateException("Core stopped unexpectedly during startup")
            if (isWaitingForCode.value) {
                lastProgressAt = System.currentTimeMillis()
                delay(1000.milliseconds)
                continue
            }
            val stalledMs = System.currentTimeMillis() - lastProgressAt
            val maxStallMs = when {
                config.exitNodeMode == ExitNodeMode.CUSTOM_WG -> 24_000L
                config.protocol == AetherProtocol.MIM || config.mimEnabled || config.protocol == AetherProtocol.GOOL -> 45_000L
                else -> 180_000L
            }
            if (stalledMs > 120_000 && !stallWarned) {
                LogRepository.w("[Controller] Core stalled without progress for ${stalledMs / 1000}s while awaiting data-plane validation (still waiting for core verdict)")
                stallWarned = true
            }
            if (stalledMs > maxStallMs) {
                throw IllegalStateException("Core stalled: no data-plane validation after ${maxStallMs / 1000}s without status change")
            }
            delay(250.milliseconds)
        }
        if (!dpValidated) {
            val coreStatus = runner.connectionStatus.value
            if (coreStatus == ConnectionStatus.ERROR) throw IllegalStateException("Core failed to start (error)")
            if (coreStatus == ConnectionStatus.STOPPED) throw IllegalStateException("Core stopped unexpectedly")
            throw IllegalStateException("Core data-plane validation failed (no verdict from core)")
        }
        if (chainingTor) {
            if (_status.value != ConnectionStatus.VALIDATING) notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
            LogRepository.i("[Controller] Core dataplane validated, holding at VALIDATING until Tor chain is ready")
        } else {
            notifyStatusChanged(appContext, ConnectionStatus.DATAPLANE_VALIDATED)
        }
        val socksReady = withTimeoutOrNull(60.seconds) {
            while (currentCoroutineContext().isActive) {
                if (activeAttemptId.get() != attemptId) return@withTimeoutOrNull false
                val coreStatus = runner.connectionStatus.value
                if (coreStatus == ConnectionStatus.ERROR) throw IllegalStateException("Core reported error during startup")
                if (coreStatus == ConnectionStatus.STOPPED) throw IllegalStateException("Core stopped unexpectedly during startup")
                // A listening TCP port is not proof that the upstream tunnel can carry traffic.
                // Require a successful SOCKS5 CONNECT probe before Layer-2/TUN startup.
                if (probeSocksReady("127.0.0.1", proxyPort)) return@withTimeoutOrNull true
                delay(250.milliseconds)
            }
            false
        } ?: false
        if (!socksReady) throw IllegalStateException("SOCKS proxy not ready (0x00 probe failed) after 60s")
        if (chainingTor) {
            if (!verifyPortListening("127.0.0.1", proxyPort)) throw IllegalStateException("Proxy port $proxyPort is not listening")
            if (_status.value != ConnectionStatus.VALIDATING) notifyStatusChanged(appContext, ConnectionStatus.VALIDATING)
            LogRepository.i("[Controller] Core is validated on port $proxyPort, holding at VALIDATING until Tor chain is ready")
            return true
        }
        notifyStatusChanged(appContext, ConnectionStatus.SOCKS_READY)
        if (!verifyPortListening("127.0.0.1", proxyPort)) throw IllegalStateException("Proxy port $proxyPort is not listening")
        return true
    }

    override suspend fun stop() = stop(caller = "controller_interface", reason = "stop_requested")

    suspend fun stop(caller: String, reason: String, isFailureRollback: Boolean = false) {
        val existingStop: CompletableDeferred<Unit>?
        val ownStop: CompletableDeferred<Unit>?
        synchronized(stopLock) {
            val inflight = activeStopDeferred
            if (inflight != null) {
                existingStop = inflight
                ownStop = null
            } else {
                existingStop = null
                ownStop = CompletableDeferred<Unit>().also { activeStopDeferred = it }
            }
        }
        if (existingStop != null) {
            LogRepository.i("[Controller] Concurrent stop coalesced (caller=$caller, reason=$reason)")
            existingStop.await()
            return
        }

        stopTimer()
        try {
            mutex.withLock {
                if (_status.value == ConnectionStatus.STOPPED && caller != "ui_force_stop") {
                    LogRepository.i("[Controller] Stop ignored; already STOPPED (caller=$caller, reason=$reason)")
                    ActiveProxyProvider.psiphonProxyUrl = null
                    ActiveProxyProvider.torProxyUrl = null
                    notifyStatusChanged(appContext, ConnectionStatus.STOPPED)
                    return@withLock
                }

                psiphonChaining = false
                torChaining = false
                activeAttemptId.set(0)
                // ثبت وضعیت STOPPING پیش از قطع Process برای تفکیک توقف عمدی/Rollback از خروج غیرمنتظره باینری
                notifyStatusChanged(appContext, ConnectionStatus.STOPPING)
                if (isFailureRollback) {
                    LogRepository.w("[Controller] Stopping core for rollback (caller=$caller, reason=$reason)")
                } else {
                    LogRepository.i("[Controller] Stopping core (caller=$caller, reason=$reason)")
                }

                try {
                    runner.stop(caller = caller, reason = reason)
                    ActiveProxyProvider.psiphonProxyUrl = null
                    ActiveProxyProvider.torProxyUrl = null
                    stopFrontendAndLayer2()
                    withTimeoutOrNull(2500.milliseconds) {
                        withContext(Dispatchers.IO) {
                            if (CloakController.isRunning()) runNativeBounded(1000L, "Cloak.stop") { CloakController.stop() }
                            if (PsiphonController.isRunning()) runNativeBounded(1000L, "Psiphon.stop") { PsiphonController.stop() }
                            if (TorController.isRunning()) runNativeBounded(1000L, "Tor.stop") { TorController.stop() }
                        }
                    }
                } catch (e: Exception) {
                    LogRepository.e("[Controller] Stop teardown error (caller=$caller): ${e.localizedMessage}")
                } finally {
                    ActiveProxyProvider.psiphonProxyUrl = null
                    ActiveProxyProvider.torProxyUrl = null
                    stopFrontendAndLayer2()
                    stopTimer()
                    updateIsWaitingForCode(false)
                    notifyStatusChanged(appContext, ConnectionStatus.STOPPED)
                    LogRepository.i("[Controller] Core stopped (caller=$caller, reason=$reason)")
                }
            }
        } finally {
            synchronized(stopLock) {
                if (activeStopDeferred === ownStop) {
                    activeStopDeferred = null
                }
            }
            ownStop?.complete(Unit)
        }
    }

    private suspend fun awaitPsiphonStable(timeoutSec: Int = 20, stableMs: Long = 1000): Boolean {
        var wait = 0
        while (wait < (timeoutSec * 2) && !PsiphonController.isConnected()) {
            delay(500.milliseconds)
            wait++
        }
        if (PsiphonController.isConnected()) {
            delay(500.milliseconds)
            return true
        }
        return false
    }

    private suspend fun <T> runNativeBounded(timeoutMs: Long, label: String, block: () -> T): T? {
        return withContext(Dispatchers.IO) {
            val done = CompletableDeferred<T?>()
            val thread = Thread {
                try {
                    done.complete(block())
                } catch (e: Throwable) {
                    LogRepository.w("[Controller] $label failed: ${e.message}")
                    done.complete(null)
                }
            }
            thread.isDaemon = true
            thread.name = "native-$label"
            thread.start()
            withTimeoutOrNull(timeoutMs.milliseconds) { done.await() }
                ?: run { LogRepository.w("[Controller] $label did not finish within ${timeoutMs}ms; continuing"); null }
        }
    }

    @Suppress("UNUSED_EXPRESSION")
    private suspend fun cleanup(attemptId: Long) {
        if (activeAttemptId.get() == attemptId) {
            activeAttemptId.set(0)
        }
        stopFrontendAndLayer2()
        runner.stop(caller = "controller_cleanup", reason = "startup_cleanup")
        updateIsWaitingForCode(false)
        runCatching {
            var r = loginCodeChannel.tryReceive()
            while (r.isSuccess) r = loginCodeChannel.tryReceive()
        }
        delay(500.milliseconds)
    }

    private fun handleCoreStatus(coreStatus: ConnectionStatus) {
        _status.update { current ->
            if (current == ConnectionStatus.STOPPED) return@update current
            if (psiphonChaining || torChaining || internalRunnerRestarting) return@update current
            if (current == ConnectionStatus.STOPPING && coreStatus != ConnectionStatus.STOPPED) {
                return@update current
            }

            val next = when (coreStatus) {
                ConnectionStatus.ERROR -> {
                    TorController.notifyCoreDead()
                    if (current == ConnectionStatus.RUNNING || current == ConnectionStatus.RECONNECTING) {
                        val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(appContext))).config.value
                        if (cfg.smartReconnect) {
                            LogRepository.w("[Controller] Core error during active session, smartReconnect enabled -> holding in RECONNECTING")
                            pauseTimer()
                            ConnectionStatus.RECONNECTING
                        } else {
                            LogRepository.e("[Controller] Core reported error")
                            stopTimer()
                            ConnectionStatus.ERROR
                        }
                    } else {
                        LogRepository.e("[Controller] Core error during $current")
                        coreStatus
                    }
                }
                ConnectionStatus.STOPPED -> {
                    TorController.notifyCoreDead()
                    if (current == ConnectionStatus.RUNNING || current == ConnectionStatus.RECONNECTING) {
                        if (mimGuardActive) return@update current
                        val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(appContext))).config.value
                        if (cfg.smartReconnect) {
                            LogRepository.w("[Controller] Core stopped unexpectedly, smartReconnect enabled -> holding in RECONNECTING")
                            pauseTimer()
                            ConnectionStatus.RECONNECTING
                        } else {
                            LogRepository.w("[Controller] Core stopped unexpectedly")
                            stopTimer()
                            ConnectionStatus.ERROR
                        }
                    } else if (current == ConnectionStatus.STOPPING) {
                        stopTimer()
                        ConnectionStatus.STOPPED
                    } else if (current == ConnectionStatus.STARTING || current == ConnectionStatus.VALIDATING) {
                        LogRepository.w("[Controller] Core stopped during $current")
                        stopTimer()
                        coreStatus
                    } else {
                        current
                    }
                }
                ConnectionStatus.RECONNECTING -> {
                    if (current != ConnectionStatus.RECONNECTING) {
                        pauseTimer()
                        ConnectionStatus.RECONNECTING
                    } else {
                        current
                    }
                }
                ConnectionStatus.SOCKS_READY -> {
                    if (current == ConnectionStatus.RECONNECTING) {
                        resumeTimer()
                        ConnectionStatus.RUNNING
                    } else {
                        current
                    }
                }
                ConnectionStatus.DATAPLANE_VALIDATED -> current
                ConnectionStatus.RUNNING -> {
                    if (current != ConnectionStatus.RUNNING) {
                        if (current == ConnectionStatus.RECONNECTING) resumeTimer() else startTimer()
                        ConnectionStatus.RUNNING
                    } else {
                        current
                    }
                }
                else -> current
            }
            
            if (next != current) {
                notifyStatusChanged(appContext, next)
            }
            next
        }
    }

    private suspend fun isPortListening(host: String, port: Int): Boolean {
        return withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host, port), 1000)
                    true
                }
            }.getOrDefault(false)
        }
    }
    private fun hasPhysicalInternet(): Boolean {
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ||
                 caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) ||
                 caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET))
        } catch (_: Exception) {
            false
        }
    }

    private suspend fun verifyPortListening(host: String, port: Int): Boolean {
        val deadline = System.currentTimeMillis() + 15000
        while (System.currentTimeMillis() < deadline) {
            if (isPortListening(host, port)) return true
            delay(500.milliseconds)
        }
        return false
    }

    private suspend fun probeSocksReady(host: String, port: Int): Boolean {
        return withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { socket ->
                    socket.tcpNoDelay = true
                    socket.connect(InetSocketAddress(host, port), 3000)
                    socket.soTimeout = 6000
                    val ins = socket.getInputStream()
                    val out = socket.getOutputStream()
                    out.write(byteArrayOf(5, 1, 0))
                    out.flush()
                    val method = ByteArray(2)
                    if (!fillStream(ins, method)) return@runCatching false
                    if (method[0] != 5.toByte() || method[1] != 0.toByte()) return@runCatching false
                    val addr = InetAddress.getByName("1.1.1.1").address
                    val req = ByteArray(5 + 4 + 2)
                    req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 1
                    System.arraycopy(addr, 0, req, 4, 4)
                    req[8] = (80 shr 8).toByte(); req[9] = 80.toByte()
                    out.write(req)
                    out.flush()
                    val hdr = ByteArray(4)
                    if (!fillStream(ins, hdr)) return@runCatching false
                    hdr[1].toInt() and 0xFF == 0
                }
            }.getOrDefault(false)
        }
    }

    private fun fillStream(ins: java.io.InputStream, buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val n = ins.read(buffer, offset, buffer.size - offset)
            if (n <= 0) return false
            offset += n
        }
        return true
    }

    private fun launchTimerLoop() {
        if (!isScreenInteractive) return
        timerJob?.cancel()
        timerJob = scope.launch {
            while (isActive && isScreenInteractive) {
                delay(1000.milliseconds)
                val baseMs = sessionStartedElapsedMs
                durationSeconds = if (baseMs > 0L) {
                    ((SystemClock.elapsedRealtime() - baseMs).coerceAtLeast(0L)) / 1000L
                } else {
                    durationSeconds + 1L
                }
                Bridge.elapsedOverride.value = durationSeconds
                // Throttle TrafficStats IPC fallback to every 2 seconds to cut wakeups and procfs overhead.
                if (useTrafficStatsFallback && !hasManualTraffic && durationSeconds % 2L == 0L) {
                    updateTrafficFromStats()
                }
            }
        }
    }

    /**
     * Suspends 1-second duration timer ticks when screen is off / Doze, then catches up elapsed
     * time accurately via [SystemClock.elapsedRealtime] as soon as the screen wakes up.
     */
    fun setScreenInteractive(interactive: Boolean) {
        isScreenInteractive = interactive
        val st = status.value
        val activeSession = st == ConnectionStatus.RUNNING || st == ConnectionStatus.TUN_ACTIVE
        if (activeSession && sessionStartedElapsedMs > 0L) {
            durationSeconds = ((SystemClock.elapsedRealtime() - sessionStartedElapsedMs).coerceAtLeast(0L)) / 1000L
            Bridge.elapsedOverride.value = durationSeconds
        }
        if (!interactive) {
            timerJob?.cancel()
            timerJob = null
        } else if (activeSession) {
            if (useTrafficStatsFallback && !hasManualTraffic) {
                runCatching { updateTrafficFromStats() }
            }
            if (timerJob?.isActive != true) {
                launchTimerLoop()
            }
        }
    }

    private fun startTimer() {
        timerJob?.cancel()
        durationSeconds = 0L
        sessionStartedElapsedMs = SystemClock.elapsedRealtime()
        prevTotalTx = 0L
        prevTotalRx = 0L
        launchTimerLoop()
    }

    private fun pauseTimer() {
        timerJob?.cancel()
        timerJob = null
    }

    private fun resumeTimer() {
        if (!isScreenInteractive) return
        if (timerJob?.isActive == true) return
        launchTimerLoop()
    }

    private fun stopTimer() {
        timerJob?.cancel()
        timerJob = null
        sessionStartedElapsedMs = 0L
        durationSeconds = 0L
        Bridge.elapsedOverride.value = 0L
        Bridge.trafficOverride.value = SessionTraffic()
        hasManualTraffic = false
        accumulatedTx = 0L
        accumulatedRx = 0L
        lastEngineTx = 0L
        lastEngineRx = 0L
        prevTotalTx = 0L
        prevTotalRx = 0L
        lastTrafficSampleMs = 0L
        lastStatsSampleMs = 0L
        baseTx = 0L
        baseRx = 0L
    }

    private fun updateTrafficFromStats() {
        val rawTx = TrafficStats.getUidTxBytes(Process.myUid())
        val rawRx = TrafficStats.getUidRxBytes(Process.myUid())
        if (rawTx == TrafficStats.UNSUPPORTED.toLong() || rawRx == TrafficStats.UNSUPPORTED.toLong()) return
        val currentTx = if (rawTx < 0) 0L else rawTx
        val currentRx = if (rawRx < 0) 0L else rawRx
        val diffTx = (currentTx - baseTx).coerceAtLeast(0)
        val diffRx = (currentRx - baseRx).coerceAtLeast(0)
        val deltaTx = (diffTx - prevTotalTx).coerceAtLeast(0)
        val deltaRx = (diffRx - prevTotalRx).coerceAtLeast(0)
        prevTotalTx = diffTx
        prevTotalRx = diffRx
        val nowMs = SystemClock.elapsedRealtime()
        val dtMs = if (lastStatsSampleMs > 0L) nowMs - lastStatsSampleMs else 0L
        lastStatsSampleMs = nowMs
        // Bytes accumulated since the previous sample are averaged over the real elapsed time.
        // TrafficStats is polled every few seconds (to save battery), so treating the delta as
        // a one-second value used to inflate the speedometer by the polling interval (2-3x).
        val perSecond = if (dtMs in 1L..60_000L) 1000.0 / dtMs.toDouble() else 0.0
        val uploadSpeed = deltaTx * perSecond
        val downloadSpeed = deltaRx * perSecond
        Bridge.trafficOverride.value = SessionTraffic(diffTx, diffRx, uploadSpeed, downloadSpeed)
    }

    fun setTraffic(tx: Long, rx: Long) {
        val safeTx = tx.coerceAtLeast(0)
        val safeRx = rx.coerceAtLeast(0)
        if (!hasManualTraffic) {
            if (safeTx == 0L && safeRx == 0L) {
                hasManualTraffic = true
                lastEngineTx = 0L
                lastEngineRx = 0L
                accumulatedTx = 0L
                accumulatedRx = 0L
                prevTotalTx = 0L
                prevTotalRx = 0L
                lastTrafficSampleMs = 0L
                Bridge.trafficOverride.value = SessionTraffic(0, 0, 0.0, 0.0)
                return
            }
            hasManualTraffic = true
        }
        if (safeTx < lastEngineTx || safeRx < lastEngineRx) {
            accumulatedTx += lastEngineTx
            accumulatedRx += lastEngineRx
        }
        lastEngineTx = safeTx
        lastEngineRx = safeRx
        val totalTx = accumulatedTx + safeTx
        val totalRx = accumulatedRx + safeRx
        val deltaTx = (totalTx - prevTotalTx).coerceAtLeast(0)
        val deltaRx = (totalRx - prevTotalRx).coerceAtLeast(0)
        prevTotalTx = totalTx
        prevTotalRx = totalRx
        val nowMs = SystemClock.elapsedRealtime()
        val dtMs = if (lastTrafficSampleMs > 0L) nowMs - lastTrafficSampleMs else 0L
        lastTrafficSampleMs = nowMs
        // The tunnel stats job polls every ~3s under load and backs off when idle; normalise the
        // byte delta by the real elapsed time so the displayed speed is bytes/sec, not bytes/tick.
        val perSecond = if (dtMs in 1L..60_000L) 1000.0 / dtMs.toDouble() else 0.0
        val uploadSpeed = deltaTx * perSecond
        val downloadSpeed = deltaRx * perSecond
        Bridge.trafficOverride.value = SessionTraffic(totalTx, totalRx, uploadSpeed, downloadSpeed)
    }
}
