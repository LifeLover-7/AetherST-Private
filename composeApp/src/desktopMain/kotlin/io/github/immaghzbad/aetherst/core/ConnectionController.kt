package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.core.CloakController
import io.github.immaghzbad.aetherst.core.PsiphonController
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getAppInfoProvider
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.platform.getTrafficProvider
import io.github.immaghzbad.aetherst.platform.getSystemUtils
import io.github.immaghzbad.aetherst.shared.platform.Bridge
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import kotlin.time.Duration.Companion.milliseconds

actual object ConnectionController {
    private val _isWaitingForCode = MutableStateFlow(false)
    actual val isWaitingForCode: StateFlow<Boolean> = _isWaitingForCode.asStateFlow()

    private val _status = MutableStateFlow(ConnectionStatus.STOPPED)
    actual val status: StateFlow<ConnectionStatus> = _status.asStateFlow()

    private val _elapsedSeconds = MutableStateFlow(0L)
    actual val elapsedSeconds: StateFlow<Long> = _elapsedSeconds.asStateFlow()

    private val _sessionTraffic = MutableStateFlow(SessionTraffic())
    actual val sessionTraffic: StateFlow<SessionTraffic> = _sessionTraffic.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    actual fun markStatus(status: ConnectionStatus) {
        _status.value = status
    }

    @Volatile
    private var INSTANCE: ControllerImpl? = null

    actual fun getInstance(context: PlatformContext) {
        if (INSTANCE == null) {
            synchronized(this) {
                if (INSTANCE == null) INSTANCE = ControllerImpl(context)
            }
        }
    }

    fun submitLoginCode(code: String) {
        _isWaitingForCode.value = false
        INSTANCE?.submitLoginCode(code)
    }

    fun getImpl(context: PlatformContext): ControllerImpl {
        getInstance(context)
        return INSTANCE!!
    }

    class ControllerImpl(private val context: PlatformContext) {
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val actionMutex = Mutex()
        private val runner = AetherProcessRunner(context)
        private val trafficProvider = getTrafficProvider(context)
        private val loginCodeChannel = Channel<String>(Channel.UNLIMITED)

        private var connectJob: Job? = null
        private var timerJob: Job? = null
        private var baseTx = 0L
        private var baseRx = 0L
        private var prevTx = 0L
        private var prevRx = 0L
        private var lastTrafficSampleNs = 0L

        @Volatile private var tunnelModeStarted = false
        @Volatile private var activeTargetPort = 2020
        @Volatile private var activeUpstreamPort = -1
        @Volatile private var activeUpstreamHost = "127.0.0.1"
        @Volatile private var isPsiphonActive = false
        @Volatile private var isUserInitiatedStop = false
        @Volatile private var lastTrafficFetchMs = 0L
        @Volatile private var lastWintunPair = Pair(0L, 0L)
        @Volatile private var wgExitTunnel: io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel? = null
        @Volatile private var customSocksRelay: io.github.immaghzbad.aetherst.shared.net.CustomSocks5Relay? = null
        @Volatile private var firefoxVpnTunnel: io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel? = null
        private var statusJob: Job? = null
        private var watchdogJob: Job? = null
        private var reconnectJob: Job? = null
        private val shutdownCoordinator = DesktopShutdownCoordinator()
        val shutdownPhase: StateFlow<DesktopShutdownCoordinator.ShutdownPhase> get() = shutdownCoordinator.phase
        private val activeAttemptId = java.util.concurrent.atomic.AtomicLong(0L)

        private fun ensureAttemptActive(attemptId: Long) {
            if (isUserInitiatedStop || activeAttemptId.get() != attemptId) {
                throw CancellationException("Obsolete connection attempt cancelled")
            }
        }

        init {
            Bridge.stopFirefoxVpnExitOnly = {
                runCatching { firefoxVpnTunnel?.stop() }
                firefoxVpnTunnel = null
                ActiveProxyProvider.firefoxVpnPort = null
                LogRepository.i("[FirefoxVpn] Stopped Desktop Firefox exit tunnel after sign-out (Layer-1 kept intact)", "FirefoxVpn")
            }
            scope.launch {
                Bridge.statusOverride.collect { s ->
                    if (s != null) {
                        _status.value = s
                        if (s == ConnectionStatus.STOPPED || s == ConnectionStatus.ERROR) {
                            stopTimer()
                        }
                    }
                }
            }
            scope.launch {
                Bridge.trafficOverride.collect { if (it != null) _sessionTraffic.value = it }
            }
            scope.launch {
                Bridge.elapsedOverride.collect { if (it != null) _elapsedSeconds.value = it }
            }
        }

        fun start() {
            scope.launch {
                actionMutex.withLock {
                    if (connectJob?.isActive == true ||
                        _status.value == ConnectionStatus.RUNNING ||
                        _status.value == ConnectionStatus.VALIDATING
                    ) return@withLock

                    isUserInitiatedStop = false
                    shutdownCoordinator.markActiveSessionRunning()
                    _lastError.value = null
                    val attemptId = activeAttemptId.incrementAndGet()
                    watchdogJob?.cancel()
                    watchdogJob = null
                    reconnectJob?.cancel()
                    reconnectJob = null
                    // A fresh first connection should not perform a full teardown of
                    // components that were never started. TunHelper.stop() can wait several
                    // seconds for a Wintun process to exit, so only run teardown when runtime
                    // state or a prior connection actually exists.
                    val needsTeardown = _status.value != ConnectionStatus.STOPPED ||
                        TunHelper.isActive() ||
                        DesktopRoutingManager.isActive() ||
                        runner.connectionStatus.value != ConnectionStatus.STOPPED ||
                        firefoxVpnTunnel != null ||
                        wgExitTunnel != null ||
                        customSocksRelay != null ||
                        isPsiphonActive
                    if (needsTeardown) doStop()
                    _status.value = ConnectionStatus.STARTING

                    connectJob = scope.launch {
                        try {
                            doStart(attemptId)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Throwable) {
                            if (activeAttemptId.get() == attemptId && !isUserInitiatedStop) {
                                val msg = e.message ?: e.javaClass.simpleName
                                _lastError.value = msg
                                LogRepository.e("[Controller] Connection error: $msg")
                                doStop(clearKillSwitch = true)
                                _status.value = ConnectionStatus.ERROR
                            }
                        }
                    }
                }
            }
        }

        private suspend fun doStart(attemptId: Long) {
            LogRepository.i("[Controller] Initializing Aether Layer-1 core connection process (attempt=$attemptId)...", "AetherSystem")
            activeTargetPort = -1
            IpInfoRepository.reset()
            // Optional: real WARP endpoint scan before connecting (WG / GOOL). The first endpoint
            // under autoWarpScanMaxMs is stored in wgPeer, so the config read below picks it up.
            val preScanRepo = AetherConfigRepository.getInstance(getSettings(context))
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
            val rawConfig = preScanRepo.config.value.effectiveZeroTrustConfig()
            val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
            val isWindowsOs = System.getProperty("os.name").orEmpty().lowercase().contains("win")

            // Pre-flight validation BEFORE touching Layer-1 core, firewall, or Wintun
            if ((rawConfig.connectionMode.isFullSystemTun() || rawConfig.killSwitch) &&
                isWindowsOs && !Elevation.isElevated()
            ) {
                throw IllegalStateException("Administrator privileges are required for TUN mode and Kill Switch on Windows.")
            }
            if (rawConfig.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) {
                doStartHotspotTunnel(attemptId, rawConfig, workDir)
                return
            }
            if (rawConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN && rawConfig.firefoxVpnToken.isBlank()) {
                throw IllegalStateException("Firefox VPN requires signing in first. Open the Firefox VPN login dialog to authenticate.")
            }
            if (rawConfig.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5 && rawConfig.customSocks5Host.isBlank()) {
                throw IllegalStateException("Custom SOCKS5 host is blank.")
            }
            if (rawConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG) {
                val preWg = if (rawConfig.customWgAutoSelect && rawConfig.customWgProfiles.isNotEmpty()) {
                    io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel.selectFastestProfile(
                        rawConfig.customWgProfiles,
                        rawConfig.customWgConfig
                    )
                } else {
                    rawConfig.customWgConfig
                }
                if (!preWg.isValid()) {
                    throw IllegalStateException("Custom WireGuard config is incomplete or missing")
                }
            }

            // Execute safe, independent pre-flight checks & preparation concurrently
            val (hasInternet, physicalInfo, prewarmedCoreExes) = coroutineScope {
                val netDef = async { canReachGatewayOrInternet() }
                val physDef = async(Dispatchers.IO) { DesktopRoutingManager.detectPhysicalInterface() }
                val srsWarmDef = async(Dispatchers.IO) { runCatching { DesktopRoutingManager.resolveSrsBundle(workDir) } }
                val binsDef = async(Dispatchers.IO) {
                    if (rawConfig.killSwitch || rawConfig.connectionMode == ConnectionMode.TUNNEL || rawConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG || rawConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN) {
                        requiredDesktopBinaryNames(rawConfig)
                            .mapNotNull { name ->
                                runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary(name) }.getOrNull()
                            }
                            .toSet()
                    } else {
                        emptySet()
                    }
                }
                srsWarmDef.await()
                Triple(netDef.await(), physDef.await(), binsDef.await())
            }
            ensureAttemptActive(attemptId)

            if (!hasInternet) {
                throw IllegalStateException("No internet connection detected")
            }

            // Prevent AUTO perfProfile from enabling aether.exe server-tier "High (scan concurrency cap=unlimited)"
            var effectiveConfig = rawConfig.let { cfg ->
                var patched = if (cfg.perfProfile == AetherPerfProfile.AUTO) {
                    cfg.copy(perfProfile = AetherPerfProfile.MEDIUM)
                } else {
                    cfg
                }
                if (patched.protocol == AetherProtocol.GOOL || patched.protocol == AetherProtocol.MIM || patched.mimEnabled) {
                    val nestedHttp = if (patched.httpVersion == MasqueHttpVersion.AUTO) MasqueHttpVersion.H2 else patched.httpVersion
                    val nestedH2 = nestedHttp == MasqueHttpVersion.H2
                    val nestedScan = when (patched.scanMode) {
                        AetherScanMode.BALANCED -> if (patched.goolNeighborEgress) AetherScanMode.VERIFIED else AetherScanMode.TURBO
                        else -> patched.scanMode
                    }
                    val nestedNoise = if (patched.noise == AetherNoise.OFF) {
                        if (patched.protocol == AetherProtocol.MIM || patched.mimEnabled) AetherNoise.FIREWALL else AetherNoise.BALANCED
                    } else {
                        patched.noise
                    }
                    patched = patched.copy(
                        ipMode = if (patched.ipMode == AetherIpMode.AUTO) AetherIpMode.IPV4 else patched.ipMode,
                        noise = nestedNoise,
                        scanMode = nestedScan,
                        httpVersion = nestedHttp,
                        h2Mode = nestedH2,
                        h2Fragment = if (nestedH2) true else patched.h2Fragment,
                        fragmentSize = patched.fragmentSize.ifBlank { "30-60" },
                        fragmentDelay = patched.fragmentDelay.ifBlank { "5-15" },
                        masqueSni = patched.masqueSni.ifBlank { "consumer-masque.cloudflareclient.com" },
                        masqueMtu = if (patched.protocol == AetherProtocol.MIM || patched.mimEnabled) 1500 else patched.masqueMtu,
                        mtu = patched.mtu.coerceIn(1120, 1280),
                        validateSecs = patched.validateSecs.coerceAtLeast(15)
                    )
                } else if (patched.ipMode == AetherIpMode.AUTO &&
                    (patched.connectionMode == ConnectionMode.TUNNEL || patched.ipv6Leak || !physicalInfo.hasIpv6DefaultRoute)
                ) {
                    patched = patched.copy(ipMode = AetherIpMode.IPV4)
                }
                patched
            }

            val coreExesForSecurity = precomputedCoreExesOrFallback(effectiveConfig, prewarmedCoreExes)

            if (effectiveConfig.killSwitch) {
                val ksBypassExes = when {
                    effectiveConfig.strictKillSwitch -> emptySet()
                    effectiveConfig.tunnelAllApps -> effectiveConfig.excludedPackages
                    else -> computeBypassExesLocked(effectiveConfig, coreExesForSecurity)
                }
                val ksOk = DesktopKillSwitch.enable(
                    dataDir = workDir,
                    mode = effectiveConfig.connectionMode,
                    coreExes = coreExesForSecurity,
                    bypassExes = ksBypassExes,
                    strict = effectiveConfig.strictKillSwitch,
                    tunName = TunHelper.TUN_NAME
                )
                if (!ksOk) {
                    throw IllegalStateException("Failed to activate Windows Firewall Kill Switch (ensure Administrator rights)")
                }
            }

            if (CloakController.isSupported(effectiveConfig)) {
                val started = runCatching { CloakController.start(context, effectiveConfig) }.getOrDefault(false)
                if (started && CloakController.isRunning()) {
                    effectiveConfig = effectiveConfig.copy(peer = CloakController.getEffectivePeer(effectiveConfig))
                    LogRepository.i("[Controller] Cloak active, routing via ${effectiveConfig.peer}", "Cloak")
                }
            }

            val singBoxPrepareDeferred = scope.async(Dispatchers.IO) {
                io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
            }
            val bypassPrecomputeDeferred = if (effectiveConfig.connectionMode == ConnectionMode.TUNNEL) {
                scope.async(Dispatchers.IO) { computeBypassExesLocked(effectiveConfig, coreExesForSecurity) }
            } else {
                null
            }
            baseRx = 0L
            lastTrafficFetchMs = 0L
            lastWintunPair = Pair(0L, 0L)

            val configuredUserSocks = effectiveConfig.socksPort.toIntOrNull() ?: 2020
            val configuredUserHttp = (effectiveConfig.httpPort.toIntOrNull() ?: 2021).let {
                if (it == configuredUserSocks) configuredUserSocks + 1 else it
            }
            val internalCoreSocks = DesktopRoutingManager.findFreeLoopbackPort(configuredUserSocks, configuredUserHttp)
            val internalCoreHttp = DesktopRoutingManager.findFreeLoopbackPort(configuredUserSocks, configuredUserHttp, internalCoreSocks)

            val needsExitNode = effectiveConfig.exitNodeMode != ExitNodeMode.DIRECT

            statusJob?.cancel()
            statusJob = scope.launch {
                runner.connectionStatus.collect { s ->
                    if (!isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                        if (s == ConnectionStatus.ERROR || s == ConnectionStatus.FAILED) {
                            if (_status.value == ConnectionStatus.RUNNING && effectiveConfig.smartReconnect) {
                                LogRepository.w("[Controller] Aether Layer-1 core reported $s during active session. Starting auto-reconnect...", "Watchdog")
                                triggerPersistentReconnect(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, configuredUserSocks, configuredUserHttp)
                                return@collect
                            }
                        }
                        if (_status.value != ConnectionStatus.STOPPED && s != ConnectionStatus.STOPPED) {
                            val current = _status.value
                            if (s == ConnectionStatus.RUNNING || s == ConnectionStatus.SOCKS_READY || s == ConnectionStatus.DATAPLANE_VALIDATED) {
                                // Only promote via statusJob if setup already passed E2E check or isn't in staged startup/reconnecting
                                if (current == ConnectionStatus.RECONNECTING &&
                                    DesktopRoutingManager.isActive() &&
                                    (!needsExitNode || activeTargetPort != internalCoreSocks) &&
                                    (effectiveConfig.connectionMode != ConnectionMode.TUNNEL || TunHelper.isActive())
                                ) {
                                    // Do not bypass triggerPersistentReconnect E2E check
                                }
                            } else if (current == ConnectionStatus.STARTING || current == ConnectionStatus.VALIDATING) {
                                _status.value = s
                            }
                        }
                    }
                }
            }

            runCatching { File(workDir, "config-runtime.json").delete() }
            if (effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled) {
                clearGoolMimLastconn(workDir)
            }

            val hadLastconnBeforeStart = runner.hasCachedLastconnFiles()
            var coreReady = runLayer1Attempt(effectiveConfig, internalCoreSocks, internalCoreHttp, attemptId)
            if (!coreReady && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                when {
                    hadLastconnBeforeStart -> {
                        LogRepository.w("[Controller] Layer-1 failed using cached endpoint; quarantining cache and retrying with a clean scan...", "EndpointCache")
                        runCatching { runner.stop() }
                        runner.quarantineActiveEndpoint(forceDeleteLastconn = true)
                        delay(120.milliseconds)
                        ensureAttemptActive(attemptId)
                        effectiveConfig = effectiveConfig.copy(quickReconnect = false)
                        _status.value = ConnectionStatus.STARTING
                        coreReady = runLayer1Attempt(effectiveConfig, internalCoreSocks, internalCoreHttp, attemptId)
                    }
                    effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled -> {
                        LogRepository.w("[MIM] Dual-MASQUE Layer-1 failed/stalled; falling back to MASQUE-carried Gool...", "AetherSystem")
                        runCatching { runner.stop() }
                        clearGoolMimLastconn(workDir)
                        delay(120.milliseconds)
                        ensureAttemptActive(attemptId)
                        effectiveConfig = effectiveConfig.copy(
                            protocol = AetherProtocol.GOOL,
                            mimEnabled = false,
                            goolClassic = false,
                            noise = if (effectiveConfig.noise == AetherNoise.FIREWALL) AetherNoise.BALANCED else effectiveConfig.noise
                        )
                        _status.value = ConnectionStatus.STARTING
                        coreReady = runLayer1Attempt(effectiveConfig, internalCoreSocks, internalCoreHttp, attemptId)
                        if (!coreReady && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                            LogRepository.w("[GOOL] MASQUE-carried Gool failed; falling back to Classic Gool (WireGuard-in-WireGuard)...", "AetherSystem")
                            runCatching { runner.stop() }
                            clearGoolMimLastconn(workDir)
                            delay(120.milliseconds)
                            ensureAttemptActive(attemptId)
                            effectiveConfig = effectiveConfig.copy(goolClassic = true)
                            _status.value = ConnectionStatus.STARTING
                            coreReady = runLayer1Attempt(effectiveConfig, internalCoreSocks, internalCoreHttp, attemptId)
                        }
                    }
                    effectiveConfig.protocol == AetherProtocol.GOOL && !effectiveConfig.goolClassic -> {
                        LogRepository.w("[GOOL] MASQUE-carried Gool failed/stalled; falling back to Classic Gool (WireGuard-in-WireGuard)...", "AetherSystem")
                        runCatching { runner.stop() }
                        clearGoolMimLastconn(workDir)
                        delay(120.milliseconds)
                        ensureAttemptActive(attemptId)
                        effectiveConfig = effectiveConfig.copy(goolClassic = true)
                        _status.value = ConnectionStatus.STARTING
                        coreReady = runLayer1Attempt(effectiveConfig, internalCoreSocks, internalCoreHttp, attemptId)
                    }
                }
            }

            if (!coreReady) {
                ensureAttemptActive(attemptId)
                clearStaleEndpointCache(workDir)
                val procErr = PlatformProcess.lastFailureSummary
                val errMsg = if (!procErr.isNullOrBlank()) {
                    "Aether Layer-1 core failed: $procErr"
                } else {
                    "Aether Layer-1 core connection timed out (127.0.0.1:$internalCoreSocks)"
                }
                _lastError.value = errMsg
                LogRepository.e("[Controller] $errMsg")
                doStop(clearKillSwitch = true)
                _status.value = ConnectionStatus.ERROR
                return
            }

            ensureAttemptActive(attemptId)
            ActiveProxyProvider.layer1SocksPort = internalCoreSocks
            _status.value = ConnectionStatus.DATAPLANE_VALIDATED

            var effectiveUpstreamPort = internalCoreSocks
            isPsiphonActive = false

            if (effectiveConfig.exitNodeMode == ExitNodeMode.PSIPHON_POOL && PsiphonController.isSupported(effectiveConfig)) {
                _status.value = ConnectionStatus.VALIDATING
                // Ensure Layer-1 HTTP CONNECT proxy is listening before starting Psiphon over it
                var httpReady = false
                for (h in 0..20) {
                    currentCoroutineContext().ensureActive()
                    if (probePort("127.0.0.1", internalCoreHttp)) {
                        httpReady = true
                        break
                    }
                    delay(250.milliseconds)
                }
                if (!httpReady) {
                    throw IllegalStateException("Layer-1 HTTP proxy (127.0.0.1:$internalCoreHttp) did not become ready for Psiphon chaining")
                }

                val upstreamUrl = "http://127.0.0.1:$internalCoreHttp"
                LogRepository.i("[Controller] Chaining Psiphon over Aether Layer-1 HTTP proxy $upstreamUrl", "Psiphon")

                val psiphonStarted = PsiphonController.start(
                    context = context,
                    config = effectiveConfig,
                    upstream = upstreamUrl
                )

                if (psiphonStarted) {
                    var psiphonReady = false
                    for (i in 0..45) {
                        currentCoroutineContext().ensureActive()
                        if (!PsiphonController.isRunning()) {
                            break
                        }
                        if (PsiphonController.isConnected() && probePort("127.0.0.1", PsiphonController.getPort())) {
                            psiphonReady = true
                            break
                        }
                        delay(1000.milliseconds)
                    }

                    if (psiphonReady) {
                        effectiveUpstreamPort = PsiphonController.getPort()
                        isPsiphonActive = true
                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                        LogRepository.i("[Controller] Psiphon Chain ready! Port: $effectiveUpstreamPort", "Psiphon")
                    } else {
                        val reason = PsiphonController.getLastError() ?: "Psiphon over ${effectiveConfig.protocol.displayName} handshake timed out"
                        runCatching { PsiphonController.stop() }
                        throw IllegalStateException(reason)
                    }
                } else {
                    throw IllegalStateException("Psiphon exit node failed to launch")
                }
            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG) {
                _status.value = ConnectionStatus.VALIDATING
                val targetWgCfg = if (effectiveConfig.customWgAutoSelect && effectiveConfig.customWgProfiles.isNotEmpty()) {
                    io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel.selectFastestProfile(
                        effectiveConfig.customWgProfiles,
                        effectiveConfig.customWgConfig
                    )
                } else {
                    effectiveConfig.customWgConfig
                }
                if (targetWgCfg.isValid()) {
                    val binaryPath = try {
                        io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                    } catch (e: Exception) {
                        LogRepository.e("[Controller] Failed to prepare sing-box.exe for Custom WireGuard exit: ${e.message}", "WireGuard")
                        throw IllegalStateException("sing-box.exe missing or unusable: ${e.message}", e)
                    }
                    val wgListenPort = resolveExitListenPort(10805, configuredUserSocks, configuredUserHttp, internalCoreSocks, internalCoreHttp)
                    val forceV4Dns = effectiveConfig.connectionMode == ConnectionMode.TUNNEL ||
                        effectiveConfig.ipv6Leak ||
                        !physicalInfo.hasIpv6DefaultRoute
                    val tunnel = io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel(
                        config = targetWgCfg,
                        binaryPath = binaryPath,
                        workingDir = workDir.absolutePath,
                        primarySocksHost = "127.0.0.1",
                        primarySocksPort = internalCoreSocks,
                        localListenPort = wgListenPort,
                        forceIpv4ExitDns = forceV4Dns
                    )
                    val started = runCatching { tunnel.start() }.getOrDefault(false)
                    if (started) {
                        wgExitTunnel = tunnel
                        effectiveUpstreamPort = tunnel.activePort()
                        ActiveProxyProvider.customWgPort = effectiveUpstreamPort
                        LogRepository.i("[Controller] Sing-box WireGuard Exit ready on port $effectiveUpstreamPort (Exit IP: ${tunnel.verifiedExitIp ?: "Active"})", "WireGuard")
                    } else {
                        val err = tunnel.lastErrorMessage ?: "Sing-box Proton WireGuard detour handshake failed"
                        throw IllegalStateException(err)
                    }
                } else {
                    throw IllegalStateException("Custom WireGuard config is incomplete or missing")
                }
            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5 && effectiveConfig.customSocks5Host.isNotBlank()) {
                _status.value = ConnectionStatus.VALIDATING
                val socks5ListenPort = resolveExitListenPort(10806, configuredUserSocks, configuredUserHttp, internalCoreSocks, internalCoreHttp)
                val relay = io.github.immaghzbad.aetherst.shared.net.CustomSocks5Relay(
                    listenPort = socks5ListenPort,
                    primarySocksHost = "127.0.0.1",
                    primarySocksPort = internalCoreSocks,
                    remoteHost = effectiveConfig.customSocks5Host.trim(),
                    remotePort = effectiveConfig.customSocks5Port,
                    username = effectiveConfig.customSocks5Username,
                    password = effectiveConfig.customSocks5Password
                )
                val started = runCatching { relay.start() }.getOrDefault(false)
                if (started) {
                    customSocksRelay = relay
                    effectiveUpstreamPort = socks5ListenPort
                    LogRepository.i("[Controller] Custom SOCKS5 Exit ready on port $socks5ListenPort", "SOCKS5")
                } else {
                    throw IllegalStateException("Custom SOCKS5 relay failed to connect")
                }
            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN) {
                _status.value = ConnectionStatus.VALIDATING
                val ffListenPort = resolveExitListenPort(effectiveConfig.firefoxVpnPort, configuredUserSocks, configuredUserHttp, internalCoreSocks, internalCoreHttp)
                val binaryPath = runCatching {
                    io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                }.getOrNull()
                val tunnel = io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel(
                    token = effectiveConfig.firefoxVpnToken,
                    country = effectiveConfig.firefoxVpnCountry,
                    binaryPath = binaryPath,
                    workingDir = workDir.absolutePath,
                    primarySocksHost = "127.0.0.1",
                    primarySocksPort = internalCoreSocks,
                    localListenPort = ffListenPort,
                    keepWinningEdgeActiveAfterRace = true,
                    strictCountrySelection = true
                )
                val started = runCatching { tunnel.start() }.getOrDefault(false)
                if (started) {
                    firefoxVpnTunnel = tunnel
                    effectiveUpstreamPort = ffListenPort
                    ActiveProxyProvider.firefoxVpnPort = ffListenPort
                    LogRepository.i("[Controller] Firefox VPN Exit ready on port $ffListenPort (Exit IP: ${tunnel.verifiedExitIp ?: "Active"})", "FirefoxVpn")
                } else {
                    val err = tunnel.lastErrorMessage ?: "Firefox VPN authentication or HTTP/2 CONNECT failed"
                    throw IllegalStateException(err)
                }
            }

            ensureAttemptActive(attemptId)

            activeUpstreamPort = effectiveUpstreamPort
            val singBoxBin = singBoxPrepareDeferred.await()
            val precomputedBypass = bypassPrecomputeDeferred?.await()
            val routerStarted = DesktopRoutingManager.start(
                singBoxPath = singBoxBin,
                dataDir = workDir,
                config = effectiveConfig,
                routerSocksPort = configuredUserSocks,
                routerHttpPort = configuredUserHttp,
                upstreamSocksPort = effectiveUpstreamPort,
                physicalInfo = physicalInfo,
                attemptId = attemptId,
                bypassProcesses = precomputedBypass?.toList().orEmpty()
            )
            if (!routerStarted) {
                throw IllegalStateException(DesktopRoutingManager.lastErrorMessage ?: "Unified Sing-box Router failed to start")
            }

            activeTargetPort = configuredUserSocks
            _status.value = ConnectionStatus.SOCKS_READY
            LogRepository.i("[Controller] Stage 3/5: Unified router SOCKS5/HTTP ready on 127.0.0.1:$configuredUserSocks/$configuredUserHttp", "Controller")

            if (effectiveConfig.connectionMode == ConnectionMode.TUNNEL) {
                _status.value = ConnectionStatus.VALIDATING
                startTunnelMode(effectiveConfig, configuredUserSocks, coreExesForSecurity, precomputedBypass)
                ensureAttemptActive(attemptId)
                _status.value = ConnectionStatus.TUN_ACTIVE
                LogRepository.i("[Controller] Stage 4/5: Wintun TUN routes & DNS active", "Controller")
            } else if (effectiveConfig.connectionMode == ConnectionMode.SYSTEM_PROXY) {
                getSystemUtils(context).setSystemProxy("127.0.0.1", httpPort = configuredUserHttp, socksPort = configuredUserSocks)
                if (!effectiveConfig.tunnelAllApps || effectiveConfig.excludedPackages.isNotEmpty() || effectiveConfig.blockedPackages.isNotEmpty()) {
                    LogRepository.i("[Controller] System Proxy mode uses system-wide routing; switch to TUNNEL mode for per-app split tunneling.", "SplitTunnel")
                }
                _status.value = ConnectionStatus.TUN_ACTIVE
            }

            ensureAttemptActive(attemptId)
            val isTunnelMode = effectiveConfig.connectionMode == ConnectionMode.TUNNEL
            val (e2eOk, tunDataplaneOk) = coroutineScope {
                val e2eDef = async { verifyEndToEndConnectivity("127.0.0.1", configuredUserSocks, timeoutMs = 4500L) }
                val tunDef = async {
                    if (isTunnelMode) verifyTunDataplaneConnectivity(timeoutMs = 2600L) else true
                }
                e2eDef.await() to tunDef.await()
            }
            if (!e2eOk) {
                val componentHint = when {
                    isPsiphonActive && !PsiphonController.isConnected() -> "Psiphon tunnel count dropped to 0"
                    effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG -> wgExitTunnel?.lastErrorMessage ?: "Proton WireGuard exit did not pass E2E traffic"
                    effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN -> firefoxVpnTunnel?.lastErrorMessage ?: "Firefox VPN exit did not pass E2E traffic"
                    else -> "Upstream tunnel did not pass end-to-end HTTP verification"
                }
                throw IllegalStateException("End-to-end traffic verification failed ($componentHint)")
            }
            LogRepository.i("[Controller] Stage 5/5: Proxy-path end-to-end traffic verified through 127.0.0.1:$configuredUserSocks", "Controller")

            if (isTunnelMode) {
                if (!tunDataplaneOk) {
                    throw IllegalStateException("Wintun is active and the proxy chain is reachable, but direct OS-routed HTTPS traffic did not pass through the TUN data plane")
                }
                LogRepository.i("[Controller] Stage 5/5: Direct OS-routed TUN data-plane traffic verified", "Controller")
            }

            ensureAttemptActive(attemptId)
            _status.value = ConnectionStatus.RUNNING
            startTimer()
            startWatchdog(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, configuredUserSocks, configuredUserHttp)
            DesktopRoutingManager.scheduleSafeSrsUpdateIfNeeded(singBoxBin, workDir, effectiveUpstreamPort)
            scope.launch {
                delay(400.milliseconds)
                if (activeAttemptId.get() != attemptId || isUserInitiatedStop) return@launch
                IpInfoRepository.fetchIpInfo("127.0.0.1", effectiveUpstreamPort, useProxy = true, provider = effectiveConfig.ipInfoProvider)
                if (activeAttemptId.get() != attemptId || isUserInitiatedStop) return@launch
                val resolved = IpInfoRepository.ipInfo.value
                if (effectiveConfig.exitNodeMode == ExitNodeMode.DIRECT && resolved.countryCode.equals("IR", ignoreCase = true)) {
                    LogRepository.w(
                        "[ExitGuard] Tunnel egress IP (${resolved.ip}) resolved to IR — Cloudflare WARP routed through a domestic/nearby PoP; try Gool/MIM with Verified scan or Layer-2 (Custom WireGuard/Psiphon) to change exit country.",
                        "ExitGuard"
                    )
                }
            }
        }

        private suspend fun doStartHotspotTunnel(
            attemptId: Long,
            rawConfig: AetherConfig,
            workDir: File
        ) {
            val requestedPort = rawConfig.hotspotSocksPort.takeIf { it in 1..65535 } ?: 2028
            val manualHost = rawConfig.hotspotSocksHost.trim()
            LogRepository.i(
                "[HotspotTun] Initializing Proxy to Full-System Tunnel mode (host=${manualHost.ifEmpty { "Auto-Gateway" }}, port=$requestedPort, attempt=$attemptId)...",
                "HotspotTun"
            )
            HotspotTunnelStatusRegistry.update {
                HotspotTunnelDiagnostics(
                    active = false,
                    stageMessage = "Stage 1/6: Discovering active Wi-Fi Hotspot adapter & gateway...",
                    wifiAdapter = "Scanning...",
                    gatewayIp = manualHost.ifEmpty { "Auto-Detecting..." },
                    targetSocksEndpoint = "${manualHost.ifEmpty { "Auto" }}:$requestedPort",
                    socksProbeStatus = "Pending",
                    tunAdapterStatus = "Preparing",
                    dnsProtectionStatus = "Pending",
                    ipv6ProtectionStatus = "Pending",
                    killSwitchStatus = if (rawConfig.killSwitch) "Preparing" else "Disabled"
                )
            }

            val (physicalInfo, coreExesForSecurity, singBoxBin) = coroutineScope {
                val physDef = async(Dispatchers.IO) { DesktopRoutingManager.detectPhysicalInterface() }
                val srsDef = async(Dispatchers.IO) { runCatching { DesktopRoutingManager.resolveSrsBundle(workDir) } }
                val binsDef = async(Dispatchers.IO) {
                    requiredDesktopBinaryNames(rawConfig)
                        .mapNotNull { name ->
                            runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary(name) }.getOrNull()
                        }
                        .toSet()
                }
                val sbDef = async(Dispatchers.IO) {
                    io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                }
                srsDef.await()
                Triple(physDef.await(), binsDef.await(), sbDef.await())
            }
            ensureAttemptActive(attemptId)

            val candidates = DesktopRoutingManager.discoverHotspotGatewayCandidates(manualHost, physicalInfo)
            if (candidates.isEmpty()) {
                val msg = "No active Wi-Fi/Hotspot gateway IP detected. Connect Windows to your Android hotspot or enter the gateway IP manually."
                HotspotTunnelStatusRegistry.update {
                    it.copy(
                        stageMessage = msg,
                        wifiAdapter = physicalInfo.interfaceAlias.ifBlank { "No Active Gateway" },
                        gatewayIp = "Not Found",
                        socksProbeStatus = "Failed (No Gateway)",
                        lastError = msg
                    )
                }
                throw IllegalStateException(msg)
            }

            val candidatePorts = buildList {
                add(requestedPort)
                if (manualHost.isEmpty() && requestedPort == 2028) {
                    add(2020)
                    add(10808)
                }
            }.distinct()

            var verifiedCandidate: DesktopRoutingManager.HotspotEndpointCandidate? = null
            var verifiedPort = requestedPort
            var lastProbeOutcome = DesktopRoutingManager.SocksProbeOutcome.UNREACHABLE

            _status.value = ConnectionStatus.VALIDATING
            for (cand in candidates) {
                for (p in candidatePorts) {
                    ensureAttemptActive(attemptId)
                    HotspotTunnelStatusRegistry.update {
                        it.copy(
                            stageMessage = "Stage 2/6: Probing Android SOCKS5 proxy at ${cand.gatewayIp}:$p...",
                            wifiAdapter = cand.interfaceAlias,
                            gatewayIp = if (cand.autoDiscovered) "${cand.gatewayIp} (Auto)" else "${cand.gatewayIp} (Manual)",
                            targetSocksEndpoint = "${cand.gatewayIp}:$p",
                            socksProbeStatus = "Probing ${cand.gatewayIp}:$p..."
                        )
                    }
                    val outcome = withContext(Dispatchers.IO) {
                        DesktopRoutingManager.probeSocks5Greeting(cand.gatewayIp, p, timeoutMs = 2_400)
                    }
                    lastProbeOutcome = outcome
                    if (outcome == DesktopRoutingManager.SocksProbeOutcome.OK) {
                        verifiedCandidate = cand
                        verifiedPort = p
                        break
                    }
                }
                if (verifiedCandidate != null) break
            }

            val chosen = verifiedCandidate ?: run {
                val primaryGw = candidates.first().gatewayIp
                val msg = when (lastProbeOutcome) {
                    DesktopRoutingManager.SocksProbeOutcome.NOT_SOCKS5 ->
                        "Endpoint $primaryGw:$requestedPort is reachable but rejected RFC 1928 SOCKS5 negotiation."
                    else ->
                        "Cannot reach Android SOCKS5 proxy at $primaryGw:$requestedPort (connection refused/timed out). Verify that AetherST VPN is connected on your phone and 'Share via Hotspot' is enabled."
                }
                HotspotTunnelStatusRegistry.update {
                    it.copy(
                        stageMessage = msg,
                        socksProbeStatus = "Failed (${lastProbeOutcome.name})",
                        lastError = msg
                    )
                }
                throw IllegalStateException(msg)
            }

            val gatewayIp = chosen.gatewayIp
            LogRepository.i(
                "[HotspotTun] Verified SOCKS5 greeting on $gatewayIp:$verifiedPort via interface '${chosen.interfaceAlias}' (auto=${chosen.autoDiscovered})",
                "HotspotTun"
            )

            // Verify end-to-end HTTP connectivity through the phone's SOCKS5 proxy before touching Windows routes/DNS
            HotspotTunnelStatusRegistry.update {
                it.copy(
                    stageMessage = "Stage 3/6: Verifying end-to-end internet connectivity via $gatewayIp:$verifiedPort...",
                    socksProbeStatus = "Handshake OK — Verifying E2E HTTP..."
                )
            }
            val phoneE2eOk = verifyLayer1EgressConnectivity(gatewayIp, verifiedPort, timeoutMs = 2_500L)
            if (!phoneE2eOk) {
                val msg = "Android SOCKS5 proxy at $gatewayIp:$verifiedPort is open, but end-to-end internet probe failed. Check that the VPN tunnel on your phone has active internet access."
                HotspotTunnelStatusRegistry.update {
                    it.copy(
                        stageMessage = msg,
                        socksProbeStatus = "Handshake OK, No Upstream Internet",
                        lastError = msg
                    )
                }
                throw IllegalStateException(msg)
            }
            HotspotTunnelStatusRegistry.update {
                it.copy(
                    socksProbeStatus = "Verified ($gatewayIp:$verifiedPort SOCKS5 + E2E OK)"
                )
            }

            ensureAttemptActive(attemptId)
            _status.value = ConnectionStatus.DATAPLANE_VALIDATED

            val bypassPrecomputeDeferred = scope.async(Dispatchers.IO) {
                computeBypassExesLocked(rawConfig, coreExesForSecurity)
            }

            if (rawConfig.killSwitch) {
                HotspotTunnelStatusRegistry.update {
                    it.copy(
                        stageMessage = "Stage 4/6: Activating scoped Windows Firewall Kill Switch...",
                        killSwitchStatus = "Activating..."
                    )
                }
                val ksBypassExes = when {
                    rawConfig.strictKillSwitch -> emptySet()
                    rawConfig.tunnelAllApps -> rawConfig.excludedPackages
                    else -> bypassPrecomputeDeferred.await()
                }
                val ksOk = DesktopKillSwitch.enable(
                    dataDir = workDir,
                    mode = ConnectionMode.HOTSPOT_TUNNEL,
                    coreExes = coreExesForSecurity,
                    bypassExes = ksBypassExes,
                    strict = rawConfig.strictKillSwitch,
                    tunName = TunHelper.TUN_NAME,
                    hotspotGatewayIp = gatewayIp,
                    hotspotSocksPort = verifiedPort
                )
                if (!ksOk) {
                    val msg = "Failed to activate Windows Firewall Kill Switch for Hotspot Tunnel (ensure Administrator rights)"
                    HotspotTunnelStatusRegistry.update { it.copy(killSwitchStatus = "Failed", lastError = msg) }
                    throw IllegalStateException(msg)
                }
                HotspotTunnelStatusRegistry.update {
                    it.copy(killSwitchStatus = "Active (Scoped $gatewayIp:$verifiedPort + DHCP, Direct :53 Blocked)")
                }
            } else {
                HotspotTunnelStatusRegistry.update {
                    it.copy(killSwitchStatus = "Inactive (Standard Wintun Route & DNS Protection)")
                }
            }

            baseRx = 0L
            lastTrafficFetchMs = 0L
            lastWintunPair = Pair(0L, 0L)

            val configuredUserSocks = rawConfig.socksPort.toIntOrNull() ?: 2020
            val configuredUserHttp = (rawConfig.httpPort.toIntOrNull() ?: 2021).let {
                if (it == configuredUserSocks) configuredUserSocks + 1 else it
            }

            activeUpstreamHost = gatewayIp
            activeUpstreamPort = verifiedPort

            HotspotTunnelStatusRegistry.update {
                it.copy(stageMessage = "Stage 4/6: Starting Unified Sing-box Router -> $gatewayIp:$verifiedPort...")
            }
            val routerStarted = DesktopRoutingManager.start(
                singBoxPath = singBoxBin,
                dataDir = workDir,
                config = rawConfig,
                routerSocksPort = configuredUserSocks,
                routerHttpPort = configuredUserHttp,
                upstreamSocksPort = verifiedPort,
                physicalInfo = physicalInfo,
                attemptId = attemptId,
                upstreamSocksHost = gatewayIp
            )
            if (!routerStarted) {
                val msg = DesktopRoutingManager.lastErrorMessage ?: "Unified Sing-box Router failed to start for Hotspot Tunnel"
                HotspotTunnelStatusRegistry.update { it.copy(lastError = msg) }
                throw IllegalStateException(msg)
            }

            activeTargetPort = configuredUserSocks
            _status.value = ConnectionStatus.SOCKS_READY
            LogRepository.i(
                "[HotspotTun] Stage 4/6: Local router ready on 127.0.0.1:$configuredUserSocks/$configuredUserHttp -> Android Hotspot $gatewayIp:$verifiedPort",
                "HotspotTun"
            )

            _status.value = ConnectionStatus.VALIDATING
            HotspotTunnelStatusRegistry.update {
                it.copy(
                    stageMessage = "Stage 5/6: Starting Wintun (${TunHelper.TUN_NAME}) & binding DNS/IPv6 leak protection...",
                    tunAdapterStatus = "Starting Wintun..."
                )
            }
            val precomputedBypass = bypassPrecomputeDeferred.await()
            startTunnelMode(
                config = rawConfig,
                targetPort = configuredUserSocks,
                precomputedCoreExes = coreExesForSecurity,
                precomputedBypassExes = precomputedBypass,
                extraHotspotEndpointIps = listOf(gatewayIp)
            )
            ensureAttemptActive(attemptId)
            _status.value = ConnectionStatus.TUN_ACTIVE
            HotspotTunnelStatusRegistry.update {
                it.copy(
                    stageMessage = "Stage 6/6: Verifying full-system TUN data plane...",
                    tunAdapterStatus = "Active (${TunHelper.TUN_NAME} ${TunHelper.TUN_IPV4})",
                    dnsProtectionStatus = "Protected (${TunHelper.DNS_FAKE} -> Tunnel TCP DNS)",
                    ipv6ProtectionStatus = if (rawConfig.ipv6Leak) "Blocked (2000::/3 + IPv6 DNS Stripped)" else "Permitted"
                )
            }

            val (e2eOk, tunDataplaneOk) = coroutineScope {
                val e2eDef = async { verifyEndToEndConnectivity("127.0.0.1", configuredUserSocks, timeoutMs = 6000L) }
                val tunDef = async { verifyTunDataplaneConnectivity(timeoutMs = 3500L) }
                e2eDef.await() to tunDef.await()
            }
            if (!e2eOk) {
                val msg = "End-to-end traffic verification through local router (127.0.0.1:$configuredUserSocks -> $gatewayIp:$verifiedPort) failed"
                HotspotTunnelStatusRegistry.update { it.copy(lastError = msg) }
                throw IllegalStateException(msg)
            }
            if (!tunDataplaneOk) {
                val msg = "Wintun is active, but direct OS-routed HTTPS traffic did not pass through the Hotspot TUN data plane"
                HotspotTunnelStatusRegistry.update { it.copy(lastError = msg) }
                throw IllegalStateException(msg)
            }

            ensureAttemptActive(attemptId)
            _status.value = ConnectionStatus.RUNNING
            HotspotTunnelStatusRegistry.update {
                it.copy(
                    active = true,
                    stageMessage = "Connected — Full-System Wintun via Android Hotspot ($gatewayIp:$verifiedPort)",
                    lastError = null
                )
            }
            LogRepository.i(
                "[HotspotTun] Full-System Hotspot Tunnel ACTIVE via $gatewayIp:$verifiedPort (interface=${chosen.interfaceAlias})",
                "HotspotTun"
            )
            startTimer()
            startHotspotTunnelWatchdog(
                attemptId = attemptId,
                effectiveConfig = rawConfig,
                initialGatewayIp = gatewayIp,
                initialHotspotPort = verifiedPort,
                userSocksPort = configuredUserSocks,
                userHttpPort = configuredUserHttp
            )
            DesktopRoutingManager.scheduleSafeSrsUpdateIfNeeded(singBoxBin, workDir, configuredUserSocks)
            scope.launch {
                delay(400.milliseconds)
                if (activeAttemptId.get() != attemptId || isUserInitiatedStop) return@launch
                IpInfoRepository.fetchIpInfo("127.0.0.1", configuredUserSocks, useProxy = true, provider = rawConfig.ipInfoProvider)
            }
        }

        private fun startHotspotTunnelWatchdog(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            initialGatewayIp: String,
            initialHotspotPort: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ) {
            watchdogJob?.cancel()
            watchdogJob = scope.launch {
                var currentGw = initialGatewayIp
                var currentPort = initialHotspotPort
                var consecutiveFailures = 0
                while (isActive && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                    delay(4000.milliseconds)
                    if (isUserInitiatedStop || activeAttemptId.get() != attemptId) break
                    val routerAlive = DesktopRoutingManager.isActive() && probePort("127.0.0.1", userSocksPort)
                    val tunAlive = TunHelper.isActive()
                    val upstreamAlive = withContext(Dispatchers.IO) {
                        DesktopRoutingManager.probeSocks5Greeting(currentGw, currentPort, timeoutMs = 1_800) ==
                            DesktopRoutingManager.SocksProbeOutcome.OK
                    }
                    if (routerAlive && tunAlive && upstreamAlive) {
                        consecutiveFailures = 0
                        if (_status.value == ConnectionStatus.RECONNECTING) {
                            _status.value = ConnectionStatus.RUNNING
                        }
                        continue
                    }

                    consecutiveFailures++
                    LogRepository.w(
                        "[HotspotTun] Watchdog detected degradation (#$consecutiveFailures): upstream=$upstreamAlive ($currentGw:$currentPort), router=$routerAlive, tun=$tunAlive",
                        "HotspotTun"
                    )
                    if (consecutiveFailures < 2 && routerAlive && tunAlive) {
                        continue
                    }

                    if (!effectiveConfig.smartReconnect) {
                        val msg = "Android Hotspot SOCKS5 connection dropped ($currentGw:$currentPort)"
                        HotspotTunnelStatusRegistry.update {
                            it.copy(active = false, stageMessage = msg, socksProbeStatus = "Disconnected", lastError = msg)
                        }
                        _lastError.value = msg
                        _status.value = ConnectionStatus.ERROR
                        doStop(clearKillSwitch = !(effectiveConfig.killSwitch && effectiveConfig.strictKillSwitch))
                        break
                    }

                    _status.value = ConnectionStatus.RECONNECTING
                    HotspotTunnelStatusRegistry.update {
                        it.copy(
                            active = false,
                            stageMessage = "Reconnecting to Android Hotspot SOCKS5 proxy...",
                            socksProbeStatus = "Reconnecting ($currentGw:$currentPort)..."
                        )
                    }

                    val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
                    val phys = withContext(Dispatchers.IO) { DesktopRoutingManager.detectPhysicalInterface() }
                    val candidates = DesktopRoutingManager.discoverHotspotGatewayCandidates(effectiveConfig.hotspotSocksHost, phys)
                    val requestedPort = effectiveConfig.hotspotSocksPort.takeIf { it in 1..65535 } ?: 2028
                    val ports = if (effectiveConfig.hotspotSocksHost.isBlank() && requestedPort == 2028) {
                        listOf(2028, 2020, 10808)
                    } else {
                        listOf(requestedPort)
                    }

                    var recoveredGw: String? = null
                    var recoveredPort = currentPort
                    var recoveredAlias = phys.interfaceAlias.ifBlank { "Wi-Fi" }
                    for (c in candidates) {
                        for (p in ports) {
                            val ok = withContext(Dispatchers.IO) {
                                DesktopRoutingManager.probeSocks5Greeting(c.gatewayIp, p, timeoutMs = 2_000) ==
                                    DesktopRoutingManager.SocksProbeOutcome.OK
                            }
                            if (ok && verifyLayer1EgressConnectivity(c.gatewayIp, p, timeoutMs = 2_200L)) {
                                recoveredGw = c.gatewayIp
                                recoveredPort = p
                                recoveredAlias = c.interfaceAlias
                                break
                            }
                        }
                        if (recoveredGw != null) break
                    }

                    if (recoveredGw == null) {
                        continue
                    }

                    val gwChanged = recoveredGw != currentGw || recoveredPort != currentPort
                    currentGw = recoveredGw
                    currentPort = recoveredPort
                    activeUpstreamHost = currentGw
                    activeUpstreamPort = currentPort

                    val singBoxBin = runCatching {
                        io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                    }.getOrNull() ?: continue

                    if (!routerAlive || gwChanged) {
                        DesktopRoutingManager.start(
                            singBoxPath = singBoxBin,
                            dataDir = workDir,
                            config = effectiveConfig,
                            routerSocksPort = userSocksPort,
                            routerHttpPort = userHttpPort,
                            upstreamSocksPort = currentPort,
                            physicalInfo = phys,
                            attemptId = attemptId,
                            upstreamSocksHost = currentGw
                        )
                    }
                    if (!tunAlive || gwChanged) {
                        if (gwChanged && TunHelper.isActive()) {
                            TunHelper.stop(waitMs = 4_000L)
                        }
                        tunnelModeStarted = false
                        runCatching {
                            startTunnelMode(
                                config = effectiveConfig,
                                targetPort = userSocksPort,
                                extraHotspotEndpointIps = listOf(currentGw)
                            )
                        }
                    }

                    if (verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 4500L)) {
                        consecutiveFailures = 0
                        _status.value = ConnectionStatus.RUNNING
                        HotspotTunnelStatusRegistry.update {
                            it.copy(
                                active = true,
                                wifiAdapter = recoveredAlias,
                                gatewayIp = "$currentGw (Auto)",
                                targetSocksEndpoint = "$currentGw:$currentPort",
                                socksProbeStatus = "Verified ($currentGw:$currentPort SOCKS5 + E2E OK)",
                                tunAdapterStatus = "Active (${TunHelper.TUN_NAME} ${TunHelper.TUN_IPV4})",
                                stageMessage = "Connected — Full-System Wintun via Android Hotspot ($currentGw:$currentPort)",
                                lastError = null
                            )
                        }
                        LogRepository.i("[HotspotTun] Watchdog recovered Hotspot Tunnel on $currentGw:$currentPort", "HotspotTun")
                    }
                }
            }
        }

        private suspend fun runLayer1Attempt(
            attemptConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            attemptId: Long
        ): Boolean {
            val runnerConfig = attemptConfig.copy(
                socksPort = internalCoreSocks.toString(),
                httpProxyEnabled = true,
                httpPort = internalCoreHttp.toString()
            )
            runner.start(
                config = runnerConfig,
                bindAddress = "127.0.0.1:$internalCoreSocks",
                onCodeRequired = {
                    if (activeAttemptId.get() == attemptId) _isWaitingForCode.value = true
                },
                inputProvider = { loginCodeChannel.receive() }
            )
            val isNestedHop = attemptConfig.protocol == AetherProtocol.GOOL ||
                attemptConfig.protocol == AetherProtocol.MIM ||
                attemptConfig.mimEnabled
            val hasCachedLastconn = attemptConfig.quickReconnect && runner.hasCachedLastconnFiles()
            val maxStartupMs = io.github.immaghzbad.aetherst.shared.net.Layer1StartupPolicy.startupBudgetMs(
                hasCachedLastconn = hasCachedLastconn,
                isNestedHop = isNestedHop
            )
            val noProgressBudgetMs = io.github.immaghzbad.aetherst.shared.net.Layer1StartupPolicy.noProgressBudgetMs(isNestedHop)
            val startedElapsedMs = System.nanoTime() / 1_000_000L
            var observedOutputAt = runner.lastOutputTimestampMs
            var lastProgressAt = System.currentTimeMillis()
            var lastLayer1EgressProbeAtMs = 0L
            var layer1EgressProbeAttempts = 0
            var consecutiveEgressFailures = 0
            var socksPortFirstOpenAtMs = 0L
            var iteration = 0
            while (true) {
                ensureAttemptActive(attemptId)
                val now = System.currentTimeMillis()
                val nowElapsedMs = System.nanoTime() / 1_000_000L
                val totalElapsedMs = nowElapsedMs - startedElapsedMs
                if (totalElapsedMs >= maxStartupMs) {
                    if (hasCachedLastconn) {
                        runner.quarantineActiveEndpoint(forceDeleteLastconn = true)
                    }
                    LogRepository.w("[Controller] Layer-1 startup exceeded bounded deadline (${maxStartupMs}ms, cached=$hasCachedLastconn, nested=$isNestedHop); stopping stalled core before retry", "Controller")
                    runner.stop()
                    return false
                }
                val outputAt = runner.lastOutputTimestampMs
                if (outputAt > observedOutputAt) {
                    observedOutputAt = outputAt
                    lastProgressAt = now
                }
                val currentRunnerStatus = runner.connectionStatus.value
                val runnerReportsReady = currentRunnerStatus == ConnectionStatus.RUNNING ||
                    currentRunnerStatus == ConnectionStatus.DATAPLANE_VALIDATED ||
                    currentRunnerStatus == ConnectionStatus.SOCKS_READY
                val allowEarlyNoDataCheck = attemptConfig.noDataCheck && iteration > 15 && !isNestedHop
                if ((runnerReportsReady || allowEarlyNoDataCheck) && probePort("127.0.0.1", internalCoreSocks)) {
                    if (socksPortFirstOpenAtMs == 0L) socksPortFirstOpenAtMs = nowElapsedMs
                    if (currentRunnerStatus == ConnectionStatus.RUNNING && !isNestedHop && !attemptConfig.noDataCheck) {
                        runner.markActiveEndpointVerified()
                        LogRepository.i(
                            "[Controller] Layer-1 SOCKS5 ready (aether validated WireGuard data-plane on port=$internalCoreSocks in ${totalElapsedMs}ms)",
                            "Controller"
                        )
                        return true
                    }
                    // Probe egress more frequently with a shorter timeout so a healthy tunnel is
                    // promoted to Layer-2 as soon as it carries traffic instead of waiting up to
                    // ~1.2s cadence + 1.5s timeout per round (matters most for GOOL/MIM/MASQUE).
                    if (nowElapsedMs - lastLayer1EgressProbeAtMs >= 550L) {
                        layer1EgressProbeAttempts++
                        val probeOk = verifyLayer1EgressConnectivity("127.0.0.1", internalCoreSocks, timeoutMs = 1_000L)
                        lastLayer1EgressProbeAtMs = System.nanoTime() / 1_000_000L
                        if (probeOk) {
                            runner.markActiveEndpointVerified()
                            LogRepository.i(
                                "[Controller] Layer-1 SOCKS5 egress verified before starting the Layer-2 exit (port=$internalCoreSocks, probes=$layer1EgressProbeAttempts, elapsed=${totalElapsedMs}ms)",
                                "Controller"
                            )
                            return true
                        }
                        consecutiveEgressFailures++
                        if (layer1EgressProbeAttempts == 1) {
                            LogRepository.w(
                                "[Controller] Layer-1 SOCKS5 listener is open but end-to-end egress is not ready yet; waiting for a verified data path before starting Layer-2.",
                                "Controller"
                            )
                        }
                        val openElapsedMs = (System.nanoTime() / 1_000_000L) - socksPortFirstOpenAtMs
                        if (io.github.immaghzbad.aetherst.shared.net.Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(
                                socksPortOpenElapsedMs = openElapsedMs,
                                consecutiveEgressFailures = consecutiveEgressFailures,
                                isNestedHop = isNestedHop,
                                coreValidatedDataPlane = runnerReportsReady
                            )
                        ) {
                            // Only evict the endpoint when the core never validated it.
                            // Quarantining an endpoint the core already proved healthy forces
                            // a full 10-15s endpoint rescan on the next attempt.
                            val evicted = if (runnerReportsReady) {
                                emptyList()
                            } else {
                                runner.quarantineActiveEndpoint(forceDeleteLastconn = hasCachedLastconn)
                            }
                            LogRepository.w(
                                "[Controller] Layer-1 SOCKS5 failed $consecutiveEgressFailures consecutive egress probes over ${openElapsedMs}ms (coreValidated=$runnerReportsReady); " +
                                    (if (runnerReportsReady) "retrying without evicting the endpoint" else "quarantining endpoint (${evicted.joinToString().ifEmpty { "active" }})") +
                                    " and aborting stalled attempt",
                                "Controller"
                            )
                            runner.stop()
                            return false
                        }
                    }
                }
                if (iteration > 12 && currentRunnerStatus == ConnectionStatus.ERROR) {
                    runner.quarantineActiveEndpoint(forceDeleteLastconn = false)
                    runner.stop()
                    return false
                }
                if (iteration > 30 &&
                    currentRunnerStatus in setOf(ConnectionStatus.STARTING, ConnectionStatus.VALIDATING) &&
                    now - lastProgressAt >= noProgressBudgetMs
                ) {
                    if (hasCachedLastconn) {
                        runner.quarantineActiveEndpoint(forceDeleteLastconn = true)
                    }
                    LogRepository.w(
                        "[Controller] Layer-1 startup stalled: no core output for ${now - lastProgressAt}ms (nested=$isNestedHop); terminating this attempt instead of waiting for the full deadline",
                        "Controller"
                    )
                    runner.stop()
                    return false
                }
                iteration++
                delay(100.milliseconds)
            }
        }

        private fun requiredDesktopBinaryNames(config: AetherConfig): List<String> = buildList {
            if (config.connectionMode == ConnectionMode.HOTSPOT_TUNNEL) {
                add("sing-box")
                add("hev-socks5-tunnel")
                return@buildList
            }
            add("aether")
            add("sing-box")
            if (config.connectionMode.isFullSystemTun()) {
                add("hev-socks5-tunnel")
            }
            if (config.exitNodeMode == ExitNodeMode.PSIPHON_POOL || config.psiphonEnabled) {
                add("psiphon-tunnel-core")
            }
            if (CloakController.isSupported(config)) {
                add("cloak")
            }
        }

        private suspend fun precomputedCoreExesOrFallback(
            config: AetherConfig,
            precomputed: Set<String>
        ): Set<String> {
            if (precomputed.isNotEmpty()) return precomputed
            if (!config.killSwitch && !config.connectionMode.isFullSystemTun()) return emptySet()
            return withContext(Dispatchers.IO) {
                requiredDesktopBinaryNames(config)
                    .mapNotNull { name ->
                        runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary(name) }.getOrNull()
                    }
                    .toSet()
            }
        }

        private fun clearStaleEndpointCache(workDir: File) {
            clearGoolMimLastconn(workDir)
            runCatching { File(workDir, "aether-active-endpoint.txt").delete() }
            runCatching {
                workDir.listFiles()?.forEach { f ->
                    if (f.isFile && (f.name.endsWith(".lastconn") || f.name.endsWith("-lastconn.toml"))) {
                        runCatching { f.delete() }
                    }
                }
            }
        }

        private fun clearGoolMimLastconn(workDir: File) {
            runCatching {
                workDir.listFiles()?.forEach { f ->
                    if (f.isFile && f.name.endsWith(".lastconn") &&
                        (f.name.startsWith("aether") || f.name.contains("gool") || f.name.contains("mim"))
                    ) {
                        runCatching { f.delete() }
                    }
                }
            }
        }

        private fun startWatchdog(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ) {
            watchdogJob?.cancel()
            watchdogJob = scope.launch {
                var consecutiveFailures = 0
                var tick = 0
                var lastObservedRx = _sessionTraffic.value.downloadedBytes
                var lastObservedTx = _sessionTraffic.value.uploadedBytes
                var lastTrafficProgressElapsedMs = System.nanoTime() / 1_000_000L
                var lastEndToEndProbeElapsedMs = 0L
                var lastEndToEndProbeSucceeded = true
                var exitRecoveriesInWindow = 0
                var routerRecoveriesInWindow = 0
                var wgDataPlaneMissCount = 0
                while (isActive && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                    delay(4000.milliseconds)
                    tick++
                    if (_status.value == ConnectionStatus.RUNNING && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                        val coreStatus = runner.connectionStatus.value
                        val coreAlive = coreStatus != ConnectionStatus.ERROR &&
                            coreStatus != ConnectionStatus.FAILED &&
                            coreStatus != ConnectionStatus.STOPPED &&
                            probePort("127.0.0.1", internalCoreSocks)
                        val routerAlive = DesktopRoutingManager.isActive() && probePort("127.0.0.1", userSocksPort)
                        val tunAlive = effectiveConfig.connectionMode != ConnectionMode.TUNNEL || TunHelper.isActive()
                        val exitRequired = effectiveConfig.exitNodeMode != ExitNodeMode.DIRECT || isPsiphonActive
                        val snapTraffic = _sessionTraffic.value
                        val trafficAdvanced = snapTraffic.downloadedBytes > lastObservedRx ||
                            snapTraffic.uploadedBytes > lastObservedTx
                        lastObservedRx = snapTraffic.downloadedBytes
                        lastObservedTx = snapTraffic.uploadedBytes
                        val nowElapsedMs = System.nanoTime() / 1_000_000L
                        if (trafficAdvanced) lastTrafficProgressElapsedMs = nowElapsedMs
                        val wgDataPlaneProbeDue =
                            LayeredHealthMonitor.shouldRunDesktopWireGuardDataPlaneProbe(tick) || wgDataPlaneMissCount > 0

                        val exitAlive = when {
                            effectiveConfig.exitNodeMode == ExitNodeMode.PSIPHON_POOL || isPsiphonActive ->
                                PsiphonController.isConnected() && probePort("127.0.0.1", PsiphonController.getPort())
                            effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG -> {
                                val wg = wgExitTunnel
                                if (wg?.isHealthy() != true) {
                                    wgDataPlaneMissCount = 0
                                    false
                                } else if (!wgDataPlaneProbeDue) {
                                    true
                                } else if (wg.verifyDataPlane(4500)) {
                                    wgDataPlaneMissCount = 0
                                    true
                                } else {
                                    wgDataPlaneMissCount++
                                    if (wgDataPlaneMissCount < 2) {
                                        LogRepository.w("[Watchdog] Proton WireGuard data-plane probe timed out once (soft miss $wgDataPlaneMissCount/2); re-checking in 4s before teardown", "Watchdog")
                                        true
                                    } else {
                                        wgDataPlaneMissCount = 0
                                        false
                                    }
                                }
                            }
                            effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN ->
                                firefoxVpnTunnel?.isHealthy() == true
                            effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5 ->
                                customSocksRelay?.isRunning() == true
                            else -> true
                        }
                        val e2eOk = if (coreAlive && routerAlive && tunAlive && exitAlive) {
                            // Avoid running the full router probe alongside a WG probe. Check healthy
                            // idle paths once per minute; after a miss, retry after 8 seconds so the
                            // existing soft-reprobe/escalation policy remains responsive.
                            val e2eProbeIntervalMs = if (lastEndToEndProbeSucceeded) 60_000L else 8_000L
                            val shouldProbeEndToEnd =
                                !(effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG && wgDataPlaneProbeDue) &&
                                    LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(
                                        nowElapsedMs = nowElapsedMs,
                                        lastTrafficElapsedMs = lastTrafficProgressElapsedMs,
                                        lastProbeElapsedMs = lastEndToEndProbeElapsedMs,
                                        minIdleMs = 60_000L,
                                        minProbeIntervalMs = e2eProbeIntervalMs
                                    )
                            if (shouldProbeEndToEnd) {
                                lastEndToEndProbeElapsedMs = nowElapsedMs
                                verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 4500L)
                                    .also { lastEndToEndProbeSucceeded = it }
                            } else {
                                true
                            }
                        } else {
                            false
                        }

                        val snapshot = LayeredHealthMonitor.LayerHealthSnapshot(
                            layer1Alive = coreAlive,
                            layer2Required = exitRequired,
                            layer2Alive = exitAlive,
                            routerAlive = routerAlive,
                            tunAlive = tunAlive,
                            trafficAdvanced = trafficAdvanced,
                            physicalOnline = true,
                            e2eOk = e2eOk
                        )
                        val action = LayeredHealthMonitor.classifyRecoveryAction(snapshot, consecutiveFailures + 1)

                        if (action != LayeredHealthMonitor.RecoveryAction.NONE) {
                            consecutiveFailures++
                            val reason = "core=$coreAlive router=$routerAlive tun=$tunAlive exit=$exitAlive e2e=$e2eOk"
                            LogRepository.w("[Watchdog] Health degradation ($consecutiveFailures) action=$action [$reason]", "Watchdog")

                            when (action) {
                                LayeredHealthMonitor.RecoveryAction.REPROBE_SOFT -> {
                                    // Keep current healthy-looking processes alive on first soft miss; recheck on next cycle
                                }
                                LayeredHealthMonitor.RecoveryAction.RECOVER_ROUTER_ONLY -> {
                                    if (routerRecoveriesInWindow < 2 && effectiveConfig.smartReconnect) {
                                        routerRecoveriesInWindow++
                                        val ok = tryRecoverRouterOnly(attemptId, effectiveConfig, userSocksPort, userHttpPort)
                                        if (ok) {
                                            consecutiveFailures = 0
                                            continue
                                        }
                                    }
                                    escalateRecovery(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort, reason)
                                }
                                LayeredHealthMonitor.RecoveryAction.RECOVER_LAYER2_ONLY -> {
                                    if (effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN &&
                                        firefoxVpnTunnel?.refreshUpstreamSessionInPlace() == true &&
                                        verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 4500L)
                                    ) {
                                        consecutiveFailures = 0
                                        _status.value = ConnectionStatus.RUNNING
                                        LogRepository.i("[Watchdog] Firefox VPN upstream HTTP/2 session rotated in-place without router restart.", "FirefoxVpn")
                                        continue
                                    }
                                    if (exitRecoveriesInWindow < 2 && effectiveConfig.smartReconnect) {
                                        exitRecoveriesInWindow++
                                        val ok = tryRecoverLayer2Only(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort)
                                        if (ok) {
                                            consecutiveFailures = 0
                                            continue
                                        }
                                    }
                                    escalateRecovery(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort, reason)
                                }
                                LayeredHealthMonitor.RecoveryAction.RECOVER_FULL_STACK -> {
                                    val fastFail = !tunAlive || !coreAlive
                                    if (consecutiveFailures >= 2 || fastFail) {
                                        escalateRecovery(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort, reason)
                                    }
                                }
                                LayeredHealthMonitor.RecoveryAction.NONE -> Unit
                            }
                        } else {
                            consecutiveFailures = 0
                            exitRecoveriesInWindow = 0
                            routerRecoveriesInWindow = 0
                        }
                    } else {
                        consecutiveFailures = 0
                    }
                }
            }
        }

        private fun escalateRecovery(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int,
            reason: String
        ) {
            if (effectiveConfig.smartReconnect && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                triggerPersistentReconnect(attemptId, effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort)
            } else if (activeAttemptId.get() == attemptId && !isUserInitiatedStop) {
                _lastError.value = "Connection dropped ($reason)"
                _status.value = ConnectionStatus.ERROR
                doStop(clearKillSwitch = !(effectiveConfig.killSwitch && effectiveConfig.strictKillSwitch))
            }
        }

        private suspend fun tryRecoverRouterOnly(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            userSocksPort: Int,
            userHttpPort: Int
        ): Boolean {
            if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return false
            return runCatching {
                _status.value = ConnectionStatus.RECONNECTING
                val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
                val singBoxBin = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                val physicalInfo = DesktopRoutingManager.detectPhysicalInterface()
                val ok = DesktopRoutingManager.start(
                    singBoxPath = singBoxBin,
                    dataDir = workDir,
                    config = effectiveConfig,
                    routerSocksPort = userSocksPort,
                    routerHttpPort = userHttpPort,
                    upstreamSocksPort = activeUpstreamPort.takeIf { it > 0 && it != userSocksPort } ?: userSocksPort,
                    physicalInfo = physicalInfo,
                    attemptId = attemptId
                )
                if (ok && verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 4500L)) {
                    _status.value = ConnectionStatus.RUNNING
                    LogRepository.i("[Watchdog] Router-only localized recovery succeeded.", "Watchdog")
                    true
                } else {
                    false
                }
            }.getOrDefault(false)
        }

        private suspend fun tryRecoverLayer2Only(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ): Boolean {
            if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return false
            if (!probePort("127.0.0.1", internalCoreSocks)) return false
            return runCatching {
                _status.value = ConnectionStatus.RECONNECTING
                LogRepository.i("[Watchdog] Attempting localized Layer-2 exit recovery while keeping Layer-1 active...", "Watchdog")
                runCatching { PsiphonController.stop() }
                runCatching { wgExitTunnel?.stop() }; wgExitTunnel = null
                runCatching { firefoxVpnTunnel?.stop() }; firefoxVpnTunnel = null
                runCatching { customSocksRelay?.stop() }; customSocksRelay = null
                ActiveProxyProvider.psiphonProxyUrl = null
                ActiveProxyProvider.customWgPort = null
                ActiveProxyProvider.firefoxVpnPort = null
                isPsiphonActive = false

                val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
                val physicalInfo = DesktopRoutingManager.detectPhysicalInterface()
                var nextUpstream = internalCoreSocks
                when (effectiveConfig.exitNodeMode) {
                    ExitNodeMode.PSIPHON_POOL -> {
                        if (!probePort("127.0.0.1", internalCoreHttp)) return@runCatching false
                        if (!PsiphonController.start(context, effectiveConfig, upstream = "http://127.0.0.1:$internalCoreHttp")) return@runCatching false
                        var psOk = false
                        for (i in 0..35) {
                            if (isUserInitiatedStop || activeAttemptId.get() != attemptId || !PsiphonController.isRunning()) break
                            if (PsiphonController.isConnected() && probePort("127.0.0.1", PsiphonController.getPort())) {
                                psOk = true
                                break
                            }
                            delay(800.milliseconds)
                        }
                        if (!psOk) return@runCatching false
                        nextUpstream = PsiphonController.getPort()
                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                        isPsiphonActive = true
                    }
                    ExitNodeMode.CUSTOM_WG -> {
                        val targetWgCfg = if (effectiveConfig.customWgAutoSelect && effectiveConfig.customWgProfiles.isNotEmpty()) {
                            io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel.selectFastestProfile(effectiveConfig.customWgProfiles, effectiveConfig.customWgConfig)
                        } else effectiveConfig.customWgConfig
                        val singBoxPath = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                        val wgPort = resolveExitListenPort(10805, userSocksPort, userHttpPort, internalCoreSocks, internalCoreHttp)
                        val forceV4Dns = effectiveConfig.connectionMode == ConnectionMode.TUNNEL ||
                            effectiveConfig.ipv6Leak || !physicalInfo.hasIpv6DefaultRoute
                        val tunnel = io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel(
                            config = targetWgCfg,
                            binaryPath = singBoxPath,
                            workingDir = workDir.absolutePath,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = internalCoreSocks,
                            localListenPort = wgPort,
                            forceIpv4ExitDns = forceV4Dns
                        )
                        if (!tunnel.start()) return@runCatching false
                        wgExitTunnel = tunnel
                        nextUpstream = tunnel.activePort()
                        ActiveProxyProvider.customWgPort = nextUpstream
                    }
                    ExitNodeMode.FIREFOX_VPN -> {
                        val fPort = resolveExitListenPort(effectiveConfig.firefoxVpnPort, userSocksPort, userHttpPort, internalCoreSocks, internalCoreHttp)
                        val singBoxPath = runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box") }.getOrNull()
                        val tunnel = io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel(
                            token = effectiveConfig.firefoxVpnToken,
                            country = effectiveConfig.firefoxVpnCountry,
                            binaryPath = singBoxPath,
                            workingDir = workDir.absolutePath,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = internalCoreSocks,
                            localListenPort = fPort,
                            keepWinningEdgeActiveAfterRace = true,
                            strictCountrySelection = true
                        )
                        if (!tunnel.start()) return@runCatching false
                        firefoxVpnTunnel = tunnel
                        nextUpstream = fPort
                        ActiveProxyProvider.firefoxVpnPort = fPort
                    }
                    else -> Unit
                }

                activeUpstreamPort = nextUpstream
                val singBoxBin = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                val routerOk = DesktopRoutingManager.start(
                    singBoxPath = singBoxBin,
                    dataDir = workDir,
                    config = effectiveConfig,
                    routerSocksPort = userSocksPort,
                    routerHttpPort = userHttpPort,
                    upstreamSocksPort = nextUpstream,
                    physicalInfo = physicalInfo,
                    attemptId = attemptId
                )
                if (routerOk && verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 5500L)) {
                    _status.value = ConnectionStatus.RUNNING
                    LogRepository.i("[Watchdog] Layer-2 exit localized recovery succeeded (upstream=$nextUpstream).", "Watchdog")
                    true
                } else {
                    false
                }
            }.getOrDefault(false)
        }

        private fun triggerPersistentReconnect(
            attemptId: Long,
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ) {
            if (reconnectJob?.isActive == true || isUserInitiatedStop || activeAttemptId.get() != attemptId) return
            _status.value = ConnectionStatus.RECONNECTING

            reconnectJob = scope.launch {
                var attempt = 0
                val maxAttempts = effectiveConfig.reconnectRetryLimit.coerceIn(5, 60)
                while (isActive && !isUserInitiatedStop && activeAttemptId.get() == attemptId && attempt < maxAttempts) {
                    attempt++
                    LogRepository.i("[Controller] Aether Layer-1 Reconnect attempt $attempt of $maxAttempts...", "Watchdog")

                    try { DesktopRoutingManager.stop() } catch (_: Throwable) {}
                    try { PsiphonController.stop() } catch (_: Throwable) {}
                    try { wgExitTunnel?.stop() } catch (_: Throwable) {}
                    wgExitTunnel = null
                    try { firefoxVpnTunnel?.stop() } catch (_: Throwable) {}
                    firefoxVpnTunnel = null
                    try { customSocksRelay?.stop() } catch (_: Throwable) {}
                    customSocksRelay = null
                    try { runner.stop() } catch (_: Throwable) {}
                    ActiveProxyProvider.psiphonProxyUrl = null
                    ActiveProxyProvider.customWgPort = null
                    ActiveProxyProvider.firefoxVpnPort = null
                    isPsiphonActive = false
                    delay(1200.milliseconds)

                    if (isUserInitiatedStop || activeAttemptId.get() != attemptId) break

                    if (!canReachGatewayOrInternet()) {
                        val offlineWait = LayeredHealthMonitor.computeBackoffMs(attempt, kotlin.random.Random.nextDouble())
                        LogRepository.w("[Watchdog] Physical network offline during reconnect; holding Kill Switch and retrying in ${offlineWait}ms...", "Watchdog")
                        delay(offlineWait.milliseconds)
                        continue
                    }

                    try {
                        val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
                        clearStaleEndpointCache(workDir)
                        val physicalInfo = DesktopRoutingManager.detectPhysicalInterface()
                        runner.start(
                            config = effectiveConfig.copy(
                                socksPort = internalCoreSocks.toString(),
                                httpProxyEnabled = true,
                                httpPort = internalCoreHttp.toString()
                            ),
                            bindAddress = "127.0.0.1:$internalCoreSocks",
                            onCodeRequired = {
                                if (activeAttemptId.get() == attemptId) _isWaitingForCode.value = true
                            },
                            inputProvider = { loginCodeChannel.receive() }
                        )

                        val isNestedReconnect = effectiveConfig.protocol == AetherProtocol.GOOL ||
                            effectiveConfig.protocol == AetherProtocol.MIM ||
                            effectiveConfig.mimEnabled
                        val maxWaitLoops = if (isNestedReconnect) 200 else 100
                        var ready = false
                        for (w in 0..maxWaitLoops) {
                            if (isUserInitiatedStop || activeAttemptId.get() != attemptId) break
                            val rStatus = runner.connectionStatus.value
                            if (rStatus == ConnectionStatus.RUNNING ||
                                rStatus == ConnectionStatus.DATAPLANE_VALIDATED ||
                                rStatus == ConnectionStatus.SOCKS_READY
                            ) {
                                if (probePort("127.0.0.1", internalCoreSocks)) {
                                    ready = true
                                    break
                                }
                            }
                            if (w > 10 && rStatus == ConnectionStatus.ERROR) {
                                break
                            }
                            delay(250.milliseconds)
                        }

                        if (ready) {
                            var reconnectUpstream = internalCoreSocks
                            if (effectiveConfig.exitNodeMode == ExitNodeMode.PSIPHON_POOL && PsiphonController.isSupported(effectiveConfig)) {
                                if (!probePort("127.0.0.1", internalCoreHttp)) {
                                    delay(500.milliseconds)
                                }
                                val psStarted = PsiphonController.start(context, effectiveConfig, upstream = "http://127.0.0.1:$internalCoreHttp")
                                if (!psStarted) throw IllegalStateException("Psiphon reconnect failed to launch")
                                var psOk = false
                                for (pWait in 0..40) {
                                    if (isUserInitiatedStop) break
                                    if (!PsiphonController.isRunning()) break
                                    if (PsiphonController.isConnected() && probePort("127.0.0.1", PsiphonController.getPort())) {
                                        psOk = true
                                        break
                                    }
                                    delay(1000.milliseconds)
                                }
                                if (!psOk) throw IllegalStateException("Psiphon reconnect timed out")
                                reconnectUpstream = PsiphonController.getPort()
                                ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                                isPsiphonActive = true
                            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_WG) {
                                val targetWgCfg = if (effectiveConfig.customWgAutoSelect && effectiveConfig.customWgProfiles.isNotEmpty()) {
                                    io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel.selectFastestProfile(effectiveConfig.customWgProfiles, effectiveConfig.customWgConfig)
                                } else effectiveConfig.customWgConfig
                                val singBoxPath = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                                val wgPort = resolveExitListenPort(10805, userSocksPort, userHttpPort, internalCoreSocks, internalCoreHttp)
                                val forceV4Dns = effectiveConfig.connectionMode == ConnectionMode.TUNNEL ||
                                    effectiveConfig.ipv6Leak || !physicalInfo.hasIpv6DefaultRoute
                                val tunnel = io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel(
                                    config = targetWgCfg,
                                    binaryPath = singBoxPath,
                                    workingDir = workDir.absolutePath,
                                    primarySocksHost = "127.0.0.1",
                                    primarySocksPort = internalCoreSocks,
                                    localListenPort = wgPort,
                                    forceIpv4ExitDns = forceV4Dns
                                )
                                if (!tunnel.start()) throw IllegalStateException(tunnel.lastErrorMessage ?: "WG reconnect failed")
                                wgExitTunnel = tunnel
                                reconnectUpstream = tunnel.activePort()
                                ActiveProxyProvider.customWgPort = reconnectUpstream
                            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5 && effectiveConfig.customSocks5Host.isNotBlank()) {
                                val sPort = resolveExitListenPort(10806, userSocksPort, userHttpPort, internalCoreSocks, internalCoreHttp)
                                val relay = io.github.immaghzbad.aetherst.shared.net.CustomSocks5Relay(
                                    listenPort = sPort,
                                    primarySocksHost = "127.0.0.1",
                                    primarySocksPort = internalCoreSocks,
                                    remoteHost = effectiveConfig.customSocks5Host.trim(),
                                    remotePort = effectiveConfig.customSocks5Port,
                                    username = effectiveConfig.customSocks5Username,
                                    password = effectiveConfig.customSocks5Password
                                )
                                if (!relay.start()) throw IllegalStateException("SOCKS5 reconnect failed")
                                customSocksRelay = relay
                                reconnectUpstream = sPort
                            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN && effectiveConfig.firefoxVpnToken.isNotBlank()) {
                                val fPort = resolveExitListenPort(effectiveConfig.firefoxVpnPort, userSocksPort, userHttpPort, internalCoreSocks, internalCoreHttp)
                                val singBoxPath = runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box") }.getOrNull()
                                val tunnel = io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel(
                                    token = effectiveConfig.firefoxVpnToken,
                                    country = effectiveConfig.firefoxVpnCountry,
                                    binaryPath = singBoxPath,
                                    workingDir = workDir.absolutePath,
                                    primarySocksHost = "127.0.0.1",
                                    primarySocksPort = internalCoreSocks,
                                    localListenPort = fPort,
                                    keepWinningEdgeActiveAfterRace = true,
                                    strictCountrySelection = true
                                )
                                if (!tunnel.start()) throw IllegalStateException(tunnel.lastErrorMessage ?: "Firefox reconnect failed")
                                firefoxVpnTunnel = tunnel
                                reconnectUpstream = fPort
                                ActiveProxyProvider.firefoxVpnPort = fPort
                            }

                            activeUpstreamPort = reconnectUpstream
                            val singBoxBin = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                            val routerOk = DesktopRoutingManager.start(
                                singBoxPath = singBoxBin,
                                dataDir = workDir,
                                config = effectiveConfig,
                                routerSocksPort = userSocksPort,
                                routerHttpPort = userHttpPort,
                                upstreamSocksPort = reconnectUpstream,
                                physicalInfo = physicalInfo,
                                attemptId = attemptId
                            )
                            if (routerOk) {
                                if (effectiveConfig.connectionMode == ConnectionMode.TUNNEL && !TunHelper.isActive()) {
                                    tunnelModeStarted = false
                                    startTunnelMode(effectiveConfig, userSocksPort)
                                }
                                if (verifyEndToEndConnectivity("127.0.0.1", userSocksPort, timeoutMs = 4500L)) {
                                    if (activeAttemptId.get() == attemptId && !isUserInitiatedStop) {
                                        _status.value = ConnectionStatus.RUNNING
                                        LogRepository.i("[Controller] Aether Layer-1 + Router + E2E reconnect SUCCESSFUL (upstream=$reconnectUpstream)!", "Watchdog")
                                        scope.launch {
                                            delay(300.milliseconds)
                                            if (activeAttemptId.get() == attemptId && !isUserInitiatedStop) {
                                                IpInfoRepository.fetchIpInfo("127.0.0.1", reconnectUpstream, useProxy = true, provider = effectiveConfig.ipInfoProvider)
                                            }
                                        }
                                        return@launch
                                    }
                                }
                            }
                        }
                    } catch (e: Exception) {
                        LogRepository.w("[Controller] Reconnect attempt failed: ${e.message}", "Watchdog")
                    }

                    val waitMs = LayeredHealthMonitor.computeBackoffMs(attempt, kotlin.random.Random.nextDouble())
                    delay(waitMs.milliseconds)
                }

                if (!isUserInitiatedStop && activeAttemptId.get() == attemptId && _status.value == ConnectionStatus.RECONNECTING) {
                    _lastError.value = PlatformProcess.lastFailureSummary ?: DesktopRoutingManager.lastErrorMessage ?: "Reconnect attempts exhausted"
                    _status.value = ConnectionStatus.ERROR
                    doStop(clearKillSwitch = !(effectiveConfig.killSwitch && effectiveConfig.strictKillSwitch))
                }
            }
        }

        /**
         * Verifies actual Layer-1 egress through the core SOCKS5 listener before allowing
         * a Layer-2 exit to consume it. A listening TCP port alone is not proof that the
         * underlying WARP/WireGuard data plane has completed its handshake.
         */
        private suspend fun verifyLayer1EgressConnectivity(
            socksHost: String,
            socksPort: Int,
            timeoutMs: Long = 1800L
        ): Boolean = withContext(Dispatchers.IO) {
            // A completed SOCKS5 CONNECT is the proof we need: the core only answers
            // 0x00 after the upstream TCP handshake through the tunnel succeeded. The old
            // probe demanded a full HTTP/TLS response, which failed on this machine for
            // reasons unrelated to the tunnel (ISP intercepts :80, and the Cloudflare
            // certificate chain fails PKIX "validity check" validation), turning a healthy
            // validated WireGuard core into "egress not ready" and burning 15s per attempt.
            val deadline = System.currentTimeMillis() + timeoutMs
            val connectTargets = listOf("1.1.1.1" to 443, "8.8.8.8" to 443, "1.0.0.1" to 443)
            for ((host, port) in connectTargets) {
                val left = (deadline - System.currentTimeMillis()).toInt()
                if (left < 250) break
                if (probeSocksConnect(socksHost, socksPort, host, port, left.coerceIn(400, 1200))) {
                    return@withContext true
                }
            }
            // Fall back to the response-verifying probes only if no TCP connect succeeded.
            val probes = listOf(
                Triple("1.1.1.1", 443, true),
                Triple("cp.cloudflare.com", 80, false),
                Triple("cp.cloudflare.com", 443, true)
            )
            for ((host, port, tls) in probes) {
                val left = (deadline - System.currentTimeMillis()).toInt()
                if (left < 350) break
                val path = if (host == "1.1.1.1") "/" else "/generate_204"
                if (probeHttpViaSocks5(socksHost, socksPort, host, port, path, left.coerceIn(600, 1600), useTls = tls)) {
                    return@withContext true
                }
            }
            false
        }

        /**
         * SOCKS5 CONNECT handshake only. Returns true when the proxy replied 0x00, i.e.
         * the upstream TCP connection to [targetHost]:[targetPort] was established.
         */
        /**
         * Opens a direct (Proxy.NO_PROXY) TLS connection to an IP literal and reports
         * whether the handshake completed. Certificate validation is intentionally skipped:
         * this is a data-plane liveness probe, not a trust decision.
         */
        private fun probeDirectTlsNoVerify(host: String, port: Int, timeoutMs: Int): Boolean {
            return runCatching {
                val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf(object : javax.net.ssl.X509TrustManager {
                    override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                    override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
                }), null)
                java.net.Socket().use { raw ->
                    raw.soTimeout = timeoutMs
                    raw.connect(java.net.InetSocketAddress(host, port), timeoutMs)
                    val ssl = ctx.socketFactory.createSocket(raw, host, port, true) as javax.net.ssl.SSLSocket
                    ssl.soTimeout = timeoutMs
                    ssl.startHandshake()
                    runCatching { ssl.close() }
                    true
                }
            }.getOrDefault(false)
        }

        private fun probeSocksConnect(
            socksHost: String,
            socksPort: Int,
            targetHost: String,
            targetPort: Int,
            timeoutMs: Int
        ): Boolean {
            return runCatching {
                Socket().use { sock ->
                    sock.soTimeout = timeoutMs
                    sock.connect(InetSocketAddress(socksHost, socksPort), timeoutMs.coerceAtMost(1500))
                    val out = sock.getOutputStream()
                    val ins = sock.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greet = ByteArray(2)
                    var read = 0
                    while (read < 2) {
                        val n = ins.read(greet, read, 2 - read)
                        if (n <= 0) return@runCatching false
                        read += n
                    }
                    if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) return@runCatching false

                    val ipv4 = parseIpv4Literal(targetHost)
                    val req = if (ipv4 != null) {
                        ByteArray(10).also { r ->
                            r[0] = 0x05; r[1] = 0x01; r[2] = 0x00; r[3] = 0x01
                            System.arraycopy(ipv4, 0, r, 4, 4)
                            r[8] = ((targetPort ushr 8) and 0xFF).toByte()
                            r[9] = (targetPort and 0xFF).toByte()
                        }
                    } else {
                        val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
                        ByteArray(7 + hostBytes.size).also { r ->
                            r[0] = 0x05; r[1] = 0x01; r[2] = 0x00; r[3] = 0x03
                            r[4] = hostBytes.size.toByte()
                            System.arraycopy(hostBytes, 0, r, 5, hostBytes.size)
                            r[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
                            r[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
                        }
                    }
                    out.write(req)
                    out.flush()

                    val hdr = ByteArray(4)
                    read = 0
                    while (read < 4) {
                        val n = ins.read(hdr, read, 4 - read)
                        if (n <= 0) return@runCatching false
                        read += n
                    }
                    hdr[0] == 0x05.toByte() && hdr[1] == 0x00.toByte()
                }
            }.getOrDefault(false)
        }

        private suspend fun verifyEndToEndConnectivity(
            socksHost: String,
            socksPort: Int,
            timeoutMs: Long = 6000L
        ): Boolean = withContext(Dispatchers.IO) {
            if (!DesktopRoutingManager.isActive() || !probePort(socksHost, socksPort)) {
                return@withContext false
            }
            val connectTargets = listOf("1.1.1.1" to 443, "8.8.8.8" to 443)
            for ((host, port) in connectTargets) {
                if (probeSocksConnect(socksHost, socksPort, host, port, 1500)) return@withContext true
            }
            val targets = listOf(
                Triple("1.1.1.1", 443, true),
                Triple("cp.cloudflare.com", 80, false),
                Triple("www.gstatic.com", 80, false)
            )
            repeat(2) { probeAttempt ->
                if (!DesktopRoutingManager.isActive() || !probePort(socksHost, socksPort)) {
                    return@withContext false
                }
                // Probe sequentially: cancelling the losing parallel request closes its
                // socket mid-flight and creates misleading upstream "closed connection" errors.
                var passed = false
                val perProbeMs = timeoutMs.toInt().coerceIn(1500, 4000)
                for ((host, port, tls) in targets) {
                    val path = if (host == "1.1.1.1") "/" else "/generate_204"
                    if (probeHttpViaSocks5(socksHost, socksPort, host, port, path, perProbeMs, useTls = tls)) {
                        passed = true
                        break
                    }
                }
                val ok = passed
                if (ok) return@withContext true
                if (probeAttempt == 0) delay(400.milliseconds)
            }
            false
        }

        private suspend fun verifyTunDataplaneConnectivity(timeoutMs: Long): Boolean = withContext(Dispatchers.IO) {
            // Test real OS-routed traffic with Proxy.NO_PROXY. Windows routes/DNS can
            // need a short convergence interval after the helper reports READY.
            // A successful probe remains mandatory before RUNNING is published.
            val targets = listOf(
                // IP literal first: proves OS routing through the TUN without depending on
                // DNS. DNS resolution can lag behind route convergence by a second or two,
                // and a DNS-only failure must not tear down an otherwise healthy tunnel.
                "https://1.1.1.1/cdn-cgi/trace",
                "https://cp.cloudflare.com/generate_204",
                "https://www.gstatic.com/generate_204"
            )
            val requestTimeoutMs = timeoutMs.toInt().coerceIn(2_400, 3_500)
            var lastFailure = "no HTTP response"
            // TLS handshake without chain validation first: it still proves the OS is
            // routing a full TCP+TLS conversation through the TUN, and it is immune to the
            // local PKIX "validity check" failures this machine sees on Cloudflare chains.
            val tlsTargets = listOf("1.1.1.1" to 443, "8.8.8.8" to 443)
            for (attempt in 1..2) {
                for ((host, port) in tlsTargets) {
                    if (probeDirectTlsNoVerify(host, port, requestTimeoutMs)) {
                        LogRepository.i("[Tun] Direct no-proxy TLS probe passed ($host:$port, attempt=$attempt)", "Tun")
                        return@withContext true
                    }
                }
                delay(300L * attempt)
            }
            for (attempt in 1..3) {
                for (target in targets) {
                    val passed = runCatching {
                        val connection = (URL(target).openConnection(Proxy.NO_PROXY) as HttpURLConnection)
                        try {
                            connection.requestMethod = "GET"
                            connection.connectTimeout = requestTimeoutMs
                            connection.readTimeout = requestTimeoutMs
                            connection.instanceFollowRedirects = false
                            connection.useCaches = false
                            connection.setRequestProperty("Cache-Control", "no-cache")
                            connection.setRequestProperty("Connection", "close")
                            val code = connection.responseCode
                            if (code in 200..299) true else {
                                lastFailure = "HTTP $code from $target"
                                false
                            }
                        } finally {
                            connection.disconnect()
                        }
                    }.getOrElse { error ->
                        lastFailure = "${error.javaClass.simpleName}: ${error.message.orEmpty().take(100)}"
                        false
                    }
                    if (passed) {
                        LogRepository.i("[Tun] Direct no-proxy OS traffic probe passed ($target, attempt=$attempt)", "Tun")
                        return@withContext true
                    }
                }
                if (attempt < 3) {
                    LogRepository.w("[Tun] Direct no-proxy probe round $attempt failed ($lastFailure); retrying after route/DNS convergence", "Tun")
                    delay(450L * attempt)
                }
            }
            LogRepository.e("[Tun] Direct no-proxy OS traffic probe failed after 3 bounded rounds: $lastFailure", "Tun")
            false
        }

        private fun parseIpv4Literal(host: String): ByteArray? {
            val parts = host.trim().split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0..3) {
                val n = parts[i].toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out[i] = n.toByte()
            }
            return out
        }

        private fun probeHttpViaSocks5(
            socksHost: String,
            socksPort: Int,
            targetHost: String,
            targetPort: Int,
            path: String,
            timeoutMs: Int,
            useTls: Boolean = false
        ): Boolean {
            return runCatching {
                Socket().use { sock ->
                    sock.soTimeout = timeoutMs
                    sock.connect(InetSocketAddress(socksHost, socksPort), timeoutMs.coerceAtMost(2500))
                    var out = sock.getOutputStream()
                    var ins = sock.getInputStream()

                    // SOCKS5 No-Auth
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greet = ByteArray(2)
                    var read = 0
                    while (read < 2) {
                        val n = ins.read(greet, read, 2 - read)
                        if (n <= 0) return@runCatching false
                        read += n
                    }
                    if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) return@runCatching false

                    // SOCKS5 CONNECT: use ATYP=IPv4 for literal addresses so the proxy
                    // never has to resolve them (and so a broken resolver cannot mask a
                    // healthy tunnel during startup probing).
                    val ipv4Literal = parseIpv4Literal(targetHost)
                    val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
                    val req = if (ipv4Literal != null) {
                        ByteArray(10).also { r ->
                            r[0] = 0x05
                            r[1] = 0x01
                            r[2] = 0x00
                            r[3] = 0x01
                            System.arraycopy(ipv4Literal, 0, r, 4, 4)
                            r[8] = ((targetPort ushr 8) and 0xFF).toByte()
                            r[9] = (targetPort and 0xFF).toByte()
                        }
                    } else {
                        ByteArray(7 + hostBytes.size).also { r ->
                            r[0] = 0x05
                            r[1] = 0x01
                            r[2] = 0x00
                            r[3] = 0x03
                            r[4] = hostBytes.size.toByte()
                            System.arraycopy(hostBytes, 0, r, 5, hostBytes.size)
                            r[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
                            r[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
                        }
                    }
                    out.write(req)
                    out.flush()

                    val hdr = ByteArray(4)
                    read = 0
                    while (read < 4) {
                        val n = ins.read(hdr, read, 4 - read)
                        if (n <= 0) return@runCatching false
                        read += n
                    }
                    if (hdr[0] != 0x05.toByte() || hdr[1] != 0x00.toByte()) return@runCatching false
                    when (hdr[3].toInt() and 0xFF) {
                        0x01 -> ins.readNBytes(6)
                        0x04 -> ins.readNBytes(18)
                        0x03 -> {
                            val dLen = ins.read()
                            if (dLen > 0) ins.readNBytes(dLen + 2) else ins.readNBytes(2)
                        }
                    }

                    val httpReq = "HEAD $path HTTP/1.1\r\nHost: $targetHost\r\nConnection: close\r\n\r\n"
                    if (useTls) {
                        val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                        ctx.init(null, null, null)
                        val ssl = (ctx.socketFactory.createSocket(sock, targetHost, targetPort, true) as javax.net.ssl.SSLSocket).apply {
                            soTimeout = timeoutMs
                            val params = sslParameters
                            runCatching { params.serverNames = listOf(javax.net.ssl.SNIHostName(targetHost)) }
                            runCatching { params.endpointIdentificationAlgorithm = "HTTPS" }
                            sslParameters = params
                        }
                        ssl.startHandshake()
                        ins = ssl.inputStream
                        out = ssl.outputStream
                    }
                    out.write(httpReq.toByteArray(Charsets.US_ASCII))
                    out.flush()

                    val respBuf = ByteArray(64)
                    val respRead = ins.read(respBuf)
                    if (respRead <= 0) return@runCatching false
                    val statusLine = String(respBuf, 0, respRead, Charsets.US_ASCII)
                    statusLine.startsWith("HTTP/1.") && (statusLine.contains(" 204") || statusLine.contains(" 200") || statusLine.contains(" 301") || statusLine.contains(" 302"))
                }
            }.getOrDefault(false)
        }

        private suspend fun canReachGatewayOrInternet(): Boolean = withContext(Dispatchers.IO) {
            runCatching {
                Socket().use {
                    it.connect(InetSocketAddress("1.1.1.1", 53), 1500)
                    true
                }
            }.getOrElse {
                runCatching {
                    Socket().use {
                        it.connect(InetSocketAddress("8.8.8.8", 53), 1500)
                        true
                    }
                }.getOrDefault(false)
            }
        }

        private fun resolveExitListenPort(preferredPort: Int, vararg excludePorts: Int): Int {
            val excluded = excludePorts.toSet()
            if (preferredPort in 1024..65535 && preferredPort !in excluded) {
                val available = runCatching {
                    java.net.ServerSocket().use { s ->
                        s.reuseAddress = true
                        s.bind(InetSocketAddress("127.0.0.1", preferredPort))
                    }
                    true
                }.getOrDefault(false)
                if (available) return preferredPort
            }
            return DesktopRoutingManager.findFreeLoopbackPort(*excludePorts, preferredPort)
        }

        private suspend fun startTunnelMode(
            config: AetherConfig,
            targetPort: Int,
            precomputedCoreExes: Set<String> = emptySet(),
            precomputedBypassExes: Set<String>? = null,
            extraHotspotEndpointIps: List<String> = emptyList()
        ) {
            if (tunnelModeStarted) return
            tunnelModeStarted = true
            val maxSafeMtu = when {
                config.exitNodeMode == ExitNodeMode.CUSTOM_WG -> 1120
                config.protocol == AetherProtocol.GOOL || config.protocol == AetherProtocol.MIM || config.mimEnabled -> 1200
                else -> 1280
            }
            val effectiveMtu = maxSafeMtu.coerceAtMost(config.mtu.coerceIn(576, 9000))
            val ipv4CidrRegex = Regex("""^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?$""")
            val directIps = if (config.bypassIran || config.routingRules.any { it.mode == RoutingMode.DIRECT }) {
                config.routingRules
                    .asSequence()
                    .filter { it.mode == RoutingMode.DIRECT }
                    .map { it.pattern.removePrefix("ip:").trim() }
                    .filter { ipv4CidrRegex.matches(it) }
                    .distinct()
                    .take(64)
                    .toList()
            } else {
                emptyList()
            }
            // Desktop hev-socks5-tunnel always talks to sing-box (DesktopRoutingManager), which expects RFC 1928 UDP ASSOCIATE (`udp`)
            // and rejects hev's non-standard cmd=5 emitted when `udp:` is omitted; sing-box handles DNS hijack & UDP filtering internally.
            val udpMode = "udp"

            val coreExes = if (precomputedCoreExes.isNotEmpty()) {
                precomputedCoreExes
            } else {
                requiredDesktopBinaryNames(config)
                    .mapNotNull { name ->
                        runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary(name) }.getOrNull()
                    }
                    .toSet()
            }

            // Only Layer-1 outer physical endpoints (or the Android hotspot gateway IP in HOTSPOT_TUNNEL mode)
            // need direct host routes; Layer-2 exits dial over 127.0.0.1:$internalCoreSocks
            val extraEndpointIps = buildList {
                if (config.connectionMode != ConnectionMode.HOTSPOT_TUNNEL) {
                    if (config.peer.isNotBlank()) add(config.peer)
                    if (config.wgPeer.isNotBlank()) add(config.wgPeer)
                    runner.activeEndpoint?.takeIf { it.isNotBlank() }?.let { add(it) }
                }
                addAll(extraHotspotEndpointIps)
            }

            val effectiveBypassExes = precomputedBypassExes ?: computeBypassExesLocked(config, coreExes)

            val started = withContext(Dispatchers.IO) {
                TunHelper.start(
                    socksTargetPort = targetPort,
                    configuredMtu = effectiveMtu,
                    bypassExes = effectiveBypassExes,
                    blockedExes = config.blockedPackages,
                    tunneledExes = config.tunneledPackages,
                    tunnelAllApps = config.tunnelAllApps,
                    directIps = directIps,
                    udpMode = udpMode,
                    coreExes = coreExes,
                    extraEndpointIps = extraEndpointIps,
                    blockIpv6 = config.ipv6Leak
                )
            }
            if (!started) {
                tunnelModeStarted = false
                throw IllegalStateException(TunHelper.lastErrorMessage ?: "Wintun TUN failed to activate cleanly")
            }
            if (config.killSwitch) {
                val dataDir = File(getSystemUtils(context).getFilesDir())
                val tunAllowed = withContext(Dispatchers.IO) {
                    DesktopKillSwitch.allowTunInterface(dataDir, TunHelper.TUN_NAME)
                }
                if (!tunAllowed) {
                    tunnelModeStarted = false
                    TunHelper.stop(6000L)
                    throw IllegalStateException("Kill Switch failed to allow Wintun interface '${TunHelper.TUN_NAME}' outbound traffic")
                }
            }
            LogRepository.i("[Controller] Wintun TUN verified active on port $targetPort (mtu=$effectiveMtu, udp=$udpMode, ipv6Block=${config.ipv6Leak}, tunnelAll=${config.tunnelAllApps}, tunneled=${config.tunneledPackages.size}, bypass=${effectiveBypassExes.size})")
        }

        private suspend fun computeBypassExesLocked(config: AetherConfig, coreExes: Set<String>): Set<String> {
            return if (config.tunnelAllApps) {
                config.excludedPackages
            } else {
                val coreLower = coreExes.map { it.lowercase() }.toSet()
                val tunneledLower = config.tunneledPackages.map { it.trim().lowercase() }.toSet()
                val blockedLower = config.blockedPackages.map { it.trim().lowercase() }.toSet()
                val installedExes = runCatching { getAppInfoProvider(context).getInstalledApps() }
                    .getOrDefault(emptyList())
                    .map { it.packageName.trim() }
                    .filter { it.endsWith(".exe", ignoreCase = true) }
                val combined = (config.excludedPackages + installedExes)
                    .filter { exe ->
                        val l = exe.trim().lowercase()
                        l.endsWith(".exe") && l !in tunneledLower && l !in blockedLower && l !in coreLower
                    }
                    .toSet()
                if (config.tunneledPackages.isEmpty()) {
                    LogRepository.w("[Controller] Split tunneling ONLY_SELECTED active with 0 selected apps; known apps bypassed.", "SplitTunnel")
                }
                combined
            }
        }

        /**
         * Blocking shutdown wrapper intended ONLY for JVM shutdown hooks and non-UI CLI cleanup
         * (`UninstallCleanup`). UI/Swing/Compose callers MUST use [stop] or [stopAsync].
         */
        fun stopBlocking(timeoutMs: Long = 30_000L): Boolean =
            runBlocking(Dispatchers.IO) {
                stopAndAwait(clearKillSwitch = true, timeoutMs = timeoutMs)
            }

        fun stop() {
            scope.launch {
                stopAndAwait(clearKillSwitch = true, timeoutMs = 30_000L)
            }
        }

        fun stopAsync(
            timeoutMs: Long = 30_000L,
            onComplete: (Boolean) -> Unit
        ) {
            scope.launch {
                val ok = runCatching { stopAndAwait(clearKillSwitch = true, timeoutMs = timeoutMs) }.getOrDefault(false)
                onComplete(ok)
            }
        }

        fun restartAsync(caller: String = "restart", reason: String = "requested") {
            scope.launch {
                val stopped = stopAndAwait(clearKillSwitch = false, timeoutMs = 30_000L)
                if (stopped) {
                    LogRepository.i("[Controller] Restarting after ordered stop (caller=$caller, reason=$reason)")
                    start()
                } else {
                    LogRepository.e("[Controller] Restart aborted because Wintun/network cleanup could not be verified; Kill Switch remains active")
                }
            }
        }

        suspend fun stopAndAwait(
            clearKillSwitch: Boolean = true,
            timeoutMs: Long = 30_000L
        ): Boolean = withContext(Dispatchers.IO) {
            actionMutex.withLock {
                isUserInitiatedStop = true
                activeAttemptId.incrementAndGet()
                val alreadyIdle = _status.value == ConnectionStatus.STOPPED &&
                    connectJob?.isActive != true &&
                    !TunHelper.isActive() &&
                    !DesktopKillSwitch.isActive()
                if (alreadyIdle) {
                    return@withLock true
                }
                _status.value = ConnectionStatus.STOPPING
                _isWaitingForCode.value = false
                stopTimer()

                shutdownCoordinator.shutdownOrdered(
                    boundedTimeoutMs = timeoutMs,
                    cancelActiveConnection = {
                        watchdogJob?.cancel()
                        watchdogJob = null
                        reconnectJob?.cancel()
                        reconnectJob = null
                        statusJob?.cancel()
                        statusJob = null
                        // Never block the shutdown on a connect job that is stuck in a
                        // blocking call (PowerShell Kill Switch, socket read, Wintun
                        // helper). cancel() + a short bounded join lets teardown proceed;
                        // stopping the engines below unblocks the job anyway.
                        val job = connectJob
                        connectJob = null
                        job?.cancel()
                        if (job != null) {
                            kotlinx.coroutines.withTimeoutOrNull(700L) { job.join() }
                        }
                    },
                    stopEnginesAndRouting = {
                        stopEnginesAndRoutingInternal()
                    },
                    stopTunAndRestoreNetwork = { tunBudgetMs ->
                        tunnelModeStarted = false
                        TunHelper.stop(waitMs = tunBudgetMs)
                    },
                    disableKillSwitchLast = {
                        val strictActive = runCatching {
                            AetherConfigRepository.getInstance(getSettings(context)).config.value.let { it.killSwitch && it.strictKillSwitch }
                        }.getOrDefault(false)
                        if (clearKillSwitch || isUserInitiatedStop || !strictActive) {
                            runCatching {
                                val dataDir = File(getSystemUtils(context).getFilesDir())
                                DesktopKillSwitch.disable(dataDir)
                            }
                        }
                    },
                    onCompleted = { allOk ->
                        _status.value = if (allOk) ConnectionStatus.STOPPED else ConnectionStatus.ERROR
                    }
                )
            }
        }

        private fun stopEnginesAndRoutingInternal() {
            LogRepository.i("[Controller] Stopping all Aether/Sing-box components")
            watchdogJob?.cancel()
            watchdogJob = null
            reconnectJob?.cancel()
            reconnectJob = null
            statusJob?.cancel()
            statusJob = null

            try { DesktopRoutingManager.stop() } catch (_: Throwable) {}
            try { PsiphonController.stop() } catch (_: Throwable) {}
            try { wgExitTunnel?.stop() } catch (_: Throwable) {}
            wgExitTunnel = null
            try { customSocksRelay?.stop() } catch (_: Throwable) {}
            customSocksRelay = null
            try { firefoxVpnTunnel?.stop() } catch (_: Throwable) {}
            firefoxVpnTunnel = null
            try { runner.stop() } catch (_: Throwable) {}
            try { CloakController.stop() } catch (_: Throwable) {}

            ActiveProxyProvider.psiphonProxyUrl = null
            ActiveProxyProvider.layer1SocksPort = null
            ActiveProxyProvider.customWgPort = null
            ActiveProxyProvider.firefoxVpnPort = null
            ActiveProxyProvider.customSocks5Port = null
            isPsiphonActive = false
            activeUpstreamHost = "127.0.0.1"
            if (isUserInitiatedStop) {
                HotspotTunnelStatusRegistry.reset()
            }

            try { getSystemUtils(context).clearSystemProxy() } catch (_: Throwable) {}
        }

        private fun doStop(clearKillSwitch: Boolean = false) {
            stopEnginesAndRoutingInternal()
            tunnelModeStarted = false
            if (TunHelper.isActive()) {
                try { TunHelper.stop(waitMs = 6000L) } catch (_: Throwable) {}
            }

            val strictActive = runCatching {
                AetherConfigRepository.getInstance(getSettings(context)).config.value.let { it.killSwitch && it.strictKillSwitch }
            }.getOrDefault(false)
            if (clearKillSwitch || isUserInitiatedStop || !strictActive) {
                runCatching {
                    val dataDir = File(getSystemUtils(context).getFilesDir())
                    DesktopKillSwitch.disable(dataDir)
                }
            }
        }

        private suspend fun probePort(host: String, port: Int): Boolean = withContext(Dispatchers.IO) {
            runCatching {
                Socket().use {
                    it.connect(InetSocketAddress(host, port), 1500)
                    true
                }
            }.getOrDefault(false)
        }

        private fun startTimer() {
            timerJob?.cancel()
            _elapsedSeconds.value = 0
            prevTx = 0L
            prevRx = 0L
            lastTrafficSampleNs = 0L
            timerJob = scope.launch {
                var seconds = 0L
                while (isActive) {
                    delay(1000.milliseconds)
                    seconds++
                    _elapsedSeconds.value = seconds
                    if (seconds % 2L == 1L) {
                        updateTraffic()
                    }
                }
            }
        }

        private fun stopTimer() {
            timerJob?.cancel()
            _elapsedSeconds.value = 0L
            _sessionTraffic.value = SessionTraffic()
        }

        private fun getWintunBytes(): Pair<Long, Long> {
            val clashPort = DesktopRoutingManager.getActiveClashApiPort()
            if (clashPort > 0) {
                val clashStats = runCatching {
                    val url = java.net.URI("http://127.0.0.1:$clashPort/connections").toURL()
                    val conn = (url.openConnection(java.net.Proxy.NO_PROXY) as java.net.HttpURLConnection).apply {
                        connectTimeout = 400
                        readTimeout = 400
                    }
                    try {
                        if (conn.responseCode == 200) {
                            val body = conn.inputStream.bufferedReader().use { it.readText() }
                            val up = Regex(""""uploadTotal"\s*:\s*(\d+)""").find(body)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
                            val down = Regex(""""downloadTotal"\s*:\s*(\d+)""").find(body)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
                            up to down
                        } else null
                    } finally {
                        conn.disconnect()
                    }
                }.getOrNull()
                if (clashStats != null) {
                    lastWintunPair = clashStats
                    return clashStats
                }
            }
            val now = System.currentTimeMillis()
            if (now - lastTrafficFetchMs < 2000L) {
                return lastWintunPair
            }
            lastTrafficFetchMs = now
            return runCatching {
                val ifStats = io.github.immaghzbad.aetherst.shared.net.WindowsWin32Net.queryInterfaceOctets()
                if (ifStats != null) {
                    val pair = if (tunnelModeStarted && ifStats.hasActiveTun) {
                        Pair(ifStats.tunTxBytes, ifStats.tunRxBytes)
                    } else if (ifStats.hasActivePhysical) {
                        Pair(ifStats.nonLoopbackPhysicalTxBytes, ifStats.nonLoopbackPhysicalRxBytes)
                    } else {
                        Pair(trafficProvider.getTxBytes(), trafficProvider.getRxBytes())
                    }
                    lastWintunPair = pair
                    pair
                } else if (!tunnelModeStarted) {
                    Pair(trafficProvider.getTxBytes(), trafficProvider.getRxBytes()).also { lastWintunPair = it }
                } else {
                    lastWintunPair
                }
            }.getOrDefault(lastWintunPair)
        }

        private fun updateTraffic() {
            val (currentTx, currentRx) = getWintunBytes()
            val totalTx = (currentTx - baseTx).coerceAtLeast(0L)
            val totalRx = (currentRx - baseRx).coerceAtLeast(0L)

            val deltaTx = (totalTx - prevTx).coerceAtLeast(0L)
            val deltaRx = (totalRx - prevRx).coerceAtLeast(0L)
            prevTx = totalTx
            prevRx = totalRx
            // Normalise the byte delta by the real time since the previous sample (bytes/sec).
            val nowNs = System.nanoTime()
            val dtNs = if (lastTrafficSampleNs > 0L) nowNs - lastTrafficSampleNs else 0L
            lastTrafficSampleNs = nowNs
            val perSecond = if (dtNs in 1L..60_000_000_000L) 1_000_000_000.0 / dtNs.toDouble() else 0.0
            val uploadSpeed = deltaTx * perSecond
            val downloadSpeed = deltaRx * perSecond

            _sessionTraffic.value = SessionTraffic(
                uploadedBytes = totalTx,
                downloadedBytes = totalRx,
                uploadSpeedBps = uploadSpeed,
                downloadSpeedBps = downloadSpeed
            )
        }

        fun submitLoginCode(code: String) {
            _isWaitingForCode.value = false
            loginCodeChannel.trySend(code)
        }
    }
}
