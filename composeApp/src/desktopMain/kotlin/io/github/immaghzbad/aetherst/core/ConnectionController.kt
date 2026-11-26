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
import java.net.InetSocketAddress
import java.net.Socket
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

        @Volatile private var tunnelModeStarted = false
        @Volatile private var activeTargetPort = 2020
        @Volatile private var isPsiphonActive = false
        @Volatile private var isUserInitiatedStop = false
        @Volatile private var wgExitTunnel: io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel? = null
        @Volatile private var customSocksRelay: io.github.immaghzbad.aetherst.shared.net.CustomSocks5Relay? = null
        @Volatile private var firefoxVpnTunnel: io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel? = null
        private var statusJob: Job? = null
        private var watchdogJob: Job? = null
        private var reconnectJob: Job? = null

        init {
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
                    _lastError.value = null
                    watchdogJob?.cancel()
                    watchdogJob = null
                    reconnectJob?.cancel()
                    reconnectJob = null
                    doStop()
                    _status.value = ConnectionStatus.STARTING

                    connectJob = scope.launch {
                        try {
                            doStart()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Throwable) {
                            val msg = e.message ?: e.javaClass.simpleName
                            _lastError.value = msg
                            LogRepository.e("[Controller] Connection error: $msg")
                            doStop()
                            _status.value = ConnectionStatus.ERROR
                        }
                    }
                }
            }
        }

        private suspend fun doStart() {
            LogRepository.i("[Controller] Initializing Aether Layer-1 core connection process...", "AetherSystem")
            if (!canReachGatewayOrInternet()) {
                throw IllegalStateException("No internet connection detected")
            }
            val config = AetherConfigRepository.getInstance(getSettings(context)).config.value.effectiveZeroTrustConfig()
            var effectiveConfig = config

            if (CloakController.isSupported(effectiveConfig)) {
                val started = runCatching { CloakController.start(context, effectiveConfig) }.getOrDefault(false)
                if (started && CloakController.isRunning()) {
                    effectiveConfig = effectiveConfig.copy(peer = CloakController.getEffectivePeer(effectiveConfig))
                    LogRepository.i("[Controller] Cloak active, routing via ${effectiveConfig.peer}", "Cloak")
                }
            }

            baseTx = getWintunBytes().first
            baseRx = getWintunBytes().second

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
                    if (!isUserInitiatedStop) {
                        if (s == ConnectionStatus.ERROR || s == ConnectionStatus.FAILED) {
                            if (_status.value == ConnectionStatus.RUNNING && effectiveConfig.smartReconnect) {
                                LogRepository.w("[Controller] Aether Layer-1 core reported $s during active session. Starting auto-reconnect...", "Watchdog")
                                triggerPersistentReconnect(effectiveConfig, internalCoreSocks, internalCoreHttp, configuredUserSocks, configuredUserHttp)
                                return@collect
                            }
                        }
                        if (_status.value != ConnectionStatus.STOPPED && s != ConnectionStatus.STOPPED) {
                            if (s == ConnectionStatus.RUNNING || s == ConnectionStatus.SOCKS_READY || s == ConnectionStatus.DATAPLANE_VALIDATED) {
                                if (DesktopRoutingManager.isActive() && (!needsExitNode || activeTargetPort != internalCoreSocks)) {
                                    _status.value = ConnectionStatus.RUNNING
                                }
                            } else if (_status.value != ConnectionStatus.RECONNECTING) {
                                _status.value = s
                            }
                        }
                    }
                }
            }

            val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
            runCatching { File(workDir, "config-runtime.json").delete() }

            val physicalInfo = DesktopRoutingManager.detectPhysicalInterface()

            val runnerConfig = effectiveConfig.copy(
                socksPort = internalCoreSocks.toString(),
                httpProxyEnabled = true,
                httpPort = internalCoreHttp.toString()
            )
            runner.start(
                config = runnerConfig,
                bindAddress = "127.0.0.1:$internalCoreSocks",
                onCodeRequired = { _isWaitingForCode.value = true },
                inputProvider = { loginCodeChannel.receive() }
            )

            var coreReady = false
            for (i in 0..360) {
                currentCoroutineContext().ensureActive()
                val currentRunnerStatus = runner.connectionStatus.value
                val portOpen = probePort("127.0.0.1", internalCoreSocks)
                if (currentRunnerStatus == ConnectionStatus.RUNNING ||
                    currentRunnerStatus == ConnectionStatus.DATAPLANE_VALIDATED ||
                    currentRunnerStatus == ConnectionStatus.SOCKS_READY ||
                    (i > 20 && portOpen && effectiveConfig.protocol != AetherProtocol.GOOL && effectiveConfig.protocol != AetherProtocol.MIM)
                ) {
                    coreReady = true
                    break
                }
                if (i > 10 && currentRunnerStatus == ConnectionStatus.ERROR) {
                    break
                }
                delay(250.milliseconds)
            }

            if (!coreReady) {
                val procErr = PlatformProcess.lastFailureSummary
                val errMsg = if (!procErr.isNullOrBlank()) {
                    "Aether Layer-1 core failed: $procErr"
                } else {
                    "Aether Layer-1 core connection timed out (127.0.0.1:$internalCoreSocks)"
                }
                _lastError.value = errMsg
                LogRepository.e("[Controller] $errMsg")
                doStop()
                _status.value = ConnectionStatus.ERROR
                return
            }

            var effectiveUpstreamPort = internalCoreSocks
            isPsiphonActive = false

            if (effectiveConfig.exitNodeMode == ExitNodeMode.PSIPHON_POOL && PsiphonController.isSupported(effectiveConfig)) {
                _status.value = ConnectionStatus.VALIDATING
                val upstreamUrl = "http://127.0.0.1:$internalCoreHttp"
                LogRepository.i("[Controller] Chaining Psiphon over Aether Layer-1 HTTP proxy $upstreamUrl", "Psiphon")

                val psiphonStarted = PsiphonController.start(
                    context = context,
                    config = effectiveConfig,
                    upstream = upstreamUrl
                )

                if (psiphonStarted) {
                    var psiphonReady = false
                    for (i in 0..30) {
                        currentCoroutineContext().ensureActive()
                        if (PsiphonController.isConnected()) {
                            psiphonReady = true
                            break
                        }
                        delay(1000.milliseconds)
                    }

                    if (!psiphonReady) {
                        LogRepository.w("[Controller] Psiphon over HTTP proxy timed out; retrying direct Psiphon fallback...", "Psiphon")
                        runCatching { PsiphonController.stop() }
                        delay(400.milliseconds)
                        if (PsiphonController.start(context = context, config = effectiveConfig, upstream = null)) {
                            for (i in 0..20) {
                                currentCoroutineContext().ensureActive()
                                if (PsiphonController.isConnected()) {
                                    psiphonReady = true
                                    break
                                }
                                delay(1000.milliseconds)
                            }
                        }
                    }
                    if (psiphonReady) {
                        effectiveUpstreamPort = PsiphonController.getPort()
                        isPsiphonActive = true
                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                        LogRepository.i("[Controller] Psiphon Chain ready! Port: $effectiveUpstreamPort", "Psiphon")
                    } else if (effectiveConfig.protocol == AetherProtocol.GOOL || effectiveConfig.protocol == AetherProtocol.MIM) {
                        LogRepository.w("[Controller] Psiphon unavailable; keeping validated 2-hop ${effectiveConfig.protocol} tunnel active", "Psiphon")
                        runCatching { PsiphonController.stop() }
                    } else {
                        throw IllegalStateException("Psiphon exit node connection timed out")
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
                    val tunnel = io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel(
                        config = targetWgCfg,
                        binaryPath = binaryPath,
                        workingDir = workDir.absolutePath,
                        primarySocksHost = "127.0.0.1",
                        primarySocksPort = internalCoreSocks,
                        localListenPort = 10805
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
                val relay = io.github.immaghzbad.aetherst.shared.net.CustomSocks5Relay(
                    listenPort = 10806,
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
                    effectiveUpstreamPort = 10806
                    LogRepository.i("[Controller] Custom SOCKS5 Exit ready on port 10806", "SOCKS5")
                } else {
                    throw IllegalStateException("Custom SOCKS5 relay failed to connect")
                }
            } else if (effectiveConfig.exitNodeMode == ExitNodeMode.FIREFOX_VPN) {
                _status.value = ConnectionStatus.VALIDATING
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
                    localListenPort = effectiveConfig.firefoxVpnPort
                )
                val started = runCatching { tunnel.start() }.getOrDefault(false)
                if (started) {
                    firefoxVpnTunnel = tunnel
                    effectiveUpstreamPort = effectiveConfig.firefoxVpnPort
                    ActiveProxyProvider.firefoxVpnPort = effectiveConfig.firefoxVpnPort
                    LogRepository.i("[Controller] Firefox VPN Exit ready on port ${effectiveConfig.firefoxVpnPort} (Exit IP: ${tunnel.verifiedExitIp ?: "Active"})", "FirefoxVpn")
                } else {
                    val err = tunnel.lastErrorMessage ?: "Firefox VPN authentication or HTTP/2 CONNECT failed"
                    throw IllegalStateException(err)
                }
            }

            currentCoroutineContext().ensureActive()

            val singBoxBin = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
            val routerStarted = DesktopRoutingManager.start(
                singBoxPath = singBoxBin,
                dataDir = workDir,
                config = effectiveConfig,
                routerSocksPort = configuredUserSocks,
                routerHttpPort = configuredUserHttp,
                upstreamSocksPort = effectiveUpstreamPort,
                physicalInfo = physicalInfo
            )
            if (!routerStarted) {
                throw IllegalStateException(DesktopRoutingManager.lastErrorMessage ?: "Unified Sing-box Router failed to start")
            }

            activeTargetPort = configuredUserSocks

            if (effectiveConfig.connectionMode == ConnectionMode.TUNNEL) {
                startTunnelMode(effectiveConfig, configuredUserSocks)
            } else if (effectiveConfig.connectionMode == ConnectionMode.SYSTEM_PROXY) {
                getSystemUtils(context).setSystemProxy("127.0.0.1", httpPort = configuredUserHttp, socksPort = configuredUserSocks)
                if (!effectiveConfig.tunnelAllApps || effectiveConfig.excludedPackages.isNotEmpty() || effectiveConfig.blockedPackages.isNotEmpty()) {
                    LogRepository.i("[Controller] System Proxy mode uses system-wide routing; switch to TUNNEL mode for per-app split tunneling.", "SplitTunnel")
                }
            }

            _status.value = ConnectionStatus.RUNNING
            startTimer()
            startWatchdog(effectiveConfig, internalCoreSocks, internalCoreHttp, configuredUserSocks, configuredUserHttp)
            DesktopRoutingManager.scheduleSafeSrsUpdateIfNeeded(singBoxBin, workDir, effectiveUpstreamPort)
            scope.launch {
                delay(400.milliseconds)
                IpInfoRepository.fetchIpInfo("127.0.0.1", effectiveUpstreamPort, useProxy = true, provider = effectiveConfig.ipInfoProvider)
            }
        }

        private fun startWatchdog(
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ) {
            watchdogJob?.cancel()
            watchdogJob = scope.launch {
                var consecutiveFailures = 0
                while (isActive && !isUserInitiatedStop) {
                    delay(5000.milliseconds)
                    if (_status.value == ConnectionStatus.RUNNING && !isUserInitiatedStop) {
                        val portOk = probePort("127.0.0.1", internalCoreSocks) && probePort("127.0.0.1", userSocksPort)
                        if (!portOk) {
                            consecutiveFailures++
                            LogRepository.w("[Controller] Core/Router health check failed ($consecutiveFailures/3)", "Watchdog")
                            if (consecutiveFailures >= 3) {
                                if (effectiveConfig.smartReconnect && !isUserInitiatedStop) {
                                    triggerPersistentReconnect(effectiveConfig, internalCoreSocks, internalCoreHttp, userSocksPort, userHttpPort)
                                }
                            }
                        } else {
                            consecutiveFailures = 0
                        }
                    } else {
                        consecutiveFailures = 0
                    }
                }
            }
        }

        private fun triggerPersistentReconnect(
            effectiveConfig: AetherConfig,
            internalCoreSocks: Int,
            internalCoreHttp: Int,
            userSocksPort: Int,
            userHttpPort: Int
        ) {
            if (reconnectJob?.isActive == true || isUserInitiatedStop) return
            _status.value = ConnectionStatus.RECONNECTING

            reconnectJob = scope.launch {
                var attempt = 0
                val maxAttempts = effectiveConfig.reconnectRetryLimit.coerceIn(5, 60)
                while (isActive && !isUserInitiatedStop && attempt < maxAttempts) {
                    attempt++
                    LogRepository.i("[Controller] Aether Layer-1 Reconnect attempt $attempt of $maxAttempts...", "Watchdog")

                    try { DesktopRoutingManager.stop() } catch (_: Throwable) {}
                    try { wgExitTunnel?.stop() } catch (_: Throwable) {}
                    wgExitTunnel = null
                    try { firefoxVpnTunnel?.stop() } catch (_: Throwable) {}
                    firefoxVpnTunnel = null
                    try { customSocksRelay?.stop() } catch (_: Throwable) {}
                    customSocksRelay = null
                    try { runner.stop() } catch (_: Throwable) {}
                    delay(1500.milliseconds)

                    if (isUserInitiatedStop) break

                    if (!canReachGatewayOrInternet()) {
                        delay(2500.milliseconds)
                        continue
                    }

                    try {
                        val workDir = File(getSystemUtils(context).getFilesDir()).apply { mkdirs() }
                        val physicalInfo = DesktopRoutingManager.detectPhysicalInterface()
                        runner.start(
                            config = effectiveConfig.copy(
                                socksPort = internalCoreSocks.toString(),
                                httpProxyEnabled = true,
                                httpPort = internalCoreHttp.toString()
                            ),
                            bindAddress = "127.0.0.1:$internalCoreSocks",
                            onCodeRequired = { _isWaitingForCode.value = true },
                            inputProvider = { loginCodeChannel.receive() }
                        )

                        var ready = false
                        for (w in 0..40) {
                            if (isUserInitiatedStop) break
                            val rStatus = runner.connectionStatus.value
                            if (rStatus == ConnectionStatus.RUNNING ||
                                rStatus == ConnectionStatus.DATAPLANE_VALIDATED ||
                                rStatus == ConnectionStatus.SOCKS_READY ||
                                (w > 15 && probePort("127.0.0.1", internalCoreSocks))
                            ) {
                                ready = true
                                break
                            }
                            delay(400.milliseconds)
                        }

                        if (ready) {
                            val singBoxBin = io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary("sing-box")
                            val routerOk = DesktopRoutingManager.start(
                                singBoxPath = singBoxBin,
                                dataDir = workDir,
                                config = effectiveConfig,
                                routerSocksPort = userSocksPort,
                                routerHttpPort = userHttpPort,
                                upstreamSocksPort = internalCoreSocks,
                                physicalInfo = physicalInfo
                            )
                            if (routerOk) {
                                _status.value = ConnectionStatus.RUNNING
                                LogRepository.i("[Controller] Aether Layer-1 + Router reconnect SUCCESSFUL!", "Watchdog")
                                return@launch
                            }
                        }
                    } catch (e: Exception) {
                        LogRepository.w("[Controller] Reconnect attempt failed: ${e.message}", "Watchdog")
                    }

                    delay(2000.milliseconds)
                }

                if (!isUserInitiatedStop && _status.value == ConnectionStatus.RECONNECTING) {
                    _lastError.value = PlatformProcess.lastFailureSummary ?: DesktopRoutingManager.lastErrorMessage ?: "Reconnect attempts exhausted"
                    _status.value = ConnectionStatus.ERROR
                    doStop()
                }
            }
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

        private suspend fun startTunnelMode(config: AetherConfig, targetPort: Int) {
            if (tunnelModeStarted) return
            tunnelModeStarted = true
            val maxSafeMtu = if (config.exitNodeMode == ExitNodeMode.CUSTOM_WG) 1120 else 1280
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
            val udpMode = if (isPsiphonActive || config.exitNodeMode == ExitNodeMode.PSIPHON_POOL) "tcp" else "udp"
            val coreExes = listOf("aether", "sing-box", "hev-socks5-tunnel", "psiphon-tunnel-core", "cloak")
                .mapNotNull { name ->
                    runCatching { io.github.immaghzbad.aetherst.shared.core.getBinaryManager(context).prepareBinary(name) }.getOrNull()
                }
                .toSet()

            val coreLower = coreExes.map { it.lowercase() }.toSet()
            val tunneledLower = config.tunneledPackages.map { it.trim().lowercase() }.toSet()
            val blockedLower = config.blockedPackages.map { it.trim().lowercase() }.toSet()
            val effectiveBypassExes = if (config.tunnelAllApps) {
                config.excludedPackages
            } else {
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

            TunHelper.start(
                socksTargetPort = targetPort,
                configuredMtu = effectiveMtu,
                bypassExes = effectiveBypassExes,
                blockedExes = config.blockedPackages,
                tunneledExes = config.tunneledPackages,
                tunnelAllApps = config.tunnelAllApps,
                directIps = directIps,
                udpMode = udpMode,
                coreExes = coreExes
            )
            LogRepository.i("[Controller] TUN helper started on port $targetPort, mtu=$effectiveMtu, tunnelAll=${config.tunnelAllApps}, tunneled=${config.tunneledPackages.size}, bypass=${effectiveBypassExes.size}, coreExes=${coreExes.size}")
        }

        fun stop() {
            scope.launch {
                actionMutex.withLock {
                    isUserInitiatedStop = true
                    watchdogJob?.cancel()
                    watchdogJob = null
                    reconnectJob?.cancel()
                    reconnectJob = null

                    if (_status.value == ConnectionStatus.STOPPED && connectJob?.isActive != true) return@withLock
                    _status.value = ConnectionStatus.STOPPED
                    _isWaitingForCode.value = false
                    stopTimer()
                    connectJob?.cancelAndJoin()
                    connectJob = null
                    doStop()
                }
            }
        }

        private fun doStop() {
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
            ActiveProxyProvider.customWgPort = null
            ActiveProxyProvider.firefoxVpnPort = null
            isPsiphonActive = false

            try { getSystemUtils(context).clearSystemProxy() } catch (_: Throwable) {}
            tunnelModeStarted = false
            try { TunHelper.stop() } catch (_: Throwable) {}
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
            timerJob = scope.launch {
                var seconds = 0L
                while (isActive) {
                    delay(1000.milliseconds)
                    seconds++
                    _elapsedSeconds.value = seconds
                    updateTraffic()
                }
            }
        }

        private fun stopTimer() {
            timerJob?.cancel()
            _elapsedSeconds.value = 0L
            _sessionTraffic.value = SessionTraffic()
        }

        private fun getWintunBytes(): Pair<Long, Long> {
            return try {
                val proc = ProcessBuilder("netsh", "interface", "ipv4", "show", "subinterfaces", "aether-tun0")
                    .redirectErrorStream(true).start()
                val lines = proc.inputStream.bufferedReader().readLines()
                var rx = 0L
                var tx = 0L
                for (line in lines) {
                    if (line.contains("aether-tun0", ignoreCase = true) || line.contains("AetherST", ignoreCase = true)) {
                        val toks = line.trim().split(Regex("\\s+"))
                        if (toks.size >= 5) {
                            rx = toks[2].toLongOrNull() ?: 0L
                            tx = toks[3].toLongOrNull() ?: 0L
                            break
                        }
                    }
                }
                Pair(tx, rx)
            } catch (_: Exception) {
                Pair(trafficProvider.getTxBytes(), trafficProvider.getRxBytes())
            }
        }

        private fun updateTraffic() {
            val (currentTx, currentRx) = getWintunBytes()
            val totalTx = (currentTx - baseTx).coerceAtLeast(0L)
            val totalRx = (currentRx - baseRx).coerceAtLeast(0L)

            val uploadSpeed = (totalTx - prevTx).coerceAtLeast(0L).toDouble()
            val downloadSpeed = (totalRx - prevRx).coerceAtLeast(0L).toDouble()
            prevTx = totalTx
            prevRx = totalRx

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
