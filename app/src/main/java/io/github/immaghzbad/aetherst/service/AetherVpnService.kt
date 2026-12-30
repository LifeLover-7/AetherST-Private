package io.github.immaghzbad.aetherst.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import io.github.immaghzbad.aetherst.MainActivity
import io.github.immaghzbad.aetherst.R
import io.github.immaghzbad.aetherst.core.ConnectionController
import io.github.immaghzbad.aetherst.core.DnsMap
import io.github.immaghzbad.aetherst.core.HevEngineSettings
import io.github.immaghzbad.aetherst.core.HevTun2SocksConfig
import io.github.immaghzbad.aetherst.core.HevTun2SocksEngine
import io.github.immaghzbad.aetherst.core.HevTun2SocksNative
import io.github.immaghzbad.aetherst.core.PsiphonController
import io.github.immaghzbad.aetherst.core.TorController
import io.github.immaghzbad.aetherst.core.RoutingEngine
import io.github.immaghzbad.aetherst.core.SocksGate
import io.github.immaghzbad.aetherst.core.SocksTunBridge
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSettings
import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherIpMode
import io.github.immaghzbad.aetherst.shared.model.ChainProvider
import io.github.immaghzbad.aetherst.shared.model.ConnectionMode
import io.github.immaghzbad.aetherst.shared.model.ConnectionStatus
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.SocksReadiness
import io.github.immaghzbad.aetherst.shared.model.TunnelEngine
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitCoordinator
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitResolver
import io.github.immaghzbad.aetherst.shared.platform.Bridge
import io.github.immaghzbad.aetherst.shared.util.WireGuardConfigParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.InputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.milliseconds

@Suppress("VpnServicePolicy")
class AetherVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var hevEngine: HevTun2SocksEngine? = null
    private var socksBridge: SocksTunBridge? = null
    private var routingEngine: RoutingEngine? = null
    private var activeTunnelEngine: TunnelEngine? = null
    private val exitCoordinator = Layer2ExitCoordinator()
    private val tunLifecycleMutex = Mutex()
    @Volatile private var exitTunnelNeedsRefresh = false
    private val exitRecoveryInProgress = AtomicBoolean(false)
    private val consecutiveExitRecoveries = AtomicInteger(0)
    @Volatile private var lastStatsHealthCheckMs: Long = 0L

    private var wakeLock: PowerManager.WakeLock? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val stateMutex = Mutex()
    private val activeAttemptId = AtomicLong(0)
    private val commandCounter = AtomicLong(0)
    private var startupJob: Job? = null
    private var statsJob: Job? = null
    private var lastReadyExitTarget: String? = null
    private var lastIpInfoFetchAtMs: Long = 0L
    private var ipInfoJob: Job? = null
    private var lastMockLocationSyncAtMs: Long = 0L
    private var lastMockLocationTarget: String? = null
    private var mockLocationJob: Job? = null
    private var lastHevUpstream: String? = null
    private var lastBridgeUpstream: String? = null
    @Volatile private var activeTunMtu: Int = 1280
    @Volatile private var activeTunHasIpv6: Boolean = true

    private var isUserInitiatedStop = false
    private var wasEverRunning = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var isNetworkCallbackRegistered = false
    private var powerStateReceiver: BroadcastReceiver? = null
    @Volatile private var isDeviceIdleOrScreenOff = false
    private var autoReconnectJob: Job? = null
    private var lastNetworkLostTime: Long = 0L

    companion object {
        const val ACTION_START = "io.github.immaghzbad.aetherst.ACTION_START"
        const val ACTION_STOP = "io.github.immaghzbad.aetherst.ACTION_STOP"
        const val ACTION_RESTART = "io.github.immaghzbad.aetherst.ACTION_RESTART"
        const val ACTION_SWITCH_HEV = "io.github.immaghzbad.aetherst.SWITCH_HEV"
        const val EXTRA_STOP_CALLER = "stop_caller"
        const val EXTRA_STOP_REASON = "stop_reason"
        const val CHANNEL_ID = "aether_vpn_status_v2"
        const val ALERT_CHANNEL_ID = "aether_vpn_alerts"
        const val NOTIFICATION_ID = 1001
        const val ALERT_NOTIFICATION_ID = 1003

        fun startVpn(context: Context): Boolean = runCatching {
            val intent = Intent(context, AetherVpnService::class.java).apply { action = ACTION_START }
            androidx.core.content.ContextCompat.startForegroundService(context, intent)
            true
        }.getOrElse {
            LogRepository.e("[VpnService] Start failed: ${it.localizedMessage}")
            false
        }

        fun stopVpn(context: Context, caller: String = "service_helper", reason: String = "stop_requested"): Boolean = runCatching {
            val intent = Intent(context, AetherVpnService::class.java).apply {
                action = ACTION_STOP
                putExtra(EXTRA_STOP_CALLER, caller)
                putExtra(EXTRA_STOP_REASON, reason)
            }
            context.startService(intent)
            true
        }.getOrElse {
            LogRepository.e("[VpnService] Stop failed: ${it.localizedMessage}")
            false
        }

        fun restartVpn(context: Context, caller: String = "service_helper", reason: String = "restart_requested"): Boolean = runCatching {
            val intent = Intent(context, AetherVpnService::class.java).apply {
                action = ACTION_RESTART
                putExtra(EXTRA_STOP_CALLER, caller)
                putExtra(EXTRA_STOP_REASON, reason)
            }
            androidx.core.content.ContextCompat.startForegroundService(context, intent)
            true
        }.getOrElse {
            LogRepository.e("[VpnService] Restart failed: ${it.localizedMessage}")
            false
        }
    }

    private fun getController() = ConnectionController.getInstance(this)

    override fun onCreate() {
        super.onCreate()
        showInitialNotification()
        LogRepository.initialize(getSettings(PlatformContext(this)))
        PsiphonController.setVpnService(this)
        TorController.setVpnService(this)
        createNotificationChannel()

        val pm = getSystemService(POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AetherST:VpnWakeLock").apply {
            setReferenceCounted(false)
        }
        // Battery/scanner: VpnService.protect() must be available even when HEV (not
        // SocksTunBridge) owns the TUN. Otherwise scanner probes opened while the VPN is
        // connected enter our own TUN and never reach Cloudflare's WARP edge.
        Bridge.protectDatagramSocket = { sock ->
            runCatching { protect(sock) }.getOrDefault(false)
        }
        Bridge.protectSocket = { sock ->
            runCatching { protect(sock) }.getOrDefault(false)
        }

        scope.launch {
            ConnectionController.status.collect { status ->
                updateNotification()
                handleTunLifecycle(status)
                handleAutoReconnectOnStatus(status)
                runCatching { AetherWidgetProvider.updateAllWidgets(this@AetherVpnService) }
            }
        }

        scope.launch {
            AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.collect { cfg ->
                routingEngine?.clearCache()
                // Enabling follow-exit-IP mock location (or switching exit while connected)
                // should immediately refresh the spoofed coordinates from the exit IP.
                if (cfg.mockLocationEnabled && cfg.mockLocationAuto &&
                    ConnectionController.status.value == ConnectionStatus.RUNNING
                ) {
                    val target = lastReadyExitTarget
                    val host = target?.substringBeforeLast(':').orEmpty()
                    val port = target?.substringAfterLast(':')?.toIntOrNull() ?: 0
                    if (host.isNotEmpty() && port > 0) {
                        scheduleMockLocationSyncIfNeeded(
                            cfg, host, port, force = lastMockLocationTarget != target
                        )
                    }
                }
            }
        }
        registerNetworkMonitor()
        registerPowerStateMonitor()
        getController().registerVpnServiceFirefoxStopper {
            if (exitCoordinator.activeHandle()?.configKey?.startsWith("ff|") == true) {
                exitCoordinator.invalidateAndStopNow()
            }
            ActiveProxyProvider.firefoxVpnPort = null
        }
    }

    private fun updatePowerIdleState() {
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        val doze = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) pm.isDeviceIdleMode else false
        val interactive = pm.isInteractive
        val idle = doze || !interactive
        val wasIdle = isDeviceIdleOrScreenOff
        isDeviceIdleOrScreenOff = idle
        runCatching { getController().setScreenInteractive(!idle) }
        runCatching { hevEngine?.setStatsIdlePaused(idle) }
        val status = ConnectionController.status.value
        val running = status == ConnectionStatus.RUNNING || status == ConnectionStatus.TUN_ACTIVE
        if (idle) {
            stopStatsJob()
            if (running && wakeLock?.isHeld == true) {
                runCatching { wakeLock?.release() }
            }
        } else if (running && wasEverRunning) {
            startStatsJob(immediateHealthCheck = wasIdle)
        }
    }

    private fun registerPowerStateMonitor() {
        if (powerStateReceiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                updatePowerIdleState()
            }
        }
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                this,
                receiver,
                filter,
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED
            )
            powerStateReceiver = receiver
            updatePowerIdleState()
        }.onFailure {
            LogRepository.w("[VpnService] Power/Doze receiver registration failed: ${it.message}")
        }
    }

    private fun unregisterPowerStateMonitor() {
        val r = powerStateReceiver ?: return
        powerStateReceiver = null
        runCatching { unregisterReceiver(r) }
    }

    private fun registerNetworkMonitor() {
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    scope.launch { handleNetworkLost() }
                }
                override fun onAvailable(network: Network) {
                    scope.launch { handleNetworkAvailable() }
                }
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                        scope.launch { handleNetworkAvailable() }
                    }
                }
            }
            networkCallback = callback
            cm.registerNetworkCallback(request, callback)
            isNetworkCallbackRegistered = true
        } catch (e: Exception) {
            LogRepository.w("[VpnService] Network monitor registration failed: ${e.message}")
        }
    }

    private fun unregisterNetworkMonitor() {
        if (!isNetworkCallbackRegistered) {
            networkCallback = null
            return
        }
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            networkCallback?.let { cm.unregisterNetworkCallback(it) }
        } catch (e: Exception) {
            LogRepository.w("[VpnService] unregisterNetworkCallback failed: ${e.message}")
        }
        networkCallback = null
        isNetworkCallbackRegistered = false
    }

    private fun handleNetworkLost() {
        val status = ConnectionController.status.value
        val config = AetherConfigRepository.getInstance(getSettings(PlatformContext(this))).config.value
        if (!config.smartReconnect || isUserInitiatedStop) return
        if (status == ConnectionStatus.RUNNING || status == ConnectionStatus.TUN_ACTIVE) {
            lastNetworkLostTime = System.currentTimeMillis()
            LogRepository.w("[VpnService] Network lost while $status -> RECONNECTING")
            try {
                getController().markReconnecting()
            } catch (e: Exception) {
                Bridge.statusOverride.value = ConnectionStatus.RECONNECTING
            }
        }
    }

    private fun handleNetworkAvailable() {
        val status = ConnectionController.status.value
        val config = AetherConfigRepository.getInstance(getSettings(PlatformContext(this))).config.value
        if (!config.smartReconnect || isUserInitiatedStop) return
        if (status == ConnectionStatus.RECONNECTING || status == ConnectionStatus.ERROR || status == ConnectionStatus.FAILED) {
            autoReconnectJob?.cancel()
            autoReconnectJob = scope.launch {
                delay(1500.milliseconds)
                if (!isNetworkValidated()) delay(2000.milliseconds)
                if (!isNetworkValidated()) return@launch
                val cur = ConnectionController.status.value
                if (cur == ConnectionStatus.RECONNECTING || cur == ConnectionStatus.ERROR || cur == ConnectionStatus.FAILED) {
                    LogRepository.i("[VpnService] Network restored -> auto-reconnect from $cur")
                    withContext(Dispatchers.Main) {
                        try {
                            if (vpnInterface == null) {
                                startAttempt(commandCounter.incrementAndGet())
                            } else {
                                hevEngine?.resume()
                            }
                        } catch (_: Exception) {
                            startAttempt(commandCounter.incrementAndGet())
                        }
                    }
                    delay(3000.milliseconds)
                    if (ConnectionController.status.value == ConnectionStatus.RECONNECTING) {
                        getController().start()
                    }
                }
            }
        }
    }

    private fun isNetworkValidated(): Boolean {
        return try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } catch (_: Exception) { false }
    }

    private fun handleAutoReconnectOnStatus(status: ConnectionStatus) {
        if (isUserInitiatedStop || ConnectionController.mimGuardActive) return
        val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(this))).config.value
        if (!cfg.smartReconnect) return
        if (status == ConnectionStatus.ERROR || status == ConnectionStatus.FAILED) {
            autoReconnectJob?.cancel()
            autoReconnectJob = scope.launch {
                var attempts = 0
                while (attempts < cfg.reconnectRetryLimit && isActive) {
                    if (!isNetworkValidated()) {
                        delay(3000.milliseconds)
                        continue
                    }
                    delay((cfg.reconnectSecs * 1000L).coerceAtLeast(2000L).milliseconds)
                    val cur = ConnectionController.status.value
                    if (cur != ConnectionStatus.ERROR && cur != ConnectionStatus.FAILED) break
                    if (isUserInitiatedStop) break
                    attempts++
                    LogRepository.i("[VpnService] Auto-reconnect attempt $attempts/${cfg.reconnectRetryLimit} from $cur")
                    try {
                        getController().start()
                    } catch (e: Exception) {
                        LogRepository.e("[VpnService] Auto-reconnect start failed: ${e.message}")
                    }
                    delay(5000.milliseconds)
                }
            }
        } else if (status == ConnectionStatus.RUNNING || status == ConnectionStatus.STOPPED) {
            autoReconnectJob?.cancel()
            autoReconnectJob = null
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        showInitialNotification()
        when (intent?.action) {
            ACTION_START -> {
                isUserInitiatedStop = false
                autoReconnectJob?.cancel()
                autoReconnectJob = null
                startAttempt(commandCounter.incrementAndGet())
            }
            ACTION_RESTART -> {
                isUserInitiatedStop = false
                val caller = intent.getStringExtra(EXTRA_STOP_CALLER) ?: "intent_restart"
                val reason = intent.getStringExtra(EXTRA_STOP_REASON) ?: "restart_requested"
                restartTunnel(commandCounter.incrementAndGet(), caller, reason)
            }
            ACTION_STOP -> {
                isUserInitiatedStop = true
                val caller = intent.getStringExtra(EXTRA_STOP_CALLER) ?: "intent_stop"
                val reason = intent.getStringExtra(EXTRA_STOP_REASON) ?: "stop_requested"
                stopVpnService(commandCounter.incrementAndGet(), caller, reason)
            }
            ACTION_SWITCH_HEV -> {
                val host = intent.getStringExtra("host") ?: "127.0.0.1"
                val port = intent.getIntExtra("port", 3080)
                scope.launch { switchHevInternal(host, port) }
            }
            else -> {
                if (isUserInitiatedStop) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        isUserInitiatedStop = false
        LogRepository.w("[VpnService] VPN revoked by system or other app")
        val config = AetherConfigRepository.getInstance(getSettings(PlatformContext(this))).config.value
        val attemptId = activeAttemptId.getAndSet(0)
        startupJob?.cancel()
        stopStatsJob()

        // Abort Layer-2 immediately, then perform one ordered teardown. Do not race
        // stopSelf()/onDestroy() against a detached IO cleanup coroutine.
        exitCoordinator.invalidateAndStopNow()
        scope.launch(Dispatchers.IO) {
            try {
                withTimeoutOrNull(2_000L) { startupJob?.join() }
                cleanupResources(attemptId, forceTeardown = true)
                if (config.connectionMode != ConnectionMode.PROXY_ONLY) {
                    getController().stop(caller = "system_vpn_revoke", reason = "vpn_revoked_by_system")
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Throwable) {
                LogRepository.e("[VpnService] Ordered cleanup after VPN revoke failed: " + error.localizedMessage)
                runCatching { hevEngine?.requestStop() }
                runCatching { Bridge.getTunPerUidTraffic = null }
        runCatching { socksBridge?.stop() }
                runCatching { closeVpnInterface(attemptId) }
            } finally {
                withContext(Dispatchers.Main) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun scheduleExitIpFetchIfDue(
        cfg: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
        targetHost: String,
        targetPort: Int,
        force: Boolean = false
    ) {
        val nowElapsed = android.os.SystemClock.elapsedRealtime()
        scheduleMockLocationSyncIfNeeded(cfg, targetHost, targetPort, force = force)
        val shouldRefresh = force || lastIpInfoFetchAtMs == 0L || (nowElapsed - lastIpInfoFetchAtMs >= 5 * 60_000L)
        if (!shouldRefresh) return
        if (cfg.exitNodeMode == ExitNodeMode.CUSTOM_WG || cfg.exitNodeMode == ExitNodeMode.FIREFOX_VPN || cfg.exitNodeMode == ExitNodeMode.CUSTOM_PROXY) {
            val verifiedExitIp = exitCoordinator.activeHandle()?.verifiedExitIp?.trim().orEmpty()
            if (verifiedExitIp.isNotEmpty()) {
                lastIpInfoFetchAtMs = nowElapsed
                LogRepository.i(
                    "[IpWhois] Keeping verified ${cfg.exitNodeMode} exit IP $verifiedExitIp; skipping a competing provider lookup",
                    "IpWhois"
                )
                return
            }
            // The Firefox exit tunnel seeds IpInfoRepository itself once the exit is proven; do not
            // race it with a provider lookup that would briefly show the user's real IP.
            if (cfg.exitNodeMode == ExitNodeMode.FIREFOX_VPN) return
        }
        lastIpInfoFetchAtMs = nowElapsed
        ipInfoJob?.cancel()
        ipInfoJob = scope.launch {
            IpInfoRepository.fetchIpInfo(
                targetHost, targetPort, useProxy = true, provider = cfg.ipInfoProvider
            )
        }
    }

    /**
     * When mock location is enabled in auto mode, fetch coordinates for the exit IP through the
     * active SOCKS5 tunnel (never the direct ISP IP) and push them to MockLocationService.
     */
    private fun scheduleMockLocationSyncIfNeeded(
        cfg: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
        targetHost: String,
        targetPort: Int,
        force: Boolean = false
    ) {
        if (!cfg.mockLocationEnabled || !cfg.mockLocationAuto) return
        if (ConnectionController.status.value != ConnectionStatus.RUNNING) return
        val target = "$targetHost:$targetPort"
        val nowElapsed = android.os.SystemClock.elapsedRealtime()
        val targetChanged = lastMockLocationTarget != target
        val due = targetChanged || lastMockLocationSyncAtMs == 0L ||
            (nowElapsed - lastMockLocationSyncAtMs >= 5 * 60_000L)
        if (!force && !due) return
        lastMockLocationSyncAtMs = nowElapsed
        lastMockLocationTarget = target
        mockLocationJob?.cancel()
        mockLocationJob = scope.launch {
            val coords = io.github.immaghzbad.aetherst.shared.data.MockLocationRepository
                .resolveFromExitIp(targetHost, targetPort) ?: return@launch
            if (ConnectionController.status.value != ConnectionStatus.RUNNING) return@launch
            if (lastReadyExitTarget != target) return@launch
            val repo = AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService)))
            val latest = repo.config.value
            if (!latest.mockLocationEnabled || !latest.mockLocationAuto) return@launch
            val changed = latest.mockLocationLat != coords.latitude || latest.mockLocationLon != coords.longitude
            if (changed) {
                repo.updateMockLocationCoordinates(coords.latitude, coords.longitude)
            }
            // Always re-push so a restarted mock service picks up the latest exit fix.
            io.github.immaghzbad.aetherst.shared.platform.Bridge.applyMockLocation?.invoke(
                true, coords.latitude, coords.longitude
            )
            LogRepository.i(
                "[MockLocation] Exit coordinates ${coords.latitude}, ${coords.longitude} via $target" +
                    if (changed) " (updated)" else "",
                "MockLocation"
            )
        }
    }

    private fun startAttempt(commandId: Long) {
        startupJob?.cancel()
        startupJob = scope.launch {
            if (commandCounter.get() != commandId) return@launch

            val attemptId = stateMutex.withLock {
                if (commandCounter.get() != commandId) return@launch
                val current = ConnectionController.status.value
                if (current == ConnectionStatus.RUNNING || current == ConnectionStatus.VALIDATING) return@launch

                val id = System.currentTimeMillis()
                activeAttemptId.set(id)
                id
            }

            runCatching { if (wakeLock?.isHeld != true) wakeLock?.acquire(180_000L) }

            try {
                val config = AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.value
                // Fail fast before starting any core when the Firefox exit is selected without a token
                // (covers starts from the tile/widget/auto-reconnect paths that skip the UI guard).
                if (config.exitNodeMode == ExitNodeMode.FIREFOX_VPN && config.firefoxVpnToken.isBlank()) {
                    throw IllegalStateException("Firefox VPN token is empty. Please sign in with Firefox WebView or enter a token.")
                }
                if (config.exitNodeMode == ExitNodeMode.CUSTOM_PROXY && config.singBoxProfiles.none { it.isValid() }) {
                    throw IllegalStateException("No valid Layer-2 proxy profile saved. Add a VLESS/VMess/Trojan/Shadowsocks/Hysteria2/TUIC link in Settings.")
                }
                routingEngine = RoutingEngine(
                    rules = config.routingRules,
                    bypassIran = config.bypassIran,
                    streamOpener = { assetName -> runCatching { assets.open(assetName) }.getOrNull() }
                )

                val requiresSocksBridge =
                    config.routingRules.any { it.mode == RoutingMode.BLOCK || it.mode == RoutingMode.DIRECT } ||
                        config.bypassIran ||
                        config.blockedPackages.isNotEmpty()
                val effectiveEngine = if (
                    requiresSocksBridge && config.tunnelEngine == TunnelEngine.HEV_TUN2SOCKS
                ) {
                    LogRepository.i(
                        "[VpnService] Switching tunnel engine to SOCKS_TUN_BRIDGE (rules=${config.routingRules.size}, bypassIran=${config.bypassIran}, blockedApps=${config.blockedPackages.size})"
                    )
                    TunnelEngine.SOCKS_TUN_BRIDGE
                } else {
                    config.tunnelEngine
                }
                activeTunnelEngine = effectiveEngine
                wasEverRunning = false

                // گام ۱: ابتدا هسته و زنجیره (Psiphon/Tor) بدون اختلال تونل مجازی متصل و تایید شوند
                getController().start()
                val postCoreStatus = ConnectionController.status.value
                if (postCoreStatus != ConnectionStatus.RUNNING && postCoreStatus != ConnectionStatus.VALIDATING) {
                    throw IllegalStateException("Core failed to start")
                }
                ensureCurrentAttempt(attemptId)

                if (config.exitNodeMode == ExitNodeMode.DIRECT) {
                    ActiveProxyProvider.psiphonProxyUrl = null
                    ActiveProxyProvider.customWgPort = null
                }

                // گام ۱.۵: راه‌اندازی سایفون در صورت فعال بودن ExitNodeMode.PSIPHON_POOL
                if (config.exitNodeMode == ExitNodeMode.PSIPHON_POOL && !PsiphonController.isRunning()) {
                    val layer1Http = ActiveProxyProvider.layer1HttpPort ?: config.httpPort.toIntOrNull() ?: 2021
                    val httpUpstream = "http://127.0.0.1:$layer1Http"
                    LogRepository.i("[VpnService] Starting Psiphon core over primary core (upstream=$httpUpstream)")
                    PsiphonController.start(this@AetherVpnService, config, upstream = httpUpstream)
                    var wait = 0
                    while (wait < 30 && !PsiphonController.isConnected()) {
                        delay(1000.milliseconds)
                        wait++
                    }
                    if (PsiphonController.isConnected()) {
                        ActiveProxyProvider.psiphonProxyUrl = PsiphonController.getUpstreamProxy()
                        LogRepository.i("[VpnService] Psiphon egress ready at ${ActiveProxyProvider.psiphonProxyUrl}")
                    } else {
                        LogRepository.e("[VpnService] Psiphon wait timed out, could not establish egress")
                        throw IllegalStateException("Psiphon egress connection timed out")
                    }
                }

                // گام ۲: ابتدا لایه دوم (WireGuard Exit / Firefox VPN / Custom SOCKS5) را روی لایه اول Aether بالا و تایید می‌کنیم
                // تا قبل از آماده‌شدن کامل زنجیره دو لایه، کارت شبکه TUN اندروید ترافیک سیستم را به تونل ناقص هدایت نکند.
                exitCoordinator.invalidateAndStopNow()
                exitTunnelNeedsRefresh = false
                val (targetHost, targetPort) = resolveEffectiveSocks(
                    attemptId = attemptId,
                    config = config,
                    psiphonUrl = ActiveProxyProvider.psiphonProxyUrl,
                    forceRefresh = true
                )
                ensureCurrentAttempt(attemptId)

                // گام ۳: ایجاد رابط TUN با MTU سازگار با IPv6 (حداقل 1280 برای dual-stack؛ MTU داخلی Proton WG همچنان 1120 می‌ماند)
                if (vpnInterface == null) {
                    if (!establishVpnTun(attemptId, effectiveEngine)) throw IllegalStateException("TUN establishment failed")
                }
                ensureCurrentAttempt(attemptId)
                val descriptor = vpnInterface ?: throw IllegalStateException("TUN descriptor unavailable")

                val effectiveMtu = activeTunMtu
                SocksGate.setReady(SocksReadiness.PROBED_OK)

                if (effectiveEngine == TunnelEngine.HEV_TUN2SOCKS) {
                    if (!HevTun2SocksNative.isAvailable) throw IllegalStateException("HEV Native library not available")

                    hevEngine?.requestStop()
                    hevEngine = HevTun2SocksEngine()

                    val hevSettings = HevEngineSettings(
                        logLevel = config.hevLogLevel,
                        connectTimeoutMs = config.hevConnectTimeoutMs,
                        readWriteTimeoutMs = config.hevReadWriteTimeoutMs,
                        maxSessionCount = config.hevMaxSessionCount,
                        mapdnsCacheSize = config.hevMapdnsCacheSize
                    )

                    val ok = hevEngine?.start(
                        tunPfd = descriptor,
                        socksAddress = targetHost,
                        socksPort = targetPort,
                        mtu = effectiveMtu,
                        attemptId = attemptId,
                        settings = hevSettings,
                        udpMode = if (
                            ActiveProxyProvider.psiphonProxyUrl != null ||
                            ActiveProxyProvider.torProxyUrl != null ||
                            config.isPsiphonActive() ||
                            config.isTorActive()
                        ) "off" else "udp"
                    ) == true
                    if (!ok) throw IllegalStateException("HEV engine failed to start mtu=$effectiveMtu")
                    lastHevUpstream = "$targetHost:$targetPort"
                } else {
                    socksBridge?.stop()
                    socksBridge = SocksTunBridge(
                        vpnService = this@AetherVpnService,
                        tunDescriptor = descriptor,
                        socksHost = targetHost,
                        socksPort = targetPort,
                        mtu = effectiveMtu,
                        blockedPackagesProvider = {
                            AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.value.blockedPackages
                        },
                        routingEngine = routingEngine!!,
                        onUpstreamUnhealthy = { reason ->
                            triggerExitHealthRecovery(reason)
                        },
                        // Firefox's local SOCKS5 listener intercepts CONNECT :53 and resolves
                        // it through its own DoH-over-443 relay inside the tunnel. Keep the TUN
                        // resolver on SOCKS DNS so we do not add a second, competing DoH hop.
                        dnsOverHttpsOnly = false,
                        firefoxExitMode = config.exitNodeMode == ExitNodeMode.FIREFOX_VPN,
                        // The TUN captures IPv6 even in IPv4-only / leak-protection mode, but the
                        // exit behind it has no IPv6 path. Reject IPv6 flows immediately so apps
                        // fall back to IPv4 instead of stalling on SOCKS CONNECT timeouts.
                        ipv6Blocked = config.effectiveIpMode() == AetherIpMode.IPV4 ||
                            config.ipv6Leak ||
                            config.exitNodeMode == ExitNodeMode.FIREFOX_VPN
                    ).apply { start() }
                    io.github.immaghzbad.aetherst.shared.platform.Bridge.getTunPerUidTraffic = {
                        socksBridge?.snapshotPerUidTraffic().orEmpty()
                    }
                    io.github.immaghzbad.aetherst.shared.platform.Bridge.dropTunUidConnections = { uid ->
                        socksBridge?.forceCloseUidConnections(uid) ?: 0
                    }
                    io.github.immaghzbad.aetherst.shared.platform.Bridge.protectDatagramSocket = { sock ->
                        runCatching { protect(sock) }.getOrDefault(false)
                    }
                    io.github.immaghzbad.aetherst.shared.platform.Bridge.protectSocket = { sock ->
                        runCatching { protect(sock) }.getOrDefault(false)
                    }
                    lastBridgeUpstream = "$targetHost:$targetPort"
                }

                val exitTargetChanged = lastReadyExitTarget != "$targetHost:$targetPort"
                lastReadyExitTarget = "$targetHost:$targetPort"
                wasEverRunning = true
                consecutiveExitRecoveries.set(0)
                if (getController().isUnifiedFrontendRequiredForSession()) {
                    getController().ensureFrontendProxy(config, targetHost, targetPort, vpnService = this@AetherVpnService)
                }
                getController().promoteToRunning()
                scheduleExitIpFetchIfDue(config, targetHost, targetPort, force = exitTargetChanged)
                startStatsJob()
                LogRepository.i("[VpnService] VPN tunnel active on $targetHost:$targetPort (MTU=$effectiveMtu)")

                // handleTunLifecycle() owns the single initial exit-IP lookup and refresh cadence.
                // Avoid launching a duplicate request immediately after RUNNING.
            } catch (cancellation: CancellationException) {
                throw cancellation
            } catch (throwable: Throwable) {
                if (activeAttemptId.get() == attemptId && commandCounter.get() == commandId) {
                    rollback(attemptId, throwable.localizedMessage ?: "Startup failed")
                }
            } finally {
                val st = ConnectionController.status.value
                if (activeAttemptId.get() != attemptId || st == ConnectionStatus.RUNNING || st == ConnectionStatus.TUN_ACTIVE || st == ConnectionStatus.STOPPED) {
                    runCatching {
                        if (wakeLock?.isHeld == true) wakeLock?.release()
                    }
                }
            }
        }
    }

    private fun ensureCurrentAttempt(attemptId: Long) {
        if (activeAttemptId.get() != attemptId) throw IllegalStateException("Connection attempt invalidated")
    }

    private fun resolveTunMtu(config: io.github.immaghzbad.aetherst.shared.model.AetherConfig, includeIpv6: Boolean): Int {
        // Keep Android TUN MTU distinct from Layer-2 WireGuard internal MTU (1120 in sing-box).
        // RFC 8200 / Linux addrconf requires link MTU >= 1280 whenever IPv6 addresses are assigned;
        // otherwise VpnService.Builder.establish() fails ioctl(SIOCSIFADDR) with "Cannot set address".
        if (includeIpv6) {
            return config.mtu.coerceIn(1280, 1280)
        }
        val maxIpv4Cap = when {
            config.exitNodeMode == ExitNodeMode.CUSTOM_WG -> 1120
            config.protocol == io.github.immaghzbad.aetherst.shared.model.AetherProtocol.GOOL ||
                config.protocol == io.github.immaghzbad.aetherst.shared.model.AetherProtocol.MIM ||
                config.mimEnabled -> 1200
            else -> 1280
        }
        return config.mtu.coerceIn(576, maxIpv4Cap)
    }

    private fun hasPhysicalIpv6Route(): Boolean {
        return try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork ?: return false
            cm.getLinkProperties(net)?.routes?.any { route ->
                route.isDefaultRoute && route.destination.address is Inet6Address
            } == true
        } catch (_: Exception) {
            false
        }
    }

    private fun buildVpnBuilder(
        config: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
        engine: TunnelEngine,
        tunMtu: Int,
        includeIpv6: Boolean
    ): Builder {
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val builder = Builder()
            .setMtu(tunMtu)
            .setSession("AetherST Tunnel")
            .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), pendingFlags))

        // استک lwIP در HEV_TUN2SOCKS و SocksTunBridge روی 198.18.0.1/24 و MapDNS 198.18.0.2 کار می‌کند؛
        // آدرس داخلی وایرگارد لایه دوم (مثل 10.2.0.2) متعلق به netstack داخلی sing-box است و نباید روی TUN اندروید ست شود.
        builder.addAddress("198.18.0.1", 24)
        builder.addRoute("0.0.0.0", 0)

        if (includeIpv6) {
            builder.addAddress("fd00::1", 120)
            runCatching { builder.addRoute("::", 0) }.onFailure { err ->
                LogRepository.w("[Tun] Failed to add IPv6 default route ::/0: ${err.message}")
            }
        }

        if (engine == TunnelEngine.HEV_TUN2SOCKS) {
            // HEV's synthetic MapDNS address is resolved through its SOCKS upstream.
            // The Aether core receives the selected resolver list via --dns separately.
            builder.addDnsServer(HevTun2SocksConfig.MAP_DNS_ADDRESS)
        } else {
            // Keep IPv6 resolvers out when the selected mode is IPv4-only or IPv6 leak
            // protection is enabled; the TUN still captures IPv6 to prevent physical bypass.
            val advertiseIpv6Dns = includeIpv6 &&
                !config.ipv6Leak &&
                config.exitNodeMode != ExitNodeMode.CUSTOM_WG &&
                config.effectiveIpMode() != AetherIpMode.IPV4
            val defaultDns = buildList {
                add("1.1.1.1")
                add("8.8.8.8")
                if (advertiseIpv6Dns) {
                    add("2606:4700:4700::1111")
                    add("2001:4860:4860::8888")
                }
            }
            val configuredDns = if (config.dnsEnabled) {
                config.dnsList.split(",").map { it.trim() }.filter { candidate ->
                    if (candidate.contains(":")) {
                        advertiseIpv6Dns && candidate.matches(Regex("[0-9a-fA-F:.]+"))
                    } else {
                        val octets = candidate.split(".")
                        octets.size == 4 && octets.all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
                    }
                }.distinct()
            } else emptyList()
            val activeDns = configuredDns.ifEmpty { defaultDns }
            activeDns.forEach { server ->
                runCatching { builder.addDnsServer(server) }
                    .onFailure { LogRepository.w("[Tun] Ignoring invalid DNS server '$server': ${it.message}") }
            }
            LogRepository.i("[Tun] DNS servers active: ${activeDns.joinToString(",")} source=${if (configuredDns.isNotEmpty()) "custom" else "default"}")
        }

        if (config.tunnelAllApps) {
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            try { builder.addDisallowedApplication(applicationContext.packageName) } catch (_: Exception) {}

            val bypassPackages = config.excludedPackages

            var bypassedCount = 0
            for (pkg in bypassPackages) {
                val cleanPkg = pkg.trim()
                if (cleanPkg.isEmpty() || cleanPkg == packageName || cleanPkg == applicationContext.packageName) continue
                if (config.blockedPackages.contains(cleanPkg)) continue
                try {
                    builder.addDisallowedApplication(cleanPkg)
                    bypassedCount++
                } catch (_: PackageManager.NameNotFoundException) {
                    LogRepository.w("[Tun] Ignoring uninstalled package: $cleanPkg")
                } catch (e: Exception) {
                    LogRepository.w("[Tun] Skipping disallow $cleanPkg: ${e.message}")
                }
            }
            LogRepository.i("[Tun] Whole-device: tunneling all apps EXCEPT $bypassedCount bypassed packages")
        } else {
            if (config.tunneledPackages.isNotEmpty() || config.blockedPackages.isNotEmpty()) {
                var added = 0
                (config.tunneledPackages + config.blockedPackages)
                    .asSequence()
                    .filterNot { it == packageName || it == applicationContext.packageName }
                    .forEach { pkg ->
                        try {
                            builder.addAllowedApplication(pkg.trim())
                            added++
                        } catch (_: PackageManager.NameNotFoundException) {
                            LogRepository.w("[Tun] Ignoring uninstalled package: $pkg")
                        } catch (e: Exception) {
                            LogRepository.w("[Tun] Skipping package $pkg: ${e.message}")
                        }
                    }
                LogRepository.i("[Tun] Per-app mode: $added apps routed through VPN, rest bypassed")
            } else {
                try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                try {
                    val pm = packageManager
                    val allPkgs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong()))
                    } else {
                        @Suppress("DEPRECATION") pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    }
                    var disallowed = 0
                    for (app in allPkgs) {
                        val pkg = app.packageName
                        if (pkg == packageName || config.blockedPackages.contains(pkg)) continue
                        try {
                            builder.addDisallowedApplication(pkg)
                            disallowed++
                        } catch (_: Exception) {}
                    }
                    LogRepository.i("[Tun] Per-app mode: 0 tunneled, $disallowed apps bypassed")
                } catch (e: Exception) {
                    LogRepository.w("[Tun] Failed to enumerate apps for all-bypass: ${e.message}")
                }
            }
        }
        return builder
    }

    private fun establishVpnTun(attemptId: Long, engine: TunnelEngine): Boolean {
        val config = AetherConfigRepository.getInstance(getSettings(PlatformContext(this))).config.value
        val ipMode = config.effectiveIpMode()
        val wantIpv6 = ipMode == AetherIpMode.DUAL || ipMode == AetherIpMode.IPV6 || config.ipv6Leak

        fun tryEstablish(modeLabel: String, tunMtu: Int, includeIpv6: Boolean): ParcelFileDescriptor? {
            val builder = buildVpnBuilder(config, engine, tunMtu, includeIpv6)
            LogRepository.i(
                "[Tun] [attempt=$attemptId] [$modeLabel] Preparing establish(): tunMtu=$tunMtu " +
                    "configMtu=${config.mtu} exitNode=${config.exitNodeMode} ipMode=$ipMode " +
                    "ipv6Leak=${config.ipv6Leak} includeIpv6=$includeIpv6 engine=$engine"
            )
            return try {
                val pfd = builder.establish()
                if (pfd == null) {
                    val prep = VpnService.prepare(this@AetherVpnService)
                    LogRepository.e("[Tun] [attempt=$attemptId] [$modeLabel] Failed: builder.establish() returned null prepare=${prep != null}")
                } else if (activeAttemptId.get() != attemptId) {
                    runCatching { pfd.close() }
                    LogRepository.w("[Tun] [attempt=$attemptId] [$modeLabel] Discarded descriptor: attempt invalidated during establish()")
                    return null
                }
                pfd
            } catch (t: Throwable) {
                LogRepository.e(
                    "[Tun] [attempt=$attemptId] [$modeLabel] establish() threw ${t::class.java.simpleName}: " +
                        "${t.localizedMessage}\n${t.stackTraceToString()}"
                )
                null
            }
        }

        if (wantIpv6) {
            val dualStackMtu = resolveTunMtu(config, includeIpv6 = true)
            val dualStackPfd = tryEstablish("dual-stack", dualStackMtu, includeIpv6 = true)
            if (dualStackPfd != null) {
                vpnInterface = dualStackPfd
                activeTunMtu = dualStackMtu
                activeTunHasIpv6 = true
                LogRepository.i("[Tun] [attempt=$attemptId] Established mode=dual-stack mtu=$dualStackMtu engine=$engine")
                return true
            }
            if (VpnService.prepare(this@AetherVpnService) != null) {
                return false
            }
            val physIpv6 = hasPhysicalIpv6Route()
            LogRepository.w(
                "[Tun] [attempt=$attemptId] Dual-stack TUN failed; running independent ipv4-only establish " +
                    "(physicalIpv6=$physIpv6, ipv6Leak=${config.ipv6Leak})"
            )
        }

        val ipv4Mtu = resolveTunMtu(config, includeIpv6 = false)
        val ipv4Pfd = tryEstablish("ipv4-only", ipv4Mtu, includeIpv6 = false)
        if (ipv4Pfd != null) {
            vpnInterface = ipv4Pfd
            activeTunMtu = ipv4Mtu
            activeTunHasIpv6 = false
            LogRepository.i("[Tun] [attempt=$attemptId] Established mode=ipv4-only mtu=$ipv4Mtu engine=$engine")
            return true
        }
        return false
    }

    private suspend fun rollback(attemptId: Long, reason: String) {
        LogRepository.e("[VpnService] Rollback: $reason")
        stopStatsJob()
        val status = ConnectionController.status.value
        val pauseOnly = !isUserInitiatedStop &&
                (status == ConnectionStatus.RECONNECTING || status == ConnectionStatus.DATAPLANE_VALIDATED || status == ConnectionStatus.SOCKS_READY)
        if (wasEverRunning && !isUserInitiatedStop) {
            showDisconnectionAlert(reason)
        }
        cleanupResources(attemptId)
        if (!pauseOnly) {
            getController().stop(caller = "vpn_startup_rollback", reason = reason, isFailureRollback = true)
        }
    }

    private fun stopVpnService(commandId: Long, caller: String = "intent_stop", reason: String = "stop_requested") {
        LogRepository.i("[VpnService] Stop requested (cmd=$commandId, caller=$caller, reason=$reason)")
        autoReconnectJob?.cancel()
        autoReconnectJob = null
        wasEverRunning = false
        val attemptId = activeAttemptId.getAndSet(0)
        startupJob?.cancel()
        stopStatsJob()

        // Lock-free instant signal (< 0.1ms) to abort any in-progress Layer-2 handshake
        exitCoordinator.invalidateAndStopNow()

        scope.launch(Dispatchers.IO) {
            runCatching { getController().stop(caller = caller, reason = reason) }
            withTimeoutOrNull(350.milliseconds) {
                runCatching { startupJob?.join() }
            }
            cleanupResources(attemptId, forceTeardown = true)

            withContext(Dispatchers.Main) {
                if (isUserInitiatedStop && commandCounter.get() == commandId) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun restartTunnel(commandId: Long, caller: String = "intent_restart", reason: String = "restart_requested") {
        LogRepository.i("[VpnService] Restart requested (cmd=$commandId, caller=$caller, reason=$reason)")
        autoReconnectJob?.cancel()
        autoReconnectJob = null
        wasEverRunning = false
        scope.launch {
            val attemptId = activeAttemptId.getAndSet(0)
            startupJob?.cancelAndJoin()
            stopStatsJob()

            cleanupResources(attemptId, forceTeardown = true)
            runCatching { getController().stop(caller = caller, reason = reason) }.onFailure {
                LogRepository.e("[VpnService] Controller stop failed during restart: ${it.localizedMessage}")
            }

            if (commandCounter.get() != commandId || isUserInitiatedStop) return@launch
            startAttempt(commandCounter.incrementAndGet())
        }
    }

    private suspend fun cleanupResources(attemptId: Long, forceTeardown: Boolean = false) {
        val status = ConnectionController.status.value
        val pauseOnly = !forceTeardown && !isUserInitiatedStop &&
                (status == ConnectionStatus.RECONNECTING || status == ConnectionStatus.DATAPLANE_VALIDATED || status == ConnectionStatus.SOCKS_READY)
        stateMutex.withLock {
            if (pauseOnly) {
                exitTunnelNeedsRefresh = true
                stopStatsJob()
                hevEngine?.pause()
            } else {
                exitTunnelNeedsRefresh = false
                hevEngine?.requestStop()
                hevEngine = null
                io.github.immaghzbad.aetherst.shared.platform.Bridge.getTunPerUidTraffic = null
                io.github.immaghzbad.aetherst.shared.platform.Bridge.dropTunUidConnections = null
                // Battery/scanner: keep VpnService.protect() available after teardown so a
                // reconnect that picks HEV (instead of SocksTunBridge) still lets scanner
                // probes bypass our TUN. Only onDestroy clears these.
                Bridge.protectDatagramSocket = { sock -> runCatching { protect(sock) }.getOrDefault(false) }
                Bridge.protectSocket = { sock -> runCatching { protect(sock) }.getOrDefault(false) }
                socksBridge?.stop()
                socksBridge = null
                exitCoordinator.invalidateAndStopNow()
                Layer2ExitResolver.clearProviderPort(null)
                try { PsiphonController.stop() } catch (_: Throwable) {}
                ActiveProxyProvider.psiphonProxyUrl = null
                closeVpnInterface(attemptId)
                activeTunnelEngine = null
                lastHevUpstream = null
                lastBridgeUpstream = null
                lastReadyExitTarget = null
                lastIpInfoFetchAtMs = 0L
                ipInfoJob?.cancel()
                ipInfoJob = null
                lastMockLocationSyncAtMs = 0L
                lastMockLocationTarget = null
                mockLocationJob?.cancel()
                mockLocationJob = null
                DnsMap.clear()
            }
            runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        }
    }

    private suspend fun handleTunLifecycle(status: ConnectionStatus) {
        when (status) {
            ConnectionStatus.RECONNECTING -> {
                if (!wasEverRunning) return
                runCatching { if (wakeLock?.isHeld != true) wakeLock?.acquire(60_000L) }
                exitTunnelNeedsRefresh = true
                stopStatsJob()
                hevEngine?.pause()
            }
            ConnectionStatus.DATAPLANE_VALIDATED, ConnectionStatus.SOCKS_READY -> {
                if (!wasEverRunning) return
                stopStatsJob()
                hevEngine?.pause()
            }
            ConnectionStatus.RUNNING, ConnectionStatus.TUN_ACTIVE -> {
                runCatching {
                    if (wakeLock?.isHeld == true) {
                        wakeLock?.release()
                        LogRepository.i("[Battery] Released startup/recovery WakeLock after VPN became operational")
                    }
                }
                updatePowerIdleState()
                val attemptId = activeAttemptId.get()
                if (!wasEverRunning || isUserInitiatedStop || attemptId == 0L) return

                val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.value
                val (targetHost, targetPort) = tunLifecycleMutex.withLock {
                    if (!wasEverRunning || isUserInitiatedStop || activeAttemptId.get() != attemptId) return
                    val psiphonUrl = ActiveProxyProvider.psiphonProxyUrl
                    val shouldRefreshExit = exitTunnelNeedsRefresh && !exitRecoveryInProgress.get()
                    exitTunnelNeedsRefresh = false

                    val resolved = runCatching {
                        resolveEffectiveSocks(attemptId, cfg, psiphonUrl, forceRefresh = shouldRefreshExit)
                    }.getOrElse { err ->
                        if (err is CancellationException) throw err
                        LogRepository.e("[VpnService] Exit node refresh failed during lifecycle update: ${err.message}")
                        if (!isUserInitiatedStop && wasEverRunning && activeAttemptId.get() == attemptId) {
                            rollback(attemptId, err.message ?: "Exit node refresh failed")
                        }
                        return
                    }
                    val (h, p) = resolved
                    if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return
                    switchTunUpstreamLocked(attemptId, cfg, h, p, forceRefresh = shouldRefreshExit)
                    h to p
                }

                if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return
                val target = "$targetHost:$targetPort"
                val exitTargetChanged = lastReadyExitTarget != target
                lastReadyExitTarget = target
                scheduleExitIpFetchIfDue(cfg, targetHost, targetPort, force = exitTargetChanged)
            }
            ConnectionStatus.ERROR, ConnectionStatus.FAILED -> {
                runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
                if (!wasEverRunning) return
                stopStatsJob()
                hevEngine?.pause()
            }
            ConnectionStatus.STOPPING, ConnectionStatus.STOPPED -> {
                runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
                stopStatsJob()
            }
            else -> {}
        }
    }

    private suspend fun switchHevInternal(host: String, port: Int) {
        val attemptId = activeAttemptId.get()
        if (attemptId == 0L || isUserInitiatedStop) return
        tunLifecycleMutex.withLock {
            if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return
            val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.value
            switchTunUpstreamLocked(attemptId, cfg, host, port, forceRefresh = false)
        }
    }

    private suspend fun switchTunUpstreamLocked(
        attemptId: Long,
        cfg: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
        targetHost: String,
        targetPort: Int,
        forceRefresh: Boolean
    ) {
        if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return
        val target = "$targetHost:$targetPort"
        SocksGate.setReady(SocksReadiness.PROBED_OK)

        val effectiveMtu = activeTunMtu
        if (getController().isUnifiedFrontendRequiredForSession()) {
            runCatching {
                getController().ensureFrontendProxy(cfg, targetHost, targetPort, vpnService = this@AetherVpnService)
            }
        }

        when (activeTunnelEngine) {
            TunnelEngine.HEV_TUN2SOCKS -> {
                if ((lastHevUpstream != target || forceRefresh) && hevEngine != null && vpnInterface != null) {
                    stopStatsJob()
                    val restartDescriptor: ParcelFileDescriptor?
                    stateMutex.withLock {
                        hevEngine?.requestStop()
                        restartDescriptor = vpnInterface
                    }
                    delay(250.milliseconds)
                    if (restartDescriptor != null && !isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                        val newEngine = HevTun2SocksEngine().apply { setStatsIdlePaused(isDeviceIdleOrScreenOff) }
                        val hevSettings = HevEngineSettings(
                            logLevel = cfg.hevLogLevel,
                            connectTimeoutMs = cfg.hevConnectTimeoutMs,
                            readWriteTimeoutMs = cfg.hevReadWriteTimeoutMs,
                            maxSessionCount = cfg.hevMaxSessionCount,
                            mapdnsCacheSize = cfg.hevMapdnsCacheSize
                        )
                        val ok = newEngine.start(
                            tunPfd = restartDescriptor,
                            socksAddress = targetHost,
                            socksPort = targetPort,
                            mtu = effectiveMtu,
                            attemptId = attemptId,
                            settings = hevSettings,
                            udpMode = if (
                                ActiveProxyProvider.psiphonProxyUrl != null ||
                                ActiveProxyProvider.torProxyUrl != null ||
                                cfg.isPsiphonActive() ||
                                cfg.isTorActive()
                            ) "off" else "udp"
                        )
                        stateMutex.withLock {
                            if (ok) {
                                hevEngine = newEngine
                                lastHevUpstream = target
                            } else {
                                hevEngine?.resume()
                            }
                        }
                    }
                    if (statsJob == null && !isUserInitiatedStop) startStatsJob()
                } else {
                    hevEngine?.resume()
                    if (statsJob == null && !isUserInitiatedStop) startStatsJob()
                    if (lastHevUpstream == null) lastHevUpstream = target
                }
            }
            TunnelEngine.SOCKS_TUN_BRIDGE -> {
                if (lastBridgeUpstream != target && socksBridge != null) {
                    socksBridge?.updateUpstream(targetHost, targetPort)
                    lastBridgeUpstream = target
                }
                if (statsJob == null && !isUserInitiatedStop) startStatsJob()
            }
            else -> {
                if (statsJob == null && !isUserInitiatedStop) startStatsJob()
            }
        }
        val exitTargetChanged = lastReadyExitTarget != target || forceRefresh
        if (exitTargetChanged) {
            DnsMap.clear()
            routingEngine?.clearCache()
            lastReadyExitTarget = target
        }
    }

    private suspend fun resolveEffectiveSocks(
        attemptId: Long,
        config: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
        psiphonUrl: String?,
        forceRefresh: Boolean = false
    ): Pair<String, Int> {
        val torPort = ActiveProxyProvider.torProxyUrl?.substringAfterLast(":")?.toIntOrNull()
        if (torPort != null) return "127.0.0.1" to torPort

        when (config.exitNodeMode) {
            ExitNodeMode.DIRECT -> {
                exitCoordinator.invalidateAndStopNow()
                val host = config.socksHost.ifBlank { "127.0.0.1" }
                val port = ActiveProxyProvider.layer1SocksPort ?: config.socksPort.toIntOrNull() ?: 2020
                return host to port
            }
            ExitNodeMode.PSIPHON_POOL -> {
                exitCoordinator.invalidateAndStopNow()
                val poolPort = psiphonUrl?.substringAfterLast(":")?.toIntOrNull()
                    ?: config.psiphonSocksPort.toIntOrNull()
                    ?: 3080
                return "127.0.0.1" to poolPort
            }
            ExitNodeMode.CUSTOM_WG, ExitNodeMode.CUSTOM_SOCKS5, ExitNodeMode.FIREFOX_VPN, ExitNodeMode.CUSTOM_PROXY -> {
                val primaryPort = ActiveProxyProvider.layer1SocksPort ?: config.socksPort.toIntOrNull() ?: 2020
                val singBoxBin = if (config.exitNodeMode == ExitNodeMode.CUSTOM_SOCKS5) {
                    null
                } else {
                    io.github.immaghzbad.aetherst.core.BinaryManager.prepareSingBoxBinary(this@AetherVpnService)?.absolutePath
                }
                return Layer2ExitResolver.resolveOrStartExit(
                    coordinator = exitCoordinator,
                    config = config,
                    primarySocksPort = primaryPort,
                    excludePorts = getController().reservedExitExcludePorts(config),
                    singBoxBinaryPath = singBoxBin,
                    workingDir = filesDir.absolutePath,
                    forceRefresh = forceRefresh,
                    activeTunHasIpv6 = activeTunHasIpv6,
                    protectDatagramSocket = { sock -> runCatching { protect(sock) }.getOrDefault(false) },
                    onUnhealthy = { reason -> triggerExitHealthRecovery(reason) },
                    isCancelled = { isUserInitiatedStop || activeAttemptId.get() != attemptId },
                    logPrefix = "[VpnService]"
                )
            }
        }
    }

    private fun closeVpnInterface(attemptId: Long) {
        vpnInterface?.let {
            runCatching { it.close() }
            vpnInterface = null
            LogRepository.i("[Tun] [attempt=$attemptId] Closed")
        }
    }

    private fun startStatsJob(immediateHealthCheck: Boolean = false) {
        // Status callbacks can arrive more than once for the same active session. Do not
        // cancel/recreate the polling coroutine: that adds scheduler churn and can postpone
        // the independent Layer-2 health deadline.
        if (isDeviceIdleOrScreenOff) return
        if (statsJob?.isActive == true) return
        lastStatsHealthCheckMs = if (immediateHealthCheck) 0L else android.os.SystemClock.elapsedRealtime()
        statsJob = scope.launch {
            var previousCounters: Pair<Long, Long>? = null
            var idleZeroSnapshotPublished = false
            var consecutiveIdleSamples = 0
            while (isActive && !isDeviceIdleOrScreenOff) {
                val counters = readTrafficCounters()
                if (counters != null) {
                    val countersUnchanged = counters == previousCounters
                    if (io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor.shouldPublishTrafficSnapshot(
                            previousCounters, counters, idleZeroSnapshotPublished
                        )
                    ) {
                        getController().setTraffic(counters.first, counters.second)
                        // Send one idle sample to reset throughput to zero, then stop
                        // generating identical StateFlow/Compose updates.
                        idleZeroSnapshotPublished = countersUnchanged
                    }
                    if (countersUnchanged) {
                        consecutiveIdleSamples++
                    } else {
                        consecutiveIdleSamples = 0
                        idleZeroSnapshotPublished = false
                    }
                    previousCounters = counters
                } else {
                    consecutiveIdleSamples = 0
                    previousCounters = null
                    idleZeroSnapshotPublished = false
                }

                val now = android.os.SystemClock.elapsedRealtime()
                val monitoredHandle = exitCoordinator.activeHandle()?.takeIf { it.monitorsHealth }
                if (now - lastStatsHealthCheckMs >= 30_000L && monitoredHandle != null) {
                    lastStatsHealthCheckMs = now
                    val st = ConnectionController.status.value
                    if (st == ConnectionStatus.RUNNING || st == ConnectionStatus.TUN_ACTIVE) {
                        if (!monitoredHandle.isHealthy()) {
                            triggerExitHealthRecovery("Periodic check: Layer-2 exit unhealthy")
                        } else {
                            consecutiveExitRecoveries.set(0)
                        }
                    }
                }

                // Suspend polling automatically if device enters Doze or turns off screen.
                val pm = getSystemService(POWER_SERVICE) as PowerManager
                val doze = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) pm.isDeviceIdleMode else false
                val interactive = pm.isInteractive
                val healthRemainingMs = if (monitoredHandle != null) {
                    (30_000L - (android.os.SystemClock.elapsedRealtime() - lastStatsHealthCheckMs)).coerceAtLeast(1L)
                } else null
                val pollIntervalMs = io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor
                    .computeDozeAwareStatsIntervalMs(interactive, doze, consecutiveIdleSamples, healthRemainingMs)
                    ?: break
                delay(pollIntervalMs.milliseconds)
            }
        }
    }

    private fun triggerExitHealthRecovery(reason: String) {
        if (isUserInitiatedStop || !wasEverRunning) return
        if (!exitRecoveryInProgress.compareAndSet(false, true)) return
        val attemptId = activeAttemptId.get()
        scope.launch {
            try {
                if (isUserInitiatedStop || activeAttemptId.get() != attemptId || attemptId == 0L) return@launch
                val status = ConnectionController.status.value
                if (status != ConnectionStatus.RUNNING && status != ConnectionStatus.TUN_ACTIVE) return@launch

                if (SocksGate.readiness.value != SocksReadiness.PROBED_OK) {
                    LogRepository.w("[VpnService] Exit unhealthy ($reason) and Layer-1 SocksGate=${SocksGate.readiness.value}; marking RECONNECTING")
                    getController().markReconnecting()
                    return@launch
                }

                val tries = consecutiveExitRecoveries.incrementAndGet()
                if (tries > 2) {
                    LogRepository.e("[VpnService] Layer-2 exit recovery exhausted ($tries attempts): $reason")
                    rollback(attemptId, reason)
                    return@launch
                }

                LogRepository.w("[VpnService] Attempting bounded Layer-2 exit recovery (#$tries): $reason")
                getController().markReconnecting()
                delay(400.milliseconds)
                if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return@launch

                val cfg = AetherConfigRepository.getInstance(getSettings(PlatformContext(this@AetherVpnService))).config.value
                val resolved = tunLifecycleMutex.withLock {
                    if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return@withLock null
                    val initialResolve = runCatching {
                        resolveEffectiveSocks(
                            attemptId = attemptId,
                            config = cfg,
                            psiphonUrl = ActiveProxyProvider.psiphonProxyUrl,
                            forceRefresh = true
                        )
                    }.getOrNull()
                    if (initialResolve != null && exitCoordinator.activeHandle()?.isHealthy() == true) {
                        if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return@withLock null
                        switchTunUpstreamLocked(attemptId, cfg, initialResolve.first, initialResolve.second, forceRefresh = true)
                        exitTunnelNeedsRefresh = false
                        initialResolve
                    } else {
                        // Layer-2 exit likely failed because the underlying Layer-1 WARP socket stalled silently;
                        // restart Layer-1 first and then re-establish Layer-2 cleanly over the fresh WARP path.
                        exitCoordinator.invalidateAndStopNow()
                        val recoveredPort = getController().restartLayer1ForActiveSession(attemptId, reason)
                            ?: return@withLock null
                        if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return@withLock null
                        val (h, p) = resolveEffectiveSocks(
                            attemptId = attemptId,
                            config = cfg,
                            psiphonUrl = ActiveProxyProvider.psiphonProxyUrl,
                            forceRefresh = true
                        )
                        if (isUserInitiatedStop || activeAttemptId.get() != attemptId) return@withLock null
                        switchTunUpstreamLocked(attemptId, cfg, h, p, forceRefresh = true)
                        exitTunnelNeedsRefresh = false
                        LogRepository.i("[VpnService] Layer-1 ($recoveredPort) + Layer-2 ($h:$p) recovered together")
                        h to p
                    }
                } ?: run {
                    if (!isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                        rollback(attemptId, "Layer-1 and Layer-2 recovery failed")
                    }
                    return@launch
                }

                if (exitCoordinator.activeHandle()?.isHealthy() == true &&
                    !isUserInitiatedStop &&
                    activeAttemptId.get() == attemptId
                ) {
                    getController().promoteToRunning()
                    LogRepository.i("[VpnService] Layer-2 exit recovery succeeded (#$tries) on ${resolved.first}:${resolved.second}")
                } else if (!isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                    rollback(attemptId, "Layer-2 exit tunnel did not recover")
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: Throwable) {
                if (!isUserInitiatedStop && activeAttemptId.get() == attemptId) {
                    rollback(attemptId, t.message ?: "Layer-2 exit recovery failed")
                }
            } finally {
                exitRecoveryInProgress.set(false)
            }
        }
    }

    private fun stopStatsJob() {
        statsJob?.cancel()
        statsJob = null
    }

    private fun readTrafficCounters(): Pair<Long, Long>? {
        return if (activeTunnelEngine == TunnelEngine.HEV_TUN2SOCKS) {
            hevEngine?.stats?.value?.let { it.txBytes to it.rxBytes }
        } else {
            socksBridge?.getStats()?.let { it.txBytes to it.rxBytes }
        }
    }

    private fun showInitialNotification() {
        val text = when (ConnectionController.status.value) {
            ConnectionStatus.RUNNING, ConnectionStatus.TUN_ACTIVE -> "VPN connected"
            ConnectionStatus.RECONNECTING -> "Reconnecting..."
            ConnectionStatus.STOPPING -> "Disconnecting..."
            ConnectionStatus.ERROR, ConnectionStatus.FAILED -> "Connection error"
            else -> "Connecting..."
        }
        try {
            val notification = buildNotification(text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            try { stopSelf() } catch (_: Exception) {}
        }
    }

    private fun updateNotification() {
        val status = ConnectionController.status.value
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (status == ConnectionStatus.STOPPED) {
            manager.cancel(NOTIFICATION_ID)
            stopForeground(STOP_FOREGROUND_REMOVE)
            return
        }
        val text = when (status) {
            ConnectionStatus.RUNNING, ConnectionStatus.TUN_ACTIVE -> "VPN connected"
            ConnectionStatus.STARTING, ConnectionStatus.VALIDATING, ConnectionStatus.DATAPLANE_VALIDATED, ConnectionStatus.SOCKS_READY -> "Connecting..."
            ConnectionStatus.RECONNECTING -> "Reconnecting..."
            ConnectionStatus.STOPPING -> "Disconnecting..."
            ConnectionStatus.ERROR, ConnectionStatus.FAILED -> "Connection error"
        }
        manager.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(statusText: String): Notification {
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val contentIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AetherVpnService::class.java).apply {
                action = ACTION_STOP
                putExtra(EXTRA_STOP_CALLER, "notification_action")
                putExtra(EXTRA_STOP_REASON, "user_notification_disconnect")
            },
            flags
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("AetherST Tunnel")
            .setContentText(statusText)
            .setSmallIcon(R.drawable.ic_stat_aether)
            .setOngoing(true)
            .setContentIntent(contentIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", stopIntent)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.O_MR1) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_DEFAULT)
            .build()
    }

    private fun showDisconnectionAlert(reason: String) {
        try {
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val contentIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
            val reconnectIntent = PendingIntent.getService(
                this, 2,
                Intent(this, AetherVpnService::class.java).apply { action = ACTION_START },
                flags
            )

            val notification = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
                .setContentTitle("⚠️ VPN Disconnected")
                .setContentText("Connection lost unexpectedly. Tap to reconnect.")
                .setStyle(
                    NotificationCompat.BigTextStyle()
                        .bigText("AetherST Tunnel was disconnected unexpectedly.\nReason: $reason\n\nTap 'Reconnect' to restore your secure connection.")
                )
                .setSmallIcon(R.drawable.ic_stat_aether)
                .setAutoCancel(true)
                .setContentIntent(contentIntent)
                .addAction(android.R.drawable.ic_popup_sync, "Reconnect", reconnectIntent)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setColor(0xFFFF3B30.toInt())
                .build()

            val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            manager.notify(ALERT_NOTIFICATION_ID, notification)
        } catch (_: Exception) {}
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val statusChannel = NotificationChannel(CHANNEL_ID, "AetherST Tunnel", NotificationManager.IMPORTANCE_DEFAULT).apply {
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                setShowBadge(false)
            }
            val alertChannel = NotificationChannel(ALERT_CHANNEL_ID, "AetherST Alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Notifications for unexpected disconnections"
                enableVibration(true)
                enableLights(true)
                setShowBadge(true)
            }
            val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(statusChannel)
            manager.createNotificationChannel(alertChannel)
        }
    }

    override fun onDestroy() {
        runCatching { getController().registerVpnServiceFirefoxStopper(null) }
        exitCoordinator.invalidateAndStopNow()
        autoReconnectJob?.cancel()
        ipInfoJob?.cancel()
        stopStatsJob()
        scope.cancel()
        unregisterNetworkMonitor()
        unregisterPowerStateMonitor()
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        wakeLock = null
        Bridge.protectDatagramSocket = null
        Bridge.protectSocket = null
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        manager.cancel(NOTIFICATION_ID)
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
