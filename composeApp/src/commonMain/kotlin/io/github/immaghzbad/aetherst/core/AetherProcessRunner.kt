package io.github.immaghzbad.aetherst.shared.core

import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.getSystemUtils
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.milliseconds

private val ExitDetailRegex = Regex("""(?i)\b(?:gool|warp-in-warp|masque-in-masque|masque|wireguard|wg|mim)\s+exit:\s*([0-9a-fA-F.:]+),\s*([A-Za-z]{2})(?:\s+via\s+([A-Za-z0-9]+))?""")
private val SelectedWgEndpointRegex = Regex("""(?i)(?:selected|endpoint|gateway|validating|establishing|peer|using|candidate\s+ok)[^\n]*?\b(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})\b""")
private val ActiveCandidateEndpointRegex = Regex("""(?i)(?:selected\s+wireguard\s+endpoint|using\s+cloudflare\s+edge|verifying\s+cached\s+wireguard\s+endpoint|retrying\s+last\s+known-good\s+wireguard\s+endpoint|validating\s+wireguard\s+tunnel\s+with|selected\s+masque\s+gateway)\s+(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|\[[0-9a-fA-F:]+]:\d{2,5})""")
private val FailedEndpointInLineRegex = Regex("""(?i)\b(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|\[[0-9a-fA-F:]+]:\d{2,5})\b""")

private fun isRoutablePublicEndpoint(raw: String): Boolean {
    val clean = raw.trim()
    if (clean.isEmpty()) return false
    val host = if (clean.startsWith("[")) {
        clean.substringAfter("[").substringBefore("]")
    } else {
        clean.substringBeforeLast(":")
    }
    if (host.startsWith("127.") || host.startsWith("0.") || host.startsWith("198.18.") ||
        host.startsWith("10.") || host.startsWith("192.168.") || host == "::1"
    ) {
        return false
    }
    if (host.startsWith("172.")) {
        val second = host.substringAfter("172.").substringBefore(".").toIntOrNull()
        if (second != null && second in 16..31) return false
    }
    return true
}

class AetherProcessRunner(private val context: PlatformContext) {
    private val systemUtils = getSystemUtils(context)
    private var process: PlatformProcess? = null
    private var runnerJob: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val currentAttemptId = AtomicLong(0)
    private val endpointCachePolicy = io.github.immaghzbad.aetherst.shared.net.EndpointCachePolicy()
    @Volatile private var lastOutputAtMs: Long = 0L
    val lastOutputTimestampMs: Long get() = lastOutputAtMs
    @Volatile private var goolOuterValidated = false
    @Volatile private var mimOuterValidated = false
    @Volatile private var currentCandidateEndpoint: String? = null
    @Volatile var activeEndpoint: String? = null
        private set
    @Volatile private var activeCooldownSecs: Int = 600
    private var lastBindAddress: String = "127.0.0.1:2020"

    private val _connectionStatus = MutableStateFlow(ConnectionStatus.STOPPED)
    val connectionStatus: StateFlow<ConnectionStatus> = _connectionStatus.asStateFlow()

    fun start(config: AetherConfig, bindAddress: String, onCodeRequired: () -> Unit = {}, inputProvider: suspend () -> String = { "" }) {
        if (runnerJob?.isActive == true) return
        LogRepository.currentAppLogLevel = config.appLogLevel
        LogRepository.currentCoreLogLevel = config.coreLogLevel
        val attemptId = currentAttemptId.incrementAndGet()
        lastOutputAtMs = System.currentTimeMillis()
        goolOuterValidated = false
        mimOuterValidated = false
        updateState(ConnectionStatus.STARTING, attemptId)
        runnerJob = scope.launch {
            var retryCount = 0
            while (isActive && (currentAttemptId.get() == attemptId)) {
                if (!config.smartReconnect && retryCount > 0) {
                    LogRepository.e("Smart Reconnect disabled -> stopping retry")
                    updateState(ConnectionStatus.ERROR, attemptId)
                    break
                }
                if (config.smartReconnect && retryCount >= config.reconnectRetryLimit) {
                    LogRepository.e("Smart Reconnect limit reached ($retryCount). Stopping...")
                    updateState(ConnectionStatus.ERROR, attemptId)
                    break
                }
                if (retryCount > 0) {
                    val waitTime = (retryCount * 1000L).coerceAtMost(10000L)
                    LogRepository.i("Recovering connection (Retry $retryCount)...")
                    updateState(ConnectionStatus.RECONNECTING, attemptId)
                    delay(waitTime.milliseconds)
                } else {
                    LogRepository.i("Starting system core at $bindAddress")
                    lastBindAddress = bindAddress
                }
                try {
                    val success = runBinary(config, attemptId, bindAddress, onCodeRequired, inputProvider)
                    if (currentAttemptId.get() != attemptId) break
                    if (!success) {
                        LogRepository.e("Core execution failed or terminated unexpectedly.")
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    LogRepository.e("Execution cycle critical error: ${e.message}")
                }
                retryCount++
                if (connectionStatus.value == ConnectionStatus.RUNNING) {
                    retryCount = 1
                }
            }
        }
    }

    internal fun buildCommandAndEnv(config: AetherConfig, bindAddress: String, binaryPath: String, workDir: java.io.File): Pair<List<String>, Map<String, String>> {
        val command = mutableListOf(binaryPath, "--bind", bindAddress)
        val mimActive = config.protocol == AetherProtocol.MIM || config.mimEnabled

        when (config.protocol) {
            AetherProtocol.MASQUE -> command.add("--masque")
            AetherProtocol.WG -> command.add("--wg")
            AetherProtocol.GOOL -> {}
            AetherProtocol.MIM -> command.add("--mim")
            AetherProtocol.ZERO_TRUST -> {}
        }

        val effectiveNoise = if ((config.protocol == AetherProtocol.GOOL || config.exitNodeMode == ExitNodeMode.CUSTOM_WG) && config.noise == AetherNoise.OFF) {
            AetherNoise.BALANCED.rawValue
        } else {
            config.noise.rawValue
        }

        val effectiveScanCli = config.scanMode.cliValue()
        command.add("--scan")
        command.add(effectiveScanCli)
        command.add("--noize")
        command.add(effectiveNoise)

        val httpBindHost = bindAddress.substringBefore(':')
        val actualHttpPort = config.httpPort.ifBlank { "2021" }
        val forceHttpProxy = config.httpProxyEnabled || config.exitNodeMode != ExitNodeMode.DIRECT
        if (forceHttpProxy) {
            command.add("--http-proxy")
            command.add("$httpBindHost:$actualHttpPort")
        }

        val routingFile = writeRoutingFile(config)
        if (routingFile != null) {
            command.add("--routes")
            command.add(routingFile.absolutePath)
        }

        if (config.protocol == AetherProtocol.ZERO_TRUST) {
            if (config.teamName.isNotEmpty()) {
                command.add("--team")
                command.add(config.teamName)
            }
            when {
                config.accessToken.isNotEmpty() -> {
                    command.add("--access-token")
                    command.add(config.accessToken)
                }
                config.accessId.isNotEmpty() || config.accessSecret.isNotEmpty() -> {
                    command.add("--access-id")
                    command.add(config.accessId)
                    command.add("--access-secret")
                    command.add(config.accessSecret)
                }
                config.accessEmail.isNotEmpty() -> {
                    command.add("--access-email")
                    command.add(config.accessEmail)
                }
            }
            if (config.useGateway) command.add("--gateway")
        }

        val effectiveIp = if ((config.protocol == AetherProtocol.GOOL || mimActive || config.exitNodeMode == ExitNodeMode.CUSTOM_WG) && config.ipMode == AetherIpMode.AUTO) {
            AetherIpMode.IPV4
        } else {
            config.effectiveIpMode()
        }
        command.add(when (effectiveIp) {
            AetherIpMode.IPV4 -> "-4"
            AetherIpMode.IPV6 -> "-6"
            else -> "--dual"
        })

        val isMasqueBased = config.protocol == AetherProtocol.MASQUE || mimActive || config.protocol == AetherProtocol.ZERO_TRUST || (config.protocol == AetherProtocol.GOOL && !config.goolClassic)
        if (isMasqueBased) {
            when (config.effectiveHttpVersion()) {
                MasqueHttpVersion.H2 -> command.add("--h2")
                MasqueHttpVersion.H1 -> {
                    command.add("--no-h2")
                    command.add("--no-quic-v2")
                }
                MasqueHttpVersion.H3 -> command.add("--h3")
                MasqueHttpVersion.AUTO -> {
                    if (config.h2Mode) command.add("--h2")
                }
            }
            if (config.echEnabled) {
                command.add("--ech")
                command.add("auto")
            }
            if (config.h2Fragment) {
                command.add("--fragment")
                command.add("--fragment-size")
                command.add(config.fragmentSize.ifBlank { "30-60" })
                command.add("--fragment-delay")
                command.add(config.fragmentDelay.ifBlank { "5-15" })
            }
            val effectiveSni = if (config.masqueSni.isNotBlank()) {
                config.masqueSni.trim()
            } else if (config.protocol != AetherProtocol.ZERO_TRUST) {
                "consumer-masque.cloudflareclient.com"
            } else {
                ""
            }
            if (effectiveSni.isNotBlank()) {
                command.add("--masque-sni")
                command.add(effectiveSni)
            }
        }

        val hasMimManual = config.mimOuter.isNotBlank() || config.mimInner.isNotBlank()
        if (mimActive) {
            if (config.protocol != AetherProtocol.MIM) {
                command.add("--mim")
            }
            if (config.mimOuter.isNotBlank()) {
                command.add("--mim-outer")
                command.add(config.mimOuter.trim())
            }
            if (config.mimInner.isNotBlank()) {
                command.add("--mim-inner")
                command.add(config.mimInner.trim())
            }
            if (config.mimScan && !hasMimManual) {
                command.add("--mim-scan")
            }
        }

        if (config.noDataCheck) {
            command.add("--no-data-check")
        } else if (config.exitNodeMode == ExitNodeMode.DIRECT && config.goolNeighborEgress && !config.isTorActive() && !config.isPsiphonActive()) {
            command.add("--exit-loc")
            command.add("!IR")
        }
        if (config.quickReconnect) command.add("--quick-reconnect") else command.add("--no-quick-reconnect")

        val wiwOuter = if (config.protocol == AetherProtocol.GOOL) config.wiwOuter.trim().ifEmpty { config.peer.trim() } else ""
        val wiwInner = if (config.protocol == AetherProtocol.GOOL) config.wiwInner.trim().ifEmpty { config.wgPeer.trim() } else ""
        val hasWiwManual = wiwOuter.isNotEmpty() || wiwInner.isNotEmpty()

        when (config.protocol) {
            AetherProtocol.GOOL -> {
                if (config.goolClassic) {
                    command.add("--gool-classic")
                    if (wiwOuter.isNotEmpty()) {
                        command.add("--wiw-outer")
                        command.add(wiwOuter)
                    }
                    if (wiwInner.isNotEmpty()) {
                        command.add("--wiw-inner")
                        command.add(wiwInner)
                    }
                    if (config.wiwScan && !hasWiwManual) {
                        command.add("--wiw-scan")
                    }
                } else {
                    command.add("--gool")
                    if (wiwOuter.isNotEmpty()) {
                        command.add("--peer")
                        command.add(wiwOuter)
                    }
                    if (wiwInner.isNotEmpty()) {
                        command.add("--gool-peer")
                        command.add(wiwInner)
                    }
                }
            }
            AetherProtocol.WG -> {
                val wgPeer = config.wgPeer.trim().ifEmpty { config.peer.trim() }
                if (wgPeer.isNotEmpty()) {
                    command.add("--peer")
                    command.add(wgPeer)
                }
            }
            else -> {
                val peer = config.peer.trim()
                if (peer.isNotEmpty()) {
                    command.add("--peer")
                    command.add(peer)
                }
            }
        }

        if (config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL) {
            command.add("--keepalive")
            command.add(if (config.keepaliveEnabled) config.keepalive.toString() else "0")
        }
        if (config.tlsGroups.isNotEmpty()) {
            command.add("--tls-groups")
            command.add(config.tlsGroups)
        }
        command.add("--validate-secs")
        command.add(config.validateSecs.toString())
        command.add("--reconnect-secs")
        command.add(config.reconnectSecs.toString())
        if (config.noProfileRetry) command.add("--no-profile-retry")
        val resolvedDnsList = effectiveDnsForIpMode(config.dnsList, effectiveIp)
        if (config.dnsEnabled && resolvedDnsList.isNotEmpty()) {
            command.add("--dns")
            command.add(resolvedDnsList)
        }

        val logLevelArg = if (config.coreLogLevel == AetherLogLevel.DEBUG) "debug" else "info"
        command.add("--log-level")
        command.add(logLevelArg)

        val env = mutableMapOf<String, String>()
        env["AETHER_PROTOCOL"] = if (mimActive) "mim" else config.protocol.rawValue
        env["AETHER_NOIZE"] = effectiveNoise
        env["AETHER_SCAN"] = effectiveScanCli
        env["AETHER_IP"] = effectiveIp.cliEnvValue()
        env["AETHER_SOCKS"] = bindAddress
        env["AETHER_LOG_LEVEL"] = logLevelArg
        env["AETHER_PERF_PROFILE"] = config.perfProfile.rawValue
        if (routingFile != null) {
            env["AETHER_ROUTES_FILE"] = routingFile.absolutePath
        }
        if (isMasqueBased) {
            when (config.effectiveHttpVersion()) {
                MasqueHttpVersion.H2 -> env["AETHER_MASQUE_HTTP2"] = "1"
                MasqueHttpVersion.H1 -> {
                    env["AETHER_MASQUE_HTTP2"] = "0"
                    env["AETHER_QUIC_V2"] = "0"
                }
                MasqueHttpVersion.H3 -> {
                    env["AETHER_MASQUE_HTTP2"] = "0"
                    env["AETHER_QUIC_V2"] = "1"
                }
                MasqueHttpVersion.AUTO -> {
                    if (config.h2Mode) env["AETHER_MASQUE_HTTP2"] = "1"
                }
            }
            if (config.echEnabled) env["AETHER_ECH"] = "auto"
            if (config.h2Fragment) {
                env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
                env["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = config.fragmentSize.ifBlank { "30-60" }
                env["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = config.fragmentDelay.ifBlank { "5-15" }
            }
            val effectiveSni = if (config.masqueSni.isNotBlank()) {
                config.masqueSni.trim()
            } else if (config.protocol != AetherProtocol.ZERO_TRUST) {
                "consumer-masque.cloudflareclient.com"
            } else {
                ""
            }
            if (effectiveSni.isNotBlank()) {
                env["AETHER_MASQUE_SNI"] = effectiveSni
            }
        }
        if (mimActive) {
            if (config.mimOuter.isNotBlank()) env["AETHER_MIM_OUTER_PEER"] = config.mimOuter.trim()
            if (config.mimInner.isNotBlank()) env["AETHER_MIM_INNER_PEER"] = config.mimInner.trim()
            if (config.mimScan && !hasMimManual) env["AETHER_MIM_PEERS"] = "auto"
        }
        if (forceHttpProxy) env["AETHER_HTTP_PROXY"] = "$httpBindHost:$actualHttpPort"
        if (config.noDataCheck) {
            env["AETHER_MASQUE_NO_DATA_CHECK"] = "1"
        } else if (config.exitNodeMode == ExitNodeMode.DIRECT && config.goolNeighborEgress && !config.isTorActive() && !config.isPsiphonActive()) {
            env["AETHER_EXIT_LOC"] = "!IR"
        }
        env["AETHER_QUICK_RECONNECT"] = if (config.quickReconnect) "1" else "0"

        when (config.protocol) {
            AetherProtocol.GOOL -> {
                if (config.goolClassic) {
                    env["AETHER_GOOL_MODE"] = "classic"
                    if (wiwOuter.isNotEmpty()) env["AETHER_WIW_OUTER_PEER"] = wiwOuter
                    if (wiwInner.isNotEmpty()) env["AETHER_WIW_INNER_PEER"] = wiwInner
                    if (config.wiwScan && !hasWiwManual) env["AETHER_WIW_PEERS"] = "auto"
                } else {
                    if (wiwOuter.isNotEmpty()) env["AETHER_PEER"] = wiwOuter
                    if (wiwInner.isNotEmpty()) env["AETHER_GOOL_INNER"] = wiwInner
                }
            }
            AetherProtocol.WG -> {
                val wgPeer = config.wgPeer.trim().ifEmpty { config.peer.trim() }
                if (wgPeer.isNotEmpty()) {
                    env["AETHER_WG_PEER"] = wgPeer
                    env["AETHER_PEER"] = wgPeer
                }
            }
            else -> {
                if (config.peer.isNotEmpty()) env["AETHER_PEER"] = config.peer
            }
        }

        env["AETHER_WG_KEEPALIVE"] = if (config.keepaliveEnabled) config.keepalive.toString() else "0"
        if (config.exitNodeMode != ExitNodeMode.DIRECT || config.protocol == AetherProtocol.WG || config.protocol == AetherProtocol.GOOL) {
            env["AETHER_WG_STALE_SECS"] = LayeredHealthMonitor.computeWgStaleSecs(
                keepaliveEnabled = config.keepaliveEnabled,
                keepaliveSecs = config.keepalive
            ).toString()
        }
        env["AETHER_WG_ENDPOINT_COOLDOWN_SECS"] = config.wgEndpointCooldownSecs.toString()
        env["AETHER_MASQUE_VALIDATE_SECS"] = config.validateSecs.toString()
        env["AETHER_WG_VALIDATE_SECS"] = config.validateSecs.toString()
        env["AETHER_MASQUE_RECONNECT_SECS"] = config.reconnectSecs.toString()
        env["AETHER_WG_RECONNECT_SECS"] = config.reconnectSecs.toString()
        if (config.noProfileRetry) env["AETHER_WG_NO_PROFILE_RETRY"] = "1"
        if (config.tlsGroups.isNotEmpty()) env["AETHER_TLS_GROUPS"] = config.tlsGroups
        if (config.masqueMtu > 0) env["AETHER_MASQUE_MTU"] = config.masqueMtu.toString()
        if (config.netstackTcpRx > 0) env["AETHER_NETSTACK_TCP_RX"] = config.netstackTcpRx.toString()
        if (config.netstackTcpTx > 0) env["AETHER_NETSTACK_TCP_TX"] = config.netstackTcpTx.toString()
        if (config.protocol == AetherProtocol.ZERO_TRUST) {
            if (config.teamName.isNotEmpty()) env["AETHER_TEAM"] = config.teamName
            when {
                config.accessToken.isNotEmpty() -> env["AETHER_ACCESS_TOKEN"] = config.accessToken
                config.accessId.isNotEmpty() || config.accessSecret.isNotEmpty() -> {
                    env["AETHER_ACCESS_ID"] = config.accessId
                    env["AETHER_ACCESS_SECRET"] = config.accessSecret
                    env["AETHER_ACCESS_CLIENT_ID"] = config.accessId
                    env["AETHER_ACCESS_CLIENT_SECRET"] = config.accessSecret
                }
                config.accessEmail.isNotEmpty() -> env["AETHER_ACCESS_EMAIL"] = config.accessEmail
            }
            if (config.useGateway) env["AETHER_GATEWAY"] = "1"
        }
        if (config.dnsEnabled && resolvedDnsList.isNotEmpty()) env["AETHER_DNS"] = resolvedDnsList
        if (config.upstreamProxyEnabled && config.upstreamProxy.isNotEmpty()) env["AETHER_UPSTREAM"] = config.upstreamProxy
        env["AETHER_ROUTE_SNIFF"] = if (config.routeSniffing) "1" else "0"
        env["AETHER_ROUTE_SNIFF_MS"] = config.sniffingTimeoutMs.toString()
        env["AETHER_REPROVISION"] = if (config.reprovision) "1" else "0"
        return command to env
    }

    private fun effectiveDnsForIpMode(rawDnsList: String, ipMode: AetherIpMode): String {
        val entries = rawDnsList.split(',', ';', ' ').map { it.trim() }.filter { it.isNotEmpty() }
        if (entries.isEmpty()) return ""
        return when (ipMode) {
            AetherIpMode.IPV4 -> {
                val ipv4Only = entries.filter { !it.contains(':') }
                if (ipv4Only.isNotEmpty()) ipv4Only.joinToString(",") else "1.1.1.1,1.0.0.1"
            }
            AetherIpMode.IPV6 -> {
                val ipv6Only = entries.filter { it.contains(':') }
                if (ipv6Only.isNotEmpty()) ipv6Only.joinToString(",") else "2606:4700:4700::1111"
            }
            else -> entries.joinToString(",")
        }
    }

    private suspend fun runBinary(config: AetherConfig, attemptId: Long, bindAddress: String, onCodeRequired: () -> Unit, inputProvider: suspend () -> String): Boolean = coroutineScope {
        val proc = PlatformProcess()
        try {
            val binaryPath = getBinaryManager(context).prepareBinary("aether")
            val workDir = java.io.File(systemUtils.getFilesDir())
            currentCandidateEndpoint = null
            activeEndpoint = null
            activeCooldownSecs = config.wgEndpointCooldownSecs.coerceAtLeast(60)
            cleanupCustomWireGuardArtifacts(config, workDir)
            val quarantined = evictCooldownLastconn()
            if (quarantined.isNotEmpty()) {
                LogRepository.w(
                    "[EndpointCache] Quarantined unhealthy cached endpoint(s) ${quarantined.joinToString()}; forcing clean single rescan",
                    "EndpointCache"
                )
            }
            val effectiveConfig = if (quarantined.isNotEmpty() && config.quickReconnect) {
                config.copy(quickReconnect = false)
            } else {
                config
            }

            val (command, env) = buildCommandAndEnv(effectiveConfig, bindAddress, binaryPath, workDir)
            val effectiveProtocol = if (effectiveConfig.protocol == AetherProtocol.MIM || effectiveConfig.mimEnabled) AetherProtocol.MIM else effectiveConfig.protocol

            LogRepository.d("Executing: ${command.joinToString(" ")}")
            if (!proc.start(command, systemUtils.getFilesDir(), env)) {
                LogRepository.e("Failed to start process: $binaryPath")
                return@coroutineScope false
            }
            process = proc
            val inputJob = launch {
                while (isActive) {
                    val text = inputProvider()
                    if (text.isNotEmpty()) {
                        proc.writeLine(text)
                        LogRepository.d("Sent input to binary")
                    } else {
                        // Battery: a provider with no pending input returns "" immediately. Without
                        // this yield the default { "" } provider busy-spun a Dispatchers.Default
                        // worker at 100% CPU for the whole tunnel lifetime. Channel-backed
                        // providers still suspend inside receive(), so they are unaffected.
                        delay(250.milliseconds)
                    }
                }
            }
            while (isActive && currentAttemptId.get() == attemptId) {
                val line = proc.readLine() ?: break
                lastOutputAtMs = System.currentTimeMillis()
                parseOutputLine(line, attemptId, effectiveProtocol, config.exitNodeMode, onCodeRequired)
            }
            inputJob.cancel()
            val exitCode = proc.waitFor()
            LogRepository.i("Core process terminated (Exit code: $exitCode)")
            exitCode == 0
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (currentAttemptId.get() == attemptId) {
                LogRepository.e("Binary execution runtime error: ${e.message}")
            }
            false
        } finally {
            proc.destroy()
        }
    }

    private fun parseOutputLine(line: String, attemptId: Long, protocol: AetherProtocol, exitNodeMode: ExitNodeMode, onCodeRequired: () -> Unit) {
        if (currentAttemptId.get() != attemptId) return
        val lower = line.lowercase()
        when {
            lower.contains(" error ") || lower.contains("[error]") || lower.startsWith("error:") -> LogRepository.e(line, "AetherCore")
            lower.contains(" warn ") || lower.contains("[warn]") -> LogRepository.w(line, "AetherCore")
            else -> LogRepository.i(line, "AetherCore")
        }

        ExitDetailRegex.find(line)?.let { match ->
            val ip = match.groupValues.getOrNull(1)?.trim() ?: ""
            val country = match.groupValues.getOrNull(2)?.trim()?.uppercase() ?: ""
            val colo = match.groupValues.getOrNull(3)?.trim() ?: ""
            if (ip.isNotEmpty() && country.length == 2 && exitNodeMode == ExitNodeMode.DIRECT) {
                if (country == "IR") {
                    LogRepository.w("[ExitGuard] Core reported IR egress ($ip); waiting for verified non-IR egress probe.", "ExitGuard")
                } else {
                    IpInfoRepository.updateFromExitLine(ip, country, colo)
                }
            }
        }

        if (protocol == AetherProtocol.ZERO_TRUST && isZeroTrustCodePrompt(lower)) {
            onCodeRequired()
            return
        }

        SelectedWgEndpointRegex.find(line)?.let { match ->
            val ep = match.groupValues.getOrNull(1)?.trim() ?: ""
            if (isRoutablePublicEndpoint(ep)) {
                activeEndpoint = ep
                currentCandidateEndpoint = ep
                runCatching { java.io.File(systemUtils.getFilesDir(), "aether-active-endpoint.txt").writeText(ep) }
            }
        }
        ActiveCandidateEndpointRegex.find(line)?.groupValues?.getOrNull(1)?.let { ep ->
            val cleanEp = ep.trim()
            if (isRoutablePublicEndpoint(cleanEp)) {
                currentCandidateEndpoint = cleanEp
                activeEndpoint = cleanEp
                runCatching { java.io.File(systemUtils.getFilesDir(), "aether-active-endpoint.txt").writeText(cleanEp) }
            }
        }
        if (lower.contains("tunnel failed validation") ||
            lower.contains("no longer responds") ||
            lower.contains("wireguard handshake failed") ||
            lower.contains("all gateways failed")
        ) {
            val failedEp = FailedEndpointInLineRegex.find(line)?.groupValues?.getOrNull(1)?.takeIf(::isRoutablePublicEndpoint)
                ?: currentCandidateEndpoint
            if (!failedEp.isNullOrBlank()) {
                endpointCachePolicy.markValidationFailed(failedEp, activeCooldownSecs * 1000L)
                evictCooldownLastconn()
            }
        }

        when {
            lower.contains("scanning") || lower.contains("hunting for") -> {
                goolOuterValidated = false
                mimOuterValidated = false
                updateState(ConnectionStatus.STARTING, attemptId)
            }
            lower.contains("validating") || lower.contains("establishing outer") || lower.contains("establishing inner") -> {
                if (lower.contains("establishing inner") || (lower.contains("inner endpoint") && lower.contains("tunneled through outer"))) {
                    goolOuterValidated = true
                    mimOuterValidated = true
                }
                updateState(ConnectionStatus.VALIDATING, attemptId)
            }
            (protocol == AetherProtocol.MASQUE && (lower.contains("tunnel validated") || lower.contains("connect-ip status: 200") || (lower.contains("exit location") && lower.contains("accepted")) || (lower.contains("socks") && lower.contains("listening")))) ||
            (protocol == AetherProtocol.ZERO_TRUST && (lower.contains("tunnel validated") || lower.contains("connect-ip status: 200") || lower.contains("handshake complete") || (lower.contains("socks") && lower.contains("listening")))) ||
            (protocol == AetherProtocol.WG && (lower.contains("wireguard tunnel validated") || lower.contains("handshake complete") || lower.contains("tunnel validated") || (lower.contains("socks") && lower.contains("listening")))) -> {
                updateState(ConnectionStatus.RUNNING, attemptId)
            }
            protocol == AetherProtocol.MIM -> {
                if (lower.contains("selected masque gateway") ||
                    lower.contains("trying inner masque edge") ||
                    lower.contains("establishing outer masque") ||
                    lower.contains("connect-ip status: 200") ||
                    lower.contains("connect-ip established") ||
                    (lower.contains("tunnel validated") && !lower.contains("inner"))
                ) {
                    mimOuterValidated = true
                    updateState(ConnectionStatus.VALIDATING, attemptId)
                }
                if (lower.contains("masque-in-masque ready") ||
                    lower.contains("inner masque tunnel established") ||
                    lower.contains("masque-in-masque exit:") ||
                    lower.contains("mim ready") ||
                    lower.contains("mim exit:") ||
                    (lower.contains("inner") && lower.contains("tunnel validated")) ||
                    (mimOuterValidated && !lower.contains("[outer]") && lower.contains("could not read the exit of")) ||
                    (lower.contains("socks") && lower.contains("listening") && (lower.contains("2020") || (lastBindAddress.isNotEmpty() && lower.contains(lastBindAddress.lowercase())))) ||
                    (lower.contains("exit location") && lower.contains("accepted"))
                ) {
                    updateState(ConnectionStatus.RUNNING, attemptId)
                }
            }
            protocol == AetherProtocol.GOOL -> {
                if (lower.contains("registering the gool") ||
                    (lower.contains("inner endpoint") && lower.contains("tunneled through outer")) ||
                    lower.contains("establishing inner warp tunnel") ||
                    lower.contains("connect-ip status: 200") ||
                    (lower.contains("tunnel validated") && !lower.contains("inner"))
                ) {
                    goolOuterValidated = true
                    updateState(ConnectionStatus.VALIDATING, attemptId)
                }
                if ((lower.contains("inner") && (lower.contains("tunnel validated") || lower.contains("handshake complete"))) ||
                    (goolOuterValidated && !lower.contains("[outer]") && (lower.contains("wireguard tunnel validated") || lower.contains("[wg] handshake done") || lower.contains("[wg] handshake success") || lower.contains("could not read the exit of"))) ||
                    lower.contains("gool ready") ||
                    lower.contains("gool tunnel validated") ||
                    lower.contains("wiw tunnel validated") ||
                    lower.contains("warp-in-warp tunnel validated") ||
                    lower.contains("gool exit:") ||
                    lower.contains("warp-in-warp exit:") ||
                    (goolOuterValidated && lower.contains("serving socks5") && !lower.contains("[outer]")) ||
                    (lower.contains("socks") && lower.contains("listening") && (lower.contains("2020") || (lastBindAddress.isNotEmpty() && lower.contains(lastBindAddress.lowercase())))) ||
                    (lower.contains("exit location") && lower.contains("accepted"))
                ) {
                    updateState(ConnectionStatus.RUNNING, attemptId)
                }
            }
            (_connectionStatus.value == ConnectionStatus.RUNNING && (
                lower.contains("reconnecting to") || lower.contains("connection lost, reconnecting") || lower.contains("tunnel lost") || lower.contains("tunnel ended") ||
                lower.contains("wireguard tunnel exited") || lower.contains("masque tunnel ended") || lower.contains("tunnel exited")
            )) || lower.contains("all gateways failed") -> {
                goolOuterValidated = false
                mimOuterValidated = false
                updateState(ConnectionStatus.RECONNECTING, attemptId)
            }
        }
    }

    private fun isZeroTrustCodePrompt(line: String): Boolean {
        return line.contains("code") && (
            line.contains("enter") || line.contains("login") || line.contains("verif") ||
            line.contains("confirm") || line.contains("otp") || line.contains("one-time") ||
            line.contains("type the") || line.contains("paste") || line.contains("prompt")
        )
    }

    private fun updateState(state: ConnectionStatus, attemptId: Long) {
        if (currentAttemptId.get() == attemptId) {
            _connectionStatus.value = state
        }
    }

    fun markActiveEndpointVerified() {
        val ep = activeEndpoint ?: currentCandidateEndpoint ?: return
        endpointCachePolicy.markHandshakeAndDataPlaneValidated(ep)
    }

    fun hasCachedLastconnFiles(): Boolean {
        val workDir = java.io.File(systemUtils.getFilesDir())
        return runCatching {
            workDir.listFiles()?.any { f ->
                f.isFile && f.name.startsWith("aether") && f.name.contains("lastconn") && f.length() > 0L
            } == true
        }.getOrDefault(false)
    }

    fun evictCooldownLastconn(): List<String> {
        val workDir = java.io.File(systemUtils.getFilesDir())
        val lastconns = runCatching {
            workDir.listFiles()?.filter { f ->
                f.isFile && f.name.startsWith("aether") && f.name.contains("lastconn")
            }.orEmpty()
        }.getOrDefault(emptyList())
        return endpointCachePolicy.quarantinePoisonedLastconnFiles(lastconns)
    }

    fun quarantineActiveEndpoint(forceDeleteLastconn: Boolean = false): List<String> {
        val candidate = activeEndpoint ?: currentCandidateEndpoint
        if (!candidate.isNullOrBlank()) {
            endpointCachePolicy.markValidationFailed(candidate, activeCooldownSecs * 1000L)
        }
        val evicted = evictCooldownLastconn().toMutableList()
        if (forceDeleteLastconn) {
            val workDir = java.io.File(systemUtils.getFilesDir())
            workDir.listFiles()?.forEach { f ->
                if (f.isFile && (f.name.startsWith(".aether-lastconn") || (f.name.startsWith("aether") && f.name.contains("lastconn")))) {
                    val content = runCatching { f.readText() }.getOrDefault("")
                    val parsed = io.github.immaghzbad.aetherst.shared.net.EndpointCachePolicy.parseEndpointFromLastconn(content)
                    if (!parsed.isNullOrBlank()) {
                        endpointCachePolicy.markValidationFailed(parsed, activeCooldownSecs * 1000L)
                    }
                    if (runCatching { f.delete() }.getOrDefault(false)) {
                        evicted.add(parsed ?: f.name)
                    }
                }
            }
        }
        return evicted.distinct()
    }

    private fun writeRoutingFile(config: AetherConfig): java.io.File? {
        val block = config.routingRules.filter { it.mode == RoutingMode.BLOCK }
        val direct = config.routingRules.filter { it.mode == RoutingMode.DIRECT }

        if (block.isEmpty() && direct.isEmpty()) return null

        return try {
            val file = java.io.File(systemUtils.getFilesDir(), "routing.ast")
            val content = StringBuilder()

            if (block.isNotEmpty()) {
                content.append("[block]\n")
                block.forEach { content.append(formatRoutingPattern(it.pattern)).append("\n") }
                content.append("\n")
            }

            if (direct.isNotEmpty()) {
                content.append("[direct]\n")
                direct.forEach { content.append(formatRoutingPattern(it.pattern)).append("\n") }
                content.append("\n")
            }

            file.writeText(content.toString())
            LogRepository.i("Routing file generated with ${block.size} blocked and ${direct.size} direct rules.")
            file
        } catch (e: Exception) {
            LogRepository.e("Failed to write routing file: ${e.message}")
            null
        }
    }

    private fun formatRoutingPattern(pattern: String): String {
        val trimmed = pattern.trim()
        if (trimmed.startsWith("domain:") || trimmed.startsWith("ip:") ||
            trimmed.startsWith("keyword:") || trimmed.startsWith("regexp:") ||
            trimmed == "private") {
            return trimmed
        }

        val isIp = trimmed.all { it.isDigit() || it == '.' || it == ':' || it == '/' || (it.lowercaseChar() in 'a'..'f') } &&
                (trimmed.contains('.') || trimmed.contains(':'))

        return if (isIp) "ip:$trimmed" else "domain:$trimmed"
    }

    fun stop() {
        currentAttemptId.incrementAndGet()
        goolOuterValidated = false
        mimOuterValidated = false
        _connectionStatus.value = ConnectionStatus.STOPPED
        runnerJob?.cancel()
        process?.destroy()
        process = null
        LogRepository.i("System core shutdown initiated.")
    }

    fun release() {
        stop()
        scope.cancel()
    }

    private fun cleanupCustomWireGuardArtifacts(
        config: AetherConfig,
        workDir: java.io.File
    ) {
        val innerFiles = listOf(
            java.io.File(workDir, "aether-gool.toml"),
            java.io.File(workDir, "aether-masque-gool.toml"),
            java.io.File(workDir, "aether-secondary.toml"),
            java.io.File(workDir, "aether-wg-secondary.toml")
        )
        for (f in innerFiles) {
            runCatching {
                val corrupt = java.io.File(workDir, "${f.name}.corrupt")
                if (corrupt.exists()) corrupt.delete()
                val lastconn = java.io.File(workDir, "${f.name}.lastconn")
                if (lastconn.exists() && config.exitNodeMode == ExitNodeMode.CUSTOM_WG) {
                    lastconn.delete()
                }
                if (f.exists()) {
                    val txt = f.readText()
                    if (txt.contains("custom-wg-inner") || (config.customWgConfig.privateKey.isNotBlank() && txt.contains(config.customWgConfig.privateKey.trim()))) {
                        f.delete()
                    }
                }
            }
        }
        val customPriv = config.customWgConfig.privateKey.trim()
        for (outerName in listOf("aether.toml", "aether-wg.toml", "aether-masque.toml")) {
            val outerFile = java.io.File(workDir, outerName)
            runCatching {
                if (outerFile.exists()) {
                    val txt = outerFile.readText()
                    if (txt.contains("custom-wg-inner") || (customPriv.isNotEmpty() && txt.contains(customPriv))) {
                        outerFile.delete()
                    }
                }
            }
        }
    }
}