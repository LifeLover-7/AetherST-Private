package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.AetherIpMode
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyProfile
import java.net.DatagramSocket
import java.security.MessageDigest

/**
 * Shared parameterized resolver/launcher for Layer-2 exits (`CUSTOM_WG`, `CUSTOM_SOCKS5`,
 * `CUSTOM_PROXY`, `FIREFOX_VPN`) backed by [Layer2ExitCoordinator] so both VPN service and Unified Proxy mode
 * reuse healthy listeners on their actual bound ports and verify SOCKS5 readiness before switching.
 */
object Layer2ExitResolver {
    fun buildConfigKey(
        mode: ExitNodeMode,
        config: AetherConfig,
        primarySocksPort: Int,
        activeTunHasIpv6: Boolean = true
    ): String {
        val raw = when (mode) {
            ExitNodeMode.CUSTOM_WG -> {
                val wg = effectiveWgConfig(config)
                val keyDigest = sha256Short("${wg.privateKey}|${wg.publicKey}|${wg.presharedKey}")
                val forceV4Dns = config.ipv6Leak ||
                    config.effectiveIpMode() == AetherIpMode.IPV4 ||
                    !activeTunHasIpv6 ||
                    wg.addressV6.isBlank() ||
                    wg.allowedIpsV6.isBlank()
                "wg|p=$primarySocksPort|ep=${wg.endpoint.trim()}|a4=${wg.addressV4.trim()}|a6=${wg.addressV6.trim()}|mtu=${wg.mtu}|v4=$forceV4Dns|kd=$keyDigest"
            }
            ExitNodeMode.CUSTOM_SOCKS5 -> {
                val passDigest = sha256Short("${config.customSocks5Username}|${config.customSocks5Password}")
                "s5|p=$primarySocksPort|h=${config.customSocks5Host.trim()}|rp=${config.customSocks5Port}|pd=$passDigest"
            }
            ExitNodeMode.CUSTOM_PROXY -> {
                val profiles = orderedProxyProfiles(config)
                "px|p=$primarySocksPort|sel=${config.singBoxProfileId}|pd=${sha256Short(profiles.joinToString("|") { it.id })}"
            }
            ExitNodeMode.FIREFOX_VPN -> {
                val tokDigest = sha256Short(config.firefoxVpnToken.trim())
                "ff|p=$primarySocksPort|c=${config.firefoxVpnCountry.trim().lowercase()}|pp=${config.firefoxVpnPort}|td=$tokDigest"
            }
            else -> "other|${mode.name}|p=$primarySocksPort"
        }
        return raw
    }

    suspend fun resolveOrStartExit(
        coordinator: Layer2ExitCoordinator,
        config: AetherConfig,
        primarySocksPort: Int,
        excludePorts: Set<Int>,
        singBoxBinaryPath: String?,
        workingDir: String,
        forceRefresh: Boolean = false,
        activeTunHasIpv6: Boolean = true,
        protectDatagramSocket: ((DatagramSocket) -> Boolean)? = null,
        onUnhealthy: ((String) -> Unit)? = null,
        isCancelled: () -> Boolean = { false },
        logPrefix: String = "[Layer2]",
        beforeSwitchTarget: suspend (host: String, port: Int) -> Unit = { _, _ -> }
    ): Pair<String, Int> {
        val mode = config.exitNodeMode
        val preferredPort = when (mode) {
            ExitNodeMode.CUSTOM_WG -> 10805
            ExitNodeMode.CUSTOM_SOCKS5 -> 10806
            ExitNodeMode.CUSTOM_PROXY -> 10807
            ExitNodeMode.FIREFOX_VPN -> config.firefoxVpnPort.takeIf { it in 1024..65535 } ?: 10810
            else -> throw IllegalArgumentException("Unsupported Layer-2 exit mode: $mode")
        }
        val configKey = buildConfigKey(mode, config, primarySocksPort, activeTunHasIpv6)

        val resolution = coordinator.acquireOrReuseExit(
            configKey = configKey,
            preferredPort = preferredPort,
            excludePorts = excludePorts,
            forceRefresh = forceRefresh,
            isCancelled = isCancelled,
            createCandidate = { listenPort, registerInFlight ->
                when (mode) {
                    ExitNodeMode.CUSTOM_WG -> {
                        val targetWgCfg = effectiveWgConfig(config)
                        if (!targetWgCfg.isValid()) {
                            throw IllegalStateException("Custom WireGuard config is incomplete or missing")
                        }
                        val forceV4ExitDns = config.ipv6Leak ||
                            config.effectiveIpMode() == AetherIpMode.IPV4 ||
                            !activeTunHasIpv6 ||
                            targetWgCfg.addressV6.isBlank() ||
                            targetWgCfg.allowedIpsV6.isBlank()
                        val tunnel = WireGuardExitTunnel(
                            config = targetWgCfg,
                            binaryPath = singBoxBinaryPath,
                            workingDir = workingDir,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = primarySocksPort,
                            localListenPort = listenPort,
                            protectDatagramSocket = protectDatagramSocket,
                            forceIpv4ExitDns = forceV4ExitDns,
                            allowDirectWarpFallback = false,
                            onUnhealthy = onUnhealthy
                        )
                        val handle = object : Layer2ExitCoordinator.ManagedExitTunnel {
                            override val configKey: String = configKey
                            override val boundPort: Int = listenPort
                            override val monitorsHealth: Boolean = true
                            override val verifiedExitIp: String? get() = tunnel.verifiedExitIp
                            override fun isHealthy(): Boolean = tunnel.isHealthy()
                            override fun stop() = tunnel.stop()
                        }
                        registerInFlight(handle)
                        val started = runCatching { tunnel.start() }.getOrDefault(false)
                        if (!started || isCancelled()) {
                            runCatching { tunnel.stop() }
                            throw IllegalStateException(tunnel.lastErrorMessage ?: "Layer-2 WireGuard handshake failed")
                        }
                        handle
                    }
                    ExitNodeMode.CUSTOM_SOCKS5 -> {
                        if (config.customSocks5Host.isBlank()) {
                            throw IllegalStateException("Custom SOCKS5 host is blank")
                        }
                        val relay = CustomSocks5Relay(
                            listenPort = listenPort,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = primarySocksPort,
                            remoteHost = config.customSocks5Host.trim(),
                            remotePort = config.customSocks5Port,
                            username = config.customSocks5Username,
                            password = config.customSocks5Password
                        )
                        val handle = object : Layer2ExitCoordinator.ManagedExitTunnel {
                            override val configKey: String = configKey
                            override val boundPort: Int = listenPort
                            override fun isHealthy(): Boolean = relay.isHealthy()
                            override fun stop() = relay.stop()
                        }
                        registerInFlight(handle)
                        val started = runCatching { relay.start() }.getOrDefault(false)
                        if (!started || isCancelled()) {
                            runCatching { relay.stop() }
                            throw IllegalStateException("Custom SOCKS5 relay failed to connect")
                        }
                        handle
                    }
                    ExitNodeMode.CUSTOM_PROXY -> {
                        val profiles = orderedProxyProfiles(config)
                        if (profiles.isEmpty()) {
                            throw IllegalStateException("No valid proxy profile saved")
                        }
                        val tunnel = SingBoxProfileExitTunnel(
                            profiles = profiles,
                            binaryPath = singBoxBinaryPath,
                            workingDir = workingDir,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = primarySocksPort,
                            localListenPort = listenPort,
                            onUnhealthy = onUnhealthy
                        )
                        val handle = object : Layer2ExitCoordinator.ManagedExitTunnel {
                            override val configKey: String = configKey
                            override val boundPort: Int = listenPort
                            override val monitorsHealth: Boolean = true
                            override val verifiedExitIp: String? get() = tunnel.verifiedExitIp
                            override fun isHealthy(): Boolean = tunnel.isHealthy()
                            override fun stop() = tunnel.stop()
                        }
                        registerInFlight(handle)
                        val started = runCatching { tunnel.start() }.getOrDefault(false)
                        if (!started || isCancelled()) {
                            runCatching { tunnel.stop() }
                            throw IllegalStateException(tunnel.lastErrorMessage ?: "Layer-2 proxy connection failed")
                        }
                        tunnel.selectedProfile?.id?.let { ActiveProxyProvider.lastGoodProxyProfileId = it }
                        handle
                    }
                    ExitNodeMode.FIREFOX_VPN -> {
                        val tunnel = FirefoxVpnExitTunnel(
                            token = config.firefoxVpnToken,
                            country = config.firefoxVpnCountry,
                            binaryPath = singBoxBinaryPath,
                            workingDir = workingDir,
                            primarySocksHost = "127.0.0.1",
                            primarySocksPort = primarySocksPort,
                            localListenPort = listenPort,
                            // The winning edge-race session is the one assigned to
                            // activeH2Session; without this flag its running gate closes as
                            // soon as the race ends and every CONNECT fails with
                            // "Cancelled by user" (SOCKS REP=5) on Android/Layer-2.
                            keepWinningEdgeActiveAfterRace = true,
                            strictCountrySelection = true
                        )
                        val handle = object : Layer2ExitCoordinator.ManagedExitTunnel {
                            override val configKey: String = configKey
                            override val boundPort: Int = listenPort
                            override val monitorsHealth: Boolean = true
                            override val verifiedExitIp: String? get() = tunnel.verifiedExitIp
                            override fun isHealthy(): Boolean = tunnel.isHealthy()
                            override fun tryInPlaceRefresh(): Boolean = tunnel.refreshUpstreamSessionInPlace()
                            override fun stop() = tunnel.stop()
                        }
                        registerInFlight(handle)
                        val started = runCatching { tunnel.start() }.getOrDefault(false)
                        if (!started || isCancelled()) {
                            runCatching { tunnel.stop() }
                            throw IllegalStateException(tunnel.lastErrorMessage ?: "Firefox VPN authentication or data-plane failed")
                        }
                        handle
                    }
                    else -> throw IllegalStateException("Unsupported Layer-2 exit mode: $mode")
                }
            },
            onTargetVerified = { host, port ->
                when (mode) {
                    ExitNodeMode.CUSTOM_WG -> ActiveProxyProvider.customWgPort = port
                    ExitNodeMode.CUSTOM_SOCKS5 -> ActiveProxyProvider.customSocks5Port = port
                    ExitNodeMode.CUSTOM_PROXY -> ActiveProxyProvider.customProxyPort = port
                    ExitNodeMode.FIREFOX_VPN -> ActiveProxyProvider.firefoxVpnPort = port
                    else -> Unit
                }
                beforeSwitchTarget(host, port)
            },
            onCleared = {
                clearProviderPort(mode)
            }
        )

        if (!resolution.reused) {
            val exitLabel = when (mode) {
                ExitNodeMode.CUSTOM_WG -> "WireGuard exit node"
                ExitNodeMode.CUSTOM_SOCKS5 -> "Custom SOCKS5 relay"
                ExitNodeMode.CUSTOM_PROXY -> "sing-box proxy exit node"
                ExitNodeMode.FIREFOX_VPN -> "Firefox VPN exit node"
                else -> mode.name
            }
            val exitIpNote = resolution.handle.verifiedExitIp?.let { " (Verified IP: $it)" }.orEmpty()
            LogRepository.i("$logPrefix $exitLabel active on ${resolution.host}:${resolution.port}$exitIpNote")
        }
        return resolution.host to resolution.port
    }

    fun clearProviderPort(mode: ExitNodeMode? = null) {
        when (mode) {
            ExitNodeMode.CUSTOM_WG -> ActiveProxyProvider.customWgPort = null
            ExitNodeMode.CUSTOM_SOCKS5 -> ActiveProxyProvider.customSocks5Port = null
            ExitNodeMode.CUSTOM_PROXY -> ActiveProxyProvider.customProxyPort = null
            ExitNodeMode.FIREFOX_VPN -> ActiveProxyProvider.firefoxVpnPort = null
            null -> {
                ActiveProxyProvider.customWgPort = null
                ActiveProxyProvider.customSocks5Port = null
                ActiveProxyProvider.customProxyPort = null
                ActiveProxyProvider.firefoxVpnPort = null
            }
            else -> Unit
        }
    }

    /**
     * Failover order for sing-box proxy profiles:
     * - [AetherConfig.singBoxAutoSelect]: fastest measured profile first (unmeasured ones keep input order at the end);
     * - otherwise the selected profile, then the last profile that verified successfully, then the rest.
     */
    fun orderedProxyProfiles(config: AetherConfig): List<SingBoxProxyProfile> {
        val valid = config.singBoxProfiles.filter { it.isValid() }
        if (valid.isEmpty()) return emptyList()
        if (config.singBoxAutoSelect) {
            return valid.sortedBy { if (it.lastPingMs > 0) it.lastPingMs else Long.MAX_VALUE }
        }
        val selected = valid.firstOrNull { it.id == config.singBoxProfileId }
        val lastGood = ActiveProxyProvider.lastGoodProxyProfileId
            ?.let { id -> valid.firstOrNull { it.id == id && it.id != selected?.id } }
        val head = listOfNotNull(selected, lastGood)
        return head + valid.filter { p -> head.none { it.id == p.id } }
    }

    private fun effectiveWgConfig(config: AetherConfig) =
        if (config.customWgAutoSelect && config.customWgProfiles.isNotEmpty()) {
            WireGuardExitTunnel.selectFastestProfile(config.customWgProfiles, config.customWgConfig)
        } else {
            config.customWgConfig
        }

    private fun sha256Short(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return digest.take(6).joinToString("") { "%02x".format(it) }
    }
}
